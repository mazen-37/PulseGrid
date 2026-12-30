package main

import (
	"net/url"
	"regexp"
	"strings"
)

// Static DNS host table fallback: map a blocked domain to 0.0.0.0 in the
// router's own DNS host list, so devices using the router DNS cannot
// resolve it. Only counts when the page loads with a host field, an IP
// field and an add tree, and every change is read back.

type dnsHostPage struct {
	path      string
	body      string
	addTree   string
	hostField string
	ipField   string
	fields    map[string]bool
}

func (c *routerClient) dnsHostDiscover() (*dnsHostPage, bool) {
	entries := c.menuPages()
	for _, known := range []string{
		"html/bbsp/statichost/statichost.asp",
		"html/bbsp/dnshost/dnshost.asp",
		"html/bbsp/hosts/hosts.asp",
		"html/bbsp/dns/host.asp",
		"html/bbsp/staticdns/staticdns.asp",
		"html/ssmp/statichost/statichost.asp",
	} {
		entries = append(entries, map[string]string{"name": "static host dns", "page": known})
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if !strings.Contains(text, "host") && !strings.Contains(text, "staticdns") {
			continue
		}
		page := entry["page"]
		if !strings.HasPrefix(page, "/") {
			page = "/" + page
		}
		if seen[page] {
			continue
		}
		seen[page] = true
		body, err := c.get(page)
		if err != nil {
			body, err = c.post(page, nil)
			if err != nil {
				continue
			}
		}
		fields := map[string]bool{}
		for _, m := range qosFieldRe.FindAllStringSubmatch(body, -1) {
			fields[m[1]] = true
		}
		hostField, ipField := "", ""
		for field := range fields {
			lower := strings.ToLower(field)
			if hostField == "" && (strings.Contains(lower, "hostname") || strings.Contains(lower, "domainname") || lower == "host" || lower == "domain") {
				hostField = field
			}
			if ipField == "" && (strings.Contains(lower, "ipaddress") || lower == "ip" || strings.Contains(lower, "hostip")) {
				ipField = field
			}
		}
		addTree := ""
		for _, m := range appBlockAddRe.FindAllStringSubmatch(body, -1) {
			lower := strings.ToLower(m[1])
			if strings.Contains(lower, "host") || strings.Contains(lower, "dns") {
				addTree = m[1]
				break
			}
			if addTree == "" {
				addTree = m[1]
			}
		}
		if hostField == "" || ipField == "" || addTree == "" {
			continue
		}
		return &dnsHostPage{path: page, body: body, addTree: addTree, hostField: hostField, ipField: ipField, fields: fields}, true
	}
	return nil, false
}

func (p *dnsHostPage) entries() []appBlockInfo {
	var out []appBlockInfo
	seen := map[string]bool{}
	for _, rows := range parseObjects(p.body, "") {
		for _, r := range rows {
			dom := firstOf(r, "domain", "Domain")
			host, ip := "", ""
			for key, value := range r {
				lower := strings.ToLower(key)
				if strings.Contains(lower, "host") || strings.Contains(lower, "domainname") {
					if clean, ok := cleanBlockDomain(value); ok {
						host = clean
					}
				}
				if value == "0.0.0.0" || value == "127.0.0.1" {
					ip = value
				}
			}
			if host != "" && ip != "" && !seen[host] {
				seen[host] = true
				out = append(out, appBlockInfo{Domain: dom, URL: host})
			}
		}
	}
	// Plain text rows as a last resort.
	if len(out) == 0 {
		for _, m := range regexp.MustCompile(`([a-z0-9.-]+\.[a-z]{2,})[^0-9]{0,40}0\.0\.0\.0`).FindAllStringSubmatch(strings.ToLower(p.body), -1) {
			if clean, ok := cleanBlockDomain(m[1]); ok && !seen[clean] {
				seen[clean] = true
				out = append(out, appBlockInfo{URL: clean})
			}
		}
	}
	return out
}

func (c *routerClient) dnsHostBlocks() ([]appBlockInfo, bool) {
	page, ok := c.dnsHostDiscover()
	if !ok {
		return nil, false
	}
	return orEmpty(page.entries()), true
}

func (c *routerClient) setDNSHostBlock(domains []string, block bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var cleaned []string
	for _, raw := range domains {
		value, ok := cleanBlockDomain(raw)
		if !ok {
			return bilingualError{"اكتب اسم موقع صح زي example.com", "Enter a valid site name such as example.com"}
		}
		cleaned = append(cleaned, value)
	}
	page, ok := c.dnsHostDiscover()
	if !ok {
		return bilingualError{"جدول DNS الثابت مش ظاهر لحساب الراوتر ده", "The static DNS table is not shown to this router account"}
	}
	requestFile := strings.TrimPrefix(page.path, "/")
	present := map[string]appBlockInfo{}
	for _, e := range page.entries() {
		present[e.URL] = e
	}
	if block {
		for _, domain := range cleaned {
			for _, variant := range []string{domain, "www." + domain} {
				if _, exists := present[variant]; exists {
					continue
				}
				values := url.Values{"x." + page.hostField: {variant}, "x." + page.ipField: {"0.0.0.0"}}
				for field := range page.fields {
					if strings.HasSuffix(strings.ToLower(field), "enable") {
						values.Set("x."+field, "1")
					}
				}
				if err := c.change("add", "x="+page.addTree+"&RequestFile="+requestFile, values); err != nil {
					return err
				}
			}
		}
	} else {
		for _, domain := range cleaned {
			for _, variant := range []string{domain, "www." + domain} {
				entry, exists := present[variant]
				if !exists {
					continue
				}
				if entry.Domain == "" {
					return bilingualError{"مش قادر أعرف قاعدة الحظر دي في الراوتر عشان أفكها", "Could not identify this blocking rule on the router to remove it"}
				}
				parent := page.addTree
				if i := strings.LastIndex(entry.Domain, "."); i > 0 {
					parent = entry.Domain[:i]
				}
				if err := c.change("del", "x="+parent+"&RequestFile="+requestFile, url.Values{entry.Domain: {""}}); err != nil {
					return err
				}
			}
		}
	}
	after, ok := c.dnsHostBlocks()
	if !ok {
		return bilingualError{"الراوتر ما قبلش تغيير الحظر", "The router did not accept the block change"}
	}
	found := map[string]bool{}
	for _, e := range after {
		found[e.URL] = true
	}
	for _, domain := range cleaned {
		if block && !found[domain] {
			return bilingualError{"الراوتر ما قبلش حظر " + domain, "The router did not accept blocking " + domain}
		}
		if !block && found[domain] {
			return bilingualError{"الراوتر ما قبلش فك حظر " + domain, "The router did not accept unblocking " + domain}
		}
	}
	return nil
}
