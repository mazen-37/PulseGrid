package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

/* ---------- family protection through a known family DNS ---------- */

const (
	familyDNSPrimary   = "1.1.1.3"
	familyDNSSecondary = "1.0.0.3"
)

// readDNS returns the DNS servers the router page currently shows.
func (c *routerClient) readDNS() (primary, secondary string, ok bool) {
	page, _, found := c.dnsPage()
	if !found {
		return "", "", false
	}
	body, err := c.get(page)
	if err != nil {
		return "", "", false
	}
	for _, rows := range parseObjects(body, "") {
		for _, r := range rows {
			for key, value := range r {
				if net.ParseIP(value) == nil {
					continue
				}
				lower := strings.ToLower(key)
				switch {
				case strings.Contains(lower, "secondary") || strings.Contains(lower, "second") || strings.Contains(lower, "slave"):
					secondary = value
				case strings.Contains(lower, "dns"):
					if primary == "" {
						primary = value
					} else if secondary == "" && value != primary {
						secondary = value
					}
				}
			}
		}
	}
	if primary == "" {
		// Some pages print the values as plain text beside the fields.
		if m := regexp.MustCompile(`(?i)primarydns[^0-9]*(\d+\.\d+\.\d+\.\d+)`).FindStringSubmatch(body); m != nil {
			primary = m[1]
		}
		if m := regexp.MustCompile(`(?i)secondarydns[^0-9]*(\d+\.\d+\.\d+\.\d+)`).FindStringSubmatch(body); m != nil {
			secondary = m[1]
		}
	}
	return primary, secondary, primary != ""
}

func (a *app) familyDNS(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		On               bool   `json:"on"`
		PreviousPrimary  string `json:"previousPrimary"`
		PreviousSecondary string `json:"previousSecondary"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if body.On {
		prevPrimary, prevSecondary, _ := s.client.readDNS()
		if err := s.client.setDNS(familyDNSPrimary, familyDNSSecondary); err != nil {
			writeError(w, bilingualError{
				"صفحة DNS مش ظاهرة لحساب الراوتر ده، فالحماية العائلية من هنا مش متاحة ومش هنحط زرار وهمي",
				"The DNS page is not shown to this router account, so family protection is unavailable here and there is no fake button"})
			return
		}
		logEvent("security", "family-dns-on")
		writeJSON(w, map[string]any{"ok": true, "primary": familyDNSPrimary, "secondary": familyDNSSecondary,
			"previousPrimary": prevPrimary, "previousSecondary": prevSecondary})
		return
	}
	primary, secondary := body.PreviousPrimary, body.PreviousSecondary
	if net.ParseIP(primary) == nil || primary == familyDNSPrimary {
		primary, secondary = "1.1.1.1", "1.0.0.1"
	}
	if err := s.client.setDNS(primary, secondary); err != nil {
		writeError(w, err)
		return
	}
	logEvent("security", "family-dns-off")
	writeJSON(w, map[string]any{"ok": true, "primary": primary, "secondary": secondary})
}

/* ---------- fastest DNS, measured from this laptop ---------- */

type dnsCandidate struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	Ms   *int64 `json:"ms"`
}

var dnsCandidates = []dnsCandidate{
	{Name: "Cloudflare", IP: "1.1.1.1"},
	{Name: "Google", IP: "8.8.8.8"},
	{Name: "Quad9", IP: "9.9.9.9"},
	{Name: "OpenDNS", IP: "208.67.222.222"},
	{Name: "AdGuard", IP: "94.140.14.14"},
	{Name: "Cloudflare Family", IP: "1.1.1.3"},
}

// dnsQuery builds one small A query so the measurement is a real DNS
// round trip, not just a socket opening.
func dnsQuery(id uint16, name string) []byte {
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:], id)
	binary.BigEndian.PutUint16(packet[2:], 0x0100)
	binary.BigEndian.PutUint16(packet[4:], 1)
	for _, label := range strings.Split(name, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 1, 0, 1)
	return packet
}

func measureDNS(ip string, tries int) *int64 {
	return measureDNSAt(ip, "53", tries)
}

func measureDNSAt(ip, port string, tries int) *int64 {
	var samples []int64
	for i := 0; i < tries; i++ {
		conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, port), 2*time.Second)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		start := time.Now()
		if _, err := conn.Write(dnsQuery(uint16(0x1234+i), "example.com")); err != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err == nil && n >= 12 {
			samples = append(samples, time.Since(start).Milliseconds())
		}
	}
	if len(samples) == 0 {
		return nil
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	median := samples[len(samples)/2]
	return &median
}

func rankDNS(results []dnsCandidate) []dnsCandidate {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Ms == nil {
			return false
		}
		if results[j].Ms == nil {
			return true
		}
		return *results[i].Ms < *results[j].Ms
	})
	return results
}

func (a *app) dnsBenchmark(w http.ResponseWriter, r *http.Request) {
	results := make([]dnsCandidate, len(dnsCandidates))
	copy(results, dnsCandidates)
	done := make(chan int, len(results))
	for i := range results {
		go func(i int) {
			results[i].Ms = measureDNS(results[i].IP, 3)
			done <- i
		}(i)
	}
	for range results {
		<-done
	}
	results = rankDNS(results)
	fastest := ""
	if len(results) > 0 && results[0].Ms != nil {
		fastest = results[0].IP
	}
	writeJSON(w, map[string]any{"results": results, "fastest": fastest})
}

/* ---------- connection stability ---------- */

type stabilityStats struct {
	Samples int     `json:"samples"`
	Lost    int     `json:"lost"`
	LossPct float64 `json:"lossPct"`
	AvgMs   float64 `json:"avgMs"`
	MinMs   int64   `json:"minMs"`
	MaxMs   int64   `json:"maxMs"`
	Jitter  float64 `json:"jitterMs"`
	Verdict string  `json:"verdict"`
}

func computeStability(samples []int64, lost int) stabilityStats {
	stats := stabilityStats{Samples: len(samples) + lost, Lost: lost}
	if stats.Samples > 0 {
		stats.LossPct = float64(lost) / float64(stats.Samples) * 100
	}
	if len(samples) == 0 {
		stats.Verdict = "down"
		return stats
	}
	stats.MinMs, stats.MaxMs = samples[0], samples[0]
	var sum int64
	var jitterSum float64
	for i, ms := range samples {
		sum += ms
		if ms < stats.MinMs {
			stats.MinMs = ms
		}
		if ms > stats.MaxMs {
			stats.MaxMs = ms
		}
		if i > 0 {
			diff := float64(ms - samples[i-1])
			if diff < 0 {
				diff = -diff
			}
			jitterSum += diff
		}
	}
	stats.AvgMs = float64(sum) / float64(len(samples))
	if len(samples) > 1 {
		stats.Jitter = jitterSum / float64(len(samples)-1)
	}
	switch {
	case stats.LossPct >= 20:
		stats.Verdict = "unstable"
	case stats.LossPct > 0 || stats.Jitter > 30 || stats.AvgMs > 150:
		stats.Verdict = "shaky"
	case stats.Jitter > 10 || stats.AvgMs > 80:
		stats.Verdict = "ok"
	default:
		stats.Verdict = "stable"
	}
	return stats
}

func (a *app) stability(w http.ResponseWriter, r *http.Request) {
	var samples []int64
	lost := 0
	for i := 0; i < 15; i++ {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", "1.1.1.1:53", 2*time.Second)
		if err != nil {
			lost++
		} else {
			_ = conn.Close()
			samples = append(samples, time.Since(start).Milliseconds())
		}
		time.Sleep(200 * time.Millisecond)
	}
	writeJSON(w, computeStability(samples, lost))
}

/* ---------- ping and traceroute to an address the user types ---------- */

var hostInputRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

func validHostInput(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 || strings.Contains(host, "..") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return hostInputRe.MatchString(host) && strings.Contains(host, ".")
}

func parsePingOutput(text string) (avgMs *float64, lossPct *float64) {
	if m := regexp.MustCompile(`(?i)average\s*=\s*(\d+(?:\.\d+)?)\s*ms`).FindStringSubmatch(text); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			avgMs = &v
		}
	}
	if m := regexp.MustCompile(`(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss`).FindStringSubmatch(text); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			lossPct = &v
		}
	}
	if m := regexp.MustCompile(`rtt min/avg/max[^=]*=\s*[\d.]+/([\d.]+)/`).FindStringSubmatch(text); m != nil && avgMs == nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			avgMs = &v
		}
	}
	return avgMs, lossPct
}

func (a *app) netTools(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
		Tool string `json:"tool"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	host := strings.TrimSpace(body.Host)
	if !validHostInput(host) {
		writeError(w, bilingualError{
			"اكتب عنوان صح زي example.com أو رقم IP من غير مسافات",
			"Enter a valid address such as example.com or an IP number, with no spaces"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch body.Tool {
	case "ping":
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "ping", "-n", "4", "-w", "2000", host)
		} else {
			cmd = exec.CommandContext(ctx, "ping", "-c", "4", "-W", "2", host)
		}
	case "traceroute":
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "tracert", "-d", "-h", "15", "-w", "1000", host)
		} else if path, err := exec.LookPath("traceroute"); err == nil {
			cmd = exec.CommandContext(ctx, path, "-n", "-m", "15", "-w", "2", host)
		} else if path, err := exec.LookPath("tracepath"); err == nil {
			cmd = exec.CommandContext(ctx, path, "-m", "15", host)
		} else {
			writeError(w, bilingualError{
				"أداة تتبع الطريق مش متاحة على الجهاز ده، على ويندوز بتشتغل من البرنامج على طول",
				"The traceroute tool is not available on this device. On Windows it works from the app directly"})
			return
		}
	default:
		writeError(w, bilingualError{"اختار Ping أو تتبع الطريق", "Choose ping or traceroute"})
		return
	}
	out, err := cmd.CombinedOutput()
	text := string(out)
	if len(text) > 8000 {
		text = text[:8000]
	}
	avg, loss := parsePingOutput(text)
	writeJSON(w, map[string]any{
		"host": host, "tool": body.Tool, "output": strings.TrimSpace(text),
		"avgMs": avg, "lossPct": loss, "ok": err == nil,
	})
}

/* ---------- line quality and VDSL readings ---------- */

type lineInfo struct {
	Kind        string `json:"kind"`
	SNR         string `json:"snr"`
	Attenuation string `json:"attenuation"`
	CRC         string `json:"crc"`
	DownRate    string `json:"downRate"`
	UpRate      string `json:"upRate"`
}

// extractLine reads DSL or fiber line readings only when the router
// pages carry them. Empty means not shown, never a guess.
func extractLine(pages ...map[string][]row) lineInfo {
	line := lineInfo{Kind: "unknown"}
	for _, objects := range pages {
		for _, rows := range objects {
			for _, r := range rows {
				for key, value := range r {
					lower := strings.ToLower(key)
					value = strings.TrimSpace(value)
					if value == "" || !numericValueRe.MatchString(strings.TrimSuffix(value, "dB")) {
						continue
					}
					switch {
					case line.SNR == "" && strings.Contains(lower, "snr"):
						line.SNR = value
					case line.Attenuation == "" && (strings.Contains(lower, "attenuation") || strings.Contains(lower, "lineatten")):
						line.Attenuation = value
					case line.CRC == "" && strings.Contains(lower, "crc"):
						line.CRC = value
					case line.DownRate == "" && (strings.Contains(lower, "downstream") || strings.Contains(lower, "downrate") || strings.Contains(lower, "dslrate") && strings.Contains(lower, "down")):
						line.DownRate = value
					case line.UpRate == "" && (strings.Contains(lower, "upstream") || strings.Contains(lower, "uprate")):
						line.UpRate = value
					}
				}
			}
		}
	}
	if line.SNR != "" || line.Attenuation != "" || line.CRC != "" {
		line.Kind = "dsl"
	}
	return line
}

/* ---------- hidden network name ---------- */

func hiddenField(r row) (field string, hidden *bool) {
	for _, key := range []string{"SSIDAdvertisementEnabled", "BroadcastSSID", "SSIDBroadcast"} {
		if v, ok := r[key]; ok && v != "" {
			value := v == "0"
			return key, &value
		}
	}
	for _, key := range []string{"HideSSID", "HiddenSSID", "SSIDHidden", "X_HW_HideSSID"} {
		if v, ok := r[key]; ok && v != "" {
			value := v == "1"
			return key, &value
		}
	}
	return "", nil
}

func (c *routerClient) setWifiHidden(domain string, hidden bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	page, err := c.get(wifiPage)
	if err != nil {
		return err
	}
	var target row
	for _, r := range parseObjects(page, "")["stWlan"] {
		if r["domain"] == domain {
			target = r
		}
	}
	field, current := hiddenField(target)
	if field == "" || current == nil {
		return bilingualError{
			"خيار إخفاء اسم الشبكة مش باين من الراوتر لحسابك، فمش هنحط زرار وهمي",
			"The hide network name option is not shown by the router to your account, so there is no fake button"}
	}
	value := "1"
	if strings.Contains(field, "Advertisement") || strings.Contains(field, "Broadcast") {
		if hidden {
			value = "0"
		}
	} else if !hidden {
		value = "0"
	}
	requestFile := "html/amp/wlanbasic/wlanbasic.asp"
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if strings.Contains(text, "wlan") && strings.Contains(text, "basic") {
			requestFile = strings.TrimPrefix(entry["page"], "/")
			break
		}
	}
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, url.Values{"x." + field: {value}}); err != nil {
		return err
	}
	after, err := c.get(wifiPage)
	if err != nil {
		return err
	}
	for _, r := range parseObjects(after, "")["stWlan"] {
		if r["domain"] == domain {
			_, now := hiddenField(r)
			if now != nil && *now == hidden {
				return nil
			}
		}
	}
	return errors.New("الراوتر ما قبلش تغيير إخفاء اسم الشبكة")
}

func (a *app) wifiHidden(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domain string `json:"domain"`
		Hidden bool   `json:"hidden"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setWifiHidden(body.Domain, body.Hidden); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

/* ---------- WAN reconnect and extra router pages, discovery first ---------- */

type extraInfo struct {
	Shown   bool   `json:"shown"`
	On      *bool  `json:"on,omitempty"`
	Value   string `json:"value,omitempty"`
	CanEdit bool   `json:"canEdit"`
}

var extraKeywords = map[string][]string{
	"firewall": {"firewall"},
	"dmz":      {"dmz"},
	"ftp":      {"ftp"},
	"lan4wan":  {"lan4", "portmode", "ethernetport", "wanmode"},
}

// discoverExtra finds an extra settings page through the router menu and
// reads its current state. No page means not shown to this account.
func (c *routerClient) discoverExtra(kind string) (extraInfo, string, row) {
	keywords := extraKeywords[kind]
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		matched := false
		for _, keyword := range keywords {
			if strings.Contains(text, keyword) {
				matched = true
			}
		}
		if !matched {
			continue
		}
		page := entry["page"]
		if !strings.HasPrefix(page, "/") {
			page = "/" + page
		}
		body, err := c.get(page)
		if err != nil {
			body, err = c.post(page, nil)
			if err != nil {
				continue
			}
		}
		info := extraInfo{Shown: true}
		for _, rows := range parseObjects(body, "") {
			for _, r := range rows {
				dom := firstOf(r, "domain", "Domain")
				if dom == "" {
					continue
				}
				// Read every field first: map order is random, and a DMZ
				// row must report its address even when Enable is seen first.
				for key, value := range r {
					lower := strings.ToLower(key)
					switch {
					case kind == "dmz" && strings.Contains(lower, "dmz") && strings.Contains(lower, "ip") && net.ParseIP(value) != nil:
						info.Value = value
						info.CanEdit = true
					case kind == "lan4wan" && strings.Contains(lower, "mode") &&
						(strings.EqualFold(value, "LAN") || strings.EqualFold(value, "WAN")):
						on := strings.EqualFold(value, "WAN")
						info.On = &on
						info.Value = strings.ToUpper(value)
						info.CanEdit = true
					case strings.Contains(lower, "enable") && (value == "0" || value == "1"):
						on := value == "1"
						info.On = &on
						info.CanEdit = true
					}
				}
				if info.CanEdit {
					return info, page, r
				}
				// Page exists but no clear switch: shown, read only.
				return info, page, r
			}
		}
		return info, page, nil
	}
	return extraInfo{}, "", nil
}

func (c *routerClient) extras() map[string]extraInfo {
	out := map[string]extraInfo{}
	for kind := range extraKeywords {
		info, _, _ := c.discoverExtra(kind)
		out[kind] = info
	}
	return out
}

func (c *routerClient) setExtra(kind string, on bool, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, page, r := c.discoverExtra(kind)
	if !info.Shown {
		return bilingualError{
			"الصفحة دي مش باينة من الراوتر لحسابك، فمش هنحط زرار وهمي",
			"This page is not shown by the router to your account, so there is no fake button"}
	}
	if !info.CanEdit || r == nil {
		return bilingualError{
			"الصفحة باينة بس مفيهاش مفتاح واضح نقدر نغيره بأمان، غيرها من صفحة الراوتر نفسها",
			"The page is shown but has no clear switch we can change safely. Change it from the router page itself"}
	}
	dom := firstOf(r, "domain", "Domain")
	requestFile := strings.TrimPrefix(page, "/")
	fields := url.Values{}
	switch kind {
	case "dmz":
		if net.ParseIP(value) == nil {
			return bilingualError{"اكتب عنوان الجهاز اللي هيبقى DMZ صح", "Enter a valid device address for DMZ"}
		}
		for key := range r {
			lower := strings.ToLower(key)
			if strings.Contains(lower, "dmz") && strings.Contains(lower, "ip") {
				fields.Set("x."+key, value)
			}
			if strings.Contains(lower, "enable") {
				if on {
					fields.Set("x."+key, "1")
				} else {
					fields.Set("x."+key, "0")
				}
			}
		}
	case "lan4wan":
		for key, current := range r {
			if strings.Contains(strings.ToLower(key), "mode") &&
				(strings.EqualFold(current, "LAN") || strings.EqualFold(current, "WAN")) {
				if on {
					fields.Set("x."+key, "WAN")
				} else {
					fields.Set("x."+key, "LAN")
				}
			}
		}
	default:
		for key, current := range r {
			lower := strings.ToLower(key)
			if strings.Contains(lower, "enable") && (current == "0" || current == "1") {
				if on {
					fields.Set("x."+key, "1")
				} else {
					fields.Set("x."+key, "0")
				}
			}
		}
	}
	if len(fields) == 0 {
		return errors.New("مش قادر أعرف خانة التغيير في صفحة الراوتر دي")
	}
	if err := c.change("set", "x="+dom+"&RequestFile="+requestFile, fields); err != nil {
		return err
	}
	after, _, _ := c.discoverExtra(kind)
	if kind == "dmz" {
		if after.Value != value {
			return errors.New("الراوتر ما قبلش تغيير DMZ")
		}
		return nil
	}
	if after.On == nil || *after.On != on {
		return errors.New("الراوتر ما قبلش التغيير")
	}
	return nil
}

func (a *app) routerExtra(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Kind  string `json:"kind"`
		On    bool   `json:"on"`
		Value string `json:"value"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if _, ok := extraKeywords[body.Kind]; !ok {
		writeError(w, bilingualError{"اختيار مش معروف", "Unknown option"})
		return
	}
	if err := s.client.setExtra(body.Kind, body.On, body.Value); err != nil {
		writeError(w, err)
		return
	}
	logEvent("security", body.Kind)
	writeJSON(w, map[string]bool{"ok": true})
}

// wanReconnect toggles the internet connection itself when the router
// shows its Enable switch, which usually brings a new public address
// without a full restart. No switch shown means no button.
func (c *routerClient) wanDomain() (string, bool) {
	wanList, _ := c.post(wanListPage, nil)
	wanFields, _ := c.get(wanFieldsPage)
	for _, rows := range parseObjects(wanList, wanFields) {
		for _, r := range rows {
			if !strings.Contains(r["ServiceList"], "INTERNET") && !strings.Contains(r["Name"], "INTERNET") {
				continue
			}
			if _, hasEnable := r["Enable"]; hasEnable {
				return firstOf(r, "domain", "Domain"), true
			}
			return "", false
		}
	}
	return "", false
}

func (c *routerClient) reconnectWAN() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	domain, ok := c.wanDomain()
	if !ok || domain == "" {
		return bilingualError{
			"إعادة اتصال الإنترنت من غير ريستارت مش باينة من الراوتر لحسابك، فمش هنحط زرار وهمي. إعادة تشغيل الراوتر موجودة في فحص الراوتر",
			"Reconnecting the internet without a restart is not shown by the router to your account, so there is no fake button. Router restart is in Router check"}
	}
	requestFile := "html/bbsp/wan/wan.asp"
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if strings.Contains(text, "wan") {
			requestFile = strings.TrimPrefix(entry["page"], "/")
			break
		}
	}
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, url.Values{"x.Enable": {"0"}}); err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, url.Values{"x.Enable": {"1"}}); err != nil {
		return fmt.Errorf("الاتصال اتقفل ومش قادر أفتحه تاني من هنا، أعد تشغيل الراوتر: %w", err)
	}
	return nil
}

func (a *app) wanReconnect(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.reconnectWAN(); err != nil {
		writeError(w, err)
		return
	}
	logEvent("reboot", "wan-reconnect")
	writeJSON(w, map[string]bool{"ok": true})
}

// statusLine prefers DSL readings when present and otherwise reports the
// fiber kind from the optics page.
func statusLine(infoPageText, opticsText, wanList, wanFields string, optics row) lineInfo {
	line := extractLine(parseObjects(infoPageText, ""), parseObjects(opticsText, ""),
		parseObjects(wanList, wanFields))
	if line.Kind == "unknown" && (optics["revOpticPower"] != "" || optics["LinkStatus"] != "") {
		line.Kind = "fiber"
	}
	return line
}
