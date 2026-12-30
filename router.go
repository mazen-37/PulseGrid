package main

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	tokenPage     = "/html/ssmp/common/GetRandToken.asp"
	devicesPage   = "/html/bbsp/common/GetLanUserDevInfo.asp"
	reservedPage  = "/html/bbsp/dhcpstatic/dhcpstatic.asp"
	macFilterPage = "/html/bbsp/macfilter/macfilter.asp"
	forwardsPage  = "/html/bbsp/portmapping/portmappingnew.asp"
	lanPage       = "/html/bbsp/dhcpservercfg/dhcp2.asp"
	reservedTree  = "InternetGatewayDevice.LANDevice.1.LANHostConfigManagement.DHCPStaticAddress"
	wifiPage      = "/html/amp/wlaninfo/wlaninfo.asp"
	wifiClients   = "/html/amp/wlaninfo/getassociateddeviceinfo.asp"
	infoPage      = "/html/ssmp/deviceinfo/deviceinfo.asp"
	opticsPage    = "/html/amp/opticinfo/opticinfo.asp"
	wanListPage   = "/html/bbsp/common/getwanlist.asp"
	wanFieldsPage = "/html/bbsp/common/getWanDynamicData.asp"
	rebootPath    = "/set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SSP.DBSave" +
		"&y=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard" +
		"&RequestFile=html/ssmp/cfgfile/cfgfileroot.asp"
)

var (
	callRe      = regexp.MustCompile(`new\s+(\w+)\s*\(\s*((?:"(?:[^"\\]|\\.)*"\s*,?\s*)+)\)`)
	stringRe    = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	signatureRe = regexp.MustCompile(`function\s+(\w+)\s*\(([^)]*)\)`)
	escapeRe    = regexp.MustCompile(`\\x([0-9a-fA-F]{2})|\\(.)`)
	secretRe    = regexp.MustCompile(`(?i)pass|psk|kpp|key|secret|pwd|token|pin|serial|specsn|user|manufacture`)
	sslPortRe   = regexp.MustCompile(`var SSLPort\s*=\s*'(\d+)'`)
	varRe       = regexp.MustCompile(`var (\w+) = '([^']*)'`)
	uptimeRe    = regexp.MustCompile(`dev_uptime = '(\d+)'`)
	ssidRe      = regexp.MustCompile(`^SSID(\d+)$`)
	menuRe      = regexp.MustCompile(`name:\s*"([^"]+)"[^{}\[\]]*?url:\s*"([^"]+)"`)
	cookieRe    = regexp.MustCompile(`^Cookie\w*=[^;]*sid=[^;]+`)
)

// errRouterSession means the router itself refused the page with 403. The
// app session can still look alive while the router session has timed out
// on its side, so callers may sign in once more with the credentials already
// in memory instead of leaving the user at a dead end.
var errRouterSession = errors.New("جلسة الراوتر خلصت اخرج وادخل على الراوتر تاني")

type row map[string]string

func unescape(raw string) string {
	text := escapeRe.ReplaceAllStringFunc(raw, func(m string) string {
		parts := escapeRe.FindStringSubmatch(m)
		if parts[1] != "" {
			n, _ := strconv.ParseInt(parts[1], 16, 32)
			return string(rune(n))
		}
		return parts[2]
	})
	rawBytes := make([]byte, 0, len(text))
	for _, r := range text {
		if r > 255 {
			return text
		}
		rawBytes = append(rawBytes, byte(r))
	}
	if utf8.Valid(rawBytes) {
		return string(rawBytes)
	}
	return text
}

// parseObjects reads the constructor-call data Huawei pages carry, using the
// matching function signature on the page (or a companion page) for field names.
func parseObjects(page, signatures string) map[string][]row {
	fields := map[string][]string{}
	for _, m := range signatureRe.FindAllStringSubmatch(signatures+page, -1) {
		parts := strings.Split(m[2], ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		fields[m[1]] = parts
	}
	found := map[string][]row{}
	seen := map[string]bool{}
	for _, m := range callRe.FindAllStringSubmatch(page, -1) {
		names, ok := fields[m[1]]
		if !ok {
			continue
		}
		values := stringRe.FindAllStringSubmatch(m[2], -1)
		r := row{}
		for i, name := range names {
			if i < len(values) {
				r[name] = strings.TrimSpace(unescape(values[i][1]))
			}
		}
		key := m[1] + "|" + r["domain"] + r["Domain"]
		if r["domain"] == "" && r["Domain"] == "" {
			keys := make([]string, 0, len(r))
			for k := range r {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				key += "|" + k + "=" + r[k]
			}
		}
		if !seen[key] {
			seen[key] = true
			found[m[1]] = append(found[m[1]], r)
		}
	}
	return found
}

func withoutSecrets(found map[string][]row) map[string][]row {
	clean := map[string][]row{}
	for name, rows := range found {
		if secretRe.MatchString(name) {
			continue
		}
		out := make([]row, 0, len(rows))
		for _, r := range rows {
			kept := row{}
			for k, v := range r {
				if !secretRe.MatchString(k) {
					kept[k] = v
				}
			}
			out = append(out, kept)
		}
		clean[name] = out
	}
	return clean
}

func tlsPort(front string) string {
	m := sslPortRe.FindStringSubmatch(front)
	if m != nil && !strings.Contains(front, "txt_Username") {
		return m[1]
	}
	return ""
}

func loginState(front string) (locked bool, bad, limit int) {
	values := map[string]string{}
	for _, m := range varRe.FindAllStringSubmatch(front, -1) {
		values[m[1]] = m[2]
	}
	num := func(name string, def int) int {
		n, err := strconv.Atoi(values[name])
		if err != nil {
			return def
		}
		return n
	}
	bad = num("LoginTimes", 0)
	other := num("ModeCheckTimes", 0)
	left := num("LockLeftTime", 0)
	limit = num("errloginlockNum", 3)
	locked = values["FailStat"] == "1" || ((bad >= limit || other >= limit) && left > 0)
	return locked, bad, limit
}

type routerClient struct {
	username     string
	password     string
	hostName     string
	base         string
	cookie       string
	reservedPath string
	mu           sync.Mutex
	http         *http.Client
	menuCache    []map[string]string
	menuAt       time.Time
}

func newRouterClient(username, password, host string) *routerClient {
	transport := &http.Transport{
		// The router serves a self-signed certificate on its HTTPS port.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		// Some builds bind the one-time login token to the connection it was
		// issued on, so every request reuses a single connection.
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
	}
	return &routerClient{
		username: username,
		password: password,
		hostName: host,
		base:     "http://" + host,
		cookie:   "Cookie=body:Language:english:id=-1",
		http: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *routerClient) request(path string, fields url.Values) (http.Header, string, error) {
	return c.requestCookie(path, fields, true)
}

func (c *routerClient) requestCookie(path string, fields url.Values, sendCookie bool) (http.Header, string, error) {
	var body io.Reader
	method := http.MethodGet
	if fields != nil {
		method = http.MethodPost
		body = strings.NewReader(fields.Encode())
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return nil, "", errors.New("عنوان الراوتر مش مظبوط")
	}
	if sendCookie && c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	req.Header.Set("Referer", c.base+"/index.asp")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if fields != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", errors.New("مش قادر أوصل للراوتر، اتأكد إن اللاب على شبكة البيت")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	text := strings.TrimPrefix(string(data), "\ufeff")
	for _, cookie := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(cookie, "Cookie") {
			if pair, _, found := strings.Cut(cookie, ";"); found {
				c.cookie = strings.TrimSpace(pair)
			}
		}
	}
	switch {
	case resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303:
		return resp.Header, "", nil
	case resp.StatusCode == 403:
		return nil, "", errRouterSession
	case resp.StatusCode >= 400:
		return nil, "", fmt.Errorf("الراوتر رد بخطأ HTTP %d على %s", resp.StatusCode, strings.Split(path, "?")[0])
	}
	return resp.Header, text, nil
}

func (c *routerClient) get(path string) (string, error) {
	_, text, err := c.request(path, nil)
	return text, err
}

func (c *routerClient) post(path string, fields url.Values) (string, error) {
	if fields == nil {
		fields = url.Values{}
	}
	_, text, err := c.request(path, fields)
	return text, err
}

func (c *routerClient) login() error {
	front, err := c.get("/")
	if err != nil {
		return err
	}
	if port := tlsPort(front); port != "" {
		host := c.hostName
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}
		c.base = "https://" + net.JoinHostPort(host, port)
		if front, err = c.get("/"); err != nil {
			return err
		}
	}
	if locked, _, _ := loginState(front); locked {
		return bilingualError{"دخول الراوتر مقفول مؤقتًا بعد محاولات غلط، استنى دقيقة وجرب تاني", "Router sign-in is locked for a bit after wrong tries. Wait a minute and try again"}
	}
	_, token, err := c.requestCookie("/asp/GetRandCount.asp", url.Values{}, false)
	if err != nil {
		return err
	}
	// Some builds need a beat between issuing the token and using it.
	time.Sleep(600 * time.Millisecond)
	headers, _, err := c.request("/login.cgi", url.Values{
		"UserName":     {c.username},
		"PassWord":     {base64.StdEncoding.EncodeToString([]byte(c.password))},
		"Language":     {"english"},
		"x.X_HW_Token": {strings.TrimSpace(token)},
	})
	if err != nil {
		return err
	}
	for _, cookie := range headers.Values("Set-Cookie") {
		if found := cookieRe.FindString(cookie); found != "" {
			c.cookie = found
			return nil
		}
	}
	front, err = c.get("/")
	if err != nil {
		return err
	}
	_, bad, limit := loginState(front)
	return bilingualError{
		fmt.Sprintf("كلمة السر غلط، الراوتر رفض الدخول ودي محاولة غلط رقم %d من %d قبل القفل المؤقت فمش هجرب تاني لوحدي", bad, limit),
		fmt.Sprintf("Wrong password. The router refused sign-in, wrong try %d of %d before a temporary lock, so the app will not try again on its own", bad, limit)}
}

// statusWithRelogin reads the router and, if its session has timed out,
// signs in exactly once with the credentials already in memory and reads
// again. One attempt only, so a changed password can never lock the router.
func (c *routerClient) statusWithRelogin() (*statusInfo, error) {
	status, err := c.status()
	if err == nil || !errors.Is(err, errRouterSession) {
		return status, err
	}
	c.mu.Lock()
	c.cookie = ""
	loginErr := c.login()
	c.mu.Unlock()
	if loginErr != nil {
		return nil, loginErr
	}
	return c.status()
}

func (c *routerClient) logout() {
	c.mu.Lock()
	defer c.mu.Unlock()
	token, err := c.token()
	if err == nil {
		_, _ = c.post("/logout.cgi?RequestFile=html/logout.html", url.Values{"x.X_HW_Token": {token}})
	}
}

func (c *routerClient) token() (string, error) {
	text, err := c.post(tokenPage, nil)
	return strings.TrimSpace(text), err
}

func (c *routerClient) change(verb, query string, fields url.Values) error {
	token, err := c.token()
	if err != nil {
		return err
	}
	fields.Set("x.X_HW_Token", token)
	if _, err = c.post("/"+verb+".cgi?"+query, fields); err == nil {
		return nil
	}
	// Some builds only accept the CGI inside the page's own folder.
	if i := strings.Index(query, "RequestFile="); i >= 0 {
		file := query[i+len("RequestFile="):]
		if j := strings.Index(file, "&"); j >= 0 {
			file = file[:j]
		}
		if slash := strings.LastIndex(file, "/"); slash > 0 {
			token, terr := c.token()
			if terr != nil {
				return terr
			}
			fields.Set("x.X_HW_Token", token)
			_, err = c.post("/"+file[:slash]+"/"+verb+".cgi?"+query, fields)
			return err
		}
	}
	return err
}

func (c *routerClient) devicesRaw() ([]row, error) {
	page, err := c.get(devicesPage)
	if err != nil {
		// Some builds only answer this page to a POST.
		page, err = c.post(devicesPage, nil)
		if err != nil {
			return nil, err
		}
	}
	rows := parseObjects(page, "")["USERDevice"]
	sort.Slice(rows, func(i, j int) bool {
		a := net.ParseIP(rows[i]["IpAddr"])
		b := net.ParseIP(rows[j]["IpAddr"])
		if a == nil || b == nil {
			return rows[i]["IpAddr"] < rows[j]["IpAddr"]
		}
		return ipLess(a, b)
	})
	return rows, nil
}

func ipLess(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 != nil && b4 != nil {
		for i := 0; i < 4; i++ {
			if a4[i] != b4[i] {
				return a4[i] < b4[i]
			}
		}
	}
	return a.String() < b.String()
}

func (c *routerClient) menuPages() []map[string]string {
	if c.menuCache != nil && time.Since(c.menuAt) < 30*time.Second {
		return c.menuCache
	}
	menu, err := c.post("/asp/getMenuArray.asp", nil)
	if err != nil {
		return nil
	}
	pages := []map[string]string{}
	for _, m := range menuRe.FindAllStringSubmatch(menu, -1) {
		pages = append(pages, map[string]string{"name": m[1], "page": m[2]})
	}
	c.menuCache, c.menuAt = pages, time.Now()
	return pages
}

func reservedRows(page string) []row {
	objects := parseObjects(page, "")
	if rows := objects["stDhcp"]; len(rows) > 0 {
		return rows
	}
	// Other builds name the constructor and its fields differently.
	var out []row
	for _, rows := range objects {
		for _, r := range rows {
			mac := firstOf(r, "macAddress", "MacAddr", "MACAddress", "Chaddr", "mac")
			ip := firstOf(r, "ipAddress", "IpAddr", "IPAddress", "Yiaddr", "ip")
			if strings.Contains(mac, ":") && net.ParseIP(ip) != nil {
				out = append(out, row{
					"domain":     firstOf(r, "domain", "Domain"),
					"macAddress": mac,
					"ipAddress":  ip,
				})
			}
		}
	}
	return out
}

func firstOf(r row, keys ...string) string {
	for _, key := range keys {
		if r[key] != "" {
			return r[key]
		}
	}
	return ""
}

// boolField reads a 1/0 style field under any of its known names. It
// returns nil when the page carries none of them.
func boolField(r row, keys ...string) *bool {
	for _, key := range keys {
		switch strings.ToLower(strings.TrimSpace(r[key])) {
		case "1", "true", "enable", "enabled", "on":
			value := true
			return &value
		case "0", "false", "disable", "disabled", "off":
			value := false
			return &value
		}
	}
	return nil
}

func (c *routerClient) reservedRaw() ([]row, error) {
	paths := []string{reservedPage}
	if c.reservedPath != "" && c.reservedPath != reservedPage {
		paths = []string{c.reservedPath, reservedPage}
	}
	var lastErr error
	for _, path := range paths {
		page, err := c.get(path)
		if err == nil {
			c.reservedPath = path
			rows := reservedRows(page)
			sort.Slice(rows, func(i, j int) bool { return rows[i]["ipAddress"] < rows[j]["ipAddress"] })
			return rows, nil
		}
		lastErr = err
	}
	// This build moved the page. Ask the router's own menu where its
	// DHCP static address page lives instead of guessing.
	for _, entry := range c.menuPages() {
		name := strings.ToLower(entry["name"])
		page := entry["page"]
		lower := strings.ToLower(page)
		if !strings.Contains(lower, "dhcp") && !strings.Contains(name, "dhcp") {
			continue
		}
		if !strings.Contains(lower, "static") && !strings.Contains(name, "static") {
			continue
		}
		if !strings.HasPrefix(page, "/") {
			page = "/" + page
		}
		text, err := c.get(page)
		if err != nil {
			text, err = c.post(page, nil)
		}
		if err != nil {
			lastErr = err
			continue
		}
		c.reservedPath = page
		rows := reservedRows(text)
		sort.Slice(rows, func(i, j int) bool { return rows[i]["ipAddress"] < rows[j]["ipAddress"] })
		return rows, nil
	}
	return nil, lastErr
}

func (c *routerClient) reservedRequestFile() string {
	if c.reservedPath != "" {
		return strings.TrimPrefix(c.reservedPath, "/")
	}
	return strings.TrimPrefix(reservedPage, "/")
}

func (c *routerClient) lanNetwork() (*net.IPNet, error) {
	page, err := c.get(lanPage)
	if err != nil {
		return nil, err
	}
	rows := parseObjects(page, "")["stipaddr"]
	if len(rows) == 0 {
		return nil, errors.New("مش لاقي شبكة الراوتر الداخلية")
	}
	hostIP := c.hostName
	if h, _, err := net.SplitHostPort(hostIP); err == nil {
		hostIP = h
	}
	chosen := rows[0]
	for _, r := range rows {
		if r["ipaddr"] == hostIP {
			chosen = r
			break
		}
	}
	ip := net.ParseIP(chosen["ipaddr"])
	mask := net.IPMask(net.ParseIP(chosen["subnetmask"]).To4())
	if ip == nil || mask == nil {
		return nil, errors.New("بيانات شبكة الراوتر الداخلية مش مفهومة")
	}
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, nil
}

type internetInfo struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	IP     string `json:"ip"`
}

type fiberInfo struct {
	Link string `json:"link"`
	Rx   string `json:"rx"`
	Tx   string `json:"tx"`
	Temp string `json:"temp"`
}

type networkInfo struct {
	Domain      string `json:"domain"`
	Band        string `json:"band"`
	SSID        string `json:"ssid"`
	On          bool   `json:"on"`
	Channel     string `json:"channel"`
	AutoChannel bool   `json:"autoChannel"`
	Standard    string `json:"standard"`
	// Security, WPS and Guest are only filled when the router page carries
	// them. Nil means the router does not show it, never a guess.
	Security string `json:"security,omitempty"`
	WPS      *bool  `json:"wps,omitempty"`
	Guest    *bool  `json:"guest,omitempty"`
	Hidden   *bool  `json:"hidden,omitempty"`
}

type wifiClient struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Band string `json:"band"`
	RSSI string `json:"rssi"`
	Rx   string `json:"rx"`
	Tx   string `json:"tx"`
}

type deviceInfo struct {
	IP        string  `json:"ip"`
	MAC       string  `json:"mac"`
	Name      string  `json:"name"`
	Link      string  `json:"link"`
	Online    bool    `json:"online"`
	Reserved  bool    `json:"reserved"`
	Blocked   bool    `json:"blocked"`
	DownBytes *uint64 `json:"downBytes,omitempty"`
	UpBytes   *uint64 `json:"upBytes,omitempty"`
}

type reservedInfo struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

type forwardInfo struct {
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	On       bool   `json:"on"`
	To       string `json:"to"`
	Protocol string `json:"protocol"`
	External string `json:"external"`
	Internal string `json:"internal"`
}

type statusInfo struct {
	AppBlocks      []appBlockInfo       `json:"appBlocks"`
	AppBlockMethod string               `json:"appBlockMethod"`
	Forwards       []forwardInfo        `json:"forwards"`
	Capabilities   map[string]bool      `json:"capabilities"`
	Model          string               `json:"model"`
	Firmware       string               `json:"firmware"`
	Uptime         *int64               `json:"uptime"`
	Internet       []internetInfo       `json:"internet"`
	Fiber          fiberInfo            `json:"fiber"`
	Networks       []networkInfo        `json:"networks"`
	WifiClients    []wifiClient         `json:"wifiClients"`
	Devices        []deviceInfo         `json:"devices"`
	Reserved       []reservedInfo       `json:"reserved"`
	Warnings       []string             `json:"warnings"`
	Self           selfInfo             `json:"self"`
	Health         healthInfo           `json:"health"`
	Traffic        trafficCounters      `json:"traffic"`
	Line           lineInfo             `json:"line"`
	Extras         map[string]extraInfo `json:"extras"`
}

func bandOf(channel string) string {
	n, err := strconv.Atoi(channel)
	if err != nil {
		return "Wi-Fi"
	}
	if n <= 14 {
		return "2.4 GHz"
	}
	return "5 GHz"
}

func linkOf(port string) string {
	m := ssidRe.FindStringSubmatch(port)
	if m == nil {
		if port == "" {
			return "LAN"
		}
		return port
	}
	n, _ := strconv.Atoi(m[1])
	if n <= 4 {
		return "Wi-Fi 2.4"
	}
	return "Wi-Fi 5"
}

func (c *routerClient) status() (*statusInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ISP firmware does not expose every page to every account, and some
	// builds answer 404 for pages other builds have. One missing page must
	// not hide everything else, so each section is read on its own and a
	// failure becomes a warning. Only a total failure is an error.
	var warnings []string
	var firstErr error
	read := 0
	note := func(label string, err error) {
		if err == nil {
			read++
			return
		}
		if firstErr == nil {
			firstErr = err
		}
		warnings = append(warnings, label+": "+err.Error())
	}

	infoPageText, err := c.get(infoPage)
	note("معلومات الجهاز", err)
	info := row{}
	if rows := parseObjects(infoPageText, "")["stDeviceInfo"]; len(rows) > 0 {
		info = rows[0]
	}

	wanList, err := c.post(wanListPage, nil)
	note("حالة الإنترنت", err)
	wanFields, err := c.get(wanFieldsPage)
	if err != nil && wanList == "" {
		note("بيانات الإنترنت", err)
	}
	var internet []internetInfo
	for _, rows := range parseObjects(wanList, wanFields) {
		for _, r := range rows {
			if strings.Contains(r["ServiceList"], "INTERNET") || strings.Contains(r["Name"], "INTERNET") {
				status := r["ConnectionStatus"]
				if status == "" {
					status = r["Status"]
				}
				ip := r["IPAddress"]
				if ip == "" {
					ip = r["ExternalIPAddress"]
				}
				internet = append(internet, internetInfo{Name: r["Name"], Status: status, IP: ip})
			}
		}
	}

	// A router can list more than one internet connection, and the first
	// one is not always the live one. Connected entries come first so the
	// app never shows DISCONNECTED while another connection is up.
	sort.SliceStable(internet, func(a, b int) bool {
		live := func(i internetInfo) bool {
			st := strings.ToLower(i.Status)
			return strings.Contains(st, "connected") && !strings.Contains(st, "disconnected")
		}
		if live(internet[a]) != live(internet[b]) {
			return live(internet[a])
		}
		return internet[a].IP != "" && internet[b].IP == ""
	})

	opticsText, err := c.get(opticsPage)
	note("إشارة الفايبر", err)
	optics := row{}
	if rows := parseObjects(opticsText, "")["stOpticInfo"]; len(rows) > 0 {
		optics = rows[0]
	}

	wifiText, err := c.get(wifiPage)
	note("شبكات الواي فاي", err)
	var networks []networkInfo
	var networkRows []row
	for _, r := range parseObjects(wifiText, "")["stWlan"] {
		if r["ssid"] == "" {
			continue
		}
		networkRows = append(networkRows, r)
		networks = append(networks, networkInfo{
			Domain:      r["domain"],
			Band:        bandOf(r["Channel"]),
			SSID:        r["ssid"],
			On:          r["enable"] == "1",
			Channel:     r["Channel"],
			AutoChannel: r["AutoChannelEnable"] == "1",
			Standard:    r["X_HW_Standard"],
			Security:    firstOf(r, "BeaconType", "SecurityMode", "BasicEncryptionModes", "WPAEncryptionModes", "EncryptionMode", "AuthMode"),
			WPS:         boolField(r, "WPSEnable", "X_HW_WPSEnable", "WpsEnable", "EnableWPS", "WPS"),
			Guest:       boolField(r, "X_HW_GuestEnable", "GuestEnable", "IsGuest", "X_HW_IsGuest", "GuestNetwork"),
			Hidden:      func() *bool { _, hidden := hiddenField(r); return hidden }(),
		})
	}

	clientsText, err := c.post(wifiClients, nil)
	note("أجهزة الواي فاي", err)
	devices, err := c.devicesRaw()
	note("الأجهزة المتصلة", err)
	reserved, err := c.reservedRaw()
	note("العناوين الثابتة", err)
	if read == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errors.New("دخلت الراوتر بس مفيش بيانات ظاهرة للحساب ده")
	}

	reservedMACs := map[string]bool{}
	for _, r := range reserved {
		reservedMACs[strings.ToLower(r["macAddress"])] = true
	}
	byMAC := map[string]row{}
	for _, d := range devices {
		byMAC[strings.ToLower(d["MacAddr"])] = d
	}

	var clients []wifiClient
	for _, client := range parseObjects(clientsText, wifiText)["stAssociatedDevice"] {
		mac := client["AssociatedDeviceMACAddress"]
		if !strings.Contains(mac, ":") {
			continue
		}
		known := byMAC[strings.ToLower(mac)]
		channel := "0"
		for _, n := range networkRows {
			if strings.HasPrefix(client["domain"], n["domain"]+".") {
				channel = n["Channel"]
				break
			}
		}
		ip := client["AssociatedDeviceIPAddress"]
		if ip == "" {
			ip = known["IpAddr"]
		}
		clients = append(clients, wifiClient{
			Name: known["HostName"], IP: ip, MAC: mac,
			Band: bandOf(channel), RSSI: client["X_HW_RSSI"],
			Rx: client["X_HW_RxRate"], Tx: client["X_HW_TxRate"],
		})
	}

	blockedMACs, blockOK := c.blockedMACs()
	forwards, forwardsOK := c.forwards()
	capabilities := map[string]bool{
		"wifiEdit": len(networks) > 0 && networks[0].Domain != "",
		"block":    blockOK,
		"forwards": forwardsOK,
	}
	if _, _, ok := c.dnsPage(); ok {
		capabilities["dns"] = true
	}
	if _, _, _, _, ok := c.accountPage(); ok {
		capabilities["accountUsername"] = true
	}
	appBlocks, appBlockOK := c.appBlocks()
	if appBlockOK {
		capabilities["appBlock"] = true
	}
	if page, fields, ok := c.qosPage(); ok {
		_ = page
		for field := range fields {
			lower := strings.ToLower(field)
			if strings.Contains(lower, "queue") || strings.Contains(lower, "priority") {
				capabilities["qos"] = true
			}
			if strings.Contains(lower, "rate") || strings.Contains(lower, "cir") || strings.Contains(lower, "bandwidth") {
				capabilities["speed"] = true
			}
		}
	}

	if _, ok := c.wanDomain(); ok {
		capabilities["wanReconnect"] = true
	}
	devCounters := deviceCounters(devices)
	var deviceList []deviceInfo
	for _, d := range devices {
		entry := deviceInfo{
			IP: d["IpAddr"], MAC: d["MacAddr"], Name: d["HostName"],
			Link: linkOf(d["Port"]), Online: d["DevStatus"] == "Online",
			Reserved: reservedMACs[strings.ToLower(d["MacAddr"])],
			Blocked:  blockedMACs[strings.ToLower(d["MacAddr"])],
		}
		if pair, ok := devCounters[strings.ToUpper(d["MacAddr"])]; ok {
			down, up := pair[0], pair[1]
			entry.DownBytes, entry.UpBytes = &down, &up
		}
		deviceList = append(deviceList, entry)
	}
	var reservedList []reservedInfo
	for _, r := range reserved {
		reservedList = append(reservedList, reservedInfo{
			IP: r["ipAddress"], MAC: r["macAddress"],
			Name: byMAC[strings.ToLower(r["macAddress"])]["HostName"],
		})
	}

	var uptime *int64
	if m := uptimeRe.FindStringSubmatch(infoPageText); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			uptime = &n
		}
	}
	model := info["ModelName"]
	if model == "" {
		model = "Huawei HG8145V5"
	}
	return &statusInfo{
		Model: model, Firmware: info["SoftwareVersion"], Uptime: uptime,
		Internet: orEmpty(internet), Fiber: fiberInfo{
			Link: optics["LinkStatus"], Rx: optics["revOpticPower"],
			Tx: optics["transOpticPower"], Temp: optics["temperature"],
		},
		Networks: orEmpty(networks), WifiClients: orEmpty(clients),
		Devices: orEmpty(deviceList), Reserved: orEmpty(reservedList),
		AppBlocks: orEmpty(appBlocks), AppBlockMethod: c.appBlockMethod(),
		Forwards: orEmpty(forwards), Capabilities: capabilities,
		Warnings: orEmpty(warnings),
		Self:     localIdentity(c.hostName),
		Health:   extractHealth(parseObjects(infoPageText, "")),
		Traffic:  statusTraffic(wanList, wanFields, devCounters),
		Line:     statusLine(infoPageText, opticsText, wanList, wanFields, optics),
		Extras:   c.extras(),
	}, nil
}

func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

var (
	enableFilterRe = regexp.MustCompile(`var enableFilter = '(\d)'`)
	filterModeRe   = regexp.MustCompile(`var Mode = '(\d)'`)
)

func (c *routerClient) macFilter() (enabled bool, whitelist bool, entries []row, err error) {
	page, err := c.get(macFilterPage)
	if err != nil {
		return false, false, nil, err
	}
	if m := enableFilterRe.FindStringSubmatch(page); m != nil {
		enabled = m[1] == "1"
	}
	if m := filterModeRe.FindStringSubmatch(page); m != nil {
		whitelist = m[1] == "1"
	}
	entries = parseObjects(page, "")["stMacFilter"]
	return enabled, whitelist, entries, nil
}

func (c *routerClient) blockedMACs() (map[string]bool, bool) {
	enabled, whitelist, entries, err := c.macFilter()
	if err != nil {
		return nil, false
	}
	blocked := map[string]bool{}
	if enabled && !whitelist {
		for _, e := range entries {
			blocked[strings.ToLower(firstOf(e, "MACAddress", "SourceMACAddress", "macAddress"))] = true
		}
	}
	return blocked, true
}

func (c *routerClient) setBlocked(mac string, block bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := net.ParseMAC(mac); err != nil {
		return errors.New("عنوان MAC مش مظبوط")
	}
	enabled, whitelist, entries, err := c.macFilter()
	if err != nil {
		return errors.New("صفحة حظر الأجهزة مش متاحة لحساب الراوتر ده")
	}
	if whitelist {
		return errors.New("الراوتر مضبوط على السماح لأجهزة معينة بس، فالحظر من هنا ممكن يقطع النت عن البيت كله")
	}
	requestFile := strings.TrimPrefix(macFilterPage, "/")
	if block {
		if !enabled {
			if err := c.change("set", "x=InternetGatewayDevice.X_HW_Security&RequestFile="+requestFile, url.Values{
				"x.MacFilterRight": {"1"}, "x.MacFilterPolicy": {"0"},
			}); err != nil {
				return err
			}
		}
		for _, e := range entries {
			if strings.EqualFold(firstOf(e, "MACAddress", "SourceMACAddress"), mac) {
				return nil
			}
		}
		if err := c.change("add", "x=InternetGatewayDevice.X_HW_Security.MacFilter&RequestFile="+requestFile, url.Values{
			"x.SourceMACAddress": {mac}, "x.DeviceAlias": {"PulseGrid"},
		}); err != nil {
			return err
		}
		blocked, _ := c.blockedMACs()
		if !blocked[strings.ToLower(mac)] {
			return errors.New("الراوتر ما قبلش حظر الجهاز")
		}
		return nil
	}
	for _, e := range entries {
		if strings.EqualFold(firstOf(e, "MACAddress", "SourceMACAddress"), mac) {
			if err := c.change("del", "x=InternetGatewayDevice.X_HW_Security.MacFilter&RequestFile="+requestFile, url.Values{
				e["domain"]: {""},
			}); err != nil {
				return err
			}
			blocked, _ := c.blockedMACs()
			if blocked[strings.ToLower(mac)] {
				return errors.New("الراوتر ما قبلش فك حظر الجهاز")
			}
			return nil
		}
	}
	return nil
}

func (c *routerClient) forwards() ([]forwardInfo, bool) {
	page, err := c.get(forwardsPage)
	if err != nil {
		return nil, false
	}
	objects := parseObjects(page, "")
	var out []forwardInfo
	for _, rule := range objects["stPortMap"] {
		matched := false
		for _, ports := range objects["stPortMappingPortList"] {
			if strings.HasPrefix(ports["domain"], rule["domain"]+".") {
				matched = true
				out = append(out, forwardInfo{
					Domain: rule["domain"], Name: rule["Description"],
					On: rule["ProtMapEnabled"] == "1", To: rule["InClient"],
					Protocol: ports["Protocol"], External: ports["ExternalPort"],
					Internal: ports["InternalPort"],
				})
			}
		}
		if !matched {
			out = append(out, forwardInfo{
				Domain: rule["domain"], Name: rule["Description"],
				On: rule["ProtMapEnabled"] == "1", To: rule["InClient"],
				Protocol: rule["Protocol"], External: rule["ExternalPort"],
				Internal: rule["InternalPort"],
			})
		}
	}
	return out, true
}

func (c *routerClient) addForward(name, ip, protocol string, external, internal int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if net.ParseIP(ip) == nil {
		return errors.New("عنوان IP مش مظبوط")
	}
	if external < 1 || external > 65535 || internal < 1 || internal > 65535 {
		return errors.New("رقم البورت لازم يكون من 1 لحد 65535")
	}
	protocol = strings.ToUpper(protocol)
	if protocol != "TCP" && protocol != "UDP" && protocol != "TCP/UDP" {
		return errors.New("اختار نوع البورت TCP أو UDP")
	}
	if name == "" {
		name = "PulseGrid"
	}
	// The rule hangs under the internet WAN connection.
	wanDomain := ""
	wanList, _ := c.post(wanListPage, nil)
	for _, rows := range parseObjects(wanList, "") {
		for _, r := range rows {
			if (strings.Contains(r["ServiceList"], "INTERNET") || strings.Contains(r["Name"], "INTERNET")) && r["domain"] != "" {
				wanDomain = r["domain"]
			}
		}
	}
	if wanDomain == "" {
		return errors.New("مش لاقي اتصال الإنترنت اللي البورت هيتفتح عليه")
	}
	requestFile := strings.TrimPrefix(forwardsPage, "/")
	tree := wanDomain + ".PortMapping"
	fields := url.Values{
		"x.PortMappingEnabled": {"1"}, "x.PortMappingDescription": {name},
		"x.InternalClient": {ip}, "x.RemoteHost": {""},
		"x.ExternalPort": {strconv.Itoa(external)}, "x.InternalPort": {strconv.Itoa(internal)},
		"x.PortMappingProtocol": {protocol}, "x.PortMappingLeaseDuration": {"0"},
	}
	if err := c.change("add", "x="+tree+"&RequestFile="+requestFile, fields); err != nil {
		return err
	}
	after, _ := c.forwards()
	for _, f := range after {
		if f.To == ip && f.External == strconv.Itoa(external) {
			return nil
		}
	}
	return errors.New("الراوتر ما قبلش فتح البورت")
}

func (c *routerClient) removeForward(domain string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !strings.Contains(domain, "PortMapping") {
		return errors.New("قاعدة البورت دي مش معروفة")
	}
	requestFile := strings.TrimPrefix(forwardsPage, "/")
	parent := domain[:strings.LastIndex(domain, ".")]
	if err := c.change("del", "x="+parent+"&RequestFile="+requestFile, url.Values{domain: {""}}); err != nil {
		return err
	}
	after, _ := c.forwards()
	for _, f := range after {
		if f.Domain == domain {
			return errors.New("الراوتر ما قبلش حذف قاعدة البورت")
		}
	}
	return nil
}

func (c *routerClient) setWifi(domain, ssid, password string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !strings.Contains(domain, "WLANConfiguration") {
		return errors.New("شبكة الواي فاي دي مش معروفة")
	}
	if ssid == "" || len(ssid) > 32 {
		return errors.New("اسم الشبكة لازم يكون من حرف لحد 32 حرف")
	}
	if password != "" && (len(password) < 8 || len(password) > 63) {
		return bilingualError{"باسورد الواي فاي لازم يكون من 8 لحد 63 حرف", "The Wi-Fi password must be 8 to 63 characters"}
	}
	requestFile := "html/amp/wlanbasic/wlanbasic.asp"
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if strings.Contains(text, "wlan") && strings.Contains(text, "basic") {
			requestFile = strings.TrimPrefix(entry["page"], "/")
			break
		}
	}
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, url.Values{
		"x.SSID": {ssid},
	}); err != nil {
		return err
	}
	if password != "" {
		if err := c.change("set", "x="+domain+".PreSharedKey.1&RequestFile="+requestFile, url.Values{
			"x.PreSharedKey": {password},
		}); err != nil {
			return err
		}
	}
	page, err := c.get(wifiPage)
	if err != nil {
		return err
	}
	for _, r := range parseObjects(page, "")["stWlan"] {
		if r["domain"] == domain && r["ssid"] == ssid {
			return nil
		}
	}
	return errors.New("الراوتر ما قبلش تغيير اسم الشبكة")
}

var (
	qosTreeRe  = regexp.MustCompile(`add\.cgi\?x=([A-Za-z0-9_.]+)`)
	qosFieldRe = regexp.MustCompile(`x\.([A-Za-z0-9_]+)`)
)

// qosPage finds the router's own QoS classification page through its menu
// and reads the setting tree and field names from that page's JavaScript,
// because builds name them differently.
func (c *routerClient) qosPage() (string, map[string]bool, bool) {
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if !strings.Contains(text, "qos") && !strings.Contains(text, "classification") {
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
		fields := map[string]bool{}
		for _, m := range qosFieldRe.FindAllStringSubmatch(body, -1) {
			fields[m[1]] = true
		}
		if len(fields) > 0 {
			return page, fields, true
		}
	}
	return "", nil, false
}

// setDeviceQoS adds a classification rule for one device. level is the
// queue priority (7 highest) and capMbps, when above zero, is a rate cap
// in megabits, applied only when the page exposes a rate field.
func (c *routerClient) setDeviceQoS(mac string, level int, capMbps int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := net.ParseMAC(mac); err != nil {
		return errors.New("عنوان MAC مش مظبوط")
	}
	if level < 0 || level > 7 {
		return errors.New("الأولوية لازم تكون من 0 لحد 7")
	}
	page, fields, ok := c.qosPage()
	if !ok {
		return errors.New("صفحة QoS مش متاحة لحساب الراوتر ده")
	}
	body, err := c.get(page)
	if err != nil {
		return err
	}
	tree := ""
	if m := qosTreeRe.FindStringSubmatch(body); m != nil {
		tree = m[1]
	}
	if tree == "" {
		return errors.New("مش قادر أعرف مكان إعداد QoS في نسخة الراوتر دي")
	}
	values := url.Values{}
	rateSet := false
	for field := range fields {
		lower := strings.ToLower(field)
		switch {
		case strings.Contains(lower, "sourcemac") || lower == "macaddress":
			values.Set("x."+field, mac)
		case strings.Contains(lower, "queue") || strings.Contains(lower, "priority"):
			values.Set("x."+field, strconv.Itoa(level))
		case strings.Contains(lower, "dscp"):
			values.Set("x."+field, strconv.Itoa(level*8))
		case strings.Contains(lower, "8021p") || strings.Contains(lower, "pbit"):
			values.Set("x."+field, strconv.Itoa(level))
		case capMbps > 0 && (strings.Contains(lower, "rate") || strings.Contains(lower, "cir") || strings.Contains(lower, "bandwidth")):
			values.Set("x."+field, strconv.Itoa(capMbps*1000))
			rateSet = true
		case lower == "enable" || strings.HasSuffix(lower, "enable"):
			values.Set("x."+field, "1")
		}
	}
	if capMbps > 0 && !rateSet {
		return errors.New("نسخة الراوتر دي ما فيهاش تحديد سرعة لجهاز، الأولوية بس هي المتاحة")
	}
	requestFile := strings.TrimPrefix(page, "/")
	if err := c.change("add", "x="+tree+"&RequestFile="+requestFile, values); err != nil {
		return err
	}
	after, err := c.get(page)
	if err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(after), strings.ToLower(mac)) {
		return errors.New("الراوتر ما قبلش قاعدة QoS")
	}
	return nil
}

func (c *routerClient) setWifiEnabled(domain string, on bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !strings.Contains(domain, "WLANConfiguration") {
		return errors.New("شبكة الواي فاي دي مش معروفة")
	}
	value := "0"
	if on {
		value = "1"
	}
	requestFile := "html/amp/wlanbasic/wlanbasic.asp"
	for _, entry := range c.menuPages() {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if strings.Contains(text, "wlan") && strings.Contains(text, "basic") {
			requestFile = strings.TrimPrefix(entry["page"], "/")
			break
		}
	}
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, url.Values{
		"x.Enable": {value},
	}); err != nil {
		return err
	}
	page, err := c.get(wifiPage)
	if err != nil {
		return err
	}
	for _, r := range parseObjects(page, "")["stWlan"] {
		if r["domain"] == domain && r["enable"] == value {
			return nil
		}
	}
	return errors.New("الراوتر ما قبلش تغيير حالة الشبكة")
}

// pingHost measures a TCP handshake to a public resolver, which works
// without administrator rights unlike ICMP on Windows.
func pingHost(host string) (int64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", host, 4*time.Second)
	if err != nil {
		return 0, errors.New("مش قادر أوصل للإنترنت دلوقتي")
	}
	_ = conn.Close()
	return time.Since(start).Milliseconds(), nil
}

func speedTest() (float64, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	start := time.Now()
	resp, err := client.Get("https://speed.cloudflare.com/__down?bytes=5000000")
	if err != nil {
		return 0, errors.New("اختبار السرعة ما كملش، اتأكد إن النت شغال")
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || n == 0 {
		return 0, errors.New("اختبار السرعة ما كملش، اتأكد إن النت شغال")
	}
	seconds := time.Since(start).Seconds()
	return float64(n) * 8 / seconds / 1e6, nil
}

func wakeOnLAN(mac string) error {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return errors.New("عنوان MAC مش مظبوط")
	}
	packet := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		packet = append(packet, 0xff)
	}
	for i := 0; i < 16; i++ {
		packet = append(packet, hw...)
	}
	conn, err := net.Dial("udp", "255.255.255.255:9")
	if err != nil {
		return errors.New("مش قادر أبعت إشارة التشغيل")
	}
	defer conn.Close()
	if _, err := conn.Write(packet); err != nil {
		return errors.New("مش قادر أبعت إشارة التشغيل")
	}
	return nil
}

func (c *routerClient) reserve(mac, ip string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	address := net.ParseIP(ip)
	if address == nil {
		return errors.New("عنوان IP مش مظبوط")
	}
	network, err := c.lanNetwork()
	if err != nil {
		return err
	}
	if !network.Contains(address) || ip == "0.0.0.0" {
		return errors.New("عنوان IP ده مش من شبكة الراوتر")
	}
	existing, err := c.reservedRaw()
	if err != nil {
		return err
	}
	for _, r := range existing {
		if strings.EqualFold(r["macAddress"], mac) {
			return errors.New("الجهاز ده له عنوان ثابت من قبل")
		}
		if r["ipAddress"] == ip {
			return errors.New("عنوان IP ده محجوز لجهاز تاني")
		}
	}
	if err := c.change("add", "x="+reservedTree+"&RequestFile="+c.reservedRequestFile(), url.Values{
		"x.Yiaddr": {ip}, "x.Chaddr": {mac}, "x.Enable": {"1"},
	}); err != nil {
		return err
	}
	after, err := c.reservedRaw()
	if err != nil {
		return err
	}
	for _, r := range after {
		if strings.EqualFold(r["macAddress"], mac) && r["ipAddress"] == ip {
			return nil
		}
	}
	return errors.New("الراوتر ما قبلش تثبيت العنوان")
}

func (c *routerClient) unreserve(mac string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	existing, err := c.reservedRaw()
	if err != nil {
		return err
	}
	var target *row
	for i := range existing {
		if strings.EqualFold(existing[i]["macAddress"], mac) {
			target = &existing[i]
			break
		}
	}
	if target == nil {
		return errors.New("الجهاز ده مالوش عنوان ثابت")
	}
	if err := c.change("del", "x="+reservedTree+"&RequestFile="+c.reservedRequestFile(), url.Values{
		(*target)["domain"]: {""},
	}); err != nil {
		return err
	}
	after, err := c.reservedRaw()
	if err != nil {
		return err
	}
	for _, r := range after {
		if strings.EqualFold(r["macAddress"], mac) {
			return errors.New("الراوتر ما قبلش إلغاء تثبيت العنوان")
		}
	}
	return nil
}

func (c *routerClient) reboot() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	token, err := c.token()
	if err != nil {
		return err
	}
	_, err = c.post(rebootPath, url.Values{"x.X_HW_Token": {token}})
	return err
}

type diagnosticsInfo struct {
	Model      string                      `json:"model"`
	RouterHost string                      `json:"routerHost"`
	Pages      []map[string]string         `json:"pages"`
	Samples    map[string]map[string][]row `json:"samples"`
	Note       string                      `json:"note"`
}

func (c *routerClient) diagnostics() (*diagnosticsInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	menu, err := c.post("/asp/getMenuArray.asp", nil)
	if err != nil {
		return nil, err
	}
	pages := []map[string]string{}
	for _, m := range menuRe.FindAllStringSubmatch(menu, -1) {
		pages = append(pages, map[string]string{"name": m[1], "page": m[2]})
	}
	reservedSample := reservedPage
	if c.reservedPath != "" {
		reservedSample = c.reservedPath
	}
	samples := map[string]map[string][]row{}
	for label, path := range map[string]string{
		"device_info": infoPage,
		"wifi_info":   wifiPage,
		"devices":     devicesPage,
		"reserved":    reservedSample,
		"optics":      opticsPage,
	} {
		if text, err := c.get(path); err == nil {
			samples[label] = withoutSecrets(parseObjects(text, ""))
		}
	}
	return &diagnosticsInfo{
		Model: "Huawei HG8145V5", RouterHost: c.hostName,
		Pages: pages, Samples: samples,
		Note: "Passwords, keys, serial numbers and usernames were removed before export.",
	}, nil
}

var dnsTreeRe = regexp.MustCompile(`set\.cgi\?x=([A-Za-z0-9_.]+)`)

// dnsPage finds the router's own DNS or DHCP server page through its menu
// and reads the field names from that page's JavaScript.
func (c *routerClient) dnsPage() (string, map[string]bool, bool) {
	entries := c.menuPages()
	// Known LAN/DHCP pages on Huawei fiber builds, in case the menu names
	// them differently or the menu itself does not load.
	for _, known := range []string{
		"html/bbsp/dhcpservercfg/dhcp2.asp",
		"html/bbsp/dhcpserver/dhcpserver.asp",
		"html/bbsp/dns/dns.asp",
		"html/bbsp/staticdns/staticdns.asp",
	} {
		entries = append(entries, map[string]string{"name": "dns dhcpserver", "page": known})
	}
	for _, entry := range entries {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if !strings.Contains(text, "dns") && !strings.Contains(text, "dhcpserver") && !strings.Contains(text, "dhcp server") {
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
		fields := map[string]bool{}
		for _, m := range qosFieldRe.FindAllStringSubmatch(body, -1) {
			if strings.Contains(strings.ToLower(m[1]), "dns") {
				fields[m[1]] = true
			}
		}
		// Some builds name the fields only inside a constructor object.
		for _, m := range regexp.MustCompile(`"([A-Za-z0-9_]*[Dd][Nn][Ss][A-Za-z0-9_]*)"`).FindAllStringSubmatch(body, -1) {
			fields[m[1]] = true
		}
		if len(fields) > 0 {
			return page, fields, true
		}
	}
	return "", nil, false
}

// setDNS points the router's DNS at the given servers, using the field
// names its own page uses, and reads the page back to confirm.
func (c *routerClient) setDNS(primary, secondary string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if net.ParseIP(primary) == nil {
		return errors.New("عنوان DNS الأساسي مش مظبوط")
	}
	if secondary != "" && net.ParseIP(secondary) == nil {
		return errors.New("عنوان DNS الاحتياطي مش مظبوط")
	}
	page, fields, ok := c.dnsPage()
	if !ok {
		return errors.New("صفحة DNS مش متاحة لحساب الراوتر ده")
	}
	body, err := c.get(page)
	if err != nil {
		return err
	}
	tree := "InternetGatewayDevice.LANDevice.1.LANHostConfigManagement"
	if m := dnsTreeRe.FindStringSubmatch(body); m != nil {
		tree = m[1]
	}
	values := url.Values{}
	for field := range fields {
		lower := strings.ToLower(field)
		switch {
		case strings.Contains(lower, "secondary") || strings.Contains(lower, "second") || strings.Contains(lower, "slave"):
			if secondary != "" {
				values.Set("x."+field, secondary)
			}
		case strings.Contains(lower, "primary") || strings.Contains(lower, "first") || strings.Contains(lower, "master"):
			values.Set("x."+field, primary)
		case strings.Contains(lower, "servers"):
			joined := primary
			if secondary != "" {
				joined += "," + secondary
			}
			values.Set("x."+field, joined)
		}
	}
	if len(values) == 0 {
		return errors.New("مش قادر أعرف خانات DNS في نسخة الراوتر دي")
	}
	requestFile := strings.TrimPrefix(page, "/")
	if err := c.change("set", "x="+tree+"&RequestFile="+requestFile, values); err != nil {
		return err
	}
	after, err := c.get(page)
	if err != nil {
		return err
	}
	if !strings.Contains(after, primary) {
		return errors.New("الراوتر ما قبلش تغيير DNS")
	}
	return nil
}

// accountPage finds the router page that manages the sign-in account,
// through the router menu first and known Huawei paths after. It only
// counts when the page exposes a settable username field for the account
// we are signed in with, so the app never shows a button that cannot work.
func (c *routerClient) accountPage() (page, domain, userField string, fields map[string]bool, ok bool) {
	entries := c.menuPages()
	for _, known := range []string{
		"html/ssmp/userinfo/userinfo.asp",
		"html/ssmp/modifypassword/modifypassword.asp",
		"html/ssmp/account/account.asp",
		"html/ssmp/user/user.asp",
	} {
		entries = append(entries, map[string]string{"name": "userinfo account", "page": known})
	}
	for _, entry := range entries {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if !strings.Contains(text, "userinfo") && !strings.Contains(text, "modifypassword") &&
			!strings.Contains(text, "account") && !strings.Contains(text, "user") {
			continue
		}
		path := entry["page"]
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		body, err := c.get(path)
		if err != nil {
			body, err = c.post(path, nil)
			if err != nil {
				continue
			}
		}
		pageFields := map[string]bool{}
		for _, m := range qosFieldRe.FindAllStringSubmatch(body, -1) {
			pageFields[m[1]] = true
		}
		// The account row carries its tree domain and current username.
		for _, rows := range parseObjects(body, "") {
			for _, r := range rows {
				name := firstOf(r, "UserName", "Username", "userName", "Name")
				dom := firstOf(r, "domain", "Domain")
				if name == "" || dom == "" {
					continue
				}
				if c.username != "" && !strings.EqualFold(name, c.username) {
					continue
				}
				field := ""
				for candidate := range pageFields {
					lower := strings.ToLower(candidate)
					if lower == "username" || lower == "user_name" || lower == "newusername" {
						field = candidate
					}
				}
				if field == "" {
					// Constructor-only pages still accept x.UserName on
					// the account domain when the row itself names it.
					if _, has := r["UserName"]; has {
						field = "UserName"
					} else {
						continue
					}
				}
				return path, dom, field, pageFields, true
			}
		}
	}
	return "", "", "", nil, false
}

// setAccountUsername changes the router sign-in username on the router
// itself and reads the page back. The current router page password is
// sent only when the page asks for it.
func (c *routerClient) setAccountUsername(newName, currentPassword string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	newName = strings.TrimSpace(newName)
	if len(newName) < 1 || len(newName) > 32 || strings.ContainsAny(newName, " \t\r\n") {
		return errors.New("اسم المستخدم لازم يكون من غير مسافات وميزيدش عن 32 حرف")
	}
	page, domain, userField, fields, ok := c.accountPage()
	if !ok {
		return errors.New("الراوتر ده مش مبين تغيير اسم المستخدم لحسابك، فمش هنقدر نغيره من هنا")
	}
	values := url.Values{}
	values.Set("x."+userField, newName)
	for field := range fields {
		lower := strings.ToLower(field)
		if strings.Contains(lower, "old") && strings.Contains(lower, "pass") ||
			strings.Contains(lower, "current") && strings.Contains(lower, "pass") ||
			lower == "password" || lower == "passwd" {
			if currentPassword == "" {
				return errors.New("اكتب كلمة سر صفحة الراوتر الحالية عشان الراوتر يقبل التغيير")
			}
			values.Set("x."+field, currentPassword)
		}
	}
	requestFile := strings.TrimPrefix(page, "/")
	if err := c.change("set", "x="+domain+"&RequestFile="+requestFile, values); err != nil {
		return err
	}
	after, err := c.get(page)
	if err != nil {
		return err
	}
	if !strings.Contains(after, newName) {
		return errors.New("الراوتر ما قبلش تغيير اسم المستخدم")
	}
	c.username = newName
	return nil
}

// ---------- app and website blocking ----------
// Page-driven like QoS and DNS: the router menu is asked where its
// parental control or URL filter page lives, known Huawei paths are
// probed after, and the setting tree plus field names are read from
// that page's own JavaScript. The feature only counts as available
// when the page loads and exposes an add tree with a URL field, so
// the app never shows a button the router cannot honour.

type appBlockInfo struct {
	Domain string `json:"domain"`
	URL    string `json:"url"`
}

type appBlockPage struct {
	path      string
	body      string
	addTree   string
	urlField  string
	fields    map[string]bool
	blacklist string
}

var (
	appBlockAddRe  = regexp.MustCompile(`add\.cgi\?x=([A-Za-z0-9_.]+)`)
	appBlockSetRe  = regexp.MustCompile(`set\.cgi\?x=([A-Za-z0-9_.]+)`)
	blacklistValRe = regexp.MustCompile(`(?i)(?:value\s*=\s*["']?([0-9A-Za-z_-]+)["']?[^<>]{0,80}black|black[^<>]{0,80}value\s*=\s*["']?([0-9A-Za-z_-]+))`)
	domainLikeRe   = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
)

func cleanBlockDomain(raw string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	value = strings.TrimPrefix(value, "www.")
	if i := strings.IndexAny(value, "/:?# "); i >= 0 {
		value = value[:i]
	}
	value = strings.Trim(value, ".")
	if len(value) < 4 || len(value) > 128 || !domainLikeRe.MatchString(value) {
		return "", false
	}
	return value, true
}

func (c *routerClient) appBlockDiscover() (*appBlockPage, bool) {
	entries := c.menuPages()
	for _, known := range []string{
		"html/bbsp/parentalcontrol/parentalcontrol.asp",
		"html/bbsp/parentalctrl/parentalctrl.asp",
		"html/bbsp/parentcontrol/parentcontrol.asp",
		"html/bbsp/parentctrl/parentctrl.asp",
		"html/ssmp/parentalcontrol/parentalcontrol.asp",
		"html/amp/parentalcontrol/parentalcontrol.asp",
		"html/bbsp/urlfilter/urlfilter.asp",
		"html/bbsp/urlfiltering/urlfiltering.asp",
		"html/bbsp/websitefilter/websitefilter.asp",
		"html/bbsp/webfilter/webfilter.asp",
		"html/bbsp/filterurl/filterurl.asp",
		"html/bbsp/parentalcontrol/template.asp",
		"html/bbsp/parentalcontrol/parentalcontroltemplate.asp",
		"html/bbsp/parentalcontrol/overview.asp",
	} {
		entries = append(entries, map[string]string{"name": "parental control url filter", "page": known})
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		text := strings.ToLower(entry["name"] + " " + entry["page"])
		if !strings.Contains(text, "parent") && !strings.Contains(text, "url") &&
			!strings.Contains(text, "website") && !strings.Contains(text, "web filter") &&
			!strings.Contains(text, "restrict") && !strings.Contains(text, "child") &&
			!strings.Contains(text, "family") {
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
		for _, m := range regexp.MustCompile(`([A-Za-z0-9_./-]*(?:parent|url|template|filter)[A-Za-z0-9_./-]*\.asp)`).FindAllStringSubmatch(body, -1) {
			linked := m[1]
			if !strings.HasPrefix(linked, "html/") && !strings.HasPrefix(linked, "/") {
				if i := strings.LastIndex(page, "/"); i > 0 {
					linked = strings.TrimPrefix(page[:i+1], "/") + linked
				}
			}
			entries = append(entries, map[string]string{"name": "parental url template", "page": linked})
		}
		fields := map[string]bool{}
		for _, m := range qosFieldRe.FindAllStringSubmatch(body, -1) {
			fields[m[1]] = true
		}
		urlField := ""
		urlScore := 99
		for field := range fields {
			lower := strings.ToLower(field)
			score := 99
			switch {
			case lower == "url" || lower == "website" || lower == "domainname" || lower == "hostname":
				score = 0
			case strings.HasSuffix(lower, "url") && !strings.Contains(lower, "enable") && !strings.Contains(lower, "type") && !strings.Contains(lower, "mode") && !strings.Contains(lower, "filter"):
				score = 1
			case strings.Contains(lower, "website") || strings.Contains(lower, "domainname"):
				score = 2
			}
			if score < urlScore {
				urlScore = score
				urlField = field
			}
		}
		// Constructor-only pages name the URL value in the row itself.
		if urlField == "" {
			for _, rows := range parseObjects(body, "") {
				for _, r := range rows {
					for key, value := range r {
						if _, ok := cleanBlockDomain(value); ok && strings.Contains(strings.ToLower(key), "url") {
							urlField = key
						}
					}
				}
			}
		}
		addTree := ""
		for _, m := range appBlockAddRe.FindAllStringSubmatch(body, -1) {
			lower := strings.ToLower(m[1])
			if strings.Contains(lower, "url") || strings.Contains(lower, "parent") || strings.Contains(lower, "filter") {
				addTree = m[1]
				break
			}
			if addTree == "" {
				addTree = m[1]
			}
		}
		if urlField == "" || addTree == "" {
			continue
		}
		blacklist := ""
		if m := blacklistValRe.FindStringSubmatch(body); m != nil {
			blacklist = m[1]
			if blacklist == "" {
				blacklist = m[2]
			}
		}
		return &appBlockPage{path: page, body: body, addTree: addTree, urlField: urlField, fields: fields, blacklist: blacklist}, true
	}
	return nil, false
}

func (p *appBlockPage) entries() []appBlockInfo {
	var out []appBlockInfo
	seen := map[string]bool{}
	for _, rows := range parseObjects(p.body, "") {
		for _, r := range rows {
			dom := firstOf(r, "domain", "Domain")
			for key, value := range r {
				if key == "domain" || key == "Domain" {
					continue
				}
				clean, ok := cleanBlockDomain(value)
				if !ok {
					continue
				}
				lowerKey := strings.ToLower(key)
				if !strings.Contains(lowerKey, "url") && !strings.Contains(lowerKey, "website") &&
					!strings.Contains(lowerKey, "domain") && !strings.Contains(lowerKey, "host") {
					continue
				}
				if seen[clean] {
					continue
				}
				seen[clean] = true
				out = append(out, appBlockInfo{Domain: dom, URL: clean})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func (c *routerClient) appBlocks() ([]appBlockInfo, bool) {
	if page, ok := c.appBlockDiscover(); ok {
		return orEmpty(page.entries()), true
	}
	if entries, ok := c.dnsHostBlocks(); ok {
		return orEmpty(entries), true
	}
	return nil, false
}

func (c *routerClient) appBlockMethod() string {
	if page, ok := c.appBlockDiscover(); ok {
		if strings.Contains(strings.ToLower(page.addTree+page.path), "template") {
			return "template"
		}
		return "urlfilter"
	}
	if _, ok := c.dnsHostBlocks(); ok {
		return "dnshost"
	}
	if _, _, ok := c.dnsPage(); ok {
		return "familydns"
	}
	return "none"
}

// setAppBlock tries the router filter or parental template page first,
// then the static DNS host table, and only claims success after a
// readback shows the domain in whichever place accepted it.
func (c *routerClient) setAppBlock(domains []string, block bool) error {
	directErr := c.setAppBlockDirect(domains, block)
	if directErr == nil {
		return nil
	}
	if err := c.setDNSHostBlock(domains, block); err == nil {
		return nil
	}
	return bilingualError{"الراوتر ما قبلش الحظر لا من صفحة الرقابة وفلتر الروابط ولا من جدول DNS الثابت، فالحظر ما اتنفذش. جرب تدخل بحساب له صلاحية أكبر أو ابعت ملف التشخيص",
		"The router accepted the block neither through its parental or URL filter page nor its static DNS table, so nothing was blocked. Try an account with more access or send the diagnostics file"}
}

func (c *routerClient) setAppBlockDirect(domains []string, block bool) error {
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
	if len(cleaned) == 0 {
		return bilingualError{"اختار تطبيق أو اكتب موقع الأول", "Pick an app or enter a site first"}
	}
	page, ok := c.appBlockDiscover()
	if !ok {
		return bilingualError{"صفحة حظر التطبيقات والمواقع مش ظاهرة لحساب الراوتر ده، فالحظر من هنا مش متاح على الراوتر ده",
			"The app and website blocking page is not shown to this router account, so blocking from here is unavailable on this router"}
	}
	requestFile := strings.TrimPrefix(page.path, "/")
	present := map[string]appBlockInfo{}
	for _, e := range page.entries() {
		present[e.URL] = e
	}
	if block {
		// Turn the filter itself on when the page exposes a switch.
		for _, m := range appBlockSetRe.FindAllStringSubmatch(page.body, -1) {
			values := url.Values{}
			for field := range page.fields {
				lower := strings.ToLower(field)
				if strings.Contains(lower, "urlfilter") && strings.Contains(lower, "enable") ||
					lower == "enable" && strings.Contains(strings.ToLower(m[1]), "filter") {
					values.Set("x."+field, "1")
				}
				if (strings.Contains(lower, "filtertype") || strings.Contains(lower, "urlfiltertype") ||
					strings.Contains(lower, "filtermode") || strings.Contains(lower, "filterpolicy")) && page.blacklist != "" {
					values.Set("x."+field, page.blacklist)
				}
			}
			if len(values) > 0 {
				_ = c.change("set", "x="+m[1]+"&RequestFile="+requestFile, values)
				break
			}
		}
		for _, domain := range cleaned {
			for _, variant := range []string{domain, "www." + domain} {
				if _, exists := present[variant]; exists {
					continue
				}
				values := url.Values{"x." + page.urlField: {variant}}
				for field := range page.fields {
					lower := strings.ToLower(field)
					switch {
					case lower == "enable" || strings.HasSuffix(lower, "enable"):
						values.Set("x."+field, "1")
					case (strings.Contains(lower, "filtertype") || strings.Contains(lower, "urlfiltertype") ||
						strings.Contains(lower, "filtermode") || strings.Contains(lower, "filterpolicy") ||
						lower == "mode" || lower == "type") && page.blacklist != "":
						values.Set("x."+field, page.blacklist)
					case strings.Contains(lower, "templatename") || lower == "name":
						values.Set("x."+field, "PulseGrid")
					case strings.Contains(lower, "alldevice") || strings.Contains(lower, "applyall") || strings.Contains(lower, "allmac"):
						values.Set("x."+field, "1")
					case strings.Contains(lower, "macaddress") || strings.Contains(lower, "devicemac") || lower == "mac":
						if devices, err := c.devicesRaw(); err == nil {
							var macs []string
							for _, d := range devices {
								if d["MacAddr"] != "" {
									macs = append(macs, d["MacAddr"])
								}
							}
							if len(macs) > 0 {
								values.Set("x."+field, strings.Join(macs, ","))
							}
						}
					}
				}
				if err := c.change("add", "x="+page.addTree+"&RequestFile="+requestFile, values); err != nil {
					return err
				}
			}
		}
		after, ok := c.appBlocks()
		if !ok {
			return bilingualError{"الراوتر ما قبلش حظر التطبيق", "The router did not accept the app block"}
		}
		found := map[string]bool{}
		for _, e := range after {
			found[e.URL] = true
		}
		for _, domain := range cleaned {
			if !found[domain] {
				return bilingualError{"الراوتر ما قبلش حظر " + domain, "The router did not accept blocking " + domain}
			}
		}
		return nil
	}
	for _, domain := range cleaned {
		entry, exists := present[domain]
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
	after, ok := c.appBlocks()
	if !ok {
		return bilingualError{"الراوتر ما قبلش فك الحظر", "The router did not accept removing the block"}
	}
	for _, e := range after {
		for _, domain := range cleaned {
			if e.URL == domain {
				return bilingualError{"الراوتر ما قبلش فك حظر " + domain, "The router did not accept unblocking " + domain}
			}
		}
	}
	return nil
}
