package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Only the current interface files are embedded, by name. Embedding the
// whole folder also packed every older interface left in the repository
// into the program, growing it and keeping old wording inside the file.
//
//go:embed ui-dist/index.html ui-dist/assets/index-BItwHNXv.js ui-dist/assets/style-BwpHsE69.css
var uiDist embed.FS

//go:embed qrcode.min.js
var qrJS []byte

//go:embed whatsnew.js
var whatsNewJS []byte

//go:embed feedback.js
var feedbackJS []byte

const sessionLifetime = 30 * time.Minute

type session struct {
	client  *routerClient
	profile profile
	expires time.Time
}

type app struct {
	store              *profileStore
	mu                 sync.Mutex
	sessions           map[string]*session
	server             *http.Server
	unlocked           bool
	lastDeviceCounters map[string][2]uint64
	lastDeviceAt       time.Time
}

func main() {
	ensureCanonicalCopy()
	store, err := openProfileStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "PulseGrid:", err)
		os.Exit(1)
	}
	a := &app{store: store, sessions: map[string]*session{}}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "PulseGrid:", err)
		os.Exit(1)
	}
	a.server = &http.Server{
		Handler:           a.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	url := "http://" + listener.Addr().String() + "/"
	fmt.Println("PulseGrid شغال على", url)
	if os.Getenv("PULSEGRID_NO_BROWSER") != "1" {
		go func() {
			time.Sleep(350 * time.Millisecond)
			openBrowser(url)
		}()
	}
	if err := a.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "PulseGrid:", err)
		os.Exit(1)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.index)
	mux.HandleFunc("/assets/", a.asset)
	mux.HandleFunc("/feedback.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(feedbackJS)
	})
	mux.HandleFunc("/whatsnew.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(whatsNewJS)
	})
	mux.HandleFunc("/qrcode.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(qrJS)
	})
	mux.HandleFunc("/api/models", a.listModels)
	mux.HandleFunc("/api/routers", a.routers)
	mux.HandleFunc("/api/routers/delete", a.deleteRouter)
	mux.HandleFunc("/api/login", a.login)
	mux.HandleFunc("/api/logout", a.logout)
	mux.HandleFunc("/api/status", a.status)
	mux.HandleFunc("/api/reserve", a.reserve)
	mux.HandleFunc("/api/unreserve", a.unreserve)
	mux.HandleFunc("/api/reboot", a.reboot)
	mux.HandleFunc("/api/block", a.block)
	mux.HandleFunc("/api/wifi", a.wifi)
	mux.HandleFunc("/api/forward", a.forward)
	mux.HandleFunc("/api/unforward", a.unforward)
	mux.HandleFunc("/api/wifi-enabled", a.wifiEnabled)
	mux.HandleFunc("/api/qos", a.qos)
	mux.HandleFunc("/api/dns", a.dns)
	mux.HandleFunc("/api/app-block", a.appBlock)
	mux.HandleFunc("/api/account-username", a.accountUsername)
	mux.HandleFunc("/api/ping", a.ping)
	mux.HandleFunc("/api/speedtest", a.speedtest)
	mux.HandleFunc("/api/wol", a.wol)
	mux.HandleFunc("/api/diagnostics", a.diagnostics)
	mux.HandleFunc("/api/quit", a.quit)
	mux.HandleFunc("/api/version", a.versionInfo)
	mux.HandleFunc("/api/update-check", a.updateCheck)
	mux.HandleFunc("/api/update", a.update)
	mux.HandleFunc("/api/install", a.install)
	mux.HandleFunc("/api/pin-status", a.pinStatus)
	mux.HandleFunc("/api/pin-unlock", a.pinUnlock)
	mux.HandleFunc("/api/pin-set", a.pinSet)
	mux.HandleFunc("/api/forget-password", a.forgetPassword)
	mux.HandleFunc("/api/router-pin", a.routerPIN)
	mux.HandleFunc("/api/wifi-password", a.wifiPassword)
	mux.HandleFunc("/api/settings", a.settings)
	mux.HandleFunc("/api/discover-router", a.discoverRouter)
	mux.HandleFunc("/api/security-audit", a.securityAudit)
	mux.HandleFunc("/api/events", a.events)
	mux.HandleFunc("/api/events/clear", a.clearEvents)
	mux.HandleFunc("/api/traffic", a.traffic)
	mux.HandleFunc("/api/latency", a.latency)
	mux.HandleFunc("/api/wifi-signal", a.wifiSignalHandler)
	mux.HandleFunc("/api/family-dns", a.familyDNS)
	mux.HandleFunc("/api/dns-benchmark", a.dnsBenchmark)
	mux.HandleFunc("/api/stability", a.stability)
	mux.HandleFunc("/api/net-tools", a.netTools)
	mux.HandleFunc("/api/wifi-hidden", a.wifiHidden)
	mux.HandleFunc("/api/router-extra", a.routerExtra)
	mux.HandleFunc("/api/wan-reconnect", a.wanReconnect)
	return a.guard(mux)
}

// guard keeps the local interface reachable only from this machine's own page.
func (a *app) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") &&
			r.URL.Path != "/api/pin-status" && r.URL.Path != "/api/pin-unlock" && r.URL.Path != "/api/version" && r.URL.Path != "/api/settings" {
			if record, err := loadPIN(); err == nil && record != nil && !a.unlocked {
				writeError(w, errors.New("البرنامج مقفول بالرقم السري"))
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet {
			if r.Header.Get("X-PulseGrid") != "1" {
				writeError(w, errors.New("طلب مش مظبوط"))
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
				writeError(w, errors.New("طلب مش مظبوط"))
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// index writes the saved look, language and choices into the page itself
// before any script runs. The browser cannot remember them because the
// local address changes every run, and reading them after the first paint
// is what flashed the old look and font for a moment on open.
func (a *app) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiDist.ReadFile("ui-dist/index.html")
	if err != nil {
		http.Error(w, "missing interface", http.StatusInternalServerError)
		return
	}
	settings := loadSettings()
	boot := map[string]string{}
	for key, value := range settings {
		if key == "theme" || key == "lang" || key == "notify" || key == "seenVersion" || validChoiceKey(key) {
			boot[key] = value
		}
	}
	encoded, err := json.Marshal(boot)
	if err == nil {
		page := string(data)
		lang, dir := "ar", "rtl"
		if boot["lang"] == "en" {
			lang, dir = "en", "ltr"
		}
		page = strings.Replace(page, `<html lang="ar" dir="rtl">`,
			`<html lang="`+lang+`" dir="`+dir+`">`, 1)
		// Only two modes now, light and dark. Older saved looks land on dark.
		background := "#0b100e"
		if boot["theme"] == "light" {
			background = "#edf1e9"
		}
		inject := "<style>body{background:" + background + "}</style>" +
			"<script>window.__PULSEGRID_BOOT__=" + string(encoded) + ";</script>"
		page = strings.Replace(page, "</head>", inject+"</head>", 1)
		data = []byte(page)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (a *app) asset(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(uiDist, "ui-dist"+r.URL.Path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, ".js") {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	} else if strings.HasSuffix(r.URL.Path, ".css") {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

type bilingualError struct{ ar, en string }

func (e bilingualError) Error() string { return e.ar }

func writeError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	body := map[string]string{"error": err.Error()}
	if be, ok := err.(bilingualError); ok {
		body["error_ar"] = be.ar
		body["error_en"] = be.en
	}
	_ = json.NewEncoder(w).Encode(body)
}

func readJSON(r *http.Request, target any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return errors.New("البيانات اللي وصلت مش مظبوطة")
	}
	if len(data) == 0 {
		data = []byte("{}")
	}
	if err := json.Unmarshal(data, target); err != nil {
		return errors.New("البيانات اللي وصلت مش مظبوطة")
	}
	return nil
}

func (a *app) listModels(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, models)
}

func (a *app) routers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, a.store.list())
	case http.MethodPost:
		var p profile
		if err := readJSON(r, &p); err != nil {
			writeError(w, err)
			return
		}
		saved, err := a.store.upsert(p)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, saved)
	default:
		writeError(w, errors.New("طلب مش مظبوط"))
	}
}

func (a *app) deleteRouter(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.remove(body.ID); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RouterID  string `json:"routerId"`
		Password  string `json:"password"`
		Remember  bool   `json:"remember"`
		RouterPIN string `json:"routerPin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	p, ok := a.store.get(body.RouterID)
	if !ok {
		writeError(w, errors.New("اختار راوتر الأول"))
		return
	}
	if !modelSupported(p.Model) {
		writeError(w, errors.New("الموديل ده لسه مش مدعوم"))
		return
	}
	if p.PINHash != "" && hashPIN(p.PINSalt, body.RouterPIN) != p.PINHash {
		writeError(w, bilingualError{"الرقم السري بتاع الراوتر ده غلط، جرب تاني", "That router PIN is wrong. Try again"})
		return
	}
	if body.Password == "" && p.PasswordEnc != "" {
		saved, err := decryptSecret(p.PasswordEnc)
		if err != nil {
			writeError(w, err)
			return
		}
		body.Password = saved
	}
	if body.Password == "" {
		writeError(w, bilingualError{"اكتب كلمة السر اللي في ضهر الراوتر الأول", "Enter the password from the back of the router first"})
		return
	}
	client := newRouterClient(p.Username, body.Password, p.Host)
	if err := client.login(); err != nil {
		writeError(w, err)
		return
	}
	if body.Remember {
		if sealed, err := encryptSecret(body.Password); err == nil {
			p.PasswordEnc = sealed
			_, _ = a.store.upsert(p)
		}
	}
	token := newToken()
	a.mu.Lock()
	a.sessions[token] = &session{client: client, profile: p, expires: time.Now().Add(sessionLifetime)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "pulsegrid_session", Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionLifetime.Seconds()),
	})
	p.SavedPassword = p.PasswordEnc != ""
	p.PasswordEnc = ""
	p.PINSet = p.PINHash != ""
	p.PINSalt = ""
	p.PINHash = ""
	p.WifiPasswords = nil
	writeJSON(w, map[string]any{"ok": true, "router": p})
}

func (a *app) forgetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RouterID string `json:"routerId"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	p, ok := a.store.get(body.RouterID)
	if !ok {
		writeError(w, errors.New("اختار راوتر الأول"))
		return
	}
	a.store.mu.Lock()
	for i := range a.store.profiles {
		if a.store.profiles[i].ID == p.ID {
			a.store.profiles[i].PasswordEnc = ""
		}
	}
	err := a.store.saveLocked()
	a.store.mu.Unlock()
	if err != nil {
		writeError(w, errors.New("مش قادر أمسح كلمة السر المحفوظة"))
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func newToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return newID() + newID()
	}
	return hex.EncodeToString(buf)
}

func (a *app) currentSession(r *http.Request) (*session, error) {
	cookie, err := r.Cookie("pulsegrid_session")
	if err != nil || cookie.Value == "" {
		return nil, errors.New("ادخل على الراوتر الأول")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[cookie.Value]
	if !ok {
		return nil, errors.New("ادخل على الراوتر الأول")
	}
	if time.Now().After(s.expires) {
		delete(a.sessions, cookie.Value)
		go s.client.logout()
		return nil, errors.New("الجلسة خلصت، ادخل على الراوتر تاني")
	}
	s.expires = time.Now().Add(sessionLifetime)
	return s, nil
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("pulsegrid_session"); err == nil {
		a.mu.Lock()
		s := a.sessions[cookie.Value]
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
		if s != nil {
			s.client.logout()
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: "pulsegrid_session", Value: "", Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) status(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	status, err := s.client.status()
	if err != nil {
		writeError(w, err)
		return
	}
	a.feedTraffic(status.Traffic)
	writeJSON(w, map[string]any{"router": s.profile, "status": status})
}

func (a *app) reserve(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		MAC string `json:"mac"`
		IP  string `json:"ip"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.reserve(body.MAC, body.IP); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) unreserve(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		MAC string `json:"mac"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.unreserve(body.MAC); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) block(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		MAC    string `json:"mac"`
		Block  bool   `json:"block"`
		Reason string `json:"reason"`
		Name   string `json:"name"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if body.Block && isSelfMAC(s.profile.Host, body.MAC) {
		writeError(w, errSelfBlock)
		return
	}
	if err := s.client.setBlocked(body.MAC, body.Block); err != nil {
		writeError(w, err)
		return
	}
	name := body.Name
	if name == "" {
		name = body.MAC
	}
	switch {
	case body.Block && body.Reason == "pause":
		logEvent("pause-start", name)
	case !body.Block && body.Reason == "pause":
		logEvent("pause-end", name)
	case body.Block:
		logEvent("block", name)
	default:
		logEvent("unblock", name)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) wifi(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domain   string `json:"domain"`
		SSID     string `json:"ssid"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setWifi(body.Domain, body.SSID, body.Password); err != nil {
		writeError(w, err)
		return
	}
	if body.Password != "" {
		a.saveWifiPassword(s.profile.ID, body.Domain, body.Password)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) forward(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Name     string `json:"name"`
		IP       string `json:"ip"`
		Protocol string `json:"protocol"`
		External int    `json:"external"`
		Internal int    `json:"internal"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.addForward(body.Name, body.IP, body.Protocol, body.External, body.Internal); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) unforward(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.removeForward(body.Domain); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) wifiEnabled(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domain string `json:"domain"`
		On     bool   `json:"on"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setWifiEnabled(body.Domain, body.On); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) qos(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		MAC     string `json:"mac"`
		Level   int    `json:"level"`
		CapMbps int    `json:"capMbps"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if body.CapMbps > 0 && isSelfMAC(s.profile.Host, body.MAC) {
		writeError(w, errSelfBlock)
		return
	}
	if err := s.client.setDeviceQoS(body.MAC, body.Level, body.CapMbps); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) ping(w http.ResponseWriter, r *http.Request) {
	ms, err := pingHost("1.1.1.1:53")
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]int64{"ms": ms})
}

func (a *app) speedtest(w http.ResponseWriter, r *http.Request) {
	mbps, err := speedTest()
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]float64{"mbps": mbps})
}

func (a *app) wol(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MAC string `json:"mac"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := wakeOnLAN(body.MAC); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) reboot(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.reboot(); err != nil {
		writeError(w, err)
		return
	}
	logEvent("reboot", s.profile.Name)
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) diagnostics(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	report, err := s.client.diagnostics()
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="pulsegrid-diagnostics.json"`)
	writeJSON(w, report)
}

func (a *app) quit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]bool{"ok": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		_ = a.server.Close()
	}()
}

func (a *app) dns(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Primary   string `json:"primary"`
		Secondary string `json:"secondary"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setDNS(body.Primary, body.Secondary); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) routerPIN(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RouterID string `json:"routerId"`
		Current  string `json:"current"`
		PIN      string `json:"pin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	p, ok := a.store.get(body.RouterID)
	if !ok {
		writeError(w, errors.New("اختار راوتر الأول"))
		return
	}
	if p.PINHash != "" && hashPIN(p.PINSalt, body.Current) != p.PINHash {
		writeError(w, bilingualError{"الرقم السري الحالي بتاع الراوتر غلط، جرب تاني", "The current router PIN is wrong. Try again"})
		return
	}
	if body.PIN != "" && (len(body.PIN) < 4 || len(body.PIN) > 12) {
		writeError(w, errors.New("الرقم السري لازم يكون من 4 لحد 12 رقم أو حرف"))
		return
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	for i := range a.store.profiles {
		if a.store.profiles[i].ID != p.ID {
			continue
		}
		if body.PIN == "" {
			a.store.profiles[i].PINSalt = ""
			a.store.profiles[i].PINHash = ""
		} else {
			saltBytes := make([]byte, 16)
			if _, err := rand.Read(saltBytes); err != nil {
				writeError(w, err)
				return
			}
			salt := hex.EncodeToString(saltBytes)
			a.store.profiles[i].PINSalt = salt
			a.store.profiles[i].PINHash = hashPIN(salt, body.PIN)
		}
	}
	if err := a.store.saveLocked(); err != nil {
		writeError(w, errors.New("مش قادر أحفظ الرقم السري"))
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) saveWifiPassword(routerID, domain, password string) {
	sealed, err := encryptSecret(password)
	if err != nil {
		return
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	for i := range a.store.profiles {
		if a.store.profiles[i].ID == routerID {
			if a.store.profiles[i].WifiPasswords == nil {
				a.store.profiles[i].WifiPasswords = map[string]string{}
			}
			a.store.profiles[i].WifiPasswords[domain] = sealed
		}
	}
	_ = a.store.saveLocked()
}

// wifiPassword returns the saved Wi-Fi password for one network, or saves
// the current one Mazen typed, so the edit box can show it masked.
func (a *app) wifiPassword(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domain   string `json:"domain"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if body.Password != "" {
		a.saveWifiPassword(s.profile.ID, body.Domain, body.Password)
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	p, ok := a.store.get(s.profile.ID)
	if !ok || p.WifiPasswords[body.Domain] == "" {
		writeJSON(w, map[string]string{"password": ""})
		return
	}
	plain, err := decryptSecret(p.WifiPasswords[body.Domain])
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]string{"password": plain})
}

// discoverRouter fills in the router address from the network gateway so
// nobody has to know or type it.
func (a *app) discoverRouter(w http.ResponseWriter, r *http.Request) {
	gateway, err := discoverGateway()
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]string{"gateway": gateway})
}

// securityAudit reads the router fresh and judges only what it shows.
func (a *app) securityAudit(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	status, err := s.client.statusWithRelogin()
	if err != nil {
		writeError(w, err)
		return
	}
	saved := map[string]string{}
	if p, ok := a.store.get(s.profile.ID); ok {
		for domain, sealed := range p.WifiPasswords {
			if plain, derr := decryptSecret(sealed); derr == nil {
				saved[domain] = plain
			}
		}
	}
	writeJSON(w, map[string]any{"findings": buildAudit(status, saved), "networks": status.Networks})
}

// accountUsername changes the sign-in username on the router itself,
// then updates the saved copy so the next sign-in uses the new name.
func (a *app) accountUsername(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Username        string `json:"username"`
		CurrentPassword string `json:"currentPassword"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setAccountUsername(body.Username, body.CurrentPassword); err != nil {
		writeError(w, err)
		return
	}
	a.store.mu.Lock()
	for i := range a.store.profiles {
		if a.store.profiles[i].ID == s.profile.ID {
			a.store.profiles[i].Username = body.Username
			s.profile.Username = body.Username
		}
	}
	_ = a.store.saveLocked()
	a.store.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) appBlock(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		Domains []string `json:"domains"`
		Block   bool     `json:"block"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := s.client.setAppBlock(body.Domains, body.Block); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
