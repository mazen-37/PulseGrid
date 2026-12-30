package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- this laptop, so it can never block itself ----------

type selfInfo struct {
	Known bool   `json:"known"`
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
}

type ifaceInfo struct {
	MAC string
	IPs []string
}

// pickSelf matches the address this machine uses toward the router with
// the network card that owns it, which gives the laptop MAC as the
// router sees it. No match means unknown, never a guess.
func pickSelf(ifaces []ifaceInfo, localIP string) selfInfo {
	if localIP == "" {
		return selfInfo{}
	}
	for _, iface := range ifaces {
		for _, ip := range iface.IPs {
			if ip == localIP && iface.MAC != "" {
				return selfInfo{Known: true, IP: localIP, MAC: strings.ToUpper(iface.MAC)}
			}
		}
	}
	return selfInfo{IP: localIP}
}

func localIdentity(routerHost string) selfInfo {
	host := routerHost
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return selfInfo{}
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, "80"), 2*time.Second)
	if err != nil {
		return selfInfo{}
	}
	localIP := ""
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localIP = addr.IP.String()
	}
	_ = conn.Close()
	var ifaces []ifaceInfo
	if list, err := net.Interfaces(); err == nil {
		for _, iface := range list {
			info := ifaceInfo{MAC: iface.HardwareAddr.String()}
			if addrs, err := iface.Addrs(); err == nil {
				for _, addr := range addrs {
					if ipNet, ok := addr.(*net.IPNet); ok {
						info.IPs = append(info.IPs, ipNet.IP.String())
					}
				}
			}
			ifaces = append(ifaces, info)
		}
	}
	return pickSelf(ifaces, localIP)
}

func isSelfMAC(routerHost, mac string) bool {
	self := localIdentity(routerHost)
	return self.Known && strings.EqualFold(self.MAC, mac)
}

// ---------- event log, saved in the app itself ----------

type eventEntry struct {
	At   string `json:"at"`
	Type string `json:"type"`
	Name string `json:"name"`
}

var eventMu sync.Mutex

var eventTypes = map[string]bool{
	"block": true, "unblock": true, "pause-start": true, "pause-end": true,
	"new-device": true, "reboot": true, "security": true, "rename": true,
}

func eventsPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "events.json"), nil
}

func loadEvents() []eventEntry {
	path, err := eventsPath()
	if err != nil {
		return []eventEntry{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return []eventEntry{}
	}
	var events []eventEntry
	if json.Unmarshal(data, &events) != nil || events == nil {
		return []eventEntry{}
	}
	return events
}

func logEvent(kind, name string) {
	if !eventTypes[kind] {
		return
	}
	if len(name) > 120 {
		name = name[:120]
	}
	eventMu.Lock()
	defer eventMu.Unlock()
	events := append([]eventEntry{{At: time.Now().Format(time.RFC3339), Type: kind, Name: name}}, loadEvents()...)
	if len(events) > 500 {
		events = events[:500]
	}
	path, err := eventsPath()
	if err != nil {
		return
	}
	data, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func (a *app) events(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"events": loadEvents()})
		return
	}
	var body struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	if !eventTypes[body.Type] {
		writeError(w, bilingualError{"نوع الحدث مش معروف", "Unknown event type"})
		return
	}
	logEvent(body.Type, body.Name)
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) clearEvents(w http.ResponseWriter, r *http.Request) {
	eventMu.Lock()
	defer eventMu.Unlock()
	if path, err := eventsPath(); err == nil {
		_ = os.Remove(path)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- router health, only what its pages actually show ----------

type healthInfo struct {
	CPU         string `json:"cpu"`
	Memory      string `json:"memory"`
	Temperature string `json:"temperature"`
}

var numericValueRe = regexp.MustCompile(`^-?\d+(\.\d+)?%?$`)

func extractHealth(objects map[string][]row) healthInfo {
	var health healthInfo
	for _, rows := range objects {
		for _, r := range rows {
			for key, value := range r {
				lower := strings.ToLower(key)
				value = strings.TrimSpace(value)
				if value == "" || !numericValueRe.MatchString(value) {
					continue
				}
				switch {
				case health.CPU == "" && strings.Contains(lower, "cpu"):
					health.CPU = value
				case health.Memory == "" && (strings.Contains(lower, "mem") || strings.Contains(lower, "ram")):
					health.Memory = value
				case health.Temperature == "" && strings.Contains(lower, "temp") &&
					!strings.Contains(lower, "optic"):
					health.Temperature = value
				}
			}
		}
	}
	return health
}

// ---------- traffic counters, live speed and daily usage ----------

type trafficCounters struct {
	Down    *uint64           `json:"downBytes,omitempty"`
	Up      *uint64           `json:"upBytes,omitempty"`
	Source  string            `json:"source"`
	Devices map[string][2]uint64 `json:"-"`
}

func counterValue(r row, keys ...string) (uint64, bool) {
	for _, key := range keys {
		if r[key] == "" {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(r[key]), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

var (
	downKeys = []string{"BytesReceived", "X_HW_BytesReceived", "TotalBytesReceived", "RxBytes", "BytesRecv", "DownBytes", "ReceiveBytes"}
	upKeys   = []string{"BytesSent", "X_HW_BytesSent", "TotalBytesSent", "TxBytes", "BytesSend", "UpBytes", "SendBytes"}
)

// countersFromRows sums the internet connection counters when the router
// shows them. Nothing shown means nil, never an invented number.
func countersFromRows(objects map[string][]row) trafficCounters {
	var down, up uint64
	found := false
	for _, rows := range objects {
		for _, r := range rows {
			if !strings.Contains(r["ServiceList"], "INTERNET") && !strings.Contains(r["Name"], "INTERNET") {
				continue
			}
			if n, ok := counterValue(r, downKeys...); ok {
				down += n
				found = true
			}
			if n, ok := counterValue(r, upKeys...); ok {
				up += n
				found = true
			}
		}
	}
	if !found {
		return trafficCounters{Source: "none"}
	}
	return trafficCounters{Down: &down, Up: &up, Source: "wan"}
}

func deviceCounters(devices []row) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, d := range devices {
		mac := strings.ToUpper(d["MacAddr"])
		if mac == "" {
			continue
		}
		down, downOK := counterValue(d, downKeys...)
		up, upOK := counterValue(d, upKeys...)
		if downOK || upOK {
			out[mac] = [2]uint64{down, up}
		}
	}
	return out
}

// trafficCounters reads just the counter pages, light enough to sample
// every few seconds while the traffic panel is open.
func (c *routerClient) readTraffic() trafficCounters {
	c.mu.Lock()
	defer c.mu.Unlock()
	wanList, _ := c.post(wanListPage, nil)
	wanFields, _ := c.get(wanFieldsPage)
	counters := countersFromRows(parseObjects(wanList, wanFields))
	if devices, err := c.devicesRaw(); err == nil {
		counters.Devices = deviceCounters(devices)
		if counters.Source == "none" && len(counters.Devices) > 0 {
			var down, up uint64
			for _, pair := range counters.Devices {
				down += pair[0]
				up += pair[1]
			}
			counters.Down, counters.Up, counters.Source = &down, &up, "devices"
		}
	}
	return counters
}

type usageDay struct {
	Day  string `json:"day"`
	Down uint64 `json:"down"`
	Up   uint64 `json:"up"`
}

type usageStore struct {
	Days     map[string]*usageDay `json:"days"`
	LastDown uint64               `json:"lastDown"`
	LastUp   uint64               `json:"lastUp"`
	LastAt   string               `json:"lastAt"`
	Source   string               `json:"source"`
}

var usageMu sync.Mutex

func usagePath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "usage.json"), nil
}

func loadUsage() *usageStore {
	store := &usageStore{Days: map[string]*usageDay{}}
	path, err := usagePath()
	if err != nil {
		return store
	}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, store)
	}
	if store.Days == nil {
		store.Days = map[string]*usageDay{}
	}
	return store
}

func saveUsage(store *usageStore) {
	path, err := usagePath()
	if err != nil {
		return
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

// recordUsage folds one counter sample into today. A long gap means the
// app was closed, so the baseline resets instead of counting traffic
// nobody measured. A counter going backwards is a router restart and
// also just resets the baseline.
func recordUsage(store *usageStore, down, up uint64, source string, now time.Time) (liveDown, liveUp float64, live bool) {
	today := now.Format("2006-01-02")
	if store.Days[today] == nil {
		store.Days[today] = &usageDay{Day: today}
	}
	lastAt, _ := time.Parse(time.RFC3339, store.LastAt)
	gap := now.Sub(lastAt)
	if store.LastAt != "" && store.Source == source && gap > 0 && gap <= 10*time.Minute &&
		down >= store.LastDown && up >= store.LastUp {
		dDown, dUp := down-store.LastDown, up-store.LastUp
		store.Days[today].Down += dDown
		store.Days[today].Up += dUp
		seconds := gap.Seconds()
		liveDown = float64(dDown) * 8 / seconds / 1e6
		liveUp = float64(dUp) * 8 / seconds / 1e6
		live = true
	}
	store.LastDown, store.LastUp, store.Source = down, up, source
	store.LastAt = now.Format(time.RFC3339)
	cutoff := now.AddDate(0, 0, -59).Format("2006-01-02")
	for day := range store.Days {
		if day < cutoff {
			delete(store.Days, day)
		}
	}
	return liveDown, liveUp, live
}

func usageDays(store *usageStore, now time.Time, count int) []usageDay {
	out := make([]usageDay, 0, count)
	for i := count - 1; i >= 0; i-- {
		day := now.AddDate(0, 0, -i).Format("2006-01-02")
		if entry := store.Days[day]; entry != nil {
			out = append(out, *entry)
		} else {
			out = append(out, usageDay{Day: day})
		}
	}
	return out
}

// feedTraffic is called with every status and traffic sample so daily
// usage keeps counting while the app is open and connected.
func (a *app) feedTraffic(counters trafficCounters) (liveDown, liveUp float64, live bool) {
	if counters.Down == nil || counters.Up == nil {
		return 0, 0, false
	}
	usageMu.Lock()
	defer usageMu.Unlock()
	store := loadUsage()
	liveDown, liveUp, live = recordUsage(store, *counters.Down, *counters.Up, counters.Source, time.Now())
	saveUsage(store)
	return liveDown, liveUp, live
}

type deviceRate struct {
	MAC      string  `json:"mac"`
	DownMbps float64 `json:"downMbps"`
	UpMbps   float64 `json:"upMbps"`
}

func (a *app) traffic(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	counters := s.client.readTraffic()
	liveDown, liveUp, live := a.feedTraffic(counters)

	a.mu.Lock()
	prevDevices, prevAt := a.lastDeviceCounters, a.lastDeviceAt
	a.lastDeviceCounters, a.lastDeviceAt = counters.Devices, time.Now()
	a.mu.Unlock()
	rates := []deviceRate{}
	if prevAt != (time.Time{}) && len(counters.Devices) > 0 {
		seconds := time.Since(prevAt).Seconds()
		if seconds > 0 && seconds <= 600 {
			for mac, pair := range counters.Devices {
				prev, ok := prevDevices[mac]
				if !ok || pair[0] < prev[0] || pair[1] < prev[1] {
					continue
				}
				rates = append(rates, deviceRate{MAC: mac,
					DownMbps: float64(pair[0]-prev[0]) * 8 / seconds / 1e6,
					UpMbps:   float64(pair[1]-prev[1]) * 8 / seconds / 1e6})
			}
		}
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].DownMbps > rates[j].DownMbps })

	usageMu.Lock()
	store := loadUsage()
	usageMu.Unlock()
	now := time.Now()
	today := store.Days[now.Format("2006-01-02")]
	if today == nil {
		today = &usageDay{Day: now.Format("2006-01-02")}
	}
	writeJSON(w, map[string]any{
		"source": counters.Source, "live": live,
		"downMbps": liveDown, "upMbps": liveUp,
		"today": today, "days60": usageDays(store, now, 60),
		"deviceRates": rates, "devicesShown": len(counters.Devices) > 0,
	})
}

// ---------- latency, router and internet measured apart ----------

func measureTCP(address string, tries int) *int64 {
	var samples []int64
	for i := 0; i < tries; i++ {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err != nil {
			continue
		}
		_ = conn.Close()
		samples = append(samples, time.Since(start).Milliseconds())
	}
	if len(samples) == 0 {
		return nil
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	median := samples[len(samples)/2]
	return &median
}

// latencyVerdict names where the slowness most likely sits. Thresholds
// are generous so a normal home line reads as fine.
func latencyVerdict(routerMs, internetMs *int64) string {
	if routerMs == nil && internetMs == nil {
		return "unknown"
	}
	if routerMs != nil && *routerMs > 50 && internetMs != nil && *internetMs > 150 {
		return "both-slow"
	}
	if routerMs != nil && *routerMs > 50 {
		return "router-slow"
	}
	if internetMs == nil {
		return "internet-down"
	}
	if *internetMs > 150 {
		return "internet-slow"
	}
	return "good"
}

func (a *app) latency(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentSession(r)
	if err != nil {
		writeError(w, err)
		return
	}
	host := s.profile.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	routerMs := measureTCP(net.JoinHostPort(host, "80"), 3)
	if routerMs == nil {
		routerMs = measureTCP(net.JoinHostPort(host, "443"), 3)
	}
	internetMs := measureTCP("1.1.1.1:53", 3)
	writeJSON(w, map[string]any{
		"routerMs": routerMs, "internetMs": internetMs,
		"verdict": latencyVerdict(routerMs, internetMs),
	})
}

// ---------- Wi-Fi signal on this laptop itself ----------

type wifiSignal struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	SSID      string `json:"ssid,omitempty"`
	Percent   *int   `json:"percent,omitempty"`
	Channel   string `json:"channel,omitempty"`
	RxRate    string `json:"rxRate,omitempty"`
	TxRate    string `json:"txRate,omitempty"`
}

func parseNetshWlan(text string) wifiSignal {
	signal := wifiSignal{}
	for _, line := range strings.Split(text, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])
		switch {
		case key == "ssid":
			signal.SSID = value
		case key == "signal":
			if n, err := strconv.Atoi(strings.TrimSuffix(value, "%")); err == nil {
				signal.Percent = &n
			}
		case key == "channel":
			signal.Channel = value
		case strings.HasPrefix(key, "receive rate"):
			signal.RxRate = value
		case strings.HasPrefix(key, "transmit rate"):
			signal.TxRate = value
		}
	}
	signal.Available = signal.Percent != nil
	if !signal.Available {
		signal.Reason = "no-wifi"
	}
	return signal
}

func readWifiSignal() wifiSignal {
	if runtime.GOOS != "windows" {
		return wifiSignal{Reason: "not-windows"}
	}
	out, err := exec.Command("netsh", "wlan", "show", "interfaces").Output()
	if err != nil {
		return wifiSignal{Reason: "no-wifi"}
	}
	return parseNetshWlan(string(out))
}

func (a *app) wifiSignalHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, readWifiSignal())
}

var errSelfBlock = bilingualError{
	"ده جهاز اللاب اللي انت فاتح منه البرنامج، ومحمي من الحظر والإيقاف عشان ما تقطعش النت عن نفسك",
	"This is the laptop you are running the app on. It is protected from blocking and pausing so you do not cut your own internet",
}


// statusTraffic prefers the WAN counters and falls back to the sum of
// per-device counters when the router shows those instead.
func statusTraffic(wanList, wanFields string, devCounters map[string][2]uint64) trafficCounters {
	counters := countersFromRows(parseObjects(wanList, wanFields))
	counters.Devices = devCounters
	if counters.Source == "none" && len(devCounters) > 0 {
		var down, up uint64
		for _, pair := range devCounters {
			down += pair[0]
			up += pair[1]
		}
		counters.Down, counters.Up, counters.Source = &down, &up, "devices"
	}
	return counters
}
