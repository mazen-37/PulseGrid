package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPickSelfFindsLaptopAndAdmitsUnknown(t *testing.T) {
	ifaces := []ifaceInfo{
		{MAC: "aa:bb:cc:dd:ee:ff", IPs: []string{"192.168.100.20", "fe80::1"}},
		{MAC: "", IPs: []string{"127.0.0.1"}},
	}
	self := pickSelf(ifaces, "192.168.100.20")
	if !self.Known || self.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("self = %+v", self)
	}
	if pickSelf(ifaces, "10.0.0.9").Known {
		t.Fatal("unknown address must not claim protection")
	}
	if pickSelf(ifaces, "").Known {
		t.Fatal("empty address must not claim protection")
	}
}

func TestExtractHealthOnlyShownValues(t *testing.T) {
	page := `function stDeviceInfo(domain,ModelName,CpuUsage,MemUsage,BoardTemperature,SerialNumber) {}
		new stDeviceInfo("d","HG8145V5","23","61","52","secret");`
	health := extractHealth(parseObjects(page, ""))
	if health.CPU != "23" || health.Memory != "61" || health.Temperature != "52" {
		t.Fatalf("health = %+v", health)
	}
	empty := extractHealth(parseObjects(`function stDeviceInfo(domain,ModelName) {} new stDeviceInfo("d","HG8145V5");`, ""))
	if empty.CPU != "" || empty.Memory != "" || empty.Temperature != "" {
		t.Fatalf("health must stay empty when the router shows nothing: %+v", empty)
	}
}

func TestCountersFromWanAndDevices(t *testing.T) {
	wan := `function Wan(domain,Name,ServiceList,ConnectionStatus,IPAddress,BytesReceived,BytesSent) {}
		new Wan("d1","INTERNET","INTERNET","Connected","203.0.113.7","900000000","100000000");
		new Wan("d2","TR069","TR069","Connected","","5","5");`
	counters := countersFromRows(parseObjects(wan, ""))
	if counters.Source != "wan" || *counters.Down != 900000000 || *counters.Up != 100000000 {
		t.Fatalf("counters = %+v", counters)
	}
	none := countersFromRows(parseObjects(`function Wan(domain,Name) {} new Wan("d","INTERNET");`, ""))
	if none.Source != "none" || none.Down != nil {
		t.Fatalf("no counters shown must stay none: %+v", none)
	}
	devices := deviceCounters([]row{{"MacAddr": "aa:bb:cc:dd:ee:01", "BytesReceived": "5000", "BytesSent": "1000"}})
	if devices["AA:BB:CC:DD:EE:01"] != [2]uint64{5000, 1000} {
		t.Fatalf("device counters = %+v", devices)
	}
}

func TestRecordUsageCountsOnlyWhileOpen(t *testing.T) {
	store := &usageStore{Days: map[string]*usageDay{}}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	if _, _, live := recordUsage(store, 1000000, 500000, "wan", now); live {
		t.Fatal("first sample is a baseline, not live speed")
	}
	down, up, live := recordUsage(store, 3500000, 1000000, "wan", now.Add(10*time.Second))
	if !live || down != 2 || up != 0.4 {
		t.Fatalf("live = %v %v %v", down, up, live)
	}
	if store.Days["2026-12-30"].Down != 2500000 {
		t.Fatalf("today = %+v", store.Days["2026-12-30"])
	}
	// App closed for hours: the jump must not be counted.
	recordUsage(store, 900000000, 90000000, "wan", now.Add(5*time.Hour))
	if store.Days["2026-12-30"].Down != 2500000 {
		t.Fatalf("closed-app traffic was counted: %+v", store.Days["2026-12-30"])
	}
	// Router restart resets counters: baseline only, no negative usage.
	recordUsage(store, 1000, 1000, "wan", now.Add(5*time.Hour+time.Minute))
	if store.Days["2026-12-30"].Down != 2500000 {
		t.Fatalf("counter reset changed usage: %+v", store.Days["2026-12-30"])
	}
	days := usageDays(store, now, 60)
	if len(days) != 60 || days[59].Day != "2026-12-30" || days[0].Day != "2026-11-01" {
		t.Fatalf("days = %v ... %v", days[0], days[59])
	}
}

func TestLatencyVerdict(t *testing.T) {
	ms := func(n int64) *int64 { return &n }
	cases := map[string][2]*int64{
		"good":          {ms(2), ms(40)},
		"router-slow":   {ms(90), ms(120)},
		"internet-slow": {ms(2), ms(300)},
		"both-slow":     {ms(90), ms(300)},
		"internet-down": {ms(2), nil},
		"unknown":       {nil, nil},
	}
	for want, pair := range cases {
		if got := latencyVerdict(pair[0], pair[1]); got != want {
			t.Fatalf("verdict %v = %s, want %s", pair, got, want)
		}
	}
}

func TestParseNetshWlan(t *testing.T) {
	sample := "\r\nThere is 1 interface on the system:\r\n\r\n" +
		"    Name                   : Wi-Fi\r\n" +
		"    State                  : connected\r\n" +
		"    SSID                   : HomeNet-5G\r\n" +
		"    BSSID                  : aa:bb:cc:dd:ee:ff\r\n" +
		"    Channel                : 36\r\n" +
		"    Receive rate (Mbps)    : 866.7\r\n" +
		"    Transmit rate (Mbps)   : 866.7\r\n" +
		"    Signal                 : 82%\r\n"
	signal := parseNetshWlan(sample)
	if !signal.Available || *signal.Percent != 82 || signal.SSID != "HomeNet-5G" || signal.Channel != "36" {
		t.Fatalf("signal = %+v", signal)
	}
	if parseNetshWlan("There is no wireless interface").Available {
		t.Fatal("no interface must not claim a signal")
	}
}

func TestEventsPersistAndPauseLogs(t *testing.T) {
	t.Setenv("PULSEGRID_DATA_DIR", t.TempDir())
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	a := &app{sessions: map[string]*session{"tok": {client: client, profile: profile{Host: host, Name: "Home"}, expires: time.Now().Add(time.Hour)}}}
	call := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Host = "127.0.0.1:1234"
		req.Header.Set("X-PulseGrid", "1")
		req.AddCookie(&http.Cookie{Name: "pulsegrid_session", Value: "tok"})
		rec := httptest.NewRecorder()
		a.routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := call("/api/block", `{"mac":"aa:bb:cc:dd:ee:01","block":true,"reason":"pause","name":"Phone"}`); rec.Code != 200 {
		t.Fatalf("pause block: %d %s", rec.Code, rec.Body.String())
	}
	if !fake.blocked["aa:bb:cc:dd:ee:01"] {
		t.Fatal("pause did not block on the router")
	}
	if rec := call("/api/block", `{"mac":"aa:bb:cc:dd:ee:01","block":false,"reason":"pause","name":"Phone"}`); rec.Code != 200 {
		t.Fatalf("pause end: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("/api/reboot", `{}`); rec.Code != 200 {
		t.Fatalf("reboot: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("/api/events", `{"type":"new-device","name":"Tablet"}`); rec.Code != 200 {
		t.Fatalf("event: %d %s", rec.Code, rec.Body.String())
	}
	events := loadEvents()
	kinds := []string{}
	for _, e := range events {
		kinds = append(kinds, e.Type)
		if e.At == "" {
			t.Fatal("event without time")
		}
	}
	want := "new-device,reboot,pause-end,pause-start"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("events = %v, want %s", kinds, want)
	}
	// Survives a fresh read from disk, like closing and reopening.
	data, _ := json.Marshal(loadEvents())
	if !strings.Contains(string(data), "pause-start") {
		t.Fatal("events did not persist")
	}
}

func TestStatusCarriesHealthTrafficAndDeviceCounters(t *testing.T) {
	_, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Health.CPU != "23" || status.Health.Memory != "61" || status.Health.Temperature != "52" {
		t.Fatalf("health = %+v", status.Health)
	}
	if status.Traffic.Source != "wan" || status.Traffic.Down == nil || *status.Traffic.Down != 900000000 {
		t.Fatalf("traffic = %+v", status.Traffic)
	}
	if len(status.Devices) == 0 || status.Devices[0].DownBytes == nil || *status.Devices[0].DownBytes != 5000000 {
		t.Fatalf("device counters = %+v", status.Devices)
	}
	counters := client.readTraffic()
	if counters.Source != "wan" || len(counters.Devices) != 2 {
		t.Fatalf("readTraffic = %+v", counters)
	}
}

func TestSettingsConcurrentSavesKeepEveryKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEGRID_DATA_DIR", dir)
	a := &app{}
	keys := []string{"theme", "lang", "pulsegrid-quota", "pulsegrid-pauses", "pulsegrid-radar", "pulsegrid-aliases"}
	done := make(chan bool, len(keys))
	for _, key := range keys {
		go func(key string) {
			body := strings.NewReader(`{"` + key + `":"saved-` + key + `"}`)
			req := httptest.NewRequest(http.MethodPost, "/api/settings", body)
			req.Host = "127.0.0.1:1234"
			rec := httptest.NewRecorder()
			a.settings(rec, req)
			done <- rec.Code == http.StatusOK
		}(key)
	}
	for range keys {
		if !<-done {
			t.Fatal("settings save failed")
		}
	}
	saved := loadSettings()
	for _, key := range keys {
		if saved[key] != "saved-"+key {
			t.Fatalf("key %s lost in concurrent saves: %v", key, saved)
		}
	}
}
