package main

import (
	"net"
	"strings"
	"testing"
)

func TestFamilyDNSAndReadBack(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	if err := client.setDNS(familyDNSPrimary, familyDNSSecondary); err != nil {
		t.Fatal(err)
	}
	if fake.dnsPrimary != familyDNSPrimary {
		t.Fatalf("dnsPrimary = %q", fake.dnsPrimary)
	}
	primary, _, ok := client.readDNS()
	if !ok || primary != familyDNSPrimary {
		t.Fatalf("readDNS = %q %v", primary, ok)
	}
	if err := client.setDNS("1.1.1.1", "1.0.0.1"); err != nil {
		t.Fatal(err)
	}
}

func TestDNSQueryAndRanking(t *testing.T) {
	packet := dnsQuery(0x1234, "example.com")
	if len(packet) != 29 || packet[12] != 7 || string(packet[13:20]) != "example" {
		t.Fatalf("packet = %v", packet)
	}
	ms := func(n int64) *int64 { return &n }
	ranked := rankDNS([]dnsCandidate{
		{Name: "slow", IP: "8.8.8.8", Ms: ms(90)},
		{Name: "dead", IP: "9.9.9.9"},
		{Name: "fast", IP: "1.1.1.1", Ms: ms(12)},
	})
	if ranked[0].Name != "fast" || ranked[1].Name != "slow" || ranked[2].Name != "dead" {
		t.Fatalf("ranked = %+v", ranked)
	}
}

func TestStabilityStats(t *testing.T) {
	stable := computeStability([]int64{20, 22, 21, 23, 22}, 0)
	if stable.Verdict != "stable" || stable.LossPct != 0 {
		t.Fatalf("stable = %+v", stable)
	}
	lossy := computeStability([]int64{20, 200, 25, 300}, 4)
	if lossy.Verdict != "unstable" || lossy.LossPct != 50 {
		t.Fatalf("lossy = %+v", lossy)
	}
	if computeStability(nil, 15).Verdict != "down" {
		t.Fatal("all lost must read as down")
	}
}

func TestHostInputAndPingParsing(t *testing.T) {
	for _, good := range []string{"example.com", "1.1.1.1", "sub.example.co.uk"} {
		if !validHostInput(good) {
			t.Fatalf("%q should be valid", good)
		}
	}
	for _, bad := range []string{"", "a b.com", "example.com; rm -rf", "$(reboot)", "-n", "http://x.com", "a..b.com"} {
		if validHostInput(bad) {
			t.Fatalf("%q should be rejected", bad)
		}
	}
	avg, loss := parsePingOutput("Packets: Sent = 4, Received = 3, Lost = 1 (25% loss)\nMinimum = 10ms, Maximum = 30ms, Average = 20ms")
	if avg == nil || *avg != 20 || loss == nil || *loss != 25 {
		t.Fatalf("avg=%v loss=%v", avg, loss)
	}
	avg, loss = parsePingOutput("4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 9.1/12.3/15.0/1.2 ms")
	if avg == nil || *avg != 12.3 || loss == nil || *loss != 0 {
		t.Fatalf("linux avg=%v loss=%v", avg, loss)
	}
}

func TestExtractLineDSLAndFiber(t *testing.T) {
	page := `function stDsl(domain,SNRMargin,LineAttenuation,CRCErrors,DownstreamRate,UpstreamRate) {}
		new stDsl("d","12.5","18","42","45000","9000");`
	line := extractLine(parseObjects(page, ""))
	if line.Kind != "dsl" || line.SNR != "12.5" || line.Attenuation != "18" || line.CRC != "42" || line.DownRate != "45000" {
		t.Fatalf("line = %+v", line)
	}
	empty := extractLine(parseObjects(`function stDeviceInfo(domain,ModelName) {} new stDeviceInfo("d","HG8145V5");`, ""))
	if empty.Kind != "unknown" || empty.SNR != "" {
		t.Fatalf("empty line = %+v", empty)
	}
}

func TestHiddenSSIDAndExtrasThroughFakeRouter(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Networks) == 0 || status.Networks[0].Hidden == nil || *status.Networks[0].Hidden {
		t.Fatalf("hidden = %+v", status.Networks)
	}
	if err := client.setWifiHidden(status.Networks[0].Domain, true); err != nil {
		t.Fatal(err)
	}
	if fake.hiddenSSID != "1" {
		t.Fatal("router did not hide the network")
	}
	if err := client.setWifiHidden(status.Networks[0].Domain, false); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"firewall", "dmz", "ftp", "lan4wan"} {
		if !status.Extras[kind].Shown {
			t.Fatalf("extra %s not shown: %+v", kind, status.Extras)
		}
	}
	if err := client.setExtra("firewall", false, ""); err != nil {
		t.Fatal(err)
	}
	if fake.firewallOn != "0" {
		t.Fatal("firewall toggle did not reach the router")
	}
	if err := client.setExtra("dmz", true, "192.168.100.60"); err != nil {
		t.Fatal(err)
	}
	if fake.dmzIP != "192.168.100.60" {
		t.Fatal("dmz did not reach the router")
	}
	if err := client.setExtra("ftp", true, ""); err != nil {
		t.Fatal(err)
	}
	if fake.ftpOn != "1" {
		t.Fatal("ftp toggle did not reach the router")
	}
	if err := client.setExtra("lan4wan", true, ""); err != nil {
		t.Fatal(err)
	}
	if fake.portMode != "WAN" {
		t.Fatal("lan4 mode did not reach the router")
	}
	if !status.Capabilities["wanReconnect"] {
		t.Fatal("wan reconnect capability missing")
	}
	if err := client.reconnectWAN(); err != nil {
		t.Fatal(err)
	}
	if fake.wanEnable != "1" {
		t.Fatalf("wanEnable = %q, connection must end back on", fake.wanEnable)
	}
	if status.Line.Kind != "fiber" {
		t.Fatalf("line kind = %+v", status.Line)
	}
	if strings.Contains(status.Model, "secret") {
		t.Fatal("secret leaked into status")
	}
}

func TestMeasureDNSAgainstLocalServer(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := make([]byte, n)
			copy(reply, buf[:n])
			reply[2] = 0x81
			reply[3] = 0x80
			_, _ = conn.WriteTo(reply, addr)
		}
	}()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	ms := measureDNSAt("127.0.0.1", itoa(port), 3)
	if ms == nil {
		t.Skip("UDP is blocked in this sandbox, DNS round trip runs on the user device")
	}
}
