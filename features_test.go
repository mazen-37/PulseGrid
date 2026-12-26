package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseWindowsRoute(t *testing.T) {
	text := "IPv4 Route Table\n" +
		"          0.0.0.0          0.0.0.0      192.168.100.1    192.168.100.20     35\n" +
		"          0.0.0.0          0.0.0.0      10.0.0.1          10.0.0.5          50\n" +
		"        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n"
	if got := parseWindowsRoute(text); got != "192.168.100.1" {
		t.Fatalf("windows gateway = %q", got)
	}
	if got := parseWindowsRoute("no routes here"); got != "" {
		t.Fatalf("empty windows gateway = %q", got)
	}
}

func TestParseLinuxRoute(t *testing.T) {
	text := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t0164A8C0\t0003\t0\t0\t100\t00000000\n" +
		"eth0\t0064A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n"
	if got := parseLinuxRoute(text); got != "192.168.100.1" {
		t.Fatalf("linux gateway = %q", got)
	}
}

func TestParseDarwinRoute(t *testing.T) {
	if got := parseDarwinRoute("   route to: default\n    gateway: 192.168.1.1\n"); got != "192.168.1.1" {
		t.Fatalf("darwin gateway = %q", got)
	}
}

func boolPtr(v bool) *bool { return &v }

func TestAuditUnknownWhenRouterShowsNothing(t *testing.T) {
	status := &statusInfo{Networks: []networkInfo{{Domain: "d1", SSID: "Home", On: true}}}
	findings := buildAudit(status, nil)
	byID := map[string]auditFinding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if byID["wps"].Level != "unknown" || byID["wifiPassword"].Level != "unknown" || byID["guest"].Level != "unknown" {
		t.Fatalf("expected unknowns, got %+v", findings)
	}
	if byID["networks"].Level != "ok" || byID["networks"].Detail != "1" {
		t.Fatalf("networks finding %+v", byID["networks"])
	}
}

func TestAuditWarnsOnWpsWeakAndGuest(t *testing.T) {
	status := &statusInfo{Networks: []networkInfo{
		{Domain: "d1", SSID: "Home", On: true, Security: "WPA2", WPS: boolPtr(true), Guest: boolPtr(false)},
		{Domain: "d2", SSID: "Home-Guest", On: true, Security: "WPA2", WPS: boolPtr(false), Guest: boolPtr(true)},
	}}
	findings := buildAudit(status, map[string]string{"d1": "12345678"})
	byID := map[string]auditFinding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if byID["wps"].Level != "warn" || byID["guest"].Level != "warn" {
		t.Fatalf("expected warns, got %+v", findings)
	}
	if byID["wifiPassword"].Level != "warn" || byID["wifiPassword"].Detail != "weak" {
		t.Fatalf("weak password finding %+v", byID["wifiPassword"])
	}
}

func TestAuditOpenNetworkAndStrongPassword(t *testing.T) {
	open := &statusInfo{Networks: []networkInfo{{Domain: "d1", SSID: "Home", On: true, Security: "None"}}}
	if f := buildAudit(open, nil)[1]; f.Level != "warn" || f.Detail != "open" {
		t.Fatalf("open finding %+v", f)
	}
	strong := &statusInfo{Networks: []networkInfo{{Domain: "d1", SSID: "Home", On: true, Security: "WPA2"}}}
	if f := buildAudit(strong, map[string]string{"d1": "correct horse 42!"}); f[1].Level != "ok" {
		t.Fatalf("strong finding %+v", f[1])
	}
	if !weakPassword("onlyletters", "Home") || weakPassword("letters42!", "Home") {
		t.Fatal("weakPassword letter rules wrong")
	}
}

func TestBoolField(t *testing.T) {
	if boolField(row{"WPSEnable": "1"}, "WPSEnable") == nil || !*boolField(row{"WPSEnable": "1"}, "WPSEnable") {
		t.Fatal("boolField 1")
	}
	if boolField(row{}, "WPSEnable") != nil {
		t.Fatal("boolField missing must be nil")
	}
}

func TestUpdateFrom010To011(t *testing.T) {
	if !newerVersion("v0.11.0-beta", "0.10.0-beta") {
		t.Fatal("0.11.0-beta must be newer than 0.10.0-beta")
	}
	if newerVersion("v0.10.0-beta", "0.11.0-beta") {
		t.Fatal("0.10.0-beta must not be newer than 0.11.0-beta")
	}
}

func TestCanonicalCopySync(t *testing.T) {
	dir := t.TempDir()
	canonical := dir + "/PulseGrid.exe"
	if err := os.WriteFile(canonical, []byte("junk 0.11.5-beta and 0.11.7-beta junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := exeVersion(canonical); got != "0.11.7-beta" {
		t.Fatalf("exeVersion = %q", got)
	}
	// A newer loose copy refreshes the installed one, then hands over.
	if decideLaunch(dir+"/Downloads/PulseGrid.exe", canonical, "0.11.7-beta") != launchCopyThenRelaunch {
		t.Fatal("newer loose copy must sync the installed copy")
	}
	// An older or equal loose copy just hands over to the installed one.
	if decideLaunch(dir+"/Downloads/PulseGrid.exe", canonical, version) != launchRelaunch {
		t.Fatal("loose copy must hand over to the installed copy")
	}
	// The installed copy itself, and portable use with no install, stay.
	if decideLaunch(canonical, canonical, version) != launchStay {
		t.Fatal("installed copy must stay")
	}
	if decideLaunch(dir+"/Downloads/PulseGrid.exe", dir+"/missing/PulseGrid.exe", "") != launchStay {
		t.Fatal("portable copy with no install must stay")
	}
	script := buildUpdateScript("C:\\Downloads\\PulseGrid.new.exe", "C:\\Downloads\\PulseGrid.exe", "C:\\Users\\x\\AppData\\Local\\PulseGrid\\PulseGrid.exe")
	for _, want := range []string{"copy /y", "PulseGrid.lnk", "AppData\\Local\\PulseGrid\\PulseGrid.exe"} {
		if !strings.Contains(script, want) {
			t.Fatalf("update script missing %q:\n%s", want, script)
		}
	}
}
