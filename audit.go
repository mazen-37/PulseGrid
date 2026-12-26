package main

import "strings"

// One security finding. Level is "ok", "warn" or "unknown". Unknown means
// the router simply does not show that detail to this account, and the
// interface says exactly that instead of pretending either way.
type auditFinding struct {
	ID     string `json:"id"`
	Level  string `json:"level"`
	Detail string `json:"detail,omitempty"`
}

var commonPasswords = map[string]bool{
	"12345678": true, "123456789": true, "1234567890": true, "password": true,
	"password1": true, "admin123": true, "qwerty123": true, "11111111": true,
	"00000000": true, "87654321": true, "iloveyou": true, "welcome1": true,
}

func weakPassword(password, ssid string) bool {
	if len(password) < 10 {
		return true
	}
	if commonPasswords[strings.ToLower(password)] {
		return true
	}
	if ssid != "" && strings.EqualFold(password, ssid) {
		return true
	}
	digits, letters := true, true
	for _, c := range password {
		if c < '0' || c > '9' {
			digits = false
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			letters = false
		}
	}
	return digits || letters
}

// buildAudit judges only what the router actually showed: the security mode
// and WPS and guest flags when its pages carry them, plus any Wi-Fi password
// the user saved in the app. Anything else is reported as not shown.
func buildAudit(status *statusInfo, savedWifi map[string]string) []auditFinding {
	findings := []auditFinding{}

	// WPS
	wpsKnown, wpsOn := false, false
	for _, n := range status.Networks {
		if n.WPS != nil {
			wpsKnown = true
			if *n.WPS && n.On {
				wpsOn = true
			}
		}
	}
	switch {
	case wpsOn:
		findings = append(findings, auditFinding{ID: "wps", Level: "warn"})
	case wpsKnown:
		findings = append(findings, auditFinding{ID: "wps", Level: "ok"})
	default:
		findings = append(findings, auditFinding{ID: "wps", Level: "unknown"})
	}

	// Wi-Fi password strength and encryption
	openOrWep, securityKnown := false, false
	weakSaved, savedKnown := false, false
	for _, n := range status.Networks {
		if !n.On {
			continue
		}
		security := strings.ToLower(n.Security)
		if security != "" {
			securityKnown = true
			if strings.Contains(security, "none") || strings.Contains(security, "open") ||
				strings.Contains(security, "wep") {
				openOrWep = true
			}
		}
		if password := savedWifi[n.Domain]; password != "" {
			savedKnown = true
			if weakPassword(password, n.SSID) {
				weakSaved = true
			}
		}
	}
	switch {
	case openOrWep:
		findings = append(findings, auditFinding{ID: "wifiPassword", Level: "warn", Detail: "open"})
	case weakSaved:
		findings = append(findings, auditFinding{ID: "wifiPassword", Level: "warn", Detail: "weak"})
	case savedKnown || securityKnown:
		findings = append(findings, auditFinding{ID: "wifiPassword", Level: "ok"})
	default:
		findings = append(findings, auditFinding{ID: "wifiPassword", Level: "unknown"})
	}

	// Guest network
	guestKnown, guestOn := false, false
	guestByName := ""
	for _, n := range status.Networks {
		if n.Guest != nil {
			guestKnown = true
			if *n.Guest && n.On {
				guestOn = true
				guestByName = n.SSID
			}
		}
	}
	if !guestKnown {
		// A network the router shows with a guest name is still shown by
		// the router; report it as named, not as a confirmed guest flag.
		for _, n := range status.Networks {
			lower := strings.ToLower(n.SSID)
			if n.On && (strings.Contains(lower, "guest") || strings.Contains(n.SSID, "ضيوف")) {
				guestKnown, guestOn, guestByName = true, true, n.SSID
				break
			}
		}
	}
	switch {
	case guestOn:
		findings = append(findings, auditFinding{ID: "guest", Level: "warn", Detail: guestByName})
	case guestKnown:
		findings = append(findings, auditFinding{ID: "guest", Level: "ok"})
	default:
		findings = append(findings, auditFinding{ID: "guest", Level: "unknown"})
	}

	// Networks left on that nobody needs is the user's call; what we can
	// state is how many are broadcasting.
	on := 0
	for _, n := range status.Networks {
		if n.On {
			on++
		}
	}
	if on == 0 {
		findings = append(findings, auditFinding{ID: "networks", Level: "unknown"})
	} else {
		findings = append(findings, auditFinding{ID: "networks", Level: "ok", Detail: itoa(on)})
	}
	return findings
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	out := ""
	for n > 0 {
		out = string(rune('0'+n%10)) + out
		n /= 10
	}
	return out
}
