package main

import (
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// discoverGateway reads the machine's own default gateway, which on a home
// network is the router's address. It never guesses: when the system does
// not show a gateway, it says so instead of inventing an address.
func discoverGateway() (string, error) {
	var gateway string
	var err error
	switch runtime.GOOS {
	case "windows":
		out, runErr := exec.Command("route", "print", "-4").Output()
		if runErr == nil {
			gateway = parseWindowsRoute(string(out))
		} else {
			err = runErr
		}
	case "darwin":
		out, runErr := exec.Command("route", "-n", "get", "default").Output()
		if runErr == nil {
			gateway = parseDarwinRoute(string(out))
		} else {
			err = runErr
		}
	default:
		data, readErr := os.ReadFile("/proc/net/route")
		if readErr == nil {
			gateway = parseLinuxRoute(string(data))
		} else {
			err = readErr
		}
	}
	if gateway == "" || net.ParseIP(gateway) == nil {
		_ = err
		return "", bilingualError{
			"مش قادر أعرف عنوان الراوتر من الشبكة دي، اتأكد إن اللاب على شبكة البيت واكتب العنوان بنفسك لو لزم",
			"Could not find the router address from this network. Make sure this computer is on the home network, or type the address yourself"}
	}
	return gateway, nil
}

// parseWindowsRoute reads `route print -4` output and returns the gateway
// of the 0.0.0.0 route with the lowest metric.
func parseWindowsRoute(text string) string {
	best := ""
	bestMetric := -1
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		// Network Destination, Netmask, Gateway, Interface, Metric
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		if net.ParseIP(fields[2]) == nil {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil {
			metric = 9999
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = fields[2], metric
		}
	}
	return best
}

// parseLinuxRoute reads /proc/net/route, where addresses are little-endian
// hex and the default route has destination 00000000.
func parseLinuxRoute(text string) string {
	best := ""
	bestMetric := -1
	for i, line := range strings.Split(text, "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" {
			continue
		}
		gateway := hexToIPv4(fields[2])
		if gateway == "" {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			metric = 9999
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = gateway, metric
		}
	}
	return best
}

func hexToIPv4(hex string) string {
	if len(hex) != 8 {
		return ""
	}
	n, err := strconv.ParseUint(hex, 16, 32)
	if err != nil || n == 0 {
		return ""
	}
	ip := net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	return ip.String()
}

func parseDarwinRoute(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			gateway := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
			if net.ParseIP(gateway) != nil {
				return gateway
			}
		}
	}
	return ""
}
