package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeRouter struct {
	mu            sync.Mutex
	reserved      map[int][2]string
	posts         []string
	rebooted      bool
	missingInfo   bool
	movedReserved bool
	blocked       map[string]bool
	ssid          string
	forwards      [][5]string
	qosMACs       []string
	wlanOn        string
	dnsPrimary    string
	sessionDead   bool
	accountUser   string
	appBlocked    map[string]bool
	noAppBlock    bool
	firewallOn    string
	dmzIP         string
	ftpOn         string
	portMode      string
	hiddenSSID    string
	wanEnable     string
	dnsHosts      map[string]bool
	useDNSHost    bool
}

func (f *fakeRouter) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		dead := f.sessionDead
		f.mu.Unlock()
		if dead && r.URL.Path != "/" && r.URL.Path != "/asp/GetRandCount.asp" && r.URL.Path != "/login.cgi" {
			w.WriteHeader(403)
			return
		}
		authed := strings.Contains(r.Header.Get("Cookie"), "sid=abc")
		reply := func(body string) {
			_, _ = w.Write([]byte("\ufeff" + body))
		}
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case "/":
				reply("var LoginTimes = '0'; var errloginlockNum = '3'; var LockLeftTime = '0'; var ModeCheckTimes = '0';")
			case infoPage:
				if f.missingInfo {
					w.WriteHeader(404)
					return
				}
				if !authed {
					w.WriteHeader(403)
					return
				}
				reply("var dev_uptime = '90061';" +
					`function stDeviceInfo(domain,ModelName,SoftwareVersion,SerialNumber,CpuUsage,MemUsage,BoardTemperature) {}` +
					`new stDeviceInfo("d","HG8145V5","V5R021","secret-serial","23","61","52");`)
			case wanFieldsPage:
				reply("function Wan(domain,Name,ServiceList,ConnectionStatus,IPAddress,BytesReceived,BytesSent,Enable) {}")
			case opticsPage:
				reply(`function stOpticInfo(domain,LinkStatus,revOpticPower,transOpticPower,temperature) {}` +
					`new stOpticInfo("d","ok","-21.50","2.30","48");`)
			case wifiPage:
				f.mu.Lock()
				advertise := "1"
				if f.hiddenSSID == "1" {
					advertise = "0"
				}
				f.mu.Unlock()
				reply(`function stWlan(domain,ssid,enable,Channel,AutoChannelEnable,X_HW_Standard,SSIDAdvertisementEnabled) {}` +
					`new stWlan("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1","` + f.ssid + `","` + f.wlanOn + `","9","1","802.11n","` + advertise + `");` +
					`new stWlan("InternetGatewayDevice.LANDevice.1.WLANConfiguration.5","HomeNet-5G","1","36","1","802.11ac","1");` +
					`function stAssociatedDevice(domain,AssociatedDeviceMACAddress,AssociatedDeviceIPAddress,X_HW_RSSI,X_HW_SNR,X_HW_RxRate,X_HW_TxRate) {}`)
			case devicesPage:
				reply(`function USERDevice(Domain,IpAddr,MacAddr,Port,DevStatus,HostName,BytesReceived,BytesSent) {}` +
					`new USERDevice("d1","192.168.100.20","aa:bb:cc:dd:ee:01","SSID5","Online","Phone","5000000","1000000");` +
					`new USERDevice("d2","192.168.100.21","aa:bb:cc:dd:ee:02","LAN4","Offline","TV","2000000","500000");`)
			case reservedPage, "/html/bbsp/dhcpservercfg/dhcpstatic.asp":
				if f.movedReserved && r.URL.Path == reservedPage {
					w.WriteHeader(404)
					return
				}
				f.mu.Lock()
				rows := []string{}
				for index, pair := range f.reserved {
					rows = append(rows, fmt.Sprintf(`new stDhcp("%s.%d","1","%s","%s")`, reservedTree, index, pair[0], pair[1]))
				}
				f.mu.Unlock()
				reply("function stDhcp(domain,Enable,ipAddress,macAddress) {} " + strings.Join(rows, ", ") + ";")
			case lanPage:
				reply(`function stipaddr(domain,enable,ipaddr,subnetmask) {}` +
					`new stipaddr("d","1","192.168.100.1","255.255.255.0");`)
			case "/html/ssmp/userinfo/userinfo.asp":
				if !authed {
					w.WriteHeader(403)
					return
				}
				f.mu.Lock()
				user := f.accountUser
				f.mu.Unlock()
				reply(`function stUserInfo(domain,UserName,UserLevel) {} new stUserInfo("InternetGatewayDevice.X_HW_WebUserInfo.1","` + user + `","1"); x.UserName x.OldPassword`)
			case macFilterPage:
				f.mu.Lock()
				rows := []string{}
				index := 1
				for mac := range f.blocked {
					rows = append(rows, fmt.Sprintf(`new stMacFilter("InternetGatewayDevice.X_HW_Security.MacFilter.%d","%s","PulseGrid")`, index, mac))
					index++
				}
				f.mu.Unlock()
				reply(`var enableFilter = '1'; var Mode = '0';` +
					`function stMacFilter(domain,MACAddress,DeviceAlias) {}` + strings.Join(rows, ""))
			case forwardsPage:
				f.mu.Lock()
				rows := []string{}
				for i, fw := range f.forwards {
					domain := fmt.Sprintf("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.PortMapping.%d", i+1)
					rows = append(rows, fmt.Sprintf(`new stPortMap("%s","%s","1","%s");new stPortMappingPortList("%s.1","%s","%s","%s");`, domain, fw[0], fw[1], domain, fw[2], fw[3], fw[4]))
				}
				f.mu.Unlock()
				reply(`function stPortMap(domain,Description,ProtMapEnabled,InClient) {}` +
					`function stPortMappingPortList(domain,Protocol,ExternalPort,InternalPort) {}` + strings.Join(rows, ""))
			case "/html/bbsp/dns/dns.asp":
				f.mu.Lock()
				current := f.dnsPrimary
				f.mu.Unlock()
				reply(`set.cgi?x=InternetGatewayDevice.LANDevice.1.LANHostConfigManagement&RequestFile=html/bbsp/dns/dns.asp ` +
					`x.PrimaryDNS x.SecondaryDNS ` + current)
			case "/html/bbsp/parentalcontrol/parentalcontrol.asp":
				if f.noAppBlock {
					w.WriteHeader(404)
					return
				}
				f.mu.Lock()
				rows := []string{}
				index := 1
				for domain := range f.appBlocked {
					rows = append(rows, fmt.Sprintf(`new stUrlFilter("InternetGatewayDevice.X_HW_Security.UrlFilter.%d","%s","1")`, index, domain))
					index++
				}
				f.mu.Unlock()
				reply(`function stUrlFilter(domain,Url,Enable) {} ` + strings.Join(rows, "") +
					` add.cgi?x=InternetGatewayDevice.X_HW_Security.UrlFilter&RequestFile=html/bbsp/parentalcontrol/parentalcontrol.asp ` +
					`set.cgi?x=InternetGatewayDevice.X_HW_Security&RequestFile=html/bbsp/parentalcontrol/parentalcontrol.asp ` +
					`x.Url x.Enable x.UrlFilterEnable x.UrlFilterType <option value="1">Blacklist</option><option value="0">Whitelist</option>`)
			case "/html/bbsp/firewall/firewall.asp":
				f.mu.Lock()
				on := f.firewallOn
				f.mu.Unlock()
				if on == "" {
					on = "1"
				}
				reply(`function stFirewall(domain,Enable) {} new stFirewall("InternetGatewayDevice.X_HW_Security.Firewall","` + on + `");`)
			case "/html/bbsp/dmz/dmz.asp":
				f.mu.Lock()
				ip := f.dmzIP
				f.mu.Unlock()
				if ip == "" {
					ip = "192.168.100.50"
				}
				reply(`function stDmz(domain,Enable,DMZHostIPAddress) {} new stDmz("InternetGatewayDevice.X_HW_Security.DMZ","1","` + ip + `");`)
			case "/html/bbsp/ftp/ftp.asp":
				f.mu.Lock()
				on := f.ftpOn
				f.mu.Unlock()
				if on == "" {
					on = "0"
				}
				reply(`function stFtp(domain,Enable) {} new stFtp("InternetGatewayDevice.X_HW_FTP","` + on + `");`)
			case "/html/bbsp/portmode/portmode.asp":
				f.mu.Lock()
				mode := f.portMode
				f.mu.Unlock()
				if mode == "" {
					mode = "LAN"
				}
				reply(`function stPortMode(domain,PortMode) {} new stPortMode("InternetGatewayDevice.LANDevice.1.X_HW_PortMode","` + mode + `");`)
			case "/html/bbsp/qos/qos.asp":
				f.mu.Lock()
				rules := strings.Join(f.qosMACs, " ")
				f.mu.Unlock()
				reply(`add.cgi?x=InternetGatewayDevice.X_HW_QoS.Classification&RequestFile=html/bbsp/qos/qos.asp ` +
					`x.SourceMACAddress x.Queue x.DSCPRemarked x.RateLimit x.Enable ` + rules)
			case "/html/bbsp/statichost/statichost.asp":
				if !f.useDNSHost {
					w.WriteHeader(404)
					return
				}
				f.mu.Lock()
				rows := []string{}
				index := 1
				for host := range f.dnsHosts {
					rows = append(rows, fmt.Sprintf(`new stStaticHost("InternetGatewayDevice.X_HW_DNS.Host.%d","%s","0.0.0.0","1")`, index, host))
					index++
				}
				f.mu.Unlock()
				reply(`function stStaticHost(domain,HostName,IPAddress,Enable) {} ` + strings.Join(rows, "") +
					` add.cgi?x=InternetGatewayDevice.X_HW_DNS.Host x.HostName x.IPAddress x.Enable`)
			default:
				w.WriteHeader(404)
			}
			return
		}

		_ = r.ParseForm()
		f.mu.Lock()
		f.posts = append(f.posts, r.URL.Path)
		f.mu.Unlock()
		switch r.URL.Path {
		case "/asp/GetRandCount.asp":
			reply("login-token\n")
		case "/login.cgi":
			good := r.Form.Get("UserName") == "admin" &&
				r.Form.Get("PassWord") == base64.StdEncoding.EncodeToString([]byte("right")) &&
				r.Form.Get("x.X_HW_Token") == "login-token"
			if good {
				f.mu.Lock()
				f.sessionDead = false
				f.mu.Unlock()
				w.Header().Set("Set-Cookie", "Cookie=sid=abc:Language:english:id=1;path=/;HttpOnly")
			}
			reply("")
		default:
			if !authed {
				w.WriteHeader(403)
				return
			}
			switch r.URL.Path {
			case tokenPage:
				reply("session-token")
			case wanListPage:
				reply(`function Wan(domain,Name,ServiceList,ConnectionStatus,IPAddress,BytesReceived,BytesSent,Enable) {} new Wan("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1","INTERNET","INTERNET","Connected","203.0.113.7","900000000","100000000","1");`)
			case wifiClients:
				reply(`new stAssociatedDevice("InternetGatewayDevice.LANDevice.1.WLANConfiguration.5.AssociatedDevice.1",` +
					`"aa:bb:cc:dd:ee:01","192.168.100.20","-42","30","702","866");`)
			case "/asp/getMenuArray.asp":
				menu := `name: "Device Information", url: "html/ssmp/deviceinfo/deviceinfo.asp", name: "QoS Classification", url: "html/bbsp/qos/qos.asp", name: "Static DNS", url: "html/bbsp/dns/dns.asp", name: "Parental Control", url: "html/bbsp/parentalcontrol/parentalcontrol.asp", name: "Firewall", url: "html/bbsp/firewall/firewall.asp", name: "DMZ", url: "html/bbsp/dmz/dmz.asp", name: "FTP", url: "html/bbsp/ftp/ftp.asp", name: "LAN4 Port Mode", url: "html/bbsp/portmode/portmode.asp", name: "WAN", url: "html/bbsp/wan/wan.asp"`
				if f.movedReserved {
					menu += `, name: "DHCP Static IP Configuration", url: "html/bbsp/dhcpservercfg/dhcpstatic.asp"`
				}
				reply(menu)
			case macFilterPage:
				f.mu.Lock()
				rows := []string{}
				index := 1
				for mac := range f.blocked {
					rows = append(rows, fmt.Sprintf(`new stMacFilter("InternetGatewayDevice.X_HW_Security.MacFilter.%d","%s","PulseGrid")`, index, mac))
					index++
				}
				f.mu.Unlock()
				reply(`var enableFilter = '1'; var Mode = '0';` +
					`function stMacFilter(domain,MACAddress,DeviceAlias) {}` + strings.Join(rows, ""))
			case forwardsPage:
				f.mu.Lock()
				rows := []string{}
				for i, fw := range f.forwards {
					domain := fmt.Sprintf("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.PortMapping.%d", i+1)
					rows = append(rows, fmt.Sprintf(`new stPortMap("%s","%s","1","%s");new stPortMappingPortList("%s.1","%s","%s","%s");`, domain, fw[0], fw[1], domain, fw[2], fw[3], fw[4]))
				}
				f.mu.Unlock()
				reply(`function stPortMap(domain,Description,ProtMapEnabled,InClient) {}` +
					`function stPortMappingPortList(domain,Protocol,ExternalPort,InternalPort) {}` + strings.Join(rows, ""))
			case "/logout.cgi":
				reply("")
			default:
				if r.Form.Get("x.X_HW_Token") != "session-token" {
					w.WriteHeader(403)
					return
				}
				switch r.URL.Path {
				case "/add.cgi":
					if strings.Contains(r.URL.Query().Get("x"), "QoS") {
						f.mu.Lock()
						f.qosMACs = append(f.qosMACs, r.Form.Get("x.SourceMACAddress"))
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "UrlFilter") {
						f.mu.Lock()
						if f.appBlocked == nil {
							f.appBlocked = map[string]bool{}
						}
						f.appBlocked[r.Form.Get("x.Url")] = true
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "X_HW_DNS") {
						f.mu.Lock()
						if f.dnsHosts == nil {
							f.dnsHosts = map[string]bool{}
						}
						f.dnsHosts[r.Form.Get("x.HostName")] = true
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "MacFilter") {
						f.mu.Lock()
						f.blocked[r.Form.Get("x.SourceMACAddress")] = true
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "PortMapping") {
						f.mu.Lock()
						f.forwards = append(f.forwards, [5]string{r.Form.Get("x.PortMappingDescription"), r.Form.Get("x.InternalClient"), r.Form.Get("x.PortMappingProtocol"), r.Form.Get("x.ExternalPort"), r.Form.Get("x.InternalPort")})
						f.mu.Unlock()
						reply("")
						return
					}
					f.mu.Lock()
					next := 1
					for index := range f.reserved {
						if index >= next {
							next = index + 1
						}
					}
					f.reserved[next] = [2]string{r.Form.Get("x.Yiaddr"), r.Form.Get("x.Chaddr")}
					f.mu.Unlock()
				case "/del.cgi":
					if strings.Contains(r.URL.Query().Get("x"), "MacFilter") {
						f.mu.Lock()
						for mac := range f.blocked {
							for key := range r.Form {
								if strings.Contains(key, "MacFilter.") {
									delete(f.blocked, mac)
								}
							}
						}
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "UrlFilter") {
						f.mu.Lock()
						f.appBlocked = map[string]bool{}
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "X_HW_DNS") {
						f.mu.Lock()
						f.dnsHosts = map[string]bool{}
						f.mu.Unlock()
						reply("")
						return
					}
					if strings.Contains(r.URL.Query().Get("x"), "PortMapping") {
						f.mu.Lock()
						f.forwards = nil
						f.mu.Unlock()
						reply("")
						return
					}
					f.mu.Lock()
					for index := range f.reserved {
						if _, ok := r.Form[reservedTree+"."+strconv.Itoa(index)]; ok {
							delete(f.reserved, index)
						}
					}
					f.mu.Unlock()
				case "/set.cgi":
					f.mu.Lock()
					if r.Form.Get("x.UserName") != "" && strings.Contains(r.URL.Query().Get("x"), "WebUserInfo") {
						if r.Form.Get("x.OldPassword") == "right" {
							f.accountUser = r.Form.Get("x.UserName")
						}
					} else if strings.Contains(r.URL.Query().Get("x"), "Firewall") {
						f.firewallOn = r.Form.Get("x.Enable")
					} else if strings.Contains(r.URL.Query().Get("x"), "DMZ") {
						f.dmzIP = r.Form.Get("x.DMZHostIPAddress")
					} else if strings.Contains(r.URL.Query().Get("x"), "FTP") {
						f.ftpOn = r.Form.Get("x.Enable")
					} else if strings.Contains(r.URL.Query().Get("x"), "PortMode") {
						f.portMode = r.Form.Get("x.PortMode")
					} else if r.Form.Get("x.SSIDAdvertisementEnabled") != "" {
						if r.Form.Get("x.SSIDAdvertisementEnabled") == "0" {
							f.hiddenSSID = "1"
						} else {
							f.hiddenSSID = "0"
						}
					} else if strings.Contains(r.URL.Query().Get("x"), "WANIPConnection") {
						f.wanEnable = r.Form.Get("x.Enable")
					} else if r.Form.Get("x.Enable") != "" && strings.Contains(r.URL.Query().Get("x"), "WLANConfiguration") {
						f.wlanOn = r.Form.Get("x.Enable")
					} else if r.Form.Get("x.PrimaryDNS") != "" {
						f.dnsPrimary = r.Form.Get("x.PrimaryDNS")
					} else if r.Form.Get("x.SSID") != "" {
						f.ssid = r.Form.Get("x.SSID")
					} else if strings.Contains(r.URL.Query().Get("x"), "ResetBoard") || r.Form.Get("x.SSID") == "" && !strings.Contains(r.URL.Query().Get("x"), "PreSharedKey") && !strings.Contains(r.URL.Query().Get("x"), "X_HW_Security") {
						f.rebooted = true
					}
					f.mu.Unlock()
				}
				reply("")
			}
		}
	})
}

func newFake(t *testing.T) (*fakeRouter, string) {
	t.Helper()
	fake := &fakeRouter{reserved: map[int][2]string{}, blocked: map[string]bool{}, ssid: "HomeNet", wlanOn: "1", accountUser: "admin"}
	server := httptest.NewServer(fake.handler())
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	return fake, u.Host
}

func TestLoginStatusReserveUnreserveReboot(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Model != "HG8145V5" || status.Internet[0].Status != "Connected" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if len(status.Networks) != 2 || status.WifiClients[0].RSSI != "-42" || status.Devices[0].Name != "Phone" {
		t.Fatalf("unexpected wifi/devices: %+v", status)
	}
	if err := client.reserve("aa:bb:cc:dd:ee:01", "192.168.100.20"); err != nil {
		t.Fatal(err)
	}
	status, err = client.status()
	if err != nil || len(status.Reserved) != 1 || status.Reserved[0].IP != "192.168.100.20" {
		t.Fatalf("reserve not reflected: %+v %v", status, err)
	}
	if err := client.unreserve("aa:bb:cc:dd:ee:01"); err != nil {
		t.Fatal(err)
	}
	if err := client.reboot(); err != nil {
		t.Fatal(err)
	}
	if !fake.rebooted {
		t.Fatal("router was not rebooted")
	}
}

func TestStatusSurvivesMissingPage(t *testing.T) {
	fake, host := newFake(t)
	fake.missingInfo = true
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatalf("one 404 page hid the whole status: %v", err)
	}
	if len(status.Devices) != 2 || len(status.Networks) != 2 {
		t.Fatalf("partial status lost working sections: %+v", status)
	}
	if len(status.Warnings) != 1 || !strings.Contains(status.Warnings[0], "404") ||
		!strings.Contains(status.Warnings[0], infoPage) {
		t.Fatalf("warning does not name the missing page: %+v", status.Warnings)
	}
}

func TestReservedPageFoundThroughMenu(t *testing.T) {
	fake, host := newFake(t)
	fake.movedReserved = true
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	if err := client.reserve("aa:bb:cc:dd:ee:01", "192.168.100.20"); err != nil {
		t.Fatalf("reserve through moved page failed: %v", err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Warnings) != 0 {
		t.Fatalf("moved reserved page still warned: %+v", status.Warnings)
	}
	if len(status.Reserved) != 1 || status.Reserved[0].IP != "192.168.100.20" {
		t.Fatalf("reserved address missing: %+v", status.Reserved)
	}
}

func TestBlockWifiAndForward(t *testing.T) {
	_, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	if err := client.setBlocked("aa:bb:cc:dd:ee:01", true); err != nil {
		t.Fatalf("block failed: %v", err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Devices[0].Blocked || !status.Capabilities["block"] {
		t.Fatalf("blocked device not shown: %+v", status.Devices[0])
	}
	if err := client.setBlocked("aa:bb:cc:dd:ee:01", false); err != nil {
		t.Fatalf("unblock failed: %v", err)
	}
	if err := client.setWifi("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1", "MazenNet", "newpassword1"); err != nil {
		t.Fatalf("wifi change failed: %v", err)
	}
	if err := client.addForward("Game", "192.168.100.20", "UDP", 3074, 3074); err != nil {
		t.Fatalf("forward failed: %v", err)
	}
	status, err = client.status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Networks[0].SSID != "MazenNet" {
		t.Fatalf("ssid not changed: %+v", status.Networks[0])
	}
	if len(status.Forwards) != 1 || status.Forwards[0].External != "3074" {
		t.Fatalf("forward not shown: %+v", status.Forwards)
	}
	if err := client.removeForward(status.Forwards[0].Domain); err != nil {
		t.Fatalf("remove forward failed: %v", err)
	}
}

func TestQoSAndWifiToggle(t *testing.T) {
	_, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Capabilities["qos"] || !status.Capabilities["speed"] {
		t.Fatalf("qos capabilities missing: %+v", status.Capabilities)
	}
	if err := client.setDeviceQoS("aa:bb:cc:dd:ee:01", 7, 10); err != nil {
		t.Fatalf("qos failed: %v", err)
	}
	domain := "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1"
	if err := client.setWifiEnabled(domain, false); err != nil {
		t.Fatalf("wifi off failed: %v", err)
	}
	if err := client.setWifiEnabled(domain, true); err != nil {
		t.Fatalf("wifi on failed: %v", err)
	}
}

// TestEveryControlThroughApp drives every control the UI offers through
// the app's own HTTP API against the fake router, so a broken button is
// caught here instead of on Mazen's real router.
func TestEveryControlThroughApp(t *testing.T) {
	_, host := newFake(t)
	t.Setenv("PULSEGRID_DATA_DIR", t.TempDir())
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	profile := store.list()[0]
	profile.Host = host
	if _, err := store.upsert(profile); err != nil {
		t.Fatal(err)
	}
	a := &app{store: store, sessions: map[string]*session{}}
	server := httptest.NewServer(a.routes())
	defer server.Close()

	var cookie *http.Cookie
	call := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		req.Header.Set("X-PulseGrid", "1")
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == "pulsegrid_session" {
				cookie = c
			}
		}
		var payload map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&payload)
		return resp.StatusCode, payload
	}
	mustOK := func(path, body string) map[string]any {
		t.Helper()
		code, payload := call(http.MethodPost, path, body)
		if code != http.StatusOK {
			t.Fatalf("%s returned %d: %v", path, code, payload)
		}
		return payload
	}

	mustOK("/api/login", fmt.Sprintf(`{"routerId":%q,"password":"right"}`, profile.ID))
	code, payload := call(http.MethodGet, "/api/status", "")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, payload)
	}
	mustOK("/api/reserve", `{"mac":"aa:bb:cc:dd:ee:01","ip":"192.168.100.20"}`)
	mustOK("/api/unreserve", `{"mac":"aa:bb:cc:dd:ee:01"}`)
	mustOK("/api/block", `{"mac":"aa:bb:cc:dd:ee:01","block":true}`)
	_, payload = call(http.MethodGet, "/api/status", "")
	devices := payload["status"].(map[string]any)["devices"].([]any)
	if devices[0].(map[string]any)["blocked"] != true {
		t.Fatalf("device not shown blocked after block: %v", devices[0])
	}
	mustOK("/api/block", `{"mac":"aa:bb:cc:dd:ee:01","block":false}`)
	domain := "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1"
	mustOK("/api/wifi", fmt.Sprintf(`{"domain":%q,"ssid":"MazenNet","password":"newpassword1"}`, domain))
	mustOK("/api/wifi-enabled", fmt.Sprintf(`{"domain":%q,"on":false}`, domain))
	mustOK("/api/wifi-enabled", fmt.Sprintf(`{"domain":%q,"on":true}`, domain))
	mustOK("/api/forward", `{"name":"Game","ip":"192.168.100.20","protocol":"UDP","external":3074,"internal":3074}`)
	_, payload = call(http.MethodGet, "/api/status", "")
	forwards := payload["status"].(map[string]any)["forwards"].([]any)
	if len(forwards) != 1 {
		t.Fatalf("forward not listed: %v", forwards)
	}
	mustOK("/api/unforward", fmt.Sprintf(`{"domain":%q}`, forwards[0].(map[string]any)["domain"]))
	mustOK("/api/qos", `{"mac":"aa:bb:cc:dd:ee:01","level":7,"capMbps":10}`)
	mustOK("/api/dns", `{"primary":"1.1.1.1","secondary":"1.0.0.1"}`)
	mustOK("/api/wol", `{"mac":"aa:bb:cc:dd:ee:02"}`)
	code, _ = call(http.MethodGet, "/api/diagnostics", "")
	if code != http.StatusOK {
		t.Fatalf("diagnostics %d", code)
	}
	code, payload = call(http.MethodGet, "/api/models", "")
	if code != http.StatusOK {
		t.Fatalf("models %d", code)
	}
	// The UI reads this as a bare array; a wrapped object once made every
	// model look unsupported and disabled Connect.
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/api/models", nil)
	req.Header.Set("X-PulseGrid", "1")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("models request: %v", err)
	}
	var modelList []modelInfo
	_ = json.NewDecoder(resp.Body).Decode(&modelList)
	resp.Body.Close()
	found := false
	for _, m := range modelList {
		if m.Model == "Huawei HG8145V5" && m.Supported {
			found = true
		}
	}
	if !found {
		t.Fatal("Huawei HG8145V5 missing or unsupported in /api/models bare array")
	}
	mustOK("/api/logout", `{}`)
	// Bad input must fail cleanly, not crash or pretend to work.
	mustOK("/api/login", fmt.Sprintf(`{"routerId":%q,"password":"right"}`, profile.ID))
	if code, _ := call(http.MethodPost, "/api/block", `{"mac":"not-a-mac","block":true}`); code == http.StatusOK {
		t.Fatal("blocking a bad MAC reported success")
	}
	if code, _ := call(http.MethodPost, "/api/forward", `{"name":"x","ip":"999.1.1.1","protocol":"TCP","external":80,"internal":80}`); code == http.StatusOK {
		t.Fatal("forwarding to a bad IP reported success")
	}
}

func TestModelsCatalogIsHonest(t *testing.T) {
	seen := map[string]bool{}
	supported := 0
	for _, m := range models {
		if seen[m.Model] {
			t.Fatalf("duplicate model %s", m.Model)
		}
		seen[m.Model] = true
		if m.Host == "" {
			t.Fatalf("model %s has no default address", m.Model)
		}
		if m.Supported {
			supported++
			if !strings.HasPrefix(m.Model, "Huawei ") {
				t.Fatalf("supported model %s is not from the tested Huawei family", m.Model)
			}
		}
	}
	if supported == 0 || len(models) < 20 {
		t.Fatalf("catalog too small: %d models, %d supported", len(models), supported)
	}
}

func TestDiagnosticsRemovesSecrets(t *testing.T) {
	_, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	report, err := client.diagnostics()
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), "secret-serial") {
		t.Fatal("diagnostics leaked the serial number")
	}
	if len(report.Pages) == 0 || report.Pages[0]["name"] != "Device Information" {
		t.Fatalf("unexpected pages: %+v", report.Pages)
	}
}

func TestWrongPasswordTriedOnce(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "wrong", host)
	if err := client.login(); err == nil {
		t.Fatal("expected login to fail")
	}
	logins := 0
	for _, path := range fake.posts {
		if path == "/login.cgi" {
			logins++
		}
	}
	if logins != 1 {
		t.Fatalf("login attempted %d times, want 1", logins)
	}
}

func TestParserUnescapeAndDedupe(t *testing.T) {
	page := `function Thing(domain,Name,Note) {}
		new Thing("d1","Home\x4eet","a\"b");
		new Thing("d1","Home\x4eet","a\"b");
		new Thing("d2","Caf\xc3\xa9","plain");`
	rows := parseObjects(page, "")["Thing"]
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if rows[0]["Name"] != "HomeNet" || rows[0]["Note"] != `a"b` {
		t.Fatalf("unescape failed: %+v", rows[0])
	}
	if rows[1]["Name"] != "Café" {
		t.Fatalf("utf8 repair failed: %+v", rows[1])
	}
}

func TestProfileStoreKeepsNoPassword(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEGRID_DATA_DIR", dir)
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.list()) != 1 || store.list()[0].Model != "Huawei HG8145V5" {
		t.Fatalf("default profile missing: %+v", store.list())
	}
	saved, err := store.upsert(profile{
		Name: "راوتر الشغل", ISP: "WE", Model: "Huawei EG8145V5",
		Host: "192.168.100.1", Username: "admin", ISPAccount: "12345",
	})
	if err != nil {
		t.Fatal(err)
	}
	saved.Name = "راوتر المكتب"
	if _, err := store.upsert(saved); err != nil {
		t.Fatal(err)
	}
	reopened, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.list()) != 2 || reopened.list()[1].Name != "راوتر المكتب" {
		t.Fatalf("profiles did not persist: %+v", reopened.list())
	}
	data, err := os.ReadFile(filepath.Join(dir, "routers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "right") {
		t.Fatal("profile file contains a plain password")
	}
	if err := reopened.remove(saved.ID); err != nil {
		t.Fatal(err)
	}
	if len(reopened.list()) != 1 {
		t.Fatal("profile was not removed")
	}
}

func TestAppLoginFlow(t *testing.T) {
	_, host := newFake(t)
	t.Setenv("PULSEGRID_DATA_DIR", t.TempDir())
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	profile := store.list()[0]
	profile.Host = host
	if _, err := store.upsert(profile); err != nil {
		t.Fatal(err)
	}
	a := &app{store: store, sessions: map[string]*session{}}
	server := httptest.NewServer(a.routes())
	defer server.Close()

	loginBody := strings.NewReader(fmt.Sprintf(`{"routerId":%q,"password":"right"}`, profile.ID))
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/login", loginBody)
	req.Header.Set("X-PulseGrid", "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "pulsegrid_session" {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly {
		t.Fatal("session cookie missing or not HttpOnly")
	}

	req, _ = http.NewRequest(http.MethodGet, server.URL+"/api/status", nil)
	req.AddCookie(cookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload struct {
		Status statusInfo `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status.Model != "HG8145V5" || len(payload.Status.Devices) != 2 {
		t.Fatalf("unexpected status payload: %+v", payload.Status)
	}

	// Requests without the app header are refused.
	req, _ = http.NewRequest(http.MethodPost, server.URL+"/api/reboot", strings.NewReader("{}"))
	req.AddCookie(cookie)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("reboot without app header should be refused")
	}
}

func TestVersionCompare(t *testing.T) {
	if !newerVersion("v0.9.0-beta", "1.2.8") || !newerVersion("v1.0.0", "0.9.0-beta") ||
		!newerVersion("v0.9.1-beta", "0.9.0-beta") || newerVersion("v0.9.0-beta", "0.9.0-beta") {
		t.Fatal("version comparison is wrong")
	}
}

func TestVaultAndPINs(t *testing.T) {
	t.Setenv("PULSEGRID_DATA_DIR", t.TempDir())
	sealed, err := encryptSecret("router-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "router-secret") {
		t.Fatal("sealed secret contains the plain password")
	}
	plain, err := decryptSecret(sealed)
	if err != nil || plain != "router-secret" {
		t.Fatalf("decrypt failed: %q %v", plain, err)
	}
	_, host := newFake(t)
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	profile := store.list()[0]
	profile.Host = host
	if _, err := store.upsert(profile); err != nil {
		t.Fatal(err)
	}
	a := &app{store: store, sessions: map[string]*session{}}
	server := httptest.NewServer(a.routes())
	defer server.Close()
	var cookie *http.Cookie
	call := func(path, body string) int {
		req, _ := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
		req.Header.Set("X-PulseGrid", "1")
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == "pulsegrid_session" {
				cookie = c
			}
		}
		return resp.StatusCode
	}
	if code := call("/api/login", fmt.Sprintf(`{"routerId":%q,"password":"right","remember":true}`, profile.ID)); code != 200 {
		t.Fatalf("remember login %d", code)
	}
	saved, _ := store.get(profile.ID)
	if saved.PasswordEnc == "" || strings.Contains(saved.PasswordEnc, "right") {
		t.Fatal("password was not stored encrypted")
	}
	if code := call("/api/login", fmt.Sprintf(`{"routerId":%q,"password":""}`, profile.ID)); code != 200 {
		t.Fatalf("saved-password login %d", code)
	}
	if code := call("/api/router-pin", fmt.Sprintf(`{"routerId":%q,"pin":"1234"}`, profile.ID)); code != 200 {
		t.Fatalf("router pin set %d", code)
	}
	if code := call("/api/login", fmt.Sprintf(`{"routerId":%q,"password":"","routerPin":"9999"}`, profile.ID)); code == 200 {
		t.Fatal("wrong router PIN was accepted")
	}
	if code := call("/api/login", fmt.Sprintf(`{"routerId":%q,"password":"","routerPin":"1234"}`, profile.ID)); code != 200 {
		t.Fatalf("router pin login %d", code)
	}
	if code := call("/api/pin-set", `{"pin":"4321"}`); code != 200 {
		t.Fatalf("app pin set %d", code)
	}
	a.unlocked = false
	if code := call("/api/routers", `{}`); code == 200 {
		t.Fatal("locked app answered a protected request")
	}
	if code := call("/api/pin-unlock", `{"pin":"0000"}`); code == 200 {
		t.Fatal("wrong app PIN was accepted")
	}
	if code := call("/api/pin-unlock", `{"pin":"4321"}`); code != 200 {
		t.Fatalf("app unlock %d", code)
	}
}

func TestModelNameWithoutBrandStillSupported(t *testing.T) {
	if !modelSupported("HG8145V5") || !modelSupported("huawei hg8145v5") {
		t.Fatal("HG8145V5 must be supported with or without the brand word")
	}
	if modelSupported("ZTE ZXHN F660") {
		t.Fatal("unsupported model reported supported")
	}
}

func TestStatusReloginsOnceWhenRouterSessionExpires(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.sessionDead = true
	fake.mu.Unlock()
	status, err := client.statusWithRelogin()
	if err != nil {
		t.Fatal(err)
	}
	if status.Model != "HG8145V5" {
		t.Fatalf("unexpected status after relogin: %+v", status)
	}
	logins := 0
	fake.mu.Lock()
	for _, p := range fake.posts {
		if p == "/login.cgi" {
			logins++
		}
	}
	fake.mu.Unlock()
	if logins != 2 {
		t.Fatalf("expected initial login plus exactly one relogin, got %d", logins)
	}
}

func TestSavedPasswordSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEGRID_DATA_DIR", dir)
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.upsert(profile{
		Name: "راوتر البيت الكبير", ISP: "WE", Model: "Huawei HG8145V5",
		Host: "192.168.100.1", Username: "admin", Password: "back-of-router-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !saved.SavedPassword {
		t.Fatal("saved password flag missing after save")
	}
	// Editing the name without typing a password keeps the saved one.
	saved.Name = "راوتر البيت"
	if _, err := store.upsert(saved); err != nil {
		t.Fatal(err)
	}
	// A fresh store is a fresh run of the app on a new local address.
	reopened, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	var found *profile
	for i := range reopened.profiles {
		if reopened.profiles[i].ID == saved.ID {
			found = &reopened.profiles[i]
		}
	}
	if found == nil || found.PasswordEnc == "" {
		t.Fatalf("saved password lost after restart: %+v", reopened.list())
	}
	plain, err := decryptSecret(found.PasswordEnc)
	if err != nil || plain != "back-of-router-secret" {
		t.Fatalf("saved password did not come back: %q %v", plain, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "routers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "back-of-router-secret") {
		t.Fatal("saved password is stored in plain text")
	}
}

func TestIndexBootsWithSavedLookAndLanguage(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEGRID_DATA_DIR", dir)
	settings := map[string]string{"theme": "matcha", "lang": "en", "pulsegrid-family": `[{"name":"Kids","timedBlock":false}]`}
	data, _ := json.Marshal(settings)
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := openProfileStore()
	if err != nil {
		t.Fatal(err)
	}
	a := &app{store: store, sessions: map[string]*session{}}
	rec := httptest.NewRecorder()
	a.index(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	page := rec.Body.String()
	for _, want := range []string{`<html lang="en" dir="ltr">`, "window.__PULSEGRID_BOOT__", `"theme":"matcha"`, "timedBlock"} {
		if !strings.Contains(page, want) {
			t.Fatalf("boot page missing %q", want)
		}
	}
	if strings.Index(page, "__PULSEGRID_BOOT__") > strings.Index(page, "</head>") {
		t.Fatal("boot settings must arrive before the page paints")
	}
}

func TestAccountUsernameChange(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Capabilities["accountUsername"] {
		t.Fatal("account username capability missing")
	}
	if err := client.setAccountUsername("mazenhome", ""); err == nil {
		t.Fatal("expected current password requirement")
	}
	if err := client.setAccountUsername("mazenhome", "right"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.accountUser != "mazenhome" || client.username != "mazenhome" {
		t.Fatalf("username not changed: fake=%s client=%s", fake.accountUser, client.username)
	}
}

func TestAppBlockThroughRouterPage(t *testing.T) {
	fake, host := newFake(t)
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	status, err := client.status()
	if err != nil || !status.Capabilities["appBlock"] {
		t.Fatalf("appBlock capability missing: %+v %v", status, err)
	}
	if err := client.setAppBlock([]string{"https://www.tiktok.com/@x", "youtube.com"}, true); err != nil {
		t.Fatal(err)
	}
	status, err = client.status()
	if err != nil || len(status.AppBlocks) != 2 {
		t.Fatalf("app blocks not read back: %+v %v", status.AppBlocks, err)
	}
	if err := client.setAppBlock([]string{"tiktok.com"}, false); err != nil {
		t.Fatal(err)
	}
	if err := client.setAppBlock([]string{"not a domain"}, true); err == nil {
		t.Fatal("invalid domain accepted")
	}
	fake.mu.Lock()
	fake.noAppBlock = true
	fake.mu.Unlock()
	blocks, ok := client.appBlocks()
	if ok || blocks != nil {
		t.Fatalf("missing page must mean unavailable, got %v %v", blocks, ok)
	}
	if err := client.setAppBlock([]string{"example.com"}, true); err == nil {
		t.Fatal("block without router page must fail plainly")
	}
}

func TestAppBlockFallsBackToDNSHost(t *testing.T) {
	fake, host := newFake(t)
	fake.mu.Lock()
	fake.noAppBlock = true
	fake.useDNSHost = true
	fake.mu.Unlock()
	client := newRouterClient("admin", "right", host)
	if err := client.login(); err != nil {
		t.Fatal(err)
	}
	if method := client.appBlockMethod(); method != "dnshost" {
		t.Fatalf("method = %s", method)
	}
	if err := client.setAppBlock([]string{"tiktok.com", "example.com"}, true); err != nil {
		t.Fatal(err)
	}
	blocks, ok := client.appBlocks()
	if !ok || len(blocks) != 2 {
		t.Fatalf("dns host blocks not read back: %+v %v", blocks, ok)
	}
	if err := client.setAppBlock([]string{"tiktok.com"}, false); err != nil {
		t.Fatal(err)
	}
}
