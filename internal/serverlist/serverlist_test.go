package serverlist

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/sockswire"
)

const (
	testID  = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testKey = "SSXQ9oEQROeC1N3df7_1YJURyE3TPBRqaHbL3sQhszk"
)

func vmessLink(body string) string {
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(body))
}

func goodLinks() map[string]string {
	return map[string]string{
		"reality":   "vless://" + testID + "@192.0.2.1:443?type=tcp&security=reality&pbk=" + testKey + "&sid=ab&sni=example.com&fp=firefox&flow=xtls-rprx-vision#%F0%9F%87%A9%F0%9F%87%AA%20Berlin",
		"ws":        "vless://" + testID + "@cdn.example.com:443?type=ws&security=tls&host=a.example.com&path=%2Fws%3Fed%3D2048&encryption=none#WS",
		"grpc":      "trojan://pa%3Ass@example.com:443?type=grpc&serviceName=svc&mode=multi#gRPC",
		"xhttp":     "vless://" + testID + "@example.com:443?type=xhttp&security=tls&path=%2Fx&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#X",
		"upgrade":   "vless://" + testID + "@example.com:443?type=httpupgrade&security=tls&path=%2Fup&host=h.example.com#Up",
		"vmess":     vmessLink(`{"v":"2","ps":"Name","add":"example.com","port":443,"id":"` + testID + `","aid":0,"net":"ws","type":"none","host":"h.example.com","path":"/p","tls":"tls"}`),
		"vmess tcp": vmessLink(`{"ps":"Plain","add":"192.0.2.3","port":"8080","id":"` + testID + `","aid":"0","net":"tcp","type":"http","host":"a.example.com,b.example.com","path":"/"}`),
		"ss":        "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@192.0.2.4:8388#SS",
		"ss old":    "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:se@cret@192.0.2.5:8388")) + "#Old",
		"socks":     "socks://" + base64.StdEncoding.EncodeToString([]byte("me:secret")) + "@192.0.2.6:1080#S5",
		"kcp":       "vless://" + testID + "@10.0.0.7:443?type=kcp&seed=abc&headerType=wechat-video#KCP",
		"kcp plain": "vless://" + testID + "@10.0.0.7:443?type=kcp#KCP2",
		"ipv6":      "vless://" + testID + "@[2001:db8::1]:443?security=tls&sni=example.com#Six",
	}
}

func TestLinksAreReadAndDescribed(t *testing.T) {
	for name, want := range map[string]string{
		"reality": "Berlin|VLESS · Reality|192.0.2.1", "ws": "WS|VLESS · WebSocket · TLS|cdn.example.com",
		"grpc": "gRPC|Trojan · gRPC · TLS|example.com", "vmess": "Name|VMess · WebSocket · TLS|example.com",
		"ss": "SS|Shadowsocks|192.0.2.4", "ss old": "Old|Shadowsocks|192.0.2.5", "socks": "S5|SOCKS5|192.0.2.6",
		"ipv6": "Six|VLESS · TLS|2001:db8::1", "upgrade": "Up|VLESS · HTTPUpgrade · TLS|example.com",
	} {
		s, err := ParseLink(goodLinks()[name])
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := s.Title() + "|" + s.Detail() + "|" + s.Address; got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	s, _ := ParseLink(goodLinks()["reality"])
	if s.Country() != "DE" {
		t.Errorf("country %q", s.Country())
	}
	s, _ = ParseLink(goodLinks()["grpc"])
	if s.Secret != "pa:ss" {
		t.Errorf("password %q", s.Secret)
	}
	s, _ = ParseLink(goodLinks()["ss old"])
	if s.Secret != "se@cret" {
		t.Errorf("password %q", s.Secret)
	}
}

func TestBadLinksAreRefused(t *testing.T) {
	for _, link := range []string{
		"", "hello", "vless://@example.com:443", "vless://" + testID + "@example.com", "vless://" + testID + "@example.com:99999",
		"vless://" + testID + "@example.com:443?type=quic", "vless://" + testID + "@example.com:443?security=reality",
		"vless://" + testID + "@example.com:443?type=xhttp&extra=%7B", "hysteria2://x@example.com:443", "file:///etc/passwd",
		"vmess://%%%", vmessLink(`{"add":"example.com","port":443,"id":"x","aid":64}`), vmessLink(`[]`),
		"ss://" + base64.StdEncoding.EncodeToString([]byte("rc4-md5:x")) + "@192.0.2.4:1", "ss://YQ@192.0.2.4:1?plugin=obfs",
	} {
		if s, err := ParseLink(link); err == nil {
			t.Errorf("%q was accepted: %+v", link, s)
		}
	}
}

func TestRenamingDoesNotChangeTheServer(t *testing.T) {
	link := goodLinks()["ws"]
	a, _ := ParseLink(link)
	b, _ := ParseLink(strings.Replace(link, "#WS", "#Other", 1))
	if a.ID != b.ID {
		t.Fatal("a new name made a new server")
	}
	c, _ := ParseLink(vmessLink(`{"ps":"One","add":"example.com","port":443,"id":"` + testID + `"}`))
	d, _ := ParseLink(vmessLink(`{"ps":"Two","add":"example.com","port":443,"id":"` + testID + `"}`))
	if c.ID != d.ID || c.ID == a.ID {
		t.Fatal("VMess identity depends on its name")
	}
}

func TestListsAreReadPlainAndEncoded(t *testing.T) {
	links := goodLinks()
	body := strings.Join([]string{links["ws"], "", "# note", links["ws"], "hysteria2://x@example.com:1", links["ss"]}, "\r\n")
	for name, text := range map[string]string{
		"plain": body, "base64": base64.StdEncoding.EncodeToString([]byte(body)), "base64url": base64.RawURLEncoding.EncodeToString([]byte(body)),
	} {
		servers, skipped := ParseList(text)
		if len(servers) != 2 || skipped != 1 {
			t.Errorf("%s: %d servers, %d skipped", name, len(servers), skipped)
		}
	}
	if servers, _ := ParseList("<html>nothing</html>"); len(servers) != 0 {
		t.Error("a web page became servers")
	}
}

func TestStoreKeepsGroupsAndServers(t *testing.T) {
	dir := t.TempDir()
	list, err := Load(dir)
	if err != nil || len(list.Groups) != 0 {
		t.Fatal(list, err)
	}
	group, err := NewGroup("", "https://panel.example.com/sub#My%20plan")
	if err != nil || group.Name != "My plan" {
		t.Fatal(group, err)
	}
	servers, _ := ParseList(goodLinks()["ws"] + "\n" + goodLinks()["ss"])
	group.Replace(servers, 3, time.Unix(100, 0))
	if added := group.Add(servers); added != 0 {
		t.Fatalf("%d duplicates", added)
	}
	list.Groups = append(list.Groups, group)
	if err := list.Save(dir); err != nil {
		t.Fatal(err)
	}
	again, err := Load(dir)
	if err != nil || len(again.Groups) != 1 || again.Groups[0].Skipped != 3 {
		t.Fatal(again, err)
	}
	if _, ok := again.Server(servers[1].ID); !ok {
		t.Fatal("server lost")
	}
	if !again.RemoveServer(group.ID, servers[0].ID) || again.RemoveServer(group.ID, servers[0].ID) || len(again.Groups[0].Links) != 1 {
		t.Fatal("wrong removal")
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "servers", "*.tmp")); len(files) != 0 {
		t.Fatal("temporary files were left behind")
	}
}

func TestFetchReadsNameAndReportsFailures(t *testing.T) {
	status, body := http.StatusOK, goodLinks()["ws"]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			http.Redirect(w, r, "http://"+r.Host+"/", http.StatusFound)
			return
		}
		w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Plan")))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	roots := server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	got, err := Fetch(context.Background(), server.URL+"/#x", nil, roots)
	if err != nil || got.Name != "Plan" || len(got.Servers) != 1 {
		t.Fatal(got, err)
	}
	if _, err := Fetch(context.Background(), server.URL+"/secret-token", nil, nil); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("an untrusted certificate passed or the private link leaked: %v", err)
	}
	if _, err := Fetch(context.Background(), server.URL+"/down", nil, roots); err == nil {
		t.Fatal("followed a redirect to plain HTTP")
	}
	body = "hysteria2://x@example.com:1"
	if _, err := Fetch(context.Background(), server.URL, nil, roots); err == nil || !strings.Contains(err.Error(), "none of the 1") {
		t.Fatal(err)
	}
	status = http.StatusForbidden
	if _, err := Fetch(context.Background(), server.URL, nil, roots); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatal(err)
	}
}

func fullOptions() Options {
	return Options{LogLevel: "warning", Sniffing: true, DNS: []string{"1.1.1.1"}, Mux: true, MuxConcurrency: 8,
		Fragment: true, FragmentPackets: "tlshello", FragmentLength: "50-100", FragmentInterval: "10-20"}
}

func TestResolvedAddressesKeepTheServerName(t *testing.T) {
	s, _ := ParseLink(goodLinks()["xhttp"])
	o := Options{Addresses: map[string][]netip.Addr{"example.com": {netip.MustParseAddr("192.0.2.9")}}}
	raw, err := Config([]Server{s}, []int{1080}, o)
	if err != nil || !strings.Contains(string(raw), `"hosts":{"example.com":["192.0.2.9"]}`) || !strings.Contains(string(raw), `"address":"example.com"`) {
		t.Fatalf("%s %v", raw, err)
	}
	o.ReplaceAddress = true
	raw, err = Config([]Server{s}, []int{1080}, o)
	if err != nil || !strings.Contains(string(raw), `"address":"192.0.2.9"`) || !strings.Contains(string(raw), `"serverName":"example.com"`) {
		t.Fatalf("%s %v", raw, err)
	}
}

func testBinary(t *testing.T) string {
	binary := os.Getenv("KTEST_XRAY_TEST_BINARY")
	if binary == "" {
		t.Skip("set KTEST_XRAY_TEST_BINARY to check against a real Xray")
	}
	return binary
}

func TestUnencryptedServersAreAcceptedAndLabelled(t *testing.T) {
	links := map[string]string{
		"vless":  "vless://" + testID + "@192.0.2.8:80?type=ws&path=%2F#Open",
		"header": "vless://" + testID + "@192.0.2.8:80?type=tcp&headerType=http&host=a.example.com#Open",
		"trojan": "trojan://x@192.0.2.8:80?security=none#Open",
	}
	for name, link := range links {
		s, err := ParseLink(link)
		if err != nil || !strings.Contains(s.Detail(), "no encryption") {
			t.Errorf("%s: %q %v", name, s.Detail(), err)
		}
	}
	binary := testBinary(t)
	version, _ := exec.Command(binary, "version").Output()
	if !strings.Contains(string(version), "Xray 26.12.") {
		t.Skip("only the pinned Xray accepts these servers")
	}
	acceptedByCore(t, binary, links)
}

func TestXrayAcceptsEveryGeneratedServer(t *testing.T) {
	acceptedByCore(t, testBinary(t), goodLinks())
}

func acceptedByCore(t *testing.T, binary string, links map[string]string) {
	t.Helper()
	for name, link := range links {
		for _, options := range []Options{{}, fullOptions()} {
			s, err := ParseLink(link)
			if err != nil {
				t.Fatal(name, err)
			}
			raw, err := Config([]Server{s}, []int{20808}, options)
			if err != nil {
				t.Fatal(name, err)
			}
			file := filepath.Join(t.TempDir(), "c.json")
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(binary, "run", "-test", "-c", file).CombinedOutput(); err != nil {
				t.Errorf("%s: %v\n%s\n%s", name, err, out, raw)
			}
		}
	}
}

func port(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func runXray(t *testing.T, binary string, raw []byte, waitFor int) {
	file := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	for range 100 {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", waitFor), 100*time.Millisecond); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Xray did not start")
}

func TestTrafficReallyPassesThroughAServer(t *testing.T) {
	binary := testBinary(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through") }))
	defer web.Close()
	type kind struct{ name, inbound, link string }
	for _, k := range []kind{
		{"vless ws", `"protocol":"vless","settings":{"clients":[{"id":"` + testID + `"}],"decryption":"none"},"streamSettings":{"network":"ws","wsSettings":{"path":"/p"}}`, "vless://" + testID + "@127.0.0.1:%d?type=ws&path=%%2Fp#a"},
		{"vmess", `"protocol":"vmess","settings":{"clients":[{"id":"` + testID + `"}]}`, "vmess://" + testID + "@127.0.0.1:%d?type=tcp#b"},
		{"shadowsocks", `"protocol":"shadowsocks","settings":{"method":"aes-256-gcm","password":"secret","network":"tcp,udp"}`, "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@127.0.0.1:%d#c"},
	} {
		t.Run(k.name, func(t *testing.T) {
			remote, local := port(t), port(t)
			runXray(t, binary, []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,%s}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, remote, k.inbound)), remote)
			s, err := ParseLink(fmt.Sprintf(k.link, remote))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := Config([]Server{s}, []int{local}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			runXray(t, binary, raw, local)
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				host, p, _ := net.SplitHostPort(address)
				return sockswire.Dial(ctx, fmt.Sprintf("127.0.0.1:%d", local), host, p, 4*time.Second)
			}}}
			response, err := client.Get(web.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if body, _ := io.ReadAll(response.Body); string(body) != "through" {
				t.Fatalf("%q", body)
			}
		})
	}
}

func FuzzParseLink(f *testing.F) {
	for _, link := range goodLinks() {
		f.Add(link)
	}
	f.Fuzz(func(t *testing.T, link string) {
		s, err := ParseLink(link)
		if err != nil || s.Protocol == "ssh" || s.Protocol == "ikev2" || s.Protocol == "wireguard" {
			return
		}
		raw, err := Config([]Server{s}, []int{1080}, Options{})
		if err != nil || !json.Valid(raw) {
			t.Fatalf("%v: %s", err, raw)
		}
	})
}
