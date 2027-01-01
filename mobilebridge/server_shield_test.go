package mobilebridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/sshtunnel/sshtest"
)

func setAntiDPI(t *testing.T, on bool) {
	t.Helper()
	before := currentCoreSettings()
	next := coresettings.Default()
	next.AntiDPI = on
	next.LogLevel = before.LogLevel
	coreSettingsMu.Lock()
	coreSettings = next
	coreSettingsMu.Unlock()
	t.Cleanup(func() {
		coreSettingsMu.Lock()
		coreSettings = before
		coreSettingsMu.Unlock()
	})
}

func runRemote(t *testing.T, port int, inbound string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "remote.json")
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[%s],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, inbound)
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, os.Getenv("KTEST_XRAY_TEST_BINARY"), "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	if port == 0 {
		time.Sleep(700 * time.Millisecond)
		return
	}
	for range 100 {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func realityServer(t *testing.T) string {
	t.Helper()
	front := httptest.NewUnstartedServer(http.NotFoundHandler())
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	front.StartTLS()
	t.Cleanup(front.Close)
	secret, public := keyPair(t)
	raw := func(text string) string {
		b, _ := base64.StdEncoding.DecodeString(text)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	port := freePort(t)
	runRemote(t, port, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s","flow":"xtls-rprx-vision"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"%s","serverNames":["example.com"],"privateKey":"%s","shortIds":["ab12"]}}}`,
		port, serverTestID, front.Listener.Addr(), raw(secret)))
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?security=reality&pbk=%s&sid=ab12&sni=example.com&fp=chrome&flow=xtls-rprx-vision#Reality", serverTestID, port, raw(public))
}

type recorder struct {
	address string
	mu      sync.Mutex
	pieces  [][]byte
}

func (r *recorder) add(b []byte) {
	r.mu.Lock()
	r.pieces = append(r.pieces, bytes.Clone(b))
	r.mu.Unlock()
}

func recordTCP(t *testing.T, target string) *recorder {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	r := &recorder{address: listener.Addr().String()}
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp4", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
			go func() {
				defer out.Close()
				buffer := make([]byte, 32<<10)
				for {
					n, err := in.Read(buffer)
					if n > 0 {
						r.add(buffer[:n])
						_, _ = out.Write(buffer[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return r
}

func recordUDP(t *testing.T, target string) *recorder {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out, err := net.Dial("udp4", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close(); _ = out.Close() })
	r := &recorder{address: socket.LocalAddr().String()}
	var mu sync.Mutex
	var client net.Addr
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := socket.ReadFrom(buffer)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			mu.Unlock()
			r.add(buffer[:n])
			_, _ = out.Write(buffer[:n])
		}
	}()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, err := out.Read(buffer)
			if err != nil {
				return
			}
			mu.Lock()
			to := client
			mu.Unlock()
			if to != nil {
				_, _ = socket.WriteTo(buffer[:n], to)
			}
		}
	}()
	return r
}

func swapPlace(t *testing.T, link, address string) string {
	t.Helper()
	at := strings.Index(link, "@127.0.0.1:")
	end := strings.IndexAny(link[at:], "?#")
	if at < 0 || end < 0 {
		t.Fatal(link)
	}
	return link[:at] + "@" + address + link[at+end:]
}

func placeOf(link string) string {
	rest := link[strings.Index(link, "@")+1:]
	return rest[:strings.IndexAny(rest, "?#")]
}

func TestAntiDPICoversEveryServerType(t *testing.T) {
	realServerCore(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through") }))
	defer web.Close()
	box := sshtest.Start(t, "user", "secret", nil)
	plain, guard, reality := localServer(t), wireGuardServer(t, strings.TrimPrefix(web.URL, "http://")), realityServer(t)
	ssPort := freePort(t)
	runRemote(t, ssPort, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"pw"}}`, ssPort))
	shadow := fmt.Sprintf("ss://%s@127.0.0.1:%d#Shadow", base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")), ssPort)
	kcpPort := freeUDPPort(t)
	runRemote(t, 0, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"none"},"streamSettings":{"network":"kcp","kcpSettings":{},"finalmask":{"udp":[{"type":"mkcp-legacy","settings":{"header":"wechat"}},{"type":"mkcp-legacy","settings":{"value":"seed"}}]}}}`, kcpPort, serverTestID))
	kcp := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=kcp&seed=seed&headerType=wechat-video#KCP", serverTestID, kcpPort)
	shell := "ssh://user:secret@" + box.Addr + "#Box"
	for _, test := range []struct {
		name, link string
		udp        bool
		first      int
	}{{"vless", plain, false, 60}, {"shadowsocks", shadow, false, 60}, {"reality", reality, false, 0}, {"ssh", shell, false, 4}, {"wireguard", guard, true, 0}, {"mkcp", kcp, true, 0}} {
		for _, on := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", test.name, on), func(t *testing.T) {
				setAntiDPI(t, on)
				var tap *recorder
				target := web.URL
				if test.udp {
					tap = recordUDP(t, placeOf(test.link))
					if test.name == "wireguard" {
						target = "http://198.51.100.8/"
					}
				} else {
					tap = recordTCP(t, placeOf(test.link))
				}
				dir := t.TempDir()
				chain, err := loadChain(dir, addServer(t, dir, swapPlace(t, test.link, tap.address)))
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				running, err := startChain(ctx, nativeOptions{privateDir: dir}, chain)
				if err != nil {
					t.Fatal(err)
				}
				defer running.close()
				if body, err := fetchThrough(running.address, target); err != nil || body != "through" {
					t.Fatalf("%q %v", body, err)
				}
				tap.mu.Lock()
				defer tap.mu.Unlock()
				first := tap.pieces[0]
				t.Logf("first piece %d bytes, %d pieces", len(first), len(tap.pieces))
				if test.name == "wireguard" {
					handshake := len(first) == 148 && first[0] == 1
					if handshake == on {
						t.Fatalf("anti-DPI %v but the first packet is %d bytes of type %d", on, len(first), first[0])
					}
				} else if on && test.first > 0 && len(first) > test.first {
					t.Fatalf("the first piece has %d bytes", len(first))
				}
			})
		}
	}
}

func TestEveryTrickKeepsRealityWorking(t *testing.T) {
	realServerCore(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through") }))
	defer web.Close()
	dir := t.TempDir()
	link := realityServer(t)
	id := addServer(t, dir, link)
	chain, err := loadChain(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, trick := range serverTricks() {
		if trick.Network == "tcp6" || trick.Match != nil && !trick.Match("127.0.0.1") {
			continue
		}
		t.Run(trick.Name, func(t *testing.T) {
			carrier, err := startServerCarrierWith([]smartproxy.Upstream{trick}, &localCoreSet{})
			if err != nil {
				t.Fatal(err)
			}
			defer carrier.stop()
			core, err := startServerCore(t.Context(), "", dir, entriesThrough(chain, carrier.address), true)
			if err != nil {
				t.Fatal(err)
			}
			defer core.close()
			if body, err := fetchThrough(core.address(0), web.URL); err != nil || body != "through" {
				t.Errorf("%q %v", body, err)
			}
		})
	}
}

func entriesThrough(chain serverlist.Chain, upstream string) []serverlist.Entry {
	return []serverlist.Entry{{Servers: chain.Servers, Upstream: upstream}}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return socket.LocalAddr().(*net.UDPAddr).Port
}
