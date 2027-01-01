package mobilebridge

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/sockswire"
	"github.com/Nishef1/ktest/internal/sshtunnel/sshtest"
)

func fetchThrough(address, target string) (string, error) {
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, place string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(place)
		return sockswire.Dial(ctx, address, host, port, 6*time.Second)
	}}}
	response, err := client.Get(target)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return string(body), err
}

func keyPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func wireGuardServer(t *testing.T, target string) string {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.LocalAddr().(*net.UDPAddr).Port
	_ = socket.Close()
	serverSecret, serverPublic := keyPair(t)
	clientSecret, clientPublic := keyPair(t)
	file := filepath.Join(t.TempDir(), "wg.json")
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"wireguard","settings":{"secretKey":"%s","peers":[{"publicKey":"%s","allowedIPs":["10.9.0.2/32"]}],"mtu":1280}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":"%s","finalRules":[{"action":"allow"}]}}]}`, port, serverSecret, clientPublic, target)
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, os.Getenv("KTEST_XRAY_TEST_BINARY"), "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	time.Sleep(700 * time.Millisecond)
	return fmt.Sprintf("wireguard://%s@127.0.0.1:%d?address=10.9.0.2%%2F32&publickey=%s#Guard", url.QueryEscape(clientSecret), port, url.QueryEscape(serverPublic))
}

func addServer(t *testing.T, dir, link string) string {
	t.Helper()
	if _, err := AddServers(dir, link, "", ""); err != nil {
		t.Fatal(err)
	}
	server, err := serverlist.ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return server.ID
}

func TestChainsCarryTraffic(t *testing.T) {
	realServerCore(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through") }))
	defer web.Close()
	box := sshtest.Start(t, "user", "secret", nil)
	dir := t.TempDir()
	first, secondLink := addServer(t, dir, localServer(t)), localServer(t)
	second := addServer(t, dir, secondLink)
	guard := addServer(t, dir, wireGuardServer(t, strings.TrimPrefix(web.URL, "http://")))
	place, err := url.Parse(secondLink)
	if err != nil {
		t.Fatal(err)
	}
	inner := addServer(t, dir, wireGuardServer(t, place.Host))
	hidden := addServer(t, dir, strings.Replace(secondLink, "127.0.0.1", "10.200.0.7", 1))
	shell := addServer(t, dir, "ssh://user:secret@"+box.Addr+"#Box")
	set := func(id, via string) {
		t.Helper()
		if err := SetServerChain(dir, id, via); err != nil {
			t.Fatal(err)
		}
	}
	run := func(name, id string, throughSSH bool) {
		t.Helper()
		target := web.URL
		if id == guard {
			target = "http://198.51.100.8/"
		}
		chain, err := loadChain(dir, id)
		if err != nil {
			t.Fatal(name, err)
		}
		before := box.Channels()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		running, err := startChain(ctx, nativeOptions{privateDir: dir}, chain)
		if err != nil {
			t.Fatal(name, err)
		}
		defer running.close()
		if body, err := fetchThrough(running.address, target); err != nil || body != "through" {
			t.Errorf("%s: %q %v", name, body, err)
		}
		if used := box.Channels() > before; used != throughSSH {
			t.Errorf("%s: used SSH %v, want %v", name, used, throughSSH)
		}
	}
	run("wireguard alone", guard, false)
	run("ssh alone", shell, true)
	set(first, second)
	run("server over server", first, false)
	set(guard, second)
	run("wireguard over server", guard, false)
	set(guard, "")
	set(hidden, inner)
	set(first, hidden)
	run("server over server over wireguard", first, false)
	set(first, second)
	set(second, shell)
	run("server over server over ssh", first, true)
	set(second, "")
	set(shell, first)
	run("ssh over two servers", shell, true)
}

func TestADeadFirstHopNeverTurnsIntoADirectConnection(t *testing.T) {
	realServerCore(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "direct") }))
	defer web.Close()
	dir := t.TempDir()
	good := addServer(t, dir, localServer(t))
	dead := addServer(t, dir, fmt.Sprintf("vless://%s@127.0.0.1:%d#Dead", serverTestID, freePort(t)))
	if err := SetServerChain(dir, good, dead); err != nil {
		t.Fatal(err)
	}
	chain, err := loadChain(dir, good)
	if err != nil {
		t.Fatal(err)
	}
	running, err := startChain(t.Context(), nativeOptions{privateDir: dir}, chain)
	if err != nil {
		return
	}
	defer running.close()
	if body, err := fetchThrough(running.address, web.URL); err == nil && body == "direct" {
		t.Fatal("the traffic left without the first server")
	}
}

func TestSSHIdentityIsRememberedAndAChangeIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := checkHostKey(dir, "h:22", "", "SHA256:one"); err != nil {
		t.Fatal(err)
	}
	if err := checkHostKey(dir, "h:22", "", "SHA256:one"); err != nil {
		t.Fatal(err)
	}
	if err := checkHostKey(dir, "h:22", "", "SHA256:two"); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatal(err)
	}
	if err := checkHostKey(dir, "other:22", "SHA256:x", "SHA256:y"); err == nil {
		t.Fatal("a pinned identity was ignored")
	}
	if _, err := AddSSHServer(dir, "Box", "h", 22, "u", "p", ""); err != nil {
		t.Fatal(err)
	}
	id := groupsIn(t, dir)[0].Servers[0].ID
	if err := ForgetServerIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	if err := checkHostKey(dir, "h:22", "", "SHA256:two"); err != nil {
		t.Fatal(err)
	}
}

func TestRenamingKeepsTheServer(t *testing.T) {
	dir := t.TempDir()
	id := addServer(t, dir, "trojan://a@one.example:443#One")
	if err := RenameServer(dir, id, "Mine"); err != nil {
		t.Fatal(err)
	}
	if got := groupsIn(t, dir)[0].Servers[0]; got.Name != "Mine" || got.ID != id {
		t.Fatalf("%+v", got)
	}
}
