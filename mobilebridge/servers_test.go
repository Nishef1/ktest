package mobilebridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

const serverTestID = "b831381d-6324-4d53-ad4f-8cda48b30811"

func groupsIn(t *testing.T, dir string) []groupView {
	t.Helper()
	raw, err := ServerGroups(dir)
	if err != nil {
		t.Fatal(err)
	}
	var groups []groupView
	if err := json.Unmarshal([]byte(raw), &groups); err != nil {
		t.Fatal(err)
	}
	return groups
}

func TestServersAreAddedListedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	link := "vless://" + serverTestID + "@example.com:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20One"
	if _, err := AddServers(dir, link+"\nhysteria2://x@example.com:1", "", ""); err != nil {
		t.Fatal(err)
	}
	groups := groupsIn(t, dir)
	if len(groups) != 1 || len(groups[0].Servers) != 1 || groups[0].Servers[0].Country != "DE" || groups[0].Servers[0].Name != "One" {
		t.Fatalf("%+v", groups)
	}
	id := groups[0].Servers[0].ID
	if got, err := ServerLink(dir, id); err != nil || got != link {
		t.Fatal(got, err)
	}
	if err := DeleteServer(dir, groups[0].ID, id); err != nil {
		t.Fatal(err)
	}
	if err := DeleteServerGroup(dir, groups[0].ID); err != nil || len(groupsIn(t, dir)) != 0 {
		t.Fatal(err)
	}
	for _, text := range []string{"", "hello", "hysteria2://x@example.com:1", "https://"} {
		if _, err := AddServers(dir, text, "", ""); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestSubscriptionUpdateReplacesItsServers(t *testing.T) {
	names := []string{"a.example.com", "b.example.com"}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, name := range names {
			fmt.Fprintf(w, "vless://%s@%s:443?security=tls#%s\n", serverTestID, name, name)
		}
	}))
	defer web.Close()
	dir := t.TempDir()
	if _, err := AddServers(dir, web.URL+"/sub", "Plan", ""); err != nil {
		t.Fatal(err)
	}
	names = []string{"b.example.com", "c.example.com", "d.example.com"}
	raw, err := AddServers(dir, web.URL+"/sub", "", "")
	var change serverChange
	if err != nil || json.Unmarshal([]byte(raw), &change) != nil || change.Added != 2 || change.Total != 3 {
		t.Fatal(raw, err)
	}
	if groups := groupsIn(t, dir); len(groups) != 1 || groups[0].Name != "Plan" || len(groups[0].Servers) != 3 {
		t.Fatalf("%+v", groups)
	}
	names = nil
	if _, err := UpdateSubscription(dir, change.Group); err == nil || len(groupsIn(t, dir)[0].Servers) != 3 {
		t.Fatalf("an empty answer erased the servers: %v", err)
	}
}

func realServerCore(t *testing.T) {
	t.Helper()
	binary := os.Getenv("KTEST_XRAY_TEST_BINARY")
	if binary == "" {
		t.Skip("set KTEST_XRAY_TEST_BINARY to check against a real Xray")
	}
	old := serverCoreBinary
	serverCoreBinary = func(string) (string, error) { return binary, nil }
	settings := currentCoreSettings()
	settings.DomainResolution = coresettings.ResolveNone
	coreSettingsMu.Lock()
	coreSettings = settings
	coreSettingsMu.Unlock()
	t.Cleanup(func() { serverCoreBinary = old; _ = ConfigureCore("", "") })
}

func localServer(t *testing.T) string {
	t.Helper()
	port := freePort(t)
	file := filepath.Join(t.TempDir(), "remote.json")
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"none"}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, port, serverTestID)
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, os.Getenv("KTEST_XRAY_TEST_BINARY"), "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	for range 100 {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Sprintf("vless://%s@127.0.0.1:%d#Good", serverTestID, port)
}

func TestPingTellsAWorkingServerFromADeadOne(t *testing.T) {
	realServerCore(t)
	dir := t.TempDir()
	links := []string{
		fmt.Sprintf("vless://%s@127.0.0.1:%d#Dead", serverTestID, freePort(t)),
		localServer(t),
		"vless://" + serverTestID + "@192.0.2.1:443?security=reality&pbk=broken&sni=example.com#Refused",
	}
	if _, err := AddServers(dir, strings.Join(links, "\n"), "", ""); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, server := range groupsIn(t, dir)[0].Servers {
		ids = append(ids, server.ID)
	}
	raw, err := TestServers("", dir, strings.Join(ids, ","))
	var pings []serverPing
	if err != nil || json.Unmarshal([]byte(raw), &pings) != nil || len(pings) != 3 {
		t.Fatal(raw, err)
	}
	if pings[0].MS != -1 || pings[1].MS < 1 || pings[2].MS != -1 || !strings.Contains(pings[2].Error, "refused") {
		t.Fatal(raw)
	}
	list, _ := serverlist.Load(dir)
	best, err := pickServer(context.Background(), "", dir, list, "")
	if err != nil || best.Title() != "Good" {
		t.Fatal(best.Title(), err)
	}
	core, err := launchServerManaged(context.Background(), nativeOptions{method: "auto", privateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tunnelLatency(context.Background(), core.address); err != nil {
		t.Error(err)
	}
	core.cancel()
	<-core.done
	if left, _ := filepath.Glob(filepath.Join(dir, "xray", "*")); len(left) != 0 {
		t.Errorf("configs were left on disk: %v", left)
	}
}

func TestConnectionPingMeasuresTheConnectionItself(t *testing.T) {
	if got := ConnectionPing(); got != -1 {
		t.Fatalf("ping without a connection: %d", got)
	}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer site.Close()
	roots := x509.NewCertPool()
	roots.AddCert(site.Certificate())
	secure := &tls.Config{RootCAs: roots}
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	core, err := connectionsession.Start(context.Background(), proxy, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := core.SOCKS.Addr().String()
	if got := pingThrough(address, site.URL+"/generate_204", secure); got < 1 || got > 5000 {
		t.Fatalf("ping: %d", got)
	}
	core.Stop()
	if got := pingThrough(address, site.URL+"/generate_204", secure); got != -1 {
		t.Fatalf("a closed connection answered in %d ms", got)
	}
}
