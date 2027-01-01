package mobilebridge

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func listenWith(t *testing.T, vpn bool, change func(*coresettings.Settings)) sessionListeners {
	t.Helper()
	settings := coresettings.Default()
	settings.LANPort = freePort(t)
	change(&settings)
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	listenerPortMu.Lock()
	oldSOCKS, oldHTTP := listenerSOCKS, listenerHTTP
	listenerSOCKS, listenerHTTP = freePort(t), freePort(t)
	listenerPortMu.Unlock()
	wasWhole := wholeDevice.Load()
	wholeDevice.Store(vpn)
	session, out, err := startListeners(context.Background(), proxy, true, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Stop()
		wholeDevice.Store(wasWhole)
		listenerPortMu.Lock()
		listenerSOCKS, listenerHTTP = oldSOCKS, oldHTTP
		listenerPortMu.Unlock()
	})
	return out
}

func greet(t *testing.T, address string, methods ...byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(append([]byte{5, byte(len(methods))}, methods...))
	reply := make([]byte, 2)
	_, _ = io.ReadFull(c, reply)
	return reply
}

func TestNothingIsSharedByDefault(t *testing.T) {
	out := listenWith(t, true, func(*coresettings.Settings) {})
	if out.lan != "" || out.http == "" || out.tun != "" {
		t.Fatalf("%+v", out)
	}
}

func TestTurningTheLocalProxyOffOnlyWorksWithTheVPN(t *testing.T) {
	off := func(s *coresettings.Settings) { s.LocalProxy = false }
	if out := listenWith(t, true, off); out.http != "" {
		t.Fatalf("the HTTP proxy stayed open: %+v", out)
	}
	if out := listenWith(t, false, off); out.http == "" {
		t.Fatal("proxy mode lost its only entrance")
	}
}

func TestVPNKeepsUDPWhenTheLocalProxyRefusesIt(t *testing.T) {
	out := listenWith(t, true, func(s *coresettings.Settings) { s.UDP = false })
	if out.tun == "" {
		t.Fatal("the VPN would lose UDP")
	}
	c, err := net.Dial("tcp", out.tun)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil || reply[3] != 0 {
		t.Fatalf("%v, %v", reply, err)
	}
}

func TestLANSharingListensAndChecksThePassword(t *testing.T) {
	out := listenWith(t, true, func(s *coresettings.Settings) {
		s.LAN, s.LANAuth, s.LANUser, s.LANPassword = true, true, "me", "secret"
	})
	_, port, err := net.SplitHostPort(out.lan)
	if err != nil {
		t.Fatalf("%+v", out)
	}
	address := net.JoinHostPort("127.0.0.1", port)
	if reply := greet(t, address, 0); reply[1] != 0xff {
		t.Fatalf("no password was needed: %v", reply)
	}
	if reply := greet(t, address, 0, 2); reply[1] != 2 {
		t.Fatalf("the password was not asked for: %v", reply)
	}
}

func TestBusyLANPortDoesNotStopTheConnection(t *testing.T) {
	busy, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port
	out := listenWith(t, true, func(s *coresettings.Settings) { s.LAN, s.LANPort = true, port })
	if out.lan != "" || !strings.Contains(out.lanError, strconv.Itoa(port)) || out.http == "" {
		t.Fatalf("%+v", out)
	}
}

func TestConfigureCoreKeepsTheOldSettingsAfterAnError(t *testing.T) {
	defer func() { _ = ConfigureCore("", "") }()
	good, _ := json.Marshal(coresettings.Settings{Sniffing: false, LogLevel: "info", DomainResolution: "none", LANPort: 20000, MuxConcurrency: 8, FragmentPackets: "tlshello", FragmentLength: "1-2", FragmentInterval: "1-2"})
	if err := ConfigureCore(string(good), ""); err != nil {
		t.Fatal(err)
	}
	if err := ConfigureCore(`{"lan_port":1}`, ""); err == nil {
		t.Fatal("a bad port was accepted")
	}
	if got := currentCoreSettings(); got.LANPort != 20000 || got.Sniffing {
		t.Fatalf("%+v", got)
	}
}
