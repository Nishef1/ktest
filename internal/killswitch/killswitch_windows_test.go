package killswitch

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func curl(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"), "-4", "-s", "-o", "NUL", "--connect-timeout", "4", "https://1.1.1.1/").Run()
}

func TestOnlyAllowedProgramsStayOnline(t *testing.T) {
	if os.Getenv("KTEST_KILLSWITCH_TEST") == "" {
		t.Skip("set KTEST_KILLSWITCH_TEST=1 on a disposable Windows machine")
	}
	if err := curl(t); err != nil {
		t.Fatalf("no network before the test: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Engage([]string{self})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Release()
	if curl(t) == nil {
		t.Error("another program reached the internet")
	}
	conn, err := net.DialTimeout("tcp4", "1.1.1.1:443", 5*time.Second)
	if err != nil {
		t.Errorf("the allowed program lost the internet: %v", err)
	} else {
		_ = conn.Close()
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range interfaces {
		if item.Flags&net.FlagUp != 0 && item.Flags&net.FlagLoopback == 0 {
			if err := s.AllowInterface(item.Index); err != nil {
				t.Errorf("%s: %v", item.Name, err)
			}
		}
	}
	if err := curl(t); err != nil {
		t.Errorf("traffic inside the tunnel was blocked: %v", err)
	}
	s.Release()
	if err := curl(t); err != nil {
		t.Errorf("the block stayed after release: %v", err)
	}
}

func TestShortWindowsPathsAreResolved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a long folder name")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "program.exe")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want := fullPath(file)
	if filepath.Base(filepath.Dir(want)) != "a long folder name" {
		t.Fatal(want)
	}
	short := filepath.Join(filepath.Dir(dir), "ALONGF~1", "program.exe")
	if _, err := os.Stat(short); err != nil {
		t.Skip("short names are off on this drive")
	}
	if got := fullPath(short); got != want {
		t.Fatalf("%s is not %s", got, want)
	}
}

func TestTheRealNetworkIsFoundBehindAVPN(t *testing.T) {
	gateway, index, err := directGateway()
	if err != nil {
		t.Skip(err)
	}
	adapter, err := net.InterfaceByIndex(index)
	if err != nil || virtualAdapter(adapter.Name) || !gateway.Is4() {
		t.Fatal(gateway, adapter, err)
	}
	if CarriesEverything(nil) {
		t.Fatal("no tunnel carries everything")
	}
}

func TestDirectRouteIsAddedAndRemoved(t *testing.T) {
	if os.Getenv("KTEST_KILLSWITCH_TEST") == "" {
		t.Skip("set KTEST_KILLSWITCH_TEST=1 on a disposable Windows machine")
	}
	destination := netip.MustParsePrefix("203.0.113.0/24")
	undo, err := KeepDirect(destination)
	if err != nil {
		t.Fatal(err)
	}
	_, index, err := directGateway()
	if err != nil || !hasRoute(destination, index) {
		t.Fatal("the route is missing", err)
	}
	undo()
	if hasRoute(destination, index) {
		t.Fatal("the route stayed")
	}
}
