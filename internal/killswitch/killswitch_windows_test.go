package killswitch

import (
	"context"
	"net"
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
