package lantern

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for the Lantern core: with the env
// flag set it only opens the requested SOCKS port and stays alive.
func TestMain(m *testing.M) {
	if os.Getenv("KTEST_FAKE_LANTERN") == "1" {
		for i, arg := range os.Args {
			if arg == "--socks" && i+1 < len(os.Args) {
				ln, err := net.Listen("tcp", os.Args[i+1])
				if err != nil {
					os.Exit(2)
				}
				for {
					c, err := ln.Accept()
					if err != nil {
						os.Exit(0)
					}
					_ = c.Close()
				}
			}
		}
		os.Exit(2)
	}
	os.Exit(m.Run())
}

func TestInstanceOutlivesStartupContext(t *testing.T) {
	t.Setenv("KTEST_FAKE_LANTERN", "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	startup, cancel := context.WithCancel(context.Background())
	inst, err := Start(startup, Options{Binary: self, StateDir: t.TempDir(), WaitBudget: 20 * time.Second})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer inst.Stop()

	// The caller cancels its startup budget once the connection is up.
	cancel()
	select {
	case <-inst.Done():
		t.Fatal("core was killed when the startup context ended")
	case <-time.After(700 * time.Millisecond):
	}
	conn, err := net.DialTimeout("tcp", inst.Addr, time.Second)
	if err != nil {
		t.Fatalf("SOCKS port closed after startup: %v", err)
	}
	_ = conn.Close()
}
