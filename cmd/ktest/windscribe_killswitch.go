package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/Nishef1/ktest/internal/killswitch"
	"github.com/Nishef1/ktest/internal/systemtun"
)

func startKillSwitch(ctx context.Context, o connectOptions, t *term) func() {
	if !systemtun.IsAdmin() {
		t.Line(toneWarn, "Kill switch is off: it needs ktest opened as Administrator")
		return func() {}
	}
	self, err := os.Executable()
	if err != nil {
		t.Line(toneWarn, "Kill switch is off: %v", err)
		return func() {}
	}
	keep := []string{self, filepath.Join(o.base, "cores")}
	if path, err := windscribeCLIPath(o.windscribeCLI); err == nil {
		keep = append(keep, filepath.Dir(path))
	}
	t.Note("Kill switch is ready. It starts with the first Windscribe connection and ends when ktest stops. Keep Windscribe's own firewall off.")
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchKillSwitch(ctx, t, func() []int { return killswitch.Tunnels("windscribe") }, func() (killSwitch, error) { return killswitch.Engage(keep) })
	}()
	return func() { cancel(); <-done }
}

type killSwitch interface {
	AllowInterface(int) error
	Release()
}

func watchKillSwitch(ctx context.Context, t *term, tunnels func() []int, engage func() (killSwitch, error)) {
	var guard killSwitch
	defer func() {
		if guard != nil {
			guard.Release()
		}
	}()
	online := false
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		found := tunnels()
		if guard == nil && len(found) > 0 {
			var err error
			if guard, err = engage(); err != nil {
				guard = nil
				t.Line(toneFail, "Kill switch could not start: %v", err)
				return
			}
			t.Line(toneOK, "Kill switch is on: apps use Windscribe or stay offline")
		}
		for _, index := range found {
			if err := guard.AllowInterface(index); err != nil {
				t.Line(toneWarn, "Kill switch: the VPN adapter was not allowed: %v", err)
			}
		}
		if guard != nil && online && len(found) == 0 {
			t.Line(toneWarn, "Windscribe dropped. Other apps are offline until it reconnects; stop ktest to open the internet.")
		}
		online = len(found) > 0
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
