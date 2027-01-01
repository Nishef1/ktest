package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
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
		watchKillSwitch(ctx, t, vpnState{
			tunnels: func() []int { return killswitch.Tunnels("windscribe") },
			full:    killswitch.CarriesEverything,
			engage:  func() (killSwitch, error) { return killswitch.Engage(keep) },
			tick:    500 * time.Millisecond, settle: 15 * time.Second,
		})
	}()
	return func() { cancel(); <-done }
}

type killSwitch interface {
	AllowInterface(int) error
	Release()
}

type vpnState struct {
	tunnels func() []int
	full    func([]int) bool
	engage  func() (killSwitch, error)
	tick    time.Duration
	settle  time.Duration
}

func watchKillSwitch(ctx context.Context, t *term, vpn vpnState) {
	var guard killSwitch
	release := func() {
		if guard != nil {
			guard.Release()
			guard = nil
		}
	}
	defer release()
	seen, online, split := false, false, false
	var since time.Time
	ticker := time.NewTicker(vpn.tick)
	defer ticker.Stop()
	for {
		found := vpn.tunnels()
		up := len(found) > 0
		if up && !online {
			since = time.Now()
		}
		full := up && vpn.full(found)
		seen = seen || up
		if guard == nil && (full || seen && !up) {
			var err error
			if guard, err = vpn.engage(); err != nil {
				guard = nil
				t.Line(toneFail, "Kill switch could not start: %v", err)
				return
			}
			if full {
				t.Line(toneOK, "Kill switch is on: apps use Windscribe or stay offline")
			}
		}
		if guard != nil {
			for _, index := range found {
				if err := guard.AllowInterface(index); err != nil {
					t.Line(toneWarn, "Kill switch: the VPN adapter was not allowed: %v", err)
				}
			}
		}
		if up && !full && time.Since(since) >= vpn.settle {
			release()
			if !split {
				split = true
				t.Line(toneInfo, "Windscribe carries only some traffic (split tunneling). The kill switch blocks other apps only while it is down.")
			}
		}
		if online && !up {
			t.Line(toneWarn, "Windscribe dropped. Other apps are offline until it reconnects; stop ktest to open the internet.")
		}
		online = up
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

var warpGateways = netip.MustParsePrefix("162.159.192.0/21")

func keepWARPDirect(o *connectOptions, t *term) func() {
	if runtime.GOOS != "windows" {
		return func() {}
	}
	if systemtun.IsAdmin() {
		undo, err := killswitch.KeepDirect(warpGateways)
		if err == nil {
			return undo
		}
		t.Note("WARP could not be pinned to the real network: %v", err)
	}
	if o.aetherMethod == "" || o.aetherMethod == "auto" {
		o.aetherMethod = "masque-h2"
		t.Note("WARP uses HTTP/2 so it keeps running outside the VPN. Open ktest as Administrator to allow every WARP method.")
	}
	return func() {}
}
