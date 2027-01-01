package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestACutIsRecognizedOnlyDuringTheHandshake(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for _, tc := range []struct {
		name                  string
		began, sent, received time.Duration
		bytes                 int64
		want                  bool
	}{
		{"silent after the first reply", 8 * time.Second, 6 * time.Second, 7 * time.Second, 300, true},
		{"still answering", 8 * time.Second, time.Second, 2 * time.Second, 300, false},
		{"nothing was asked", 20 * time.Second, 12 * time.Second, 10 * time.Second, 300, false},
		{"working VPN", 30 * time.Second, time.Second, 8 * time.Second, 200 << 10, false},
		{"long session", 5 * time.Minute, time.Second, 8 * time.Second, 300, false},
	} {
		if got := stalled(ago(tc.began), ago(tc.sent), ago(tc.received), now, tc.bytes); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestACutLineIsRememberedPerNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "cut.json")
	first := loadCutMemory(path, "home")
	if first.active() {
		t.Fatal("a new network starts as cut")
	}
	first.mark()
	if !loadCutMemory(path, "home").active() || loadCutMemory(path, "mobile").active() {
		t.Fatal("the cut was not kept for exactly this network")
	}
}

func TestACutLineUsesWARPAndFallsBackToAntiDPI(t *testing.T) {
	b := newWSBridge(wsOptions{direct: true}, nil, nil, log.New(io.Discard, "", 0).Printf)
	var direct atomic.Int32
	b.candidates = func(string) []wsCarrier {
		return []wsCarrier{{name: "direct", open: func(context.Context, string, string) (net.Conn, error) {
			direct.Add(1)
			return nil, io.EOF
		}}}
	}
	b.cut = loadCutMemory("", "home")
	b.cut.mark()
	working := true
	b.rescue = func(context.Context, string, string) (net.Conn, error) {
		if !working {
			return nil, errors.New("down")
		}
		client, server := net.Pipe()
		go io.Copy(server, server)
		return client, nil
	}
	packet := []byte{0, 14, 0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0}
	try := func() error {
		conn, err := b.Dial(t.Context(), "203.0.113.100", "443")
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for range 2 {
			if _, err := conn.Write(packet); err != nil {
				return err
			}
			if _, err := io.ReadFull(conn, make([]byte, len(packet))); err != nil {
				return err
			}
		}
		return nil
	}
	if err := try(); err != nil || direct.Load() != 0 {
		t.Fatal(err, direct.Load())
	}
	working = false
	if err := try(); err == nil || direct.Load() == 0 {
		t.Fatal("anti-DPI was not tried when WARP was down")
	}
}

type fakeSwitch struct{ blocked *atomic.Int32 }

func (f *fakeSwitch) AllowInterface(int) error { return nil }
func (f *fakeSwitch) Release()                 { f.blocked.Add(-1) }

func TestKillSwitchBlocksOtherAppsOnlyWhenItShould(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		full                 bool
		blockedWhileUp       bool
		blockedAfterSettling bool
	}{{"full VPN", true, true, true}, {"split tunneling", false, false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var online atomic.Bool
			var blocked atomic.Int32
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				watchKillSwitch(ctx, newTerm(io.Discard), vpnState{
					tunnels: func() []int {
						if online.Load() {
							return []int{7}
						}
						return nil
					},
					full:   func([]int) bool { return tc.full },
					engage: func() (killSwitch, error) { blocked.Add(1); return &fakeSwitch{blocked: &blocked}, nil },
					tick:   5 * time.Millisecond, settle: 50 * time.Millisecond,
				})
			}()
			expect := func(when string, want bool) {
				t.Helper()
				time.Sleep(200 * time.Millisecond)
				if got := blocked.Load() == 1; got != want || blocked.Load() > 1 {
					t.Fatalf("%s: blocked=%v (%d)", when, got, blocked.Load())
				}
			}
			expect("before the first connection", false)
			online.Store(true)
			expect("while connected", tc.blockedWhileUp)
			online.Store(false)
			expect("after a drop", true)
			online.Store(true)
			expect("after reconnecting", tc.blockedAfterSettling)
			online.Store(false)
			expect("after the second drop", true)
			cancel()
			<-done
			if blocked.Load() != 0 {
				t.Fatal("the block stayed after ktest stopped")
			}
		})
	}
}
