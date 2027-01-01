package mobilebridge

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeStalled(t *testing.T) {
	now := time.Now()
	s, r := 20*time.Second, time.Minute
	cases := []struct {
		name     string
		up, down time.Time
		want     bool
	}{
		{"idle", time.Time{}, time.Time{}, false},
		{"old traffic", now.Add(-5 * time.Minute), time.Time{}, false},
		{"sent, never answered", now.Add(-5 * time.Second), time.Time{}, true},
		{"sent, answers keep pace", now.Add(-2 * time.Second), now.Add(-3 * time.Second), false},
		{"sent, answer long ago", now.Add(-2 * time.Second), now.Add(-40 * time.Second), true},
	}
	for _, c := range cases {
		if got := nativeStalled(c.up, c.down, now, s, r); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestNativeProbeDue(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	calm := nativeSignals{healthy: ago(30 * time.Second), probed: ago(30 * time.Second), screenOn: true}
	with := func(change func(*nativeSignals)) nativeSignals {
		s := calm
		change(&s)
		return s
	}
	cases := []struct {
		name    string
		signals nativeSignals
		want    bool
	}{
		{"recently proven and idle", calm, false},
		{"idle for long with the screen on", with(func(s *nativeSignals) { s.healthy, s.probed = ago(time.Minute), ago(time.Minute) }), true},
		{"idle for long with the screen off", with(func(s *nativeSignals) { s.healthy, s.probed, s.screenOn = ago(time.Hour), ago(time.Hour), false }), false},
		{"data still arriving", with(func(s *nativeSignals) {
			s.healthy, s.probed, s.lastDown = ago(time.Hour), ago(time.Hour), ago(time.Second)
		}), false},
		{"a new connection failed", with(func(s *nativeSignals) { s.lastFailure, s.screenOn = ago(time.Second), false }), true},
		{"a failure older than the last proof", with(func(s *nativeSignals) { s.lastFailure = ago(time.Minute) }), false},
		{"a failure while data arrives", with(func(s *nativeSignals) { s.lastFailure, s.lastDown = ago(2*time.Second), ago(time.Second) }), false},
		{"sent and never answered", with(func(s *nativeSignals) { s.lastUp = ago(time.Second) }), true},
		{"asked a moment ago", with(func(s *nativeSignals) { s.probed, s.lastFailure = ago(time.Second), ago(time.Second) }), false},
		{"retrying an unanswered probe", with(func(s *nativeSignals) { s.failures, s.probed = 1, ago(nativeWatchRetry) }), true},
		{"retrying too soon with the screen off", with(func(s *nativeSignals) { s.failures, s.probed, s.screenOn = 1, ago(nativeWatchRetry), false }), false},
		{"retrying a minute later with the screen off", with(func(s *nativeSignals) { s.failures, s.probed, s.screenOn = 1, ago(nativeWatchDozing), false }), true},
		{"retrying quickly after the screen came on", with(func(s *nativeSignals) { s.failures, s.probed, s.urgent = 1, ago(nativeWatchWake), true }), true},
		{"the screen just came on", with(func(s *nativeSignals) { s.woke = true }), true},
		{"the screen came on while data arrives", with(func(s *nativeSignals) { s.woke, s.lastDown = true, ago(time.Second) }), false},
	}
	for _, c := range cases {
		if got := nativeProbeDue(c.signals, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestNativeAliveAsksForOnlyAConnect(t *testing.T) {
	var asked atomic.Int32
	var refuse atomic.Bool
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				greeting := make([]byte, 3)
				request := make([]byte, 10)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				asked.Add(1)
				code := byte(0)
				if refuse.Load() {
					code = 1
				}
				_, _ = conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()
	if err := nativeAlive(context.Background(), listener.Addr().String()); err != nil || asked.Load() != 1 {
		t.Fatalf("error %v after %d connects", err, asked.Load())
	}
	refuse.Store(true)
	if err := nativeAlive(context.Background(), listener.Addr().String()); err == nil || asked.Load() != 3 {
		t.Fatalf("error %v after %d connects", err, asked.Load())
	}
}
