package mobilebridge

import (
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
		{"retrying an unanswered probe", with(func(s *nativeSignals) { s.failures, s.probed, s.screenOn = 1, ago(nativeWatchRetry), false }), true},
	}
	for _, c := range cases {
		if got := nativeProbeDue(c.signals, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
