package mobilebridge

import (
	"context"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestAutomaticDiscoveryKeepsTheWinnerAndReapsLosingCore(t *testing.T) {
	a := newAutomaticExit("balanced", "", t.TempDir(), "test-network")
	defer a.stop()
	var starts, stops atomic.Int32
	firstStarted := make(chan struct{})
	a.attempt = func(ctx context.Context, p aether.Profile) (*nativeCore, observedExit, error) {
		starts.Add(1)
		var once sync.Once
		n := &nativeCore{address: "127.0.0.1:12345", method: p.Method(), done: make(chan struct{})}
		n.cancel = func() { once.Do(func() { stops.Add(1); close(n.done) }) }
		if p.Label == "blocked" {
			close(firstStarted)
			<-ctx.Done()
			n.stop()
			return nil, observedExit{}, ctx.Err()
		}
		<-firstStarted
		return n, observedExit{Address: n.address, IP: "1.1.1.1", Region: "DE"}, nil
	}
	finished := make(chan *nativeResult, 1)
	go func() {
		finished <- a.discover([]aether.Profile{{Label: "blocked", Args: []string{"--masque"}}, {Label: "working", Args: []string{"--psiphon-only", "--psiphon-mode", "cdn"}}})
	}()
	select {
	case r := <-finished:
		if r == nil || r.profile.Label != "working" {
			t.Fatal("discovery lost the successful method")
		}
		select {
		case <-r.core.done:
			t.Fatal("request cleanup killed the selected core")
		default:
		}
		if starts.Load() != 2 || stops.Load() != 1 {
			t.Fatalf("loser not reaped: starts=%d stops=%d", starts.Load(), stops.Load())
		}
		r.core.stop()
	case <-time.After(time.Second):
		t.Fatal("a blocked method delayed a working independent transport")
	}
}

func TestAutomaticDiscoveryHandlesAWarpExitPlacedInIran(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		foreign bool
		want    string
	}{{"fast", true, "warp"}, {"balanced", true, "psiphon"}, {"balanced", false, "warp"}} {
		a := newAutomaticExit(tc.mode, "", t.TempDir(), "test-network")
		a.grace = 100 * time.Millisecond
		if tc.foreign {
			a.grace = 5 * time.Second
		}
		warpUp := make(chan struct{})
		a.attempt = func(ctx context.Context, p aether.Profile) (*nativeCore, observedExit, error) {
			n := &nativeCore{address: "127.0.0.1:12345", method: p.Method(), done: make(chan struct{})}
			var once sync.Once
			n.cancel = func() { once.Do(func() { close(n.done) }) }
			if p.Label == "warp" {
				defer close(warpUp)
				return n, observedExit{Address: n.address, IP: "1.1.1.1", Region: "IR"}, nil
			}
			<-warpUp
			if !tc.foreign || tc.mode == "fast" {
				<-ctx.Done()
				return nil, observedExit{}, ctx.Err()
			}
			return n, observedExit{Address: n.address, IP: "1.1.1.1", Region: "DE"}, nil
		}
		r := a.discover([]aether.Profile{{Label: "warp", Args: []string{"--masque", "--h2"}}, {Label: "psiphon", Args: []string{"--psiphon-only", "--psiphon-mode", "cdn"}}})
		if r == nil || r.profile.Label != tc.want {
			t.Fatalf("%s (foreign exit available: %t) = %v, want %s", tc.mode, tc.foreign, r, tc.want)
		}
		r.core.stop()
		a.stop()
	}
	if got := exitVerifyMode("fast", "masque-h2"); got != "aether" {
		t.Fatalf("a WARP exit must not be dropped for its country: %q", got)
	}
	if got := exitVerifyMode("balanced", "psiphon-warp"); got != "balanced" {
		t.Fatalf("Psiphon must still leave Iran: %q", got)
	}
}

func TestAutomaticDiscoveryDoesNotWaitForStalledAttempts(t *testing.T) {
	a := newAutomaticExit("fast", "", t.TempDir(), "test-network")
	defer a.stop()
	a.hedge = 50 * time.Millisecond
	a.attempt = func(ctx context.Context, p aether.Profile) (*nativeCore, observedExit, error) {
		if p.Label != "third" {
			<-ctx.Done()
			return nil, observedExit{}, ctx.Err()
		}
		n := &nativeCore{address: "127.0.0.1:12345", method: p.Method(), done: make(chan struct{})}
		var once sync.Once
		n.cancel = func() { once.Do(func() { close(n.done) }) }
		return n, observedExit{Address: n.address, IP: "1.1.1.1", Region: "DE"}, nil
	}
	finished := make(chan *nativeResult, 1)
	go func() {
		finished <- a.discover([]aether.Profile{{Label: "first", Args: []string{"--wg"}}, {Label: "second", Args: []string{"--masque", "--h2"}}, {Label: "third", Args: []string{"--masque", "--h3"}}})
	}()
	select {
	case r := <-finished:
		if r == nil || r.profile.Label != "third" {
			t.Fatalf("the stalled attempts were not overtaken: %v", r)
		}
		r.core.stop()
	case <-time.After(2 * time.Second):
		a.cancel()
		<-finished
		t.Fatal("two stalled attempts blocked the third candidate")
	}
}

func TestCoreDefaultsGoFirst(t *testing.T) {
	var labels []string
	for _, p := range coreDefaultsFirst([]aether.Profile{
		{Label: "wg", Args: []string{"--wg"}},
		{Label: "named", Args: []string{"--masque", "--h2", "--masque-sni", "chess.com"}},
		{Label: "h3", Args: []string{"--masque", "--h3"}},
		{Label: "h2", Args: []string{"--masque", "--h2"}},
	}) {
		labels = append(labels, p.Label)
	}
	if got := strings.Join(labels, " "); got != "h3 h2 wg named" {
		t.Fatalf("order = %s", got)
	}
}

func TestMobileRouteHistorySeparatesNetworksAndModes(t *testing.T) {
	routeNetworkMu.Lock()
	previous := routeNetworkToken
	routeNetworkToken = ""
	routeNetworkMu.Unlock()
	defer func() { routeNetworkMu.Lock(); routeNetworkToken = previous; routeNetworkMu.Unlock() }()
	dir := t.TempDir()
	if file, _ := mobileHistory("fast", dir); file != "" {
		t.Fatal("history without a network identity was enabled")
	}
	_ = SetRouteNetworkToken("wifi:100")
	a, ka := mobileHistory("fast", dir)
	b, kb := mobileHistory("balanced", dir)
	_ = SetRouteNetworkToken("cellular:200")
	c, kc := mobileHistory("fast", dir)
	if a == "" || a == b || a == c || ka == kb || ka == kc {
		t.Fatal("mode/network histories collided")
	}
}

func TestAutomaticDiscoveryStartsIndependentBackendsWhileWarpStalls(t *testing.T) {
	a := newAutomaticExit("balanced", "", t.TempDir(), "test-network")
	defer a.stop()
	warpStarted, psiphonStarted := make(chan struct{}), make(chan struct{})
	a.attempt = func(ctx context.Context, p aether.Profile) (*nativeCore, observedExit, error) {
		switch p.Label {
		case "warp":
			close(warpStarted)
		case "psiphon":
			close(psiphonStarted)
		case "tor":
			select {
			case <-warpStarted:
			case <-ctx.Done():
				return nil, observedExit{}, ctx.Err()
			}
			select {
			case <-psiphonStarted:
			case <-ctx.Done():
				return nil, observedExit{}, ctx.Err()
			}
			n := &nativeCore{address: "127.0.0.1:12345", done: make(chan struct{})}
			var once sync.Once
			n.cancel = func() { once.Do(func() { close(n.done) }) }
			return n, observedExit{Address: n.address, IP: "1.1.1.1", Region: "DE"}, nil
		}
		<-ctx.Done()
		return nil, observedExit{}, ctx.Err()
	}
	profiles := []aether.Profile{
		{Label: "warp", Args: []string{"--masque", "--h2"}},
		{Label: "warp-variant", Args: []string{"--masque", "--h3"}},
		{Label: "warp-variant-2", Args: []string{"--wg"}},
		{Label: "psiphon", Args: []string{"--psiphon-only", "--psiphon-mode", "cdn"}},
		{Label: "tor", Args: []string{"--tor-only"}},
	}
	finished := make(chan *nativeResult, 1)
	go func() { finished <- a.discover(profiles) }()
	select {
	case r := <-finished:
		if r == nil || r.profile.Label != "tor" {
			t.Fatal("independent Tor backend was not selected")
		}
		r.core.stop()
	case <-time.After(time.Second):
		a.cancel()
		<-finished
		t.Fatal("blocked WARP variants prevented the independent backends from starting")
	}
}

func TestAutomaticStandaloneExitsUseAnIndependentLocalCarrier(t *testing.T) {
	a := newAutomaticExit("balanced", "", t.TempDir(), "test-network")
	defer func() {
		if a.carrier != nil {
			a.carrier.Stop()
		}
		a.stop()
	}()
	profiles := aether.WithLocalCarriers([]aether.Profile{
		{Label: "Psiphon", Args: []string{"--psiphon-only"}},
		{Label: "Tor", Args: []string{"--tor-only"}},
	})
	if len(profiles) != 4 {
		t.Fatal("missing direct/carried independent backends")
	}
	for _, p := range profiles {
		o, err := a.optionsForProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !p.LocalCarrier() {
			if o.carrier != "" {
				t.Fatal("direct native transports were replaced with TCP-only SOCKS")
			}
			continue
		}
		host, _, err := net.SplitHostPort(o.carrier)
		if err != nil || host != "127.0.0.1" {
			t.Fatalf("%s did not receive an owned carrier: %+v", p.Label, o)
		}
		c, err := net.DialTimeout("tcp", o.carrier, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if o.profile.ID() != p.ID() {
			t.Fatal("carrier setup changed the exit profile")
		}
	}
}

func TestAutomaticExitOnlySerializesColdWarpIdentity(t *testing.T) {
	a := &automaticExit{}
	dir := t.TempDir()
	warp := aether.Profile{Args: []string{"--wg"}}
	psiphon := aether.Profile{Args: []string{"--psiphon-only"}}
	a.enrollMu.Lock()
	blocked := make(chan struct{})
	go func() {
		release := a.lockColdIdentity(warp, dir)
		defer release()
		close(blocked)
	}()
	select {
	case <-blocked:
		a.enrollMu.Unlock()
		t.Fatal("first-time WARP registration bypassed its shared identity lock")
	case <-time.After(30 * time.Millisecond):
	}
	// The other foreign backend must never wait for WARP key registration.
	ready := make(chan struct{})
	go func() {
		release := a.lockColdIdentity(psiphon, dir)
		release()
		close(ready)
	}()
	select {
	case <-ready:
	case <-time.After(time.Second):
		a.enrollMu.Unlock()
		t.Fatal("Psiphon bootstrap blocked behind missing WARP keys")
	}
	a.enrollMu.Unlock()
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("cold registration stayed locked after the owner finished")
	}

	// Once a valid identity was saved, ongoing Aether probes may race:
	// they cannot be forced through the cold-start registration gate.
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	identity := "device_id = \"test-device\"\naccess_token = \"test-token\"\nipv4 = \"172.16.0.2\"\nwg_private_key = \"" + key +
		"\"\nwg_peer_public_key = \"" + key + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "wg.toml"), []byte(identity), 0600); err != nil {
		t.Fatal(err)
	}
	if !aether.ReadyIdentity(warp, dir) {
		t.Fatal("valid persisted test identity was not recognized")
	}
	a.enrollMu.Lock()
	done := make(chan struct{})
	go func() {
		release := a.lockColdIdentity(warp, dir)
		release()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		a.enrollMu.Unlock()
		t.Fatal("warm connection was needlessly serialized")
	}
	a.enrollMu.Unlock()
}

func TestAutomaticExitIdleDoesNotNeedProbe(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name     string
		up, down time.Time
		want     bool
	}{
		{"idle", time.Time{}, time.Time{}, false},
		{"old request", now.Add(-3 * time.Minute), time.Time{}, false},
		{"recent response", now.Add(-time.Second), now.Add(-time.Second), false},
		{"answered older request", now.Add(-90 * time.Second), now.Add(-80 * time.Second), false},
		{"unanswered request", now.Add(-time.Minute), time.Time{}, true},
	} {
		if got := automaticExitNeedsProbe(tc.up, tc.down, now, time.Time{}); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAutomaticExitWaitsForDemandOrCancellation(t *testing.T) {
	a := newAutomaticExit("fast", "", t.TempDir(), "")
	defer a.stop()
	result := make(chan bool, 1)
	go func() { result <- a.waitForDemand() }()
	select {
	case <-result:
		t.Fatal("idle exit started another discovery")
	case <-time.After(20 * time.Millisecond):
	}
	a.waiters.Add(1)
	a.demand <- struct{}{}
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("demand did not resume discovery")
		}
	case <-time.After(time.Second):
		t.Fatal("demand did not wake exit worker")
	}
	a.waiters.Add(-1)
	a.cancel()
	if a.waitForDemand() {
		t.Fatal("canceled exit accepted demand")
	}
}

func TestAutomaticExitDoesNotReprobeSatisfiedDemand(t *testing.T) {
	now := time.Now()
	up := now.Add(-time.Minute)
	if !automaticExitNeedsProbe(up, time.Time{}, now, time.Time{}) {
		t.Fatal("unanswered demand did not request verification")
	}
	if automaticExitNeedsProbe(up, time.Time{}, now, up) {
		t.Fatal("successful verification was repeated without new demand")
	}
	if !automaticExitNeedsProbe(up.Add(time.Second), time.Time{}, now, up) {
		t.Fatal("new unanswered demand did not request verification")
	}
}

func TestAutomaticExitBroadcastsAndRenewsReadinessSignal(t *testing.T) {
	a := newAutomaticExit("fast", "", t.TempDir(), "")
	defer a.stop()
	first := a.changed
	a.mu.Lock()
	a.notifyChangedLocked()
	second := a.changed
	a.mu.Unlock()
	for range 3 {
		select {
		case <-first:
		default:
			t.Fatal("readiness event was consumed by a single waiter")
		}
	}
	select {
	case <-second:
		t.Fatal("next readiness event was already signaled")
	default:
	}
}
