package main

import (
	"testing"
)

func warmFound(args ...string) (*warpFound, *bool) {
	stopped := false
	rc := &runningCore{done: make(chan struct{})}
	rc.cancel = func() {
		if !stopped {
			stopped = true
			close(rc.done)
		}
	}
	return &warpFound{p: aetherProfile{Label: "kept", Args: args}, port: 10831, rc: rc}, &stopped
}

func TestAWarmExitIsReusedOnlyForTheSameRouteOnTheSameNetwork(t *testing.T) {
	pool := &warmExits{}
	kept, stopped := warmFound("--gool")
	same := kept.p
	other, _ := warmFound("--masque")

	pool.keep(kept, "home", "v1")
	got := pool.take([]aetherProfile{other.p, same}, "home", "v1")
	if got == nil || got.port != 10831 || *stopped {
		t.Fatalf("the running exit was not handed over: %+v stopped=%v", got, *stopped)
	}
	if pool.take([]aetherProfile{same}, "home", "v1") != nil {
		t.Fatal("one exit was handed out twice")
	}

	for name, take := range map[string]func() *warpFound{
		"another route":   func() *warpFound { return pool.take([]aetherProfile{other.p}, "home", "v1") },
		"another network": func() *warpFound { return pool.take([]aetherProfile{same}, "mobile", "v1") },
		"another core":    func() *warpFound { return pool.take([]aetherProfile{same}, "home", "v2") },
	} {
		kept, stopped := warmFound("--gool")
		pool.keep(kept, "home", "v1")
		if take() != nil || !*stopped {
			t.Fatalf("%s: kept core should be stopped, stopped=%v", name, *stopped)
		}
	}

	first, firstStopped := warmFound("--gool")
	second, secondStopped := warmFound("--gool")
	pool.keep(first, "home", "v1")
	pool.keep(second, "home", "v1")
	if !*firstStopped || *secondStopped {
		t.Fatal("only the latest exit should stay up")
	}
	pool.drop()
	if !*secondStopped {
		t.Fatal("drop left a core running")
	}
}
