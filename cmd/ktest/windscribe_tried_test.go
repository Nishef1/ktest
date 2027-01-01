package main

import (
	"path/filepath"
	"testing"
)

func TestFailedWindscribeRoutesAreRememberedPerNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "tried.json")
	const target = "203.0.113.100:443"
	first := newWSBridge(wsOptions{direct: true}, nil, nil, func(string, ...any) {})
	first.tried = loadTriedMemory(path, "home")
	carriers := []wsCarrier{{name: "one"}, {name: "two"}}
	first.registerCarriers(target, "203.0.113.100", carriers)
	first.carrierProgress(target, "one", "tls: reset")
	first.reportProgress()

	next := newWSBridge(wsOptions{direct: true}, nil, nil, func(string, ...any) {})
	next.tried = loadTriedMemory(path, "home")
	next.registerCarriers(target, "203.0.113.100", carriers)
	s := next.progressSnapshot(target)
	if s.tried != 1 || s.remaining != 1 {
		t.Fatalf("progress was forgotten: %+v", s)
	}
	if order := next.ordered(target, carriers); len(order) != 2 || order[0].name != "two" {
		t.Fatalf("the untried route does not go first: %+v", order)
	}

	elsewhere := newWSBridge(wsOptions{direct: true}, nil, nil, func(string, ...any) {})
	elsewhere.tried = loadTriedMemory(path, "mobile")
	elsewhere.registerCarriers(target, "203.0.113.100", carriers)
	if s := elsewhere.progressSnapshot(target); s.tried != 0 {
		t.Fatalf("another network inherited failures: %+v", s)
	}
}
