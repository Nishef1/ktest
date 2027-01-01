package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestWindowsAcceptsTheIKEv2Structures(t *testing.T) {
	_, good := rasState(0xDEAD0)
	_, bad := rasStateSized(0xDEAD0, rasConnStatusSize+2)
	if good == nil || errors.Is(good, rasError(632)) {
		t.Fatalf("status structure: %v", good)
	}
	t.Log(good, bad)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := dialRAS(ctx, "KTest entry that does not exist", "user", "password"); !errors.Is(err, rasError(623)) {
		t.Fatalf("dial structure: %v", err)
	}
}

func TestIKEv2EntryIsCreatedDialedAndRemoved(t *testing.T) {
	if os.Getenv("KTEST_IKEV2_TEST") == "" {
		t.Skip("changes Windows VPN settings; runs only on the build server")
	}
	if err := vpnScript(t.Context(), addIKEv2Script, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	defer vpnScript(context.Background(), removeIKEv2Script, "")
	if err := vpnScript(t.Context(), strongIKEv2Script, ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	started := time.Now()
	_, err := dialRAS(ctx, ikev2Entry, "user", "password")
	if err == nil || errors.Is(err, rasError(623)) || errors.Is(err, rasError(632)) {
		t.Fatalf("a dead address: %v", err)
	}
	if time.Since(started) > 25*time.Second {
		t.Fatal("canceling took too long")
	}
	t.Log(err)
}
