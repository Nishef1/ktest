package smartproxy

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayWriteFailureReleasesOtherDirection(t *testing.T) {
	client, peer := net.Pipe()
	upstream, remote := net.Pipe()
	defer client.Close()
	defer peer.Close()
	defer upstream.Close()
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		pipe(client, upstream)
		close(done)
	}()
	// A write deadline affects only the upstream copy. Both reads would
	// otherwise remain open indefinitely.
	_ = upstream.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := peer.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay kept the reverse direction after a write failure")
	}
}

func TestStallWatchWaitsForClientTrafficAfterServerFlight(t *testing.T) {
	client, peer := net.Pipe()
	upstream, remote := net.Pipe()
	defer client.Close()
	defer peer.Close()
	defer upstream.Close()
	defer remote.Close()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(2 * time.Second))
	stalled := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		pipeWatch(client, upstream, &stallWatch{after: 100 * time.Millisecond, onStall: func() { stalled <- struct{}{} }})
		close(done)
	}()
	go func() { _, _ = remote.Write([]byte("server")) }()
	if _, err := io.ReadFull(peer, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
		t.Fatal("idle client incorrectly counted as a stalled connection")
	case <-time.After(250 * time.Millisecond):
	}
	go func() { _, _ = peer.Write([]byte("client")) }()
	if _, err := io.ReadFull(remote, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(time.Second):
		t.Fatal("unanswered client traffic did not trigger watchdog")
	}
	_ = peer.Close()
	_ = remote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not stop")
	}
}
