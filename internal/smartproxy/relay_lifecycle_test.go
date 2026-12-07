package smartproxy

import (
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
