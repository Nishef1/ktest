package smartproxy

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrafficCountsClientBytesBothWays(t *testing.T) {
	const upload, download = 40_000, 300_000
	remote, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	go func() {
		c, err := remote.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := io.CopyN(io.Discard, c, upload); err != nil {
			return
		}
		_, _ = c.Write(make([]byte, download))
	}()
	var hits atomic.Int32
	p, err := New(Config{Upstreams: []Upstream{{Name: "plain", Addr: fakeSocks(t, remote.Addr().String(), true, &hits)}}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, l) }()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{5, 1, 0, 1, 93, 184, 216, 34, 0, 80})
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, upload)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, download)); err != nil {
		t.Fatal(err)
	}
	down, up := p.Traffic()
	for end := time.Now().Add(2 * time.Second); down < download+12 && time.Now().Before(end); down, up = p.Traffic() {
		time.Sleep(time.Millisecond)
	}
	if down != download+12 || up != upload+13 {
		t.Fatalf("down=%d up=%d", down, up)
	}
}
