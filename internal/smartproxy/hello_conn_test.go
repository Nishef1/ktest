package smartproxy

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestAShapedHelloIsSentOnceAndWhole(t *testing.T) {
	hello := capturedClientHello(t, "node.example.com")
	a, peer := net.Pipe()
	defer peer.Close()
	var calls atomic.Int32
	conn := &shapedHelloConn{Conn: a, send: func(c net.Conn, p []byte) error {
		calls.Add(1)
		if !bytes.Equal(p, hello) {
			t.Error("shaper received a partial hello or later application bytes")
		}
		_, err := c.Write(p)
		return err
	}}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	want := append(append([]byte{}, hello...), []byte("extra-later")...)
	received := make(chan []byte, 1)
	go func() { data := make([]byte, len(want)); _, _ = io.ReadFull(peer, data); received <- data }()
	for _, part := range [][]byte{hello[:1], hello[1:4], append(append([]byte{}, hello[4:]...), []byte("extra")...), []byte("-later")} {
		if n, err := conn.Write(part); err != nil || n != len(part) {
			t.Fatalf("write=%d, %v", n, err)
		}
	}
	if got := <-received; !bytes.Equal(got, want) || calls.Load() != 1 {
		t.Fatalf("TLS shaping changed/repeated bytes: calls=%d, got=%d bytes", calls.Load(), len(got))
	}
}
