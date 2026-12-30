//go:build linux

package packetdesync

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// An ordinary server keeps SO_OOBINLINE off, so urgent bytes never reach its
// stream: the split must hand it exactly the original ClientHello.
func TestOOBSplitDeliversTheOriginalBytes(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		data, _ := io.ReadAll(conn)
		received <- data
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hello := syntheticClientHello(0, "example.com", 0)
	if err := SendOOBSplit(conn.(*net.TCPConn), hello); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-received; !bytes.Equal(got, hello) {
		t.Fatalf("server received %d bytes starting %x, want %d starting %x",
			len(got), got[:min(len(got), 8)], len(hello), hello[:8])
	}
}
