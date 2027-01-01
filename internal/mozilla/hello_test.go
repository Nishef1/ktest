package mozilla

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type oneReadFilter struct {
	net.Conn
	name    string
	blocked *atomic.Int32
	checked bool
	first   []byte
}

func (f *oneReadFilter) Read(p []byte) (int, error) {
	if !f.checked {
		f.checked = true
		buffer := make([]byte, 16384)
		n, err := f.Conn.Read(buffer)
		if err != nil {
			return 0, err
		}
		if containsName(buffer[:n], f.name) {
			f.blocked.Add(1)
			_ = f.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		f.first = buffer[:n]
	}
	if len(f.first) > 0 {
		n := copy(p, f.first)
		f.first = f.first[n:]
		return n, nil
	}
	return f.Conn.Read(p)
}

func containsName(data []byte, name string) bool {
	for i := 0; i+len(name) <= len(data); i++ {
		if string(data[i:i+len(name)]) == name {
			return true
		}
	}
	return false
}

func TestAFilteredServerNameIsSplitAndStaysSplit(t *testing.T) {
	const name = "edge.mozilla.test"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var blocked atomic.Int32
	config := &tls.Config{Certificates: []tls.Certificate{selfSignedTLS(t)}, NextProtos: []string{"http/1.1"}}
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				conn := tls.Server(&oneReadFilter{Conn: raw, name: name, blocked: &blocked}, config)
				defer conn.Close()
				reader := bufio.NewReader(conn)
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(conn, reader)
			}()
		}
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	relay, err := StartRelay(context.Background(), RelayOptions{
		Candidate: Candidate{Host: host, Hostname: name, Port: port},
		ProxyPass: "jwt",
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Cancel)
	echoes(t, relay)
	if blocked.Load() != 1 {
		t.Fatalf("the filter saw the name %d times", blocked.Load())
	}
	time.Sleep(20 * time.Millisecond)
	echoes(t, relay)
	if blocked.Load() != 1 {
		t.Fatalf("a later connection sent the whole name again: %d", blocked.Load())
	}
}
