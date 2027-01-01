package mozilla

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

type edgeServer struct {
	mu       sync.Mutex
	accepted []net.Conn
}

func (e *edgeServer) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.accepted)
}

func (e *edgeServer) dropAll() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, conn := range e.accepted {
		_ = conn.Close()
	}
}

func startEdge(t *testing.T) (*edgeServer, *Relay) {
	listener, err := tls.Listen("tcp", "127.0.0.1:0",
		&tls.Config{Certificates: []tls.Certificate{selfSignedTLS(t)}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	edge := &edgeServer{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			edge.mu.Lock()
			edge.accepted = append(edge.accepted, conn)
			edge.mu.Unlock()
			go func() {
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
		Candidate: Candidate{Host: host, Hostname: "127.0.0.1", Port: port},
		ProxyPass: "jwt",
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Cancel)
	return edge, relay
}

func echoes(t *testing.T, relay *Relay) {
	t.Helper()
	conn, _, err := relay.openConnectWithRetry(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("%q %v", got, err)
	}
}

func waitForEdges(t *testing.T, edge *edgeServer, want int) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); edge.count() < want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d edge connections, want %d", edge.count(), want)
		}
	}
	time.Sleep(50 * time.Millisecond)
}

func TestABurstOfConnectionsFindsAHandshakeAlreadyDone(t *testing.T) {
	edge, relay := startEdge(t)
	echoes(t, relay)
	time.Sleep(50 * time.Millisecond)
	if edge.count() != 1 {
		t.Fatalf("one lone connection opened %d edge connections", edge.count())
	}
	echoes(t, relay)
	waitForEdges(t, edge, 2+warmEdges)
	before := edge.count()
	echoes(t, relay)
	waitForEdges(t, edge, before+1)
	if edge.count() != before+1 {
		t.Fatalf("a warm handshake was not used: %d edge connections after %d", edge.count(), before)
	}
}

func TestAWarmConnectionTheEdgeClosedIsReplaced(t *testing.T) {
	edge, relay := startEdge(t)
	echoes(t, relay)
	echoes(t, relay)
	waitForEdges(t, edge, 2+warmEdges)
	edge.dropAll()
	echoes(t, relay)
}
