package mozilla

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

// The relay speaks HTTP/1.1 CONNECT, so it must not offer h2: a real edge
// would select it and reject the plain-text request.
func TestFirefoxHandshakeOffersOnlyHTTP1(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	offered := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- slices.Clone(h.SupportedProtos)
			return nil, errors.New("captured")
		}}).Handshake()
	}()

	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := net.LookupPort("tcp", portText)
	relay := &Relay{candidate: Candidate{Host: host, Hostname: "edge.test", Port: port}, useUTLS: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _, _ = relay.openConnect(ctx, "example.com:443", "jwt")

	select {
	case got := <-offered:
		if !slices.Equal(got, []string{"http/1.1"}) {
			t.Fatalf("ALPN offered = %v, want [http/1.1]", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello received")
	}
}
