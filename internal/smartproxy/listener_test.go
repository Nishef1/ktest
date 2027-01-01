package smartproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func servePolicy(t *testing.T, cfg Config, policy ListenerPolicy) string {
	t.Helper()
	cfg.Upstreams = PlainUpstreams()
	proxy, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = proxy.ServeWith(ctx, listener, policy) }()
	t.Cleanup(func() { cancel(); <-done })
	return listener.Addr().String()
}

func talk(t *testing.T, address string, send []byte, want int) []byte {
	t.Helper()
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c.Write(send)
	got := make([]byte, want)
	n, _ := io.ReadFull(c, got)
	return got[:n]
}

func TestSharedListenerAsksForThePassword(t *testing.T) {
	address := servePolicy(t, Config{}, ListenerPolicy{User: "me", Password: "secret", LAN: true})
	for name, test := range map[string]struct{ send, want []byte }{
		"no password offered": {[]byte{5, 1, 0}, []byte{5, 0xff}},
		"wrong password":      {[]byte("\x05\x01\x02\x01\x02me\x05wrong"), []byte{5, 2, 1, 1}},
		"wrong user":          {[]byte("\x05\x01\x02\x01\x02ma\x06secret"), []byte{5, 2, 1, 1}},
		"right password":      {[]byte("\x05\x02\x00\x02\x01\x02me\x06secret"), []byte{5, 2, 1, 0}},
	} {
		if got := talk(t, address, test.send, len(test.want)); !bytes.Equal(got, test.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestSharedListenerKeepsThePhoneItselfPrivate(t *testing.T) {
	address := servePolicy(t, Config{}, ListenerPolicy{LAN: true})
	for _, request := range [][]byte{
		{5, 1, 0, 1, 127, 0, 0, 1, 0, 80},
		{5, 1, 0, 1, 169, 254, 1, 1, 0, 80},
		append([]byte{5, 1, 0, 3, 9}, "localhost\x00P"...),
	} {
		got := talk(t, address, append([]byte{5, 1, 0}, request...), 4)
		if len(got) != 4 || got[3] != 2 {
			t.Errorf("%v was not refused: %v", request, got)
		}
	}
	if (ListenerPolicy{LAN: true}).Admits(&net.TCPAddr{IP: net.ParseIP("203.0.113.5")}) {
		t.Error("a public address may use the shared proxy")
	}
}

func TestUDPCanBeTurnedOff(t *testing.T) {
	request := []byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if got := talk(t, servePolicy(t, Config{}, ListenerPolicy{DenyUDP: true}), request, 4); len(got) != 4 || got[3] != 2 {
		t.Errorf("UDP was not refused: %v", got)
	}
	if got := talk(t, servePolicy(t, Config{}, ListenerPolicy{}), request, 4); len(got) != 4 || got[3] != 0 {
		t.Errorf("UDP was refused: %v", got)
	}
}

func TestMappedHostReachesItsAddress(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.CopyN(c, c, 4)
	}()
	address := servePolicy(t, Config{
		Resolve: func(context.Context, string) ([]string, error) { return []string{"203.0.113.1"}, nil },
		MapHost: func(name string) []netip.Addr {
			if name != "home.test" {
				return nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		},
	}, ListenerPolicy{})
	_, portText, _ := net.SplitHostPort(target.Addr().String())
	port, _ := strconv.Atoi(portText)
	request := append([]byte{5, 1, 0, 5, 1, 0, 3, 9}, "home.test"...)
	request = append(request, byte(port>>8), byte(port))
	got := talk(t, address, append(request, "ping"...), 16)
	if !bytes.HasSuffix(got, []byte("ping")) {
		t.Fatalf("the mapping was not used: %v", got)
	}
}
