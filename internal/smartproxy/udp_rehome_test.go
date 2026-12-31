package smartproxy

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestOnlyAnEdgeThatServesEveryNameIsTried(t *testing.T) {
	cases := []struct {
		destination string
		names       []string
		want        []string
	}{
		{"104.18.32.47", nil, []string{"162.159.135.232", "172.64.41.4"}},
		{"162.159.137.232", []string{"discord.com"}, cloudflareQUICEdges},
		{"157.240.0.174", []string{"www.instagram.com"}, []string{"57.144.244.34", "57.144.0.34", "57.145.22.34", "57.144.222.34"}},
		{"157.240.0.6", []string{"static.xx.fbcdn.net", "scontent-fra3-2.xx.fbcdn.net", "video-fra5-1.xx.fbcdn.net"}, []string{"57.144.244.128", "57.144.0.128", "57.145.22.128", "57.144.222.128"}},
		{"157.240.0.35", []string{"www.facebook.com"}, []string{"57.144.244.1", "57.144.0.1", "57.145.22.1", "57.144.222.1"}},
		{"157.240.0.174", []string{"www.facebook.com", "www.instagram.com"}, nil},
		{"157.240.0.174", []string{"www.instagram.com", "unrelated.example"}, nil},
		{"157.240.0.174", nil, nil},
		{"151.101.240.159", []string{"abs.twimg.com"}, nil},
		{"157.240.0.20", []string{"connect.facebook.net", "scontent.xx.fbcdn.net"}, []string{"57.144.244.128", "57.144.0.128", "57.145.22.128", "57.144.222.128"}},
		{"157.240.0.21", []string{"www.threads.net", "www.instagram.com"}, []string{"57.144.244.34", "57.144.0.34", "57.145.22.34", "57.144.222.34"}},
		{"2a03:2880::1", []string{"www.facebook.com"}, nil},
		{"youtube.com", nil, nil},
	}
	for _, c := range cases {
		if got := quicAlternates(c.destination, c.names); !slices.Equal(got, c.want) {
			t.Errorf("%s %v = %v, want %v", c.destination, c.names, got, c.want)
		}
	}
}

type edgeServer struct {
	conn *net.UDPConn
	seen chan []byte
}

func newEdgeServer(t *testing.T, reply []byte) edgeServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	server := edgeServer{conn, make(chan []byte, 16)}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			server.seen <- slices.Clone(buf[:n])
			if reply != nil && n > 0 && buf[0]&0x80 != 0 {
				_, _ = conn.WriteToUDP(reply, from)
			}
		}
	}()
	return server
}

func dialEdges(servers map[string]edgeServer) func(string) (net.Conn, error) {
	return func(address string) (net.Conn, error) {
		return net.DialUDP("udp4", nil, servers[address].conn.LocalAddr().(*net.UDPAddr))
	}
}

func TestASilentAddressIsAnsweredByAnotherEdge(t *testing.T) {
	servers := map[string]edgeServer{
		"blocked": newEdgeServer(t, nil),
		"open":    newEdgeServer(t, []byte{0xc0, 1, 2}),
	}
	fan, err := dialFan([]string{"blocked", "open"}, dialEdges(servers))
	if err != nil {
		t.Fatal(err)
	}
	defer fan.Close()
	_ = fan.SetReadDeadline(time.Now().Add(5 * time.Second))
	opener, initial := []byte{0x40, 0}, []byte{0xc0, 9}
	for _, datagram := range [][]byte{opener, initial} {
		if _, err := fan.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 64)
	n, err := fan.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], []byte{0xc0, 1, 2}) {
		t.Fatalf("read %v %v", buf[:n], err)
	}
	if fan.answeredBy() != "open" {
		t.Fatalf("answered by %q", fan.answeredBy())
	}
	for _, want := range [][]byte{opener, initial} {
		if got := <-servers["open"].seen; !bytes.Equal(got, want) {
			t.Fatalf("the later edge got %v, want %v", got, want)
		}
	}
	if _, err := fan.Write([]byte{0x40, 7}); err != nil {
		t.Fatal(err)
	}
	if got := <-servers["open"].seen; !bytes.Equal(got, []byte{0x40, 7}) {
		t.Fatalf("after the answer the winner got %v", got)
	}
}

func TestAnAddressThatAnswersKeepsTheFlow(t *testing.T) {
	servers := map[string]edgeServer{
		"own":   newEdgeServer(t, []byte{0xc0, 1}),
		"other": newEdgeServer(t, []byte{0xc0, 2}),
	}
	fan, err := dialFan([]string{"own", "other"}, dialEdges(servers))
	if err != nil {
		t.Fatal(err)
	}
	defer fan.Close()
	_ = fan.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := fan.Write([]byte{0xc0}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := fan.Read(buf); err != nil || !bytes.Equal(buf[:n], []byte{0xc0, 1}) || fan.answeredBy() != "own" {
		t.Fatalf("read %v %v from %q", buf[:n], err, fan.answeredBy())
	}
	time.Sleep(2 * rehomeHeadStart)
	select {
	case got := <-servers["other"].seen:
		t.Fatalf("another edge was bothered with %v", got)
	default:
	}
	_ = fan.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := fan.Read(buf); !os.IsTimeout(err) {
		t.Fatalf("idle read returned %v", err)
	}
}

func TestTheEdgeThatAnsweredIsTriedFirstNextTime(t *testing.T) {
	cfg := Config{DirectQUIC: true, Upstreams: PlainUpstreams(), HistoryFile: filepath.Join(t.TempDir(), "routes.json"), HistoryKey: "line"}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.resolved.learn("www.instagram.com", []net.IP{net.ParseIP("157.240.0.174")}, time.Now())
	if route := p.quicRoute("157.240.0.174"); route[0] != "157.240.0.174" {
		t.Fatalf("own address was not first: %v", route)
	}
	p.rememberQUIC("157.240.0.174", 0, "57.145.22.34")
	route := p.quicRoute("157.240.0.174")
	if route[0] != "57.145.22.34" || route[1] != "157.240.0.174" || len(route) != 5 {
		t.Fatalf("route %v", route)
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.HistoryFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("57.145")) {
		t.Fatalf("the history names an edge: %s", raw)
	}
	for _, address := range route {
		if _, err := netip.ParseAddr(address); err != nil {
			t.Fatal(err)
		}
	}
}
