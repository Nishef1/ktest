package smartproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQUICHasAChannelDataAndASTUNOpener(t *testing.T) {
	initial := make([]byte, 1200)
	initial[0] = 0xc3
	binary.BigEndian.PutUint32(initial[1:5], 1)
	openers := quicOpeners("443", initial)
	if len(openers) != 2 {
		t.Fatalf("openers = %d", len(openers))
	}
	channel := openers[0]
	if binary.BigEndian.Uint16(channel) != 0x4000 || int(binary.BigEndian.Uint16(channel[2:])) != len(channel)-4 {
		t.Fatalf("channel data = %x", channel)
	}
	if binary.BigEndian.Uint32(openers[1][4:8]) != 0x2112a442 {
		t.Fatalf("stun = %x", openers[1])
	}
	if quicOpeners("443", make([]byte, 1200)) != nil || quicOpeners("80", initial) != nil {
		t.Fatal("a datagram that is not a QUIC Initial on 443 got openers")
	}
}

func TestDirectFlowTurnsToTheNextOpenerUntilQUICAnswers(t *testing.T) {
	pipe := func() net.Conn {
		near, far := net.Pipe()
		t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
		return near
	}
	flow := newDirectFlow([][]byte{{1}, {2}}, 0)
	first, now := pipe(), time.Now()
	flow.replace(first, now)
	if flow.stale(now) || !flow.stale(now.Add(quicRetryAfter)) {
		t.Fatal("an unanswered path turns after the retry time only")
	}
	if forward, _, _ := flow.accept(first, []byte{0x01, 0x01}); forward {
		t.Fatal("a STUN response was taken for QUIC")
	}
	flow.advance()
	second := pipe()
	flow.replace(second, now)
	if flow.opener()[0] != 2 {
		t.Fatalf("opener = %x", flow.opener())
	}
	if forward, _, _ := flow.accept(first, []byte{0xc0}); forward {
		t.Fatal("the dropped path still delivers")
	}
	flow.lost(first)
	if flow.finished() {
		t.Fatal("losing the old path ended the flow")
	}
	forward, firstAnswer, at := flow.accept(second, []byte{0xc0})
	if !forward || !firstAnswer || at != 1 {
		t.Fatalf("forward=%v first=%v at=%d", forward, firstAnswer, at)
	}
	if forward, again, _ := flow.accept(second, []byte{0x40}); !forward || again {
		t.Fatal("short header packets stopped after the answer")
	}
	if flow.stale(now.Add(time.Minute)) {
		t.Fatal("an answered path turned")
	}
	flow.lost(second)
	if !flow.finished() {
		t.Fatal("the flow did not end")
	}
}

func TestTheQUICOpenerIsKeptForTheSiteAcrossRuns(t *testing.T) {
	cfg := Config{DirectQUIC: true, Upstreams: PlainUpstreams(), HistoryFile: filepath.Join(t.TempDir(), "routes.json"), HistoryKey: "line"}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	answer := []byte("\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x06static\x0ccdninstagram\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x9d\xf0\x00\xae")
	p.learnDNS(answer)
	if names := p.resolved.names("157.240.0.174", time.Now()); len(names) != 1 || names[0] != "static.cdninstagram.com" {
		t.Fatalf("direct QUIC did not learn the name from DNS: %v", names)
	}
	p.rememberQUIC("157.240.0.174", 1, "")
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.HistoryFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("cdninstagram")) || bytes.Contains(raw, []byte("157.240")) {
		t.Fatalf("the history names a destination: %s", raw)
	}
	q, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if q.quicKnown("157.240.0.174").At != 1 {
		t.Fatal("the address was forgotten")
	}
	q.resolved.learn("scontent.cdninstagram.com", []net.IP{net.ParseIP("157.240.9.9")}, time.Now())
	q.resolved.learn("www.youtube.com", []net.IP{net.ParseIP("142.250.1.1")}, time.Now())
	if q.quicKnown("157.240.9.9").At != 1 {
		t.Fatal("a new address of the same site was not helped")
	}
	if q.quicKnown("142.250.1.1").At != 0 || q.quicKnown("157.240.8.8").At != 0 {
		t.Fatal("the hint spread to another destination")
	}
	q.rememberQUIC("157.240.9.9", 0, "")
	if q.quicKnown("157.240.9.9").At != 0 || q.quicKnown("157.240.0.174").At != 1 {
		t.Fatal("an address result must outrank the site hint")
	}
}

func TestDirectQUICNeedsNoExit(t *testing.T) {
	local := Upstream{Name: "local", LocalBypass: true, Addr: "127.0.0.1:9999"}
	exit := Upstream{Name: "warp", Addr: "127.0.0.1:9998", Exit: true}
	cases := []struct {
		name string
		cfg  Config
		host string
		want bool
	}{
		{"no exit", Config{DirectQUIC: true, Upstreams: []Upstream{local}}, "142.250.1.1", true},
		{"off", Config{Upstreams: []Upstream{local}}, "142.250.1.1", false},
		{"exit present", Config{DirectQUIC: true, Upstreams: []Upstream{local, exit}}, "142.250.1.1", false},
		{"name", Config{DirectQUIC: true, Upstreams: []Upstream{local}}, "youtube.com", false},
		{"exit only names unknown address", Config{DirectQUIC: true, Upstreams: []Upstream{local}, ExitOnly: func(string) bool { return false }}, "142.250.1.1", false},
	}
	for _, c := range cases {
		p, err := New(c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.directQUICAllowed(c.host); got != c.want {
			t.Fatalf("%s: %v", c.name, got)
		}
	}
}
