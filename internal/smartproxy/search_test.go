package smartproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func handshakeBody(t *testing.T, stream []byte) []byte {
	t.Helper()
	var body []byte
	for len(stream) > 0 {
		if len(stream) >= 7 && bytes.Equal(stream[:1], []byte{0x15}) && bytes.Equal(stream[3:7], []byte{0, 2, 1, 90}) {
			stream = stream[7:]
			continue
		}
		if len(stream) < 5 || stream[0] != 0x16 {
			t.Fatalf("broken record stream: %x", stream)
		}
		n := int(binary.BigEndian.Uint16(stream[3:5]))
		body = append(body, stream[5:5+n]...)
		stream = stream[5+n:]
	}
	return body
}

func TestEveryShapeKeepsTheHandshakeBytesAndSurvivesText(t *testing.T) {
	flight := capturedClientHello(t, "blocked.example")
	shapes := seedShapes()
	for range 300 {
		shapes = append(shapes, shapes[len(shapes)%len(seedShapes())].mutate())
	}
	for _, shape := range shapes {
		if got := handshakeBody(t, concat(shape.packets(flight))); !bytes.Equal(got, flight[5:]) {
			t.Fatalf("%q changed the handshake", shape)
		}
		if shape.String() == "" {
			continue
		}
		parsed, err := ParseShape(shape.String())
		if err != nil || parsed.String() != shape.String() {
			t.Fatalf("%q did not survive text: %q %v", shape, parsed, err)
		}
	}
	for _, bad := range []string{"", "x1", "h", "head0", "newer,,lead", "h99999"} {
		if _, err := ParseShape(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func searchConfig(file string, probe func(context.Context, string, string, Shape) error) Config {
	return Config{
		Upstreams:   PlainUpstreams(),
		HistoryFile: file,
		HistoryKey:  "network",
		Resolve:     func(context.Context, string) ([]string, error) { return []string{"192.0.2.10"}, nil },
		ProbeShape:  probe,
	}
}

func waitForSearch(t *testing.T, p *Proxy) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		running := p.search.running
		p.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("search did not finish")
}

func TestSearchLearnsAShapeAndKeepsItAcrossRestarts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "routes.json")
	probe := func(_ context.Context, _, _ string, shape Shape) error {
		if shape.Lead {
			return nil
		}
		return context.DeadlineExceeded
	}
	p, err := New(searchConfig(file, probe))
	if err != nil {
		t.Fatal(err)
	}
	p.startSearch(context.Background(), "blocked.example", "443")
	waitForSearch(t, p)
	if len(p.search.learned) != searchKeep {
		t.Fatalf("learned %v", p.search.learned)
	}
	if first := p.order("blocked.example", "443")[0].Name; first != learnedPrefix+p.search.learned[0] {
		t.Fatalf("next connection starts with %q", first)
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	again, err := New(searchConfig(file, probe))
	if err != nil {
		t.Fatal(err)
	}
	if len(again.search.learned) != searchKeep || len(again.ups) != len(PlainUpstreams())+searchKeep {
		t.Fatalf("restored %v", again.search.learned)
	}
}

func TestSearchStopsAtOnceWhenTheAddressIsBlocked(t *testing.T) {
	var calls atomic.Int32
	p, err := New(searchConfig("", func(context.Context, string, string, Shape) error {
		calls.Add(1)
		return errAddressUnreachable
	}))
	if err != nil {
		t.Fatal(err)
	}
	p.startSearch(context.Background(), "blocked.example", "443")
	waitForSearch(t, p)
	p.startSearch(context.Background(), "blocked.example", "443")
	waitForSearch(t, p)
	if calls.Load() != 1 {
		t.Fatalf("probed %d times", calls.Load())
	}
}
