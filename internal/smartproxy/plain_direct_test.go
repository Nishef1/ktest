package smartproxy

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestPlainTrafficDialsABlockedAddressOnce(t *testing.T) {
	const timeout = 300 * time.Millisecond
	upstreams := PlainUpstreams()[:1]
	for _, u := range DesyncUpstreams() {
		if u.Network == "" && u.Dial == nil {
			upstreams = append(upstreams, u)
		}
	}
	p, err := New(Config{Upstreams: upstreams, ConnectTimeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := p.plainAttempt(context.Background(), "192.0.2.1", "443"); err == nil {
		t.Fatal("connected to an unrouted address")
	}
	if took := time.Since(began); took > 2*timeout {
		t.Fatalf("%d cutters took %v: each dialed the same address", len(upstreams), took)
	}
}

func TestPlainTrafficDoesNotWaitOutABlockedAddressBeforeTheExit(t *testing.T) {
	server := destination(t)
	hang := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	p, err := New(Config{ConnectTimeout: 10 * time.Second, Upstreams: []Upstream{
		{Name: "plain", Dial: hang},
		{Name: "exit", Exit: true, AIEligible: true, Dial: dialTo(server, nil)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	w, err := p.plainAttempt(context.Background(), "149.154.167.51", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer w.release()
	if took := time.Since(began); w.path != "exit" || took > plainHeadStart+time.Second {
		t.Fatalf("path %q after %v", w.path, took)
	}
}

func TestPlainTrafficKeepsTheDirectPathWhenItAnswers(t *testing.T) {
	server := destination(t)
	var exitDials atomic.Int32
	p, err := New(Config{Upstreams: []Upstream{
		{Name: "plain", Dial: dialTo(server, nil)},
		{Name: "exit", Exit: true, AIEligible: true, Dial: dialTo(server, &exitDials)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := p.plainAttempt(context.Background(), "149.154.167.51", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer w.release()
	if w.path != "plain" || exitDials.Load() != 0 {
		t.Fatalf("path %q with %d exit dials", w.path, exitDials.Load())
	}
}
