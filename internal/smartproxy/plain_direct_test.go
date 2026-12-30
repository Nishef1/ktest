package smartproxy

import (
	"context"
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
