package smartproxy

import (
	"context"
	"testing"
	"time"
)

// Raw TCP (Telegram's protocol, for one) gets one direct connect per address
// family, however many ClientHello cutters are configured, so a blocked
// address does not cost a connect timeout for each of them.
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
	// TEST-NET-1 is never routed: the connect times out or is refused.
	if _, err := p.plainAttempt(context.Background(), "192.0.2.1", "443"); err == nil {
		t.Fatal("connected to an unrouted address")
	}
	if took := time.Since(began); took > 2*timeout {
		t.Fatalf("%d cutters took %v: each dialed the same address", len(upstreams), took)
	}
}
