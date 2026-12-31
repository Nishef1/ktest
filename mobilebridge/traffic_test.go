package mobilebridge

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestTrafficSurvivesAReconnectAndResetsForANewSession(t *testing.T) {
	proxyMu.Lock()
	previous, previousDown, previousUp := activeProxy, earlierDown, earlierUp
	activeProxy = nil
	proxyMu.Unlock()
	defer func() {
		proxyMu.Lock()
		activeProxy, earlierDown, earlierUp = previous, previousDown, previousUp
		proxyMu.Unlock()
	}()
	ResetProxyTraffic()
	for round := int64(1); round <= 2; round++ {
		proxy, err := smartproxy.New(smartproxy.Config{Upstreams: []smartproxy.Upstream{{Name: "unused", Addr: "127.0.0.1:1"}}})
		if err != nil {
			t.Fatal(err)
		}
		core, err := connectionsession.Start(context.Background(), proxy, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyMu.Lock()
		activeProxy = &proxySession{core: core, socks: core.SOCKS, cancel: func() {}, closeDNS: func() {}}
		proxyMu.Unlock()
		c, err := net.Dial("tcp4", core.SOCKS.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		proxyMu.Lock()
		stopLocked()
		proxyMu.Unlock()
		if down, up := ProxyDownloadedBytes(), ProxyUploadedBytes(); down != 2*round || up != 3*round {
			t.Fatalf("round %d: down=%d up=%d", round, down, up)
		}
	}
	ResetProxyTraffic()
	if down, up := ProxyDownloadedBytes(), ProxyUploadedBytes(); down != 0 || up != 0 {
		t.Fatalf("a new session kept old usage: down=%d up=%d", down, up)
	}
}
