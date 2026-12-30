package mobilebridge

import (
	"io"
	"net"
	"testing"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestCombinedDecoySharesTheHelperAndRaisesTheRecordVersion(t *testing.T) {
	helper := smartproxy.Upstream{Name: "Xray SNI helper", Addr: "127.0.0.1:9", LocalDNS: true, LocalBypass: true, Rank: 3}
	combined := decoyWithNewerRecord(helper)
	if combined.Addr != helper.Addr || combined.Name == helper.Name || !combined.LocalBypass || combined.Send == nil {
		t.Fatalf("%+v", combined)
	}
	client, server := net.Pipe()
	defer server.Close()
	hello := append([]byte{0x16, 3, 1, 0, 60}, make([]byte, 60)...)
	go func() { _ = combined.Send(client, hello); client.Close() }()
	sent, err := io.ReadAll(server)
	if err != nil || len(sent) != len(hello) || sent[1] != 3 || sent[2] != 4 {
		t.Fatalf("sent % x err=%v", sent[:min(5, len(sent))], err)
	}
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: []smartproxy.Upstream{helper, combined}})
	if err != nil {
		t.Fatal(err)
	}
	removeCorePaths(proxy, []smartproxy.Upstream{helper, combined}, helper.Addr)
	if proxy.HasLocalBypass() {
		t.Fatal("a stopped helper is still offered")
	}
}
