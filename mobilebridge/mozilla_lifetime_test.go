package mobilebridge

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/mozilla"
)

func TestMozillaRelayOutlivesStartupContext(t *testing.T) {
	dir := t.TempDir()
	edge, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	go func() {
		for {
			c, err := edge.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := edge.Addr().(*net.TCPAddr).Port
	list := `{"data":[{"code":"de","name":"Germany","cities":[{"code":"fra","name":"Frankfurt",` +
		`"servers":[{"hostname":"127.0.0.1","port":` + strconv.Itoa(port) + `,"protocols":[{"name":"connect"}]}]}]}]}`
	if err := os.WriteFile(mozServerCachePath(dir), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mozStore(dir).Save(mozilla.TokenState{AccessToken: "a", ProxyPass: "p"}); err != nil {
		t.Fatal(err)
	}

	startup, cancel := context.WithCancel(context.Background())
	core, err := launchMozillaManaged(startup, nativeOptions{method: "auto", privateDir: dir})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer core.stop()
	if core.requestedCountry != "" {
		t.Errorf("automatic selection must not require country %q", core.requestedCountry)
	}

	cancel()
	select {
	case <-core.done:
		t.Fatal("relay was closed when the startup context ended")
	case <-time.After(300 * time.Millisecond):
	}
	conn, err := net.DialTimeout("tcp", core.address, time.Second)
	if err != nil {
		t.Fatalf("SOCKS port closed after startup: %v", err)
	}
	_ = conn.Close()
}
