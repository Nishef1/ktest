package smartproxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func detourProxy(t *testing.T, enabled bool, open map[string]bool) (*Proxy, func() []string) {
	t.Helper()
	server := destination(t)
	var mu sync.Mutex
	var dials []string
	p, err := New(Config{
		ConnectTimeout: 3 * time.Second,
		TelegramDetour: enabled,
		DetourDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dials = append(dials, address)
			mu.Unlock()
			if !open[address] {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return dialTo(server, nil)(ctx, network, address)
		},
		Upstreams: []Upstream{{Name: "plain", Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("ordinary route")
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), dials...) }
}

func TestBlockedTelegramMediaAddressUsesTheOpenAddressOfTheSameDC(t *testing.T) {
	p, _ := detourProxy(t, true, map[string]bool{"95.161.76.100:443": true})
	began := time.Now()
	w, err := p.plainAttempt(context.Background(), "149.154.167.151", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer w.release()
	if w.path != "Telegram open address" || time.Since(began) > 2*time.Second {
		t.Fatalf("path %q after %v", w.path, time.Since(began))
	}
}

func TestReachableTelegramAddressIsKept(t *testing.T) {
	p, dials := detourProxy(t, true, map[string]bool{"149.154.167.51:443": true, "95.161.76.100:443": true})
	w, err := p.plainAttempt(context.Background(), "149.154.167.51", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer w.release()
	if w.path != "Telegram direct" || len(dials()) != 1 {
		t.Fatalf("path %q dials %v", w.path, dials())
	}
}

func TestOtherTelegramDCsAndDisabledModesAreNotRedirected(t *testing.T) {
	for _, host := range []string{"149.154.167.91", "149.154.167.92", "149.154.175.50", "91.108.56.130", "95.161.76.100"} {
		if telegramAlternate(host) != "" {
			t.Errorf("%s is not a DC2 address and must not be redirected", host)
		}
	}
	p, dials := detourProxy(t, false, nil)
	if _, err := p.plainAttempt(context.Background(), "149.154.167.151", "443"); err == nil || len(dials()) != 0 {
		t.Fatalf("detour ran while disabled: err=%v dials=%v", err, dials())
	}
}
