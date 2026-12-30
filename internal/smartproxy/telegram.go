package smartproxy

import (
	"context"
	"net"
	"time"
)

const (
	telegramDC2Open   = "95.161.76.100"
	telegramHeadStart = 400 * time.Millisecond
)

var telegramDC2 = map[string]bool{
	"149.154.167.35":        true,
	"149.154.167.41":        true,
	"149.154.167.50":        true,
	"149.154.167.51":        true,
	"149.154.167.151":       true,
	"149.154.167.222":       true,
	"2001:67c:4e8:f002::a":  true,
	"2001:67c:4e8:f002::b":  true,
	"2001:67c:4e8:f002::d":  true,
	"2001:67c:4e8:f002::e":  true,
	"2001:67c:4e8:f002::2a": true,
}

func telegramAlternate(host string) string {
	if ip := net.ParseIP(host); ip != nil && telegramDC2[ip.String()] {
		return telegramDC2Open
	}
	return ""
}

func (p *Proxy) detourFor(host string) string {
	if !p.cfg.TelegramDetour {
		return ""
	}
	alternate := telegramAlternate(host)
	if alternate == "" || !p.familyAllows(alternate) {
		return ""
	}
	return alternate
}

func (p *Proxy) dialDetour(ctx context.Context, host, alternate, port string) (winner, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.ConnectTimeout)
	defer cancel()
	dial := p.cfg.DetourDial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	type dialed struct {
		conn net.Conn
		path string
		err  error
	}
	results := make(chan dialed, 2)
	start := func(address, path string) {
		go func() {
			conn, err := dial(ctx, "tcp", net.JoinHostPort(address, port))
			results <- dialed{conn, path, err}
		}()
	}
	start(host, "Telegram direct")
	pending, alternateStarted := 1, false
	head := time.NewTimer(telegramHeadStart)
	defer head.Stop()
	var lastErr error
	for pending > 0 {
		select {
		case <-head.C:
		case r := <-results:
			pending--
			if r.err == nil {
				cancel()
				go func(losers int) {
					for range losers {
						if loser := <-results; loser.err == nil {
							_ = loser.conn.Close()
						}
					}
				}(pending)
				return winner{conn: r.conn, path: r.path}, nil
			}
			lastErr = r.err
		}
		if !alternateStarted && ctx.Err() == nil {
			alternateStarted = true
			pending++
			start(alternate, "Telegram open address")
		}
	}
	return winner{}, lastErr
}

func (p *Proxy) dialLocal(ctx context.Context, local []*upstreamState, host, port string) (winner, error) {
	if alternate := p.detourFor(host); alternate != "" {
		return p.dialDetour(ctx, host, alternate, port)
	}
	return p.dialInTurn(ctx, local, host, port)
}
