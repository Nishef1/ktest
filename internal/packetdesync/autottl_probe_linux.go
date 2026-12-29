//go:build linux

package packetdesync

import (
	"context"
	"net"
)

func defaultLiveTTLProbe(cfg LiveTTLProbeConfig) TTLProbeFunc {
	if !ZeroCopySupported() {
		return nil
	}
	cfg = cfg.Normalized()
	return func(ctx context.Context, ttl int) (bool, error) {
		return ProbeTTLWithSender(ctx, cfg, ttl, nil, func(conn net.Conn, realHello []byte, zcfg ZeroCopyConfig) error {
			tc, ok := conn.(*net.TCPConn)
			if !ok {
				return ErrZeroCopyUnsupported
			}
			return SendZeroCopyDecoy(tc, realHello, zcfg)
		})
	}
}
