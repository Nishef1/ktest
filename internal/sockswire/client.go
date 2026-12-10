// Package sockswire owns the shared SOCKS5 CONNECT client handshake.
// Routing, address-family enforcement and listener policy belong to callers.
package sockswire

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// ReplyError preserves the RFC 1928 status for route failure classification.
type ReplyError struct{ Code byte }

func (e ReplyError) Error() string {
	return fmt.Sprintf("upstream CONNECT failed (reply %d)", e.Code)
}

// Connect is the client side: it sends the host as a name so the
// upstream resolves it (remote DNS), or as an address when it is an IP.
func Connect(c net.Conn, host, port string) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[0] != 5 || resp[1] != 0 {
		return errors.New("upstream refused SOCKS5 no-auth")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return errors.New("invalid port")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(append(req, 1), v4...)
		} else {
			req = append(append(req, 4), ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("invalid host name length")
		}
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(pn))
	if _, err := c.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != 5 || head[2] != 0 {
		return errors.New("invalid upstream SOCKS5 CONNECT reply header")
	}
	if head[1] != 0 {
		return ReplyError{Code: head[1]}
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		if l[0] == 0 {
			return errors.New("invalid upstream SOCKS5 empty reply address")
		}
		skip = int(l[0]) + 2
	default:
		return errors.New("bad upstream reply")
	}
	_, err = io.CopyN(io.Discard, c, int64(skip))
	return err
}

// Dial opens host:port through a SOCKS5 proxy at socksAddr.
func Dial(ctx context.Context, socksAddr, host, port string, timeout time.Duration) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(dctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := Connect(conn, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !stop() || dctx.Err() != nil {
		_ = conn.Close()
		return nil, dctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
