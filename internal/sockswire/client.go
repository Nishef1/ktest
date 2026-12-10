// Package sockswire owns the shared SOCKS5 client handshake.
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

// Negotiate selects SOCKS5 no-authentication on a connection with a deadline.
func Negotiate(c net.Conn) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp != [2]byte{5, 0} {
		return errors.New("upstream refused SOCKS5 no-auth")
	}
	return nil
}

// Connect sends a name for remote DNS, or a numeric destination address.
func Connect(c net.Conn, host, port string) error {
	if err := Negotiate(c); err != nil {
		return err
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
	_, err = readReply(c)
	return err
}

// BindReply retains the address type: callers must never resolve a domain
// reply as a way to bypass numeric-loopback-only relay policy.
type BindReply struct {
	IP   net.IP
	Name string
	Port int
}

func readReply(c net.Conn) (BindReply, error) {
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return BindReply{}, err
	}
	if head[0] != 5 || head[2] != 0 {
		return BindReply{}, errors.New("invalid upstream SOCKS5 reply header")
	}
	if head[1] != 0 {
		return BindReply{}, ReplyError{Code: head[1]}
	}
	var size int
	switch head[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return BindReply{}, err
		}
		if length[0] == 0 {
			return BindReply{}, errors.New("invalid upstream SOCKS5 empty reply address")
		}
		size = int(length[0])
	default:
		return BindReply{}, errors.New("bad upstream reply")
	}
	data := make([]byte, size+2)
	if _, err := io.ReadFull(c, data); err != nil {
		return BindReply{}, err
	}
	reply := BindReply{Port: int(binary.BigEndian.Uint16(data[size:]))}
	if head[3] == 3 {
		reply.Name = string(data[:size])
	} else {
		reply.IP = net.IP(data[:size])
	}
	return reply, nil
}

// Associate requests a UDP relay. It sends no destination datagrams.
// The caller owns the control connection and validates the returned endpoint.
func Associate(c net.Conn) (BindReply, error) {
	if err := Negotiate(c); err != nil {
		return BindReply{}, err
	}
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return BindReply{}, err
	}
	reply, err := readReply(c)
	if err == nil && reply.Port == 0 {
		err = errors.New("invalid UDP relay port")
	}
	return reply, err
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
