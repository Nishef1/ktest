package smartproxy

import (
	"errors"
	"io"
	"net"
	"sync"
)

type shapedHelloConn struct {
	net.Conn
	mu      sync.Mutex
	send    func(net.Conn, []byte) error
	pending []byte
	sent    bool
}

func (c *shapedHelloConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sent {
		return c.Conn.Write(p)
	}
	if len(c.pending)+len(p) > maxClientFlight {
		return 0, errors.New("wrapper ClientHello exceeds limit")
	}
	c.pending = append(c.pending, p...)
	for offset := 0; offset+5 <= len(c.pending); {
		n, err := handshakeRecordSize(c.pending[offset:])
		if err != nil {
			return 0, err
		}
		end := offset + 5 + n
		if end > len(c.pending) {
			break
		}
		if _, complete := clientHelloMessage(c.pending[:end]); complete {
			if _, _, valid := ParseClientHello(c.pending[:end]); !valid {
				return 0, errors.New("invalid wrapper ClientHello")
			}
			if err := c.send(c.Conn, c.pending[:end]); err != nil {
				return 0, err
			}
			if extra := c.pending[end:]; len(extra) > 0 {
				n, err := c.Conn.Write(extra)
				if err != nil {
					return 0, err
				}
				if n != len(extra) {
					return 0, io.ErrShortWrite
				}
			}
			c.pending, c.sent = nil, true
			break
		}
		offset = end
	}
	return len(p), nil
}
