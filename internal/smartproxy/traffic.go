package smartproxy

import (
	"net"
	"sync/atomic"
)

type clientTraffic struct {
	down, up atomic.Int64
}

type meteredConn struct {
	net.Conn
	traffic *clientTraffic
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.traffic.up.Add(int64(n))
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.traffic.down.Add(int64(n))
	return n, err
}

func (c *meteredConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

func (p *Proxy) Traffic() (down, up int64) {
	return p.traffic.down.Load(), p.traffic.up.Load()
}
