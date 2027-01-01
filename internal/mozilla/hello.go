package mozilla

import (
	"bytes"
	"net"
	"time"
)

const helloPause = 8 * time.Millisecond

type splitHello struct {
	net.Conn
	name []byte
	sent bool
}

func (c *splitHello) Write(p []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(p)
	}
	c.sent = true
	at := bytes.Index(p, c.name)
	if at < 0 {
		return c.Conn.Write(p)
	}
	written := 0
	for _, end := range []int{1, at + len(c.name)/2, len(p)} {
		if end <= written {
			continue
		}
		n, err := c.Conn.Write(p[written:end])
		written += n
		if err != nil {
			return written, err
		}
		if written < len(p) {
			time.Sleep(helloPause)
		}
	}
	return written, nil
}
