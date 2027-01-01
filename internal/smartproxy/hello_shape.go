package smartproxy

import "net"

func ShapeHello(conn net.Conn, send func(net.Conn, []byte) error) net.Conn {
	return &shapedHelloConn{Conn: conn, send: send}
}
