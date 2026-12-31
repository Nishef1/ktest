package smartproxy

import (
	"net"
	"time"
)

const (
	deadIdle     = 3 * time.Second
	deadInterval = time.Second
	deadCount    = 3
	deadUnacked  = 6 * time.Second
	deadQuiet    = 20 * time.Second
	restIdle     = 45 * time.Second
	restInterval = 10 * time.Second
	deadMinRead  = 8 << 10
)

func watchPath(conn *net.TCPConn, active bool) {
	config := net.KeepAliveConfig{Enable: true, Idle: deadIdle, Interval: deadInterval, Count: deadCount}
	unacked := deadUnacked
	if !active {
		config.Idle, config.Interval = restIdle, restInterval
		unacked = 0
	}
	_ = conn.SetKeepAliveConfig(config)
	setUnackedTimeout(conn, unacked)
}

func (w *recordWatch) watch(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	w.tcp = tcp
	w.quiet = time.AfterFunc(deadQuiet, func() {
		if w.armed.CompareAndSwap(true, false) {
			watchPath(tcp, false)
		}
	})
	w.arm()
}

func (w *recordWatch) arm() {
	if w.tcp == nil {
		return
	}
	if w.armed.CompareAndSwap(false, true) {
		watchPath(w.tcp, true)
	}
	w.quiet.Reset(deadQuiet)
}

func (w *recordWatch) release() {
	if w.quiet != nil {
		w.quiet.Stop()
	}
}
