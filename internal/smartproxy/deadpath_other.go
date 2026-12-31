//go:build !linux

package smartproxy

import (
	"net"
	"time"
)

func setUnackedTimeout(*net.TCPConn, time.Duration) {}
