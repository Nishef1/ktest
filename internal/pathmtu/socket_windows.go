package pathmtu

import (
	"errors"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	ipDontFragment   = 14
	ipv6DontFragment = 14
)

func dontFragment(network, _ string, raw syscall.RawConn) error {
	level, option := windows.IPPROTO_IP, ipDontFragment
	if strings.HasSuffix(network, "6") {
		level, option = windows.IPPROTO_IPV6, ipv6DontFragment
	}
	var result error
	if err := raw.Control(func(fd uintptr) {
		result = windows.SetsockoptInt(windows.Handle(fd), level, option, 1)
	}); err != nil {
		return err
	}
	return result
}

func tooLarge(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE)
}
