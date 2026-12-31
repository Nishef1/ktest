package pathmtu

import (
	"errors"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func dontFragment(network, _ string, raw syscall.RawConn) error {
	level, option, value := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE
	if strings.HasSuffix(network, "6") {
		level, option, value = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE
	}
	var result error
	if err := raw.Control(func(fd uintptr) {
		result = unix.SetsockoptInt(int(fd), level, option, value)
	}); err != nil {
		return err
	}
	return result
}

func tooLarge(err error) bool {
	return errors.Is(err, unix.EMSGSIZE)
}
