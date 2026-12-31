//go:build !linux && !windows

package pathmtu

import (
	"errors"
	"syscall"
)

func dontFragment(string, string, syscall.RawConn) error {
	return errors.New("this system cannot measure the path MTU")
}

func tooLarge(error) bool {
	return false
}
