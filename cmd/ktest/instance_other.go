//go:build !windows

package main

import (
	"errors"
	"net"
	"syscall"
)

func claimSession() (release func(), err error) {
	l, err := net.Listen("tcp4", "127.0.0.1:10799")
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, errAnotherSession
	}
	if err != nil {
		return func() {}, nil
	}
	return func() { l.Close() }, nil
}
