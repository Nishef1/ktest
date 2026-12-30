//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

func claimSession() (release func(), err error) {
	name, err := windows.UTF16PtrFromString(`Local\ktest-connection-session`)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutex(nil, true, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, errAnotherSession
	}
	if err != nil {
		return func() {}, nil
	}
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h) }, nil
}
