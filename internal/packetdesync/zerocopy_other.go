//go:build !linux

package packetdesync

import "net"

// ZeroCopySupported always returns false on non-Linux operating systems.
func ZeroCopySupported() bool { return false }

// OOBSupported always returns false on non-Linux operating systems.
func OOBSupported() bool { return false }

// SendZeroCopyDecoy returns ErrZeroCopyUnsupported on non-Linux platforms so
// callers can cleanly fall back to ordinary ClientHello delivery.
func SendZeroCopyDecoy(_ *net.TCPConn, _ []byte, _ ZeroCopyConfig) error {
	return ErrZeroCopyUnsupported
}

// SendOOBSplit returns ErrZeroCopyUnsupported on non-Linux platforms.
func SendOOBSplit(_ *net.TCPConn, _ []byte) error {
	return ErrZeroCopyUnsupported
}
