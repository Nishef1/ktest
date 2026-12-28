//go:build linux

package packetdesync

import (
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
)

const (
	soZeroCopy  = 60        // SO_ZEROCOPY on Linux
	msgZeroCopy = 0x4000000 // MSG_ZEROCOPY on Linux
	msgErrQueue = 0x2000    // MSG_ERRQUEUE on Linux
	msgOOB      = 0x1       // MSG_OOB on Linux
)

// ZeroCopySupported reports whether the running Linux/Android kernel supports
// non-root SO_ZEROCOPY / MSG_ZEROCOPY (>= 4.19).
func ZeroCopySupported() bool {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	return KernelSupportsZeroCopy(string(data))
}

// SendZeroCopyDecoy sends a short-TTL exact-length decoy ClientHello using
// MSG_ZEROCOPY, immediately restores the original TTL, waits OverwriteDelay,
// and overwrites the pinned buffer in-place with the real ClientHello so kernel
// TCP retransmission delivers the real SNI. No root privileges are required on
// Linux/Android kernels >= 4.19.
func SendZeroCopyDecoy(conn *net.TCPConn, real []byte, cfg ZeroCopyConfig) error {
	if conn == nil {
		return errors.New("nil TCP connection")
	}
	if !ZeroCopySupported() {
		return ErrZeroCopyUnsupported
	}
	cfg = cfg.Normalized()
	decoy, err := BuildDecoyClientHello(real, cfg.DecoySNI)
	if err != nil {
		return err
	}
	isIPv6 := false
	if raddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && raddr.IP != nil && raddr.IP.To4() == nil {
		isIPv6 = true
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	buf := make([]byte, len(decoy))
	copy(buf, decoy)

	var sendErr error
	ctlErr := raw.Control(func(fd uintptr) {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soZeroCopy, 1); err != nil {
			sendErr = err
			return
		}
		level, opt := syscall.IPPROTO_IP, syscall.IP_TTL
		if isIPv6 {
			level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
		}
		origTTL, err := syscall.GetsockoptInt(int(fd), level, opt)
		if err != nil {
			origTTL = 64
		}
		if err := syscall.SetsockoptInt(int(fd), level, opt, cfg.DecoyTTL); err != nil {
			sendErr = err
			return
		}
		_, err = syscall.SendmsgN(int(fd), buf, nil, nil, msgZeroCopy)
		// Restore original TTL immediately even if SendmsgN returned an error.
		restoreErr := syscall.SetsockoptInt(int(fd), level, opt, origTTL)
		if err != nil {
			sendErr = err
			return
		}
		if restoreErr != nil {
			sendErr = restoreErr
			return
		}
	})
	if ctlErr != nil {
		return ctlErr
	}
	if sendErr != nil {
		return sendErr
	}

	// Wait briefly so the short-TTL decoy enters the wire before we overwrite
	// the pinned userspace buffer in-place for kernel TCP retransmission.
	time.Sleep(cfg.OverwriteDelay)
	copy(buf, real)

	// Asynchronously drain MSG_ERRQUEUE while keeping buf alive until the kernel
	// finishes referencing the zerocopy pages (or a bounded timeout elapses).
	go drainErrQueue(raw, buf, 5*time.Second)
	return nil
}

func drainErrQueue(raw syscall.RawConn, buf []byte, timeout time.Duration) {
	defer runtime.KeepAlive(buf)
	deadline := time.Now().Add(timeout)
	var scratch [64]byte
	var oob [256]byte
	for time.Now().Before(deadline) {
		drained := false
		_ = raw.Control(func(fd uintptr) {
			_, _, _, _, err := syscall.Recvmsg(int(fd), scratch[:], oob[:], msgErrQueue|syscall.MSG_DONTWAIT)
			if err == nil {
				drained = true
			}
		})
		if drained {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// SendOOBSplit writes the first byte of real with MSG_OOB (TCP urgent byte)
// followed by the remaining bytes, for IPv6 blacklist firewalls (oob.0).
func SendOOBSplit(conn *net.TCPConn, real []byte) error {
	if conn == nil {
		return errors.New("nil TCP connection")
	}
	if len(real) < 2 {
		_, err := conn.Write(real)
		return err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var oobErr error
	if err := raw.Control(func(fd uintptr) {
		_, oobErr = syscall.SendmsgN(int(fd), real[:1], nil, nil, msgOOB)
	}); err != nil {
		return err
	}
	if oobErr != nil {
		return oobErr
	}
	_, err = conn.Write(real[1:])
	return err
}
