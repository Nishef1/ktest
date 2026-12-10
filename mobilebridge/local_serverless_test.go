package mobilebridge

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestServerlessSOCKSReadyRequiresARealSOCKS5Handshake(t *testing.T) {
	for _, valid := range []bool{false, true} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var hello [3]byte
			if _, err := io.ReadFull(conn, hello[:]); err == nil {
				if valid {
					_, _ = conn.Write([]byte{5, 0})
				} else {
					_, _ = conn.Write([]byte{0, 0})
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		got := serverlessSOCKSReady(ctx, listener.Addr().String())
		cancel()
		_ = listener.Close()
		<-finished
		if got != valid {
			t.Fatalf("valid=%v, SOCKS-ready=%v", valid, got)
		}
	}
}

// This is entirely loopback: validate the SOCKS5 UDP ASSOCIATE reply without
// sending DNS, QUIC or other network probes.
func TestServerlessSOCKSUDPReady(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		ok    bool
	}{
		{"ipv4", []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x45}, true},
		{"ipv6", append([]byte{5, 0, 0, 4}, append(make([]byte, 16), 0x23, 0x45)...), true},
		{"domain", []byte{5, 0, 0, 3, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x23, 0x45}, true},
		{"rejected", []byte{5, 7, 0, 1, 127, 0, 0, 1, 0x23, 0x45}, false},
		{"bad_version", []byte{4, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x45}, false},
		{"zero_port", []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}, false},
		{"short_reply", []byte{5, 0, 0, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer listener.Close()
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var hello [3]byte
				if _, err := io.ReadFull(conn, hello[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				var request [10]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil {
					return
				}
				if request != [10]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0} {
					return
				}
				_, _ = conn.Write(tc.reply)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			ok := serverlessSOCKSUDPReady(ctx, listener.Addr().String())
			cancel()
			_ = listener.Close()
			<-done
			if ok != tc.ok {
				t.Fatalf("udp association accepted=%v, want=%v", ok, tc.ok)
			}
		})
	}
}

func TestServerlessErrorTailIsBoundedAndRedactsPrivatePaths(t *testing.T) {
	var log serverlessErrorTail
	private, native := "/data/user/0/private", "/data/app/native"
	message := private + "/xray-profile.json " + native + "/libxray.so: bad config"
	_, _ = log.Write([]byte(message))
	got := log.summary(native, private)
	if strings.Contains(got, private) || strings.Contains(got, native) ||
		!strings.Contains(got, "[app-private]") || !strings.Contains(got, "[apk-native]") {
		t.Fatalf("unredacted native failure: %q", got)
	}
	_, _ = log.Write([]byte(strings.Repeat("x", 8192)))
	if got := log.summary(native, private); len(got) > 320 {
		t.Fatalf("unbounded native error: %d bytes", len(got))
	}
}
