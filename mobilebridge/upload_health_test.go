package mobilebridge

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestAnExitThatCarriesNothingIsRejected(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 512)
				if _, err := conn.Read(buf); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				if _, err := conn.Read(buf); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	if err := verifyExitUploadHealth(context.Background(), listener.Addr().String(), aether.Profile{Label: "dead"}); err == nil {
		t.Fatal("a tunnel that carries no data was accepted")
	}
}
