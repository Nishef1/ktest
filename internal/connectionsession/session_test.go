package connectionsession

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestListenerFailureStopsWholeSessionAndClosesStreams(t *testing.T) {
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	session, err := Start(context.Background(), proxy, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop()
	httpAddress, err := session.StartHTTP("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("tcp", httpAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = session.SOCKS.Close() // reproduce a failed core listener
	select {
	case <-session.Done():
	case <-time.After(time.Second):
		t.Fatal("HTTP survived failed SOCKS listener")
	}
	session.Stop()
	if session.Err() == nil {
		t.Fatal("lost failure cause")
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("existing stream survived session failure")
	}
	if _, err := session.StartProbes(); err == nil {
		t.Fatal("stopped session reopened a listener")
	}
}

func TestRepeatedSessionStopClosesAcceptedSOCKSClients(t *testing.T) {
	for i := 0; i < 20; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
			if err != nil {
				t.Fatal(err)
			}
			s, err := Start(context.Background(), p, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			address := s.SOCKS.Addr().String()
			client, err := net.DialTimeout("tcp", address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var greeting [2]byte
			if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
				t.Fatalf("SOCKS handshake: %v, %v", greeting, err)
			}
			// Leave an accepted handler blocked on the next SOCKS command.
			s.Stop()
			s.Stop()
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := client.Read(make([]byte, 1)); err == nil {
				t.Fatal("accepted client survived stop")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("accepted client was not closed before the deadline")
			}
			if c, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
				c.Close()
				t.Fatal("SOCKS listener survived stop")
			}
		})
	}
}

func TestConcurrentListenerRegistrationAndStop(t *testing.T) {
	for i := 0; i < 20; i++ {
		p, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
		if err != nil {
			t.Fatal(err)
		}
		s, err := Start(context.Background(), p, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = s.StartHTTP("127.0.0.1:0", nil)
			_, _ = s.StartProbes()
		}()
		s.Stop()
		<-done
		s.Stop()
		for _, l := range s.listeners {
			c, err := net.DialTimeout("tcp", l.Addr().String(), 100*time.Millisecond)
			if err == nil {
				_ = c.Close()
				t.Fatal("listener survived concurrent stop")
			}
		}
	}
}
