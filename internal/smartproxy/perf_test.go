package smartproxy

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
)

// These benchmarks cover the paths that run for every byte or every
// connection, so a regression here is felt by the user on every request.

// benchEcho serves one accepted connection by copying it back.
func benchEcho(t testing.TB, l net.Listener) {
	t.Helper()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
}

// BenchmarkPipeRelay measures the relay data path for a bulk transfer. This is
// what moves video and downloads; io.Copy buffer sizing and the per-read
// activity counters both live here.
func BenchmarkPipeRelay(b *testing.B) {
	for _, size := range []struct {
		name  string
		chunk int
	}{{"small/1KB", 1024}, {"mtu/16KB", 16 * 1024}} {
		b.Run(size.name, func(b *testing.B) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()
			payload := make([]byte, size.chunk)
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				client, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					b.Fatal(err)
				}
				server, err := ln.Accept()
				if err != nil {
					b.Fatal(err)
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = client.Write(payload)
					_ = client.Close()
				}()
				buf := make([]byte, size.chunk)
				if _, err := io.ReadFull(server, buf); err != nil && err != io.EOF {
					b.Fatal(err)
				}
				_ = server.Close()
				<-done
				_ = client.Close()
			}
		})
	}
}

// BenchmarkCountedReaderRead isolates the per-Read bookkeeping added on top of
// a plain connection read: byte counters plus activity timestamps.
func BenchmarkCountedReaderRead(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	benchEcho(b, ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 16*1024)
	go func() {
		for {
			if _, err := conn.Write(payload); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 16*1024)
	var down atomic.Int64
	var last atomic.Int64
	r := countedReader{r: conn, n: &down, last: &last}
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Read(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSocksCommand measures the greeting plus request parse that every
// new proxied connection pays before its first byte.
func BenchmarkSocksCommand(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	greeting := []byte{5, 1, 0}
	request := []byte{5, 1, 0, 3, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 0xBB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		server, err := ln.Accept()
		if err != nil {
			b.Fatal(err)
		}
		if _, err := client.Write(greeting); err != nil {
			b.Fatal(err)
		}
		reply := make([]byte, 2)
		if _, err := io.ReadFull(server, reply); err != nil {
			b.Fatal(err)
		}
		if _, err := client.Write(request); err != nil {
			b.Fatal(err)
		}
		head := make([]byte, 1)
		if _, err := io.ReadFull(server, head); err != nil {
			b.Fatal(err)
		}
		_ = client.Close()
		_ = server.Close()
	}
}

// BenchmarkSocksConnectRoundTrip measures a full client-side SOCKS handshake
// against a real listener, which is what the app and the browser pay per
// connection.
func BenchmarkSocksConnectRoundTrip(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	benchEcho(b, ln)
	p, err := New(Config{Upstreams: []Upstream{{Name: "plain", Addr: ln.Addr().String()}}})
	if err != nil {
		b.Fatal(err)
	}
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, srv) }()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		if err := socksConnect(c, host, port); err != nil {
			b.Fatal(err)
		}
		_ = c.Close()
	}
}

// BenchmarkOrder measures the per-CONNECT upstream ordering, which runs for
// every connection the proxy accepts.
func BenchmarkOrder(b *testing.B) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := p.order("www.example.com", "443"); len(got) == 0 {
			b.Fatal("no upstreams ordered")
		}
	}
}

// BenchmarkBogus measures the reserved-address filter applied to every
// resolved address.
func BenchmarkBogus(b *testing.B) {
	addrs := []string{"142.250.72.14", "10.0.0.5", "100.64.1.1", "203.0.113.9", "fe80::1", "::1"}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, net.ParseIP(a))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, ip := range ips {
			if Bogus(ip) {
				continue
			}
		}
	}
}

// BenchmarkFamilyTarget measures destination family resolution, which runs for
// every connection while a single-family policy is selected.
func BenchmarkFamilyTarget(b *testing.B) {
	p, err := New(Config{
		Upstreams:         []Upstream{{Name: "plain"}},
		DestinationFamily: "ipv4",
		Resolve: func(_ context.Context, _ string) ([]string, error) {
			return []string{"10.0.0.5", "142.250.72.14"}, nil
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err := p.familyTarget(ctx, "www.example.com")
		if err != nil {
			b.Fatal(err)
		}
		if got != "142.250.72.14" {
			b.Fatalf("got %q", got)
		}
	}
}
