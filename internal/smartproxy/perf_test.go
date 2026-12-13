package smartproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
)

func BenchmarkPipeRelay(b *testing.B) {
	for _, size := range []struct {
		name  string
		chunk int
	}{{"1KB", 1024}, {"16KB", 16 * 1024}} {
		b.Run(size.name, func(b *testing.B) {
			client, peer := net.Pipe()
			upstream, remote := net.Pipe()
			done := make(chan relayResult, 1)
			go func() { done <- pipe(client, upstream) }()
			defer func() {
				_ = peer.Close()
				_ = remote.Close()
				_ = client.Close()
				_ = upstream.Close()
				<-done
			}()
			payload := make([]byte, size.chunk)
			buf := make([]byte, size.chunk)
			written := make(chan error, 1)
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			go func() {
				for i := 0; i < b.N; i++ {
					if _, err := peer.Write(payload); err != nil {
						written <- err
						return
					}
				}
				written <- nil
			}()
			for i := 0; i < b.N; i++ {
				if _, err := io.ReadFull(remote, buf); err != nil {
					b.Fatal(err)
				}
			}
			if err := <-written; err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
		})
	}
}

func BenchmarkCountedReaderRead(b *testing.B) {
	payload := make([]byte, 16*1024)
	buf := make([]byte, len(payload))
	reader := bytes.NewReader(payload)
	var down atomic.Int64
	var last atomic.Int64
	r := countedReader{r: reader, n: &down, last: &last}
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader.Reset(payload)
		if n, err := r.Read(buf); err != nil || n != len(buf) {
			b.Fatalf("read %d: %v", n, err)
		}
	}
}

func BenchmarkSocksCommand(b *testing.B) {
	greeting := []byte{5, 1, 0}
	request := []byte{5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 0xBB}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		client, server := net.Pipe()
		done := make(chan bool, 1)
		go func() {
			command, host, port, err := socksCommand(server)
			_ = server.Close()
			done <- err == nil && command == 1 && host == "example.com" && port == "443"
		}()
		if _, err := client.Write(greeting); err != nil {
			_ = client.Close()
			b.Fatal(err)
		}
		var reply [2]byte
		if _, err := io.ReadFull(client, reply[:]); err != nil || reply != [2]byte{5, 0} {
			_ = client.Close()
			b.Fatalf("greeting %v: %v", reply, err)
		}
		if _, err := client.Write(request); err != nil {
			_ = client.Close()
			b.Fatal(err)
		}
		_ = client.Close()
		if !<-done {
			b.Fatal("SOCKS parser rejected the request")
		}
	}
}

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
