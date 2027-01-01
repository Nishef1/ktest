package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	Addr     string
	listener net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	channels atomic.Int64
}

func (s *Server) Channels() int64 { return s.channels.Load() }

func (s *Server) Stop() {
	_ = s.listener.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.conns {
		_ = conn.Close()
	}
}

func Start(t testing.TB, user, password string, allowed ssh.PublicKey) *Server {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	config := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, given []byte) (*ssh.Permissions, error) {
			if meta.User() == user && string(given) == password {
				return nil, nil
			}
			return nil, refused
		},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allowed != nil && meta.User() == user && bytes.Equal(key.Marshal(), allowed.Marshal()) {
				return nil, nil
			}
			return nil, refused
		},
	}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: listener.Addr().String(), listener: listener}
	t.Cleanup(s.Stop)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			go s.serve(conn, config)
		}
	}()
	return s
}

func (s *Server) serve(conn net.Conn, config *ssh.ServerConfig) {
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(requests)
	for offered := range channels {
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if offered.ChannelType() != "direct-tcpip" || ssh.Unmarshal(offered.ExtraData(), &target) != nil {
			_ = offered.Reject(ssh.UnknownChannelType, "")
			continue
		}
		go func() {
			remote, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
			if err != nil {
				_ = offered.Reject(ssh.ConnectionFailed, "")
				return
			}
			defer remote.Close()
			channel, requests, err := offered.Accept()
			if err != nil {
				return
			}
			defer channel.Close()
			s.channels.Add(1)
			go ssh.DiscardRequests(requests)
			go func() { _, _ = io.Copy(remote, channel); _ = remote.(*net.TCPConn).CloseWrite() }()
			_, _ = io.Copy(channel, remote)
		}()
	}
}
