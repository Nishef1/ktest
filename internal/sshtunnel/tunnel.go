package sshtunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type Options struct {
	Address    string
	User       string
	Password   string
	PrivateKey string
	Dial       DialFunc
	CheckHost  func(fingerprint string) error
}

type Tunnel struct {
	Addr     string
	listener net.Listener
	client   *ssh.Client
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	err      error
}

const (
	handshakeLimit = 15 * time.Second
	openLimit      = 15 * time.Second
	aliveEvery     = 20 * time.Second
	aliveLimit     = 15 * time.Second
)

func Start(ctx context.Context, o Options) (*Tunnel, error) {
	methods, err := o.methods()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeLimit)
	defer cancel()
	conn, err := o.Dial(ctx, "tcp", o.Address)
	if err != nil {
		return nil, fmt.Errorf("the SSH server did not answer: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	var hostErr error
	sshConn, channels, requests, err := ssh.NewClientConn(conn, o.Address, &ssh.ClientConfig{
		User: o.User, Auth: methods,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hostErr = o.CheckHost(ssh.FingerprintSHA256(key))
			return hostErr
		},
	})
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		switch {
		case hostErr != nil:
			return nil, hostErr
		case ctx.Err() != nil:
			return nil, errors.New("the SSH server did not answer in time")
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, errors.New("the SSH server refused this username, password or key")
		}
		return nil, fmt.Errorf("SSH: %w", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = sshConn.Close()
		return nil, err
	}
	t := &Tunnel{Addr: listener.Addr().String(), listener: listener, client: ssh.NewClient(sshConn, channels, requests), done: make(chan struct{})}
	go t.accept()
	go t.watch()
	go func() {
		_ = t.client.Wait()
		t.finish(errors.New("the SSH server closed the connection"))
	}()
	return t, nil
}

func (o Options) methods() ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if o.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(o.PrivateKey))
		var locked *ssh.PassphraseMissingError
		if errors.As(err, &locked) {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(o.PrivateKey), []byte(o.Password))
		}
		if err != nil {
			return nil, errors.New("the SSH private key cannot be read; check the key and its passphrase")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if o.Password != "" {
		methods = append(methods, ssh.Password(o.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = o.Password
			}
			return answers, nil
		}))
	}
	return methods, nil
}

func (t *Tunnel) finish(err error) {
	t.once.Do(func() {
		t.mu.Lock()
		t.err = err
		t.mu.Unlock()
		_ = t.listener.Close()
		_ = t.client.Close()
		close(t.done)
	})
}

func (t *Tunnel) Close() { t.finish(nil) }

func (t *Tunnel) Done() <-chan struct{} { return t.done }

func (t *Tunnel) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func (t *Tunnel) watch() {
	ticker := time.NewTicker(aliveEvery)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-ticker.C:
		}
		answered := make(chan error, 1)
		go func() {
			_, _, err := t.client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case err := <-answered:
			if err != nil {
				t.finish(errors.New("the SSH connection was lost"))
				return
			}
		case <-time.After(aliveLimit):
			t.finish(errors.New("the SSH server stopped answering"))
			return
		case <-t.done:
			return
		}
	}
}

func (t *Tunnel) accept() {
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			t.finish(err)
			return
		}
		go t.serve(conn)
	}
}

func (t *Tunnel) serve(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	target, code := readRequest(client)
	if target == "" {
		if code != 0 {
			reply(client, code)
		}
		return
	}
	_ = client.SetDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), openLimit)
	remote, err := t.client.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		reply(client, 5)
		return
	}
	defer remote.Close()
	if reply(client, 0) != nil {
		return
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, _ = io.Copy(remote, client)
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, remote)
	if half, ok := client.(*net.TCPConn); ok {
		_ = half.CloseWrite()
	}
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
	case <-t.done:
	}
}

func readRequest(c net.Conn) (string, byte) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return "", 0
	}
	if _, err := io.CopyN(io.Discard, c, int64(head[1])); err != nil {
		return "", 0
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", 0
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(c, request); err != nil || request[0] != 5 {
		return "", 0
	}
	size := 0
	switch request[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		one := make([]byte, 1)
		if _, err := io.ReadFull(c, one); err != nil {
			return "", 0
		}
		size = int(one[0])
	default:
		return "", 8
	}
	body := make([]byte, size+2)
	if _, err := io.ReadFull(c, body); err != nil {
		return "", 0
	}
	if request[1] != 1 {
		return "", 7
	}
	host := string(body[:size])
	if request[3] != 3 {
		host = net.IP(body[:size]).String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(body[size:])))), 0
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
