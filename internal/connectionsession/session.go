package connectionsession

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/Nishef1/ktest/internal/httpproxy"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

type Session struct {
	Proxy       *smartproxy.Proxy
	SOCKS       net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	listeners   []net.Listener
	err         error
	wg          sync.WaitGroup
	historyDone chan struct{}
}

func Start(parent context.Context, proxy *smartproxy.Proxy, address string) (*Session, error) {
	return StartWith(parent, proxy, address, smartproxy.ListenerPolicy{})
}

func StartWith(parent context.Context, proxy *smartproxy.Proxy, address string, policy smartproxy.ListenerPolicy) (*Session, error) {
	if proxy == nil {
		return nil, errors.New("connection requires a Go proxy")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Session{Proxy: proxy, SOCKS: listener, ctx: ctx, cancel: cancel, listeners: []net.Listener{listener}, historyDone: make(chan struct{})}
	s.serve("SOCKS", listener, func() error { return proxy.ServeWith(ctx, listener, policy) })
	go proxy.Warm(ctx)
	go func() {
		defer close(s.historyDone)
		proxy.MaintainHistory(ctx, func() {
			s.mu.Lock()
			s.mu.Unlock()
			s.wg.Wait()
		})
	}()
	return s, nil
}

func (s *Session) serve(name string, listener net.Listener, run func() error) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer listener.Close()
		err := run()
		if s.ctx.Err() == nil {
			if err == nil {
				err = errors.New("listener stopped unexpectedly")
			}
			s.mu.Lock()
			if s.err == nil {
				s.err = fmt.Errorf("%s: %w", name, err)
			}
			s.mu.Unlock()
			s.cancel()
		}
	}()
}

func (s *Session) listen(address, name string, run func(net.Listener) error) (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	s.listeners = append(s.listeners, listener)
	s.serve(name, listener, func() error { return run(listener) })
	return listener, nil
}

func (s *Session) StartSOCKS(address string, policy smartproxy.ListenerPolicy) (string, error) {
	listener, err := s.listen(address, "SOCKS", func(l net.Listener) error { return s.Proxy.ServeWith(s.ctx, l, policy) })
	if err != nil {
		return "", err
	}
	return listener.Addr().String(), nil
}

func (s *Session) StartShared(address string, run func(context.Context, net.Listener) error) (string, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return "", nil, err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(done)
		defer cancel()
		defer listener.Close()
		_ = run(ctx, listener)
	}()
	return listener.Addr().String(), func() {
		cancel()
		_ = listener.Close()
		<-done
	}, nil
}

func (s *Session) StartHTTP(address string, dial func(context.Context, string, string) (net.Conn, error)) (string, error) {
	bridge := &httpproxy.Server{Upstream: s.SOCKS.Addr().String(), Dial: dial}
	listener, err := s.listen(address, "HTTP", func(l net.Listener) error { return bridge.Serve(s.ctx, l) })
	if err != nil {
		return "", err
	}
	return listener.Addr().String(), nil
}

func (s *Session) Done() <-chan struct{} { return s.ctx.Done() }

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) Stop() {
	s.cancel()
	s.mu.Lock()
	for _, listener := range s.listeners {
		_ = listener.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	<-s.historyDone
}
