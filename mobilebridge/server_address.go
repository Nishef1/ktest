package mobilebridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/edges"
	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/sockswire"
)

const (
	addressProbeTime = 2500 * time.Millisecond
	addressBudget    = 8 * time.Second
	addressHeadStart = 500 * time.Millisecond
	addressWorkers   = 20
	addressSamples   = 60
	addressMemory    = 8
	refusalLimit     = 4
	dialStagger      = 250 * time.Millisecond
)

type contextDial func(ctx context.Context, network, address string) (net.Conn, error)

type addressBook struct {
	mu    sync.Mutex
	edges []netip.Addr
}

var (
	knownEdges       addressBook
	savedAddressesMu sync.Mutex
)

func (b *addressBook) add(address netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.edges = slices.DeleteFunc(b.edges, func(a netip.Addr) bool { return a == address })
	b.edges = append([]netip.Addr{address}, b.edges...)
	b.edges = b.edges[:min(len(b.edges), addressMemory)]
}

func (b *addressBook) offer(measured []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, text := range measured {
		if len(b.edges) >= addressMemory {
			return
		}
		if address, err := netip.ParseAddr(text); err == nil && !slices.Contains(b.edges, address) {
			b.edges = append(b.edges, address)
		}
	}
}

func (b *addressBook) list() []netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.edges)
}

func throughSOCKS(carrier string) contextDial {
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return sockswire.Dial(ctx, carrier, host, port, 12*time.Second)
	}
}

type serverRefusal struct {
	status int
	final  bool
}

func (r *serverRefusal) Error() string {
	if r.status == http.StatusTooManyRequests {
		return "This server has used up its limit (HTTP 429). Its owner has to renew it, or wait for the next day"
	}
	return fmt.Sprintf("The CDN answers, but the server behind it does not (HTTP %d)", r.status)
}

func cdnCandidates() []netip.Addr {
	out := knownEdges.list()
	samples, _ := edges.CloudflareCandidates(addressSamples)
	for _, text := range append(smartproxy.CloudflareEdges(), samples...) {
		if address, err := netip.ParseAddr(text); err == nil {
			out = append(out, address)
		}
	}
	return out
}

func probeAddress(ctx context.Context, dial contextDial, server serverlist.Server, address netip.AddrPort, cdn bool) error {
	ctx, cancel := context.WithTimeout(ctx, addressProbeTime)
	defer cancel()
	conn, err := dial(ctx, "tcp", address.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	name := server.ServerName()
	if server.Security == "tls" {
		secure := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: !cdn || name == "", RootCAs: connectiondns.Roots(), NextProtos: []string{"http/1.1"}})
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = secure
	}
	if !cdn {
		return nil
	}
	host, _, _ := strings.Cut(server.Host, ",")
	if host == "" {
		host = name
	}
	path := server.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address.String(), nil)
	if err != nil {
		return err
	}
	request.Host, request.URL.Opaque = host, path
	if server.Network == "ws" || server.Network == "httpupgrade" {
		request.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
	}
	if err := request.Write(conn); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	switch code := response.StatusCode; {
	case code == http.StatusTooManyRequests:
		return &serverRefusal{status: code, final: true}
	case code >= 500:
		return &serverRefusal{status: code}
	case code == http.StatusForbidden || code == http.StatusConflict || code == http.StatusMisdirectedRequest:
		return fmt.Errorf("this address answered %d", code)
	}
	return nil
}

type addressPlan struct {
	own      []netip.AddrPort
	edges    []netip.AddrPort
	edgePort uint16
	cdn      bool
}

func planAddresses(server serverlist.Server, own, behind []netip.Addr) addressPlan {
	port := uint16(server.Port)
	plan := addressPlan{own: withPort(own, port)}
	if !server.CDNTransport() {
		return plan
	}
	onEdge := slices.ContainsFunc(own, smartproxy.CloudflareAddress)
	if !onEdge && !slices.ContainsFunc(behind, smartproxy.CloudflareAddress) {
		return plan
	}
	plan.cdn, plan.edgePort = true, port
	allowed := []uint16{443, 2053, 2083, 2087, 2096, 8443}
	if server.Security != "tls" {
		allowed = []uint16{80, 8080, 8880, 2052, 2082, 2086, 2095}
	}
	if !slices.Contains(allowed, port) {
		plan.edgePort = allowed[0]
	}
	if !onEdge {
		plan.edges = withPort(behind, plan.edgePort)
	}
	return plan
}

func withPort(addresses []netip.Addr, port uint16) []netip.AddrPort {
	out := make([]netip.AddrPort, len(addresses))
	for i, address := range addresses {
		out[i] = netip.AddrPortFrom(address, port)
	}
	return out
}

func findAddress(ctx context.Context, dial contextDial, server serverlist.Server, plan addressPlan) (netip.AddrPort, error) {
	if len(plan.own) < 2 && !plan.cdn {
		return netip.AddrPort{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, addressBudget)
	defer cancel()
	var mu sync.Mutex
	var found netip.AddrPort
	var answered error
	refusals := 0
	slots := make(chan struct{}, addressWorkers)
	tried := map[netip.AddrPort]bool{}
	settle := func(address netip.AddrPort, err error) {
		mu.Lock()
		defer mu.Unlock()
		if found.IsValid() {
			return
		}
		var refused *serverRefusal
		switch {
		case err == nil:
			found = address
			cancel()
		case errors.As(err, &refused):
			answered = err
			if refusals++; refused.final || refusals >= refusalLimit {
				cancel()
			}
		}
	}
	try := func(group *sync.WaitGroup, addresses []netip.AddrPort) {
		for _, address := range addresses {
			if tried[address] {
				continue
			}
			tried[address] = true
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			group.Go(func() {
				defer func() { <-slots }()
				settle(address, probeAddress(ctx, dial, server, address, plan.cdn))
			})
		}
	}
	var first, rest sync.WaitGroup
	try(&first, plan.own)
	if plan.cdn {
		failed := make(chan struct{})
		go func() { first.Wait(); close(failed) }()
		select {
		case <-failed:
		case <-time.After(addressHeadStart):
		}
		try(&rest, append(slices.Clone(plan.edges), withPort(cdnCandidates(), plan.edgePort)...))
	}
	first.Wait()
	rest.Wait()
	if found.IsValid() {
		if plan.cdn && !slices.Contains(plan.own, found) {
			knownEdges.add(found.Addr())
		}
		return found, nil
	}
	return netip.AddrPort{}, answered
}

func savedAddressesPath(privateDir string) string {
	return filepath.Join(privateDir, "servers", "addresses.json")
}

func loadSavedAddresses(privateDir string) map[string]netip.AddrPort {
	savedAddressesMu.Lock()
	defer savedAddressesMu.Unlock()
	saved := map[string]netip.AddrPort{}
	if raw, err := os.ReadFile(savedAddressesPath(privateDir)); err == nil && json.Unmarshal(raw, &saved) != nil {
		return map[string]netip.AddrPort{}
	}
	return saved
}

func saveAddresses(privateDir string, found map[string]netip.AddrPort) error {
	saved := loadSavedAddresses(privateDir)
	changed := false
	for id, address := range found {
		changed = changed || saved[id] != address
		saved[id] = address
	}
	if !changed {
		return nil
	}
	savedAddressesMu.Lock()
	defer savedAddressesMu.Unlock()
	if len(saved) > 500 {
		saved = found
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	target := savedAddressesPath(privateDir)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	file, err := privateFile(filepath.Dir(target), "addresses-*.tmp", raw)
	if err != nil {
		return err
	}
	if err := os.Rename(file, target); err != nil {
		_ = os.Remove(file)
		return err
	}
	return nil
}

func raceDial(ctx context.Context, dial contextDial, network string, addresses []netip.Addr, port string) (net.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("this server has no address")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(addresses))
	started, ended := 0, 0
	start := func() {
		address := net.JoinHostPort(addresses[started].String(), port)
		started++
		go func() {
			conn, err := dial(ctx, network, address)
			results <- result{conn, err}
		}()
	}
	start()
	next := time.NewTicker(dialStagger)
	defer next.Stop()
	var last error
	for {
		select {
		case <-next.C:
			if started < len(addresses) {
				start()
			}
		case r := <-results:
			ended++
			if r.err == nil {
				left := started - ended
				go func() {
					for range left {
						if late := <-results; late.conn != nil {
							_ = late.conn.Close()
						}
					}
				}()
				return r.conn, nil
			}
			last = r.err
			if started < len(addresses) {
				start()
			} else if ended == started {
				return nil, last
			}
		}
	}
}
