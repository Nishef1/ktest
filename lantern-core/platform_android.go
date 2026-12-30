package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/getlantern/radiance/vpn"
	"github.com/sagernet/sing-box/experimental/libbox"
)

const (
	interfaceName  = "default"
	interfaceIndex = 1
)

var errUnsupported = errors.New("not available in proxy mode")

type platform struct {
	restart   func() error
	mu        sync.Mutex
	listeners []libbox.InterfaceUpdateListener
}

func newPlatform(restart func() error) vpn.PlatformInterface {
	return &platform{restart: restart}
}

func (p *platform) StartDefaultInterfaceMonitor(l libbox.InterfaceUpdateListener) error {
	p.mu.Lock()
	p.listeners = append(p.listeners, l)
	p.mu.Unlock()
	l.UpdateDefaultInterface(interfaceName, interfaceIndex, false, false)
	return nil
}

func (p *platform) CloseDefaultInterfaceMonitor(l libbox.InterfaceUpdateListener) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.listeners {
		if x == l {
			p.listeners = append(p.listeners[:i], p.listeners[i+1:]...)
			break
		}
	}
	return nil
}

func localAddress(network, target string) (netip.Addr, bool) {
	conn, err := net.DialTimeout(network, target, time.Second)
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	return local.Addr().WithZone("").Unmap(), true
}

func (p *platform) GetInterfaces() (libbox.NetworkInterfaceIterator, error) {
	addresses := &list[string]{}
	if a, ok := localAddress("udp4", "1.1.1.1:53"); ok {
		addresses.items = append(addresses.items, netip.PrefixFrom(a, 24).String())
	}
	if a, ok := localAddress("udp6", "[2606:4700:4700::1111]:53"); ok {
		addresses.items = append(addresses.items, netip.PrefixFrom(a, 64).String())
	}
	return &list[*libbox.NetworkInterface]{items: []*libbox.NetworkInterface{{
		Index:     interfaceIndex,
		MTU:       1500,
		Name:      interfaceName,
		Addresses: addresses,
		Flags:     syscall.IFF_UP | syscall.IFF_RUNNING | syscall.IFF_BROADCAST | syscall.IFF_MULTICAST,
		Type:      libbox.InterfaceTypeOther,
		DNSServer: &list[string]{},
		Gateway:   &list[string]{},
	}}}, nil
}

type list[T string | *libbox.NetworkInterface] struct{ items []T }

func (l *list[T]) Len() int32    { return int32(len(l.items)) }
func (l *list[T]) HasNext() bool { return len(l.items) > 0 }
func (l *list[T]) Next() T {
	next := l.items[0]
	l.items = l.items[1:]
	return next
}

func (p *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (p *platform) AutoDetectInterfaceControl(int32) error      { return nil }
func (p *platform) UnderNetworkExtension() bool                 { return false }
func (p *platform) IncludeAllNetworks() bool                    { return false }
func (p *platform) UseProcFS() bool                             { return false }
func (p *platform) LocalDNSTransport() libbox.LocalDNSTransport { return nil }
func (p *platform) ReadWIFIState() *libbox.WIFIState            { return nil }
func (p *platform) ClearDNSCache()                              {}
func (p *platform) RegisterMyInterface(string)                  {}
func (p *platform) UsePlatformShell() bool                      { return false }
func (p *platform) UsePlatformBridge() bool                     { return false }
func (p *platform) TailscaleHostname() string                   { return "" }
func (p *platform) OpenTun(libbox.TunOptions) (int32, error)    { return 0, errUnsupported }
func (p *platform) SendNotification(*libbox.Notification) error { return nil }
func (p *platform) CancelNotification(string, int32) error      { return nil }
func (p *platform) CheckPlatformShell() error                   { return errUnsupported }
func (p *platform) RestartService() error                       { return p.restart() }
func (p *platform) PostServiceClose()                           {}

func (p *platform) FindConnectionOwner(int32, string, int32, string, int32) (*libbox.ConnectionOwner, error) {
	return nil, errUnsupported
}

func (p *platform) StartNeighborMonitor(libbox.NeighborUpdateListener) error { return errUnsupported }
func (p *platform) CloseNeighborMonitor(libbox.NeighborUpdateListener) error { return nil }

func (p *platform) OpenShellSession(*libbox.PlatformUser, string, libbox.StringIterator, string, int32, int32) (libbox.ShellSession, error) {
	return nil, errUnsupported
}

func (p *platform) LookupUser(string) (*libbox.PlatformUser, error) { return nil, errUnsupported }
func (p *platform) LookupSFTPServer() (string, error)               { return "", errUnsupported }
func (p *platform) ReadSystemSSHHostKey() (string, error)           { return "", errUnsupported }

func (p *platform) CreateBridge(*libbox.BridgeOptions) (libbox.BridgeSession, error) {
	return nil, errUnsupported
}
