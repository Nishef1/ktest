package systemtun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type tunLog struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *tunLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *tunLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func mappedAddress(conn *net.UDPConn, server netip.AddrPort) (netip.AddrPort, error) {
	request := make([]byte, 20)
	binary.BigEndian.PutUint16(request, 1)
	binary.BigEndian.PutUint32(request[4:], 0x2112A442)
	if _, err := rand.Read(request[8:]); err != nil {
		return netip.AddrPort{}, err
	}
	answer := make([]byte, 1500)
	for range 5 {
		if _, err := conn.WriteToUDPAddrPort(request, server); err != nil {
			return netip.AddrPort{}, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := conn.ReadFromUDPAddrPort(answer)
		if err != nil || n < 20 || !bytes.Equal(answer[8:20], request[8:]) {
			continue
		}
		for rest := answer[20:n]; len(rest) >= 4; {
			kind, size := binary.BigEndian.Uint16(rest), int(binary.BigEndian.Uint16(rest[2:]))
			if len(rest) < 4+size {
				break
			}
			if kind == 0x20 && size == 8 {
				port := binary.BigEndian.Uint16(rest[6:]) ^ 0x2112
				var ip [4]byte
				binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(rest[8:])^0x2112A442)
				return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
			}
			rest = rest[min(len(rest), 4+(size+3)/4*4):]
		}
	}
	return netip.AddrPort{}, errors.New("no STUN answer")
}

func routeIndex(t *testing.T, address netip.Addr) int {
	t.Helper()
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: address.As4()}, &index); err != nil {
		t.Fatal(err)
	}
	return int(index)
}

func TestLiveCarrierSurvivesTheTunnel(t *testing.T) {
	cores := os.Getenv("KTEST_TUN_CORES")
	if cores == "" {
		t.Skip("set KTEST_TUN_CORES on a disposable Windows machine")
	}
	nic, _, err := PhysicalNetwork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	physical, err := net.InterfaceByName(nic)
	if err != nil {
		t.Fatal(err)
	}
	found, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", "stun.l.google.com")
	if err != nil {
		t.Fatal(err)
	}
	server := netip.AddrPortFrom(found[0].Unmap(), 19302)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, excluded := range []bool{false, true} {
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			t.Fatal(err)
		}
		before, err := mappedAddress(conn, server)
		if err != nil {
			t.Fatal("before the tunnel:", err)
		}
		options := Options{SocksPort: 10899, PhysicalNIC: nic, DirectProcessPaths: []string{self}, UDP: true}
		if excluded {
			options.CarrierAddresses = []netip.Addr{server.Addr()}
		}
		ctx, stop := context.WithCancel(t.Context())
		log := &tunLog{}
		ended := make(chan error, 1)
		go func() { ended <- StartSystem(ctx, cores, options, log) }()
		var adapter *net.Interface
		for deadline := time.Now().Add(15 * time.Second); adapter == nil && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if item, err := net.InterfaceByName("ktest-tun"); err == nil && item.Flags&net.FlagUp != 0 && routeIndex(t, netip.MustParseAddr("203.0.113.1")) == item.Index {
				adapter = item
			}
		}
		if adapter == nil {
			stop()
			t.Fatal("the adapter did not take the default route:", log)
		}
		after, err := mappedAddress(conn, server)
		t.Logf("excluded=%v kept=%v error=%v", excluded, after == before, err)
		if excluded {
			if err != nil || after != before {
				t.Errorf("the live carrier changed its path: %v", err)
			}
			if got := routeIndex(t, server.Addr()); got != physical.Index {
				t.Errorf("the carrier goes through interface %d", got)
			}
		}
		if got := routeIndex(t, netip.MustParseAddr("162.159.198.2")); got != physical.Index {
			t.Errorf("WARP goes through interface %d", got)
		}
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
		_ = conn.Close()
	}
}
