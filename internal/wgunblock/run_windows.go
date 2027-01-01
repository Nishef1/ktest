package wgunblock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	watchPriority = 0
	flowPriority  = 100
	bufferSize    = 65535
	outboundBit   = 1 << 17
	maxPeers      = 32
	watchFilter   = "outbound and !loopback and ip and udp and udp.PayloadLength == 148 and udp.Payload[0] == 1 and udp.Payload[1] == 0 and udp.Payload[2] == 0 and udp.Payload[3] == 0"
)

type address struct {
	timestamp int64
	flags     uint32
	reserved  uint32
	data      [64]byte
}

type driver struct {
	open, recv, send, close *windows.Proc
}

func load(dir string) (driver, error) {
	dll, err := windows.LoadDLL(filepath.Join(dir, "WinDivert.dll"))
	if err != nil {
		return driver{}, err
	}
	var d driver
	for name, proc := range map[string]**windows.Proc{"WinDivertOpen": &d.open, "WinDivertRecv": &d.recv, "WinDivertSend": &d.send, "WinDivertClose": &d.close} {
		if *proc, err = dll.FindProc(name); err != nil {
			return driver{}, err
		}
	}
	return d, nil
}

func (d driver) handle(filter string, priority int) (uintptr, error) {
	text, err := windows.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	handle, _, callErr := d.open.Call(uintptr(unsafe.Pointer(text)), 0, uintptr(priority), 0)
	if handle == ^uintptr(0) {
		return 0, fmt.Errorf("WinDivert did not open (Administrator is required): %w", callErr)
	}
	return handle, nil
}

func (d driver) pump(handle uintptr, process func(packet []byte, outbound bool) ([][]byte, time.Duration)) {
	packet := make([]byte, bufferSize)
	for {
		var from address
		var length uint32
		ok, _, _ := d.recv.Call(handle, uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)), uintptr(unsafe.Pointer(&length)), uintptr(unsafe.Pointer(&from)))
		if ok == 0 {
			return
		}
		outs, hold := process(packet[:length], from.flags&outboundBit != 0)
		if hold > 0 {
			time.Sleep(hold)
		}
		for _, out := range outs {
			to := from
			var written uint32
			_, _, _ = d.send.Call(handle, uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&written)), uintptr(unsafe.Pointer(&to)))
		}
	}
}

func Run(ctx context.Context, driverDir, statePath string, note func(string)) error {
	d, err := load(driverDir)
	if err != nil {
		return err
	}
	watcher, err := d.handle(watchFilter, watchPriority)
	if err != nil {
		return err
	}
	engine := NewEngine(loadRotating(statePath), note)
	engine.persist = func(peers []netip.AddrPort) {
		if err := saveRotating(statePath, peers); err != nil {
			note(err.Error())
		}
	}
	var mu sync.Mutex
	var pumps sync.WaitGroup
	flows := map[netip.AddrPort]uintptr{}
	closed := false
	attach := func(peer netip.AddrPort) bool {
		mu.Lock()
		defer mu.Unlock()
		if _, known := flows[peer]; known || closed || len(flows) >= maxPeers {
			return false
		}
		filter := fmt.Sprintf("!loopback and udp and ((outbound and ip.DstAddr == %s and udp.DstPort == %d) or (inbound and ip.SrcAddr == %s and udp.SrcPort == %d))",
			peer.Addr(), peer.Port(), peer.Addr(), peer.Port())
		handle, err := d.handle(filter, flowPriority)
		if err != nil {
			note(err.Error())
			return false
		}
		flows[peer] = handle
		pumps.Go(func() {
			d.pump(handle, func(packet []byte, outbound bool) ([][]byte, time.Duration) {
				if outbound {
					return engine.Outbound(packet)
				}
				return [][]byte{engine.Inbound(packet)}, 0
			})
		})
		return true
	}
	pumps.Go(func() {
		d.pump(watcher, func(packet []byte, outbound bool) ([][]byte, time.Duration) {
			if found, ok := parse(packet); ok && attach(found.dst) {
				return engine.Outbound(packet)
			}
			return [][]byte{packet}, 0
		})
	})
	<-ctx.Done()
	mu.Lock()
	closed = true
	var errs []error
	for _, handle := range append([]uintptr{watcher}, values(flows)...) {
		if ok, _, callErr := d.close.Call(handle); ok == 0 {
			errs = append(errs, callErr)
		}
	}
	mu.Unlock()
	pumps.Wait()
	return errors.Join(append(errs, saveRotating(statePath, engine.Rotating()))...)
}

func values(flows map[netip.AddrPort]uintptr) []uintptr {
	out := make([]uintptr, 0, len(flows))
	for _, handle := range flows {
		out = append(out, handle)
	}
	return out
}
