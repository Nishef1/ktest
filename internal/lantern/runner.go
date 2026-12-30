package lantern

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/coreprocess"
)

// Options configures one managed Lantern subprocess.
type Options struct {
	Binary     string
	StateDir   string
	Country    string // optional 2-letter ISO code; empty/auto lets Lantern decide
	SOCKSAddr  string // optional; defaults to an ephemeral 127.0.0.1 port
	WaitBudget time.Duration
	Log        func(string)
}

// Instance represents a running Lantern subprocess owned by this process.
type Instance struct {
	Addr    string
	Country string
	Pinned  bool

	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	err    error
}

// Cancel terminates the subprocess asynchronously.
func (i *Instance) Cancel() {
	if i != nil && i.cancel != nil {
		i.cancel()
	}
}

// Stop terminates the subprocess and waits until it exits.
func (i *Instance) Stop() {
	if i == nil {
		return
	}
	i.Cancel()
	if i.done != nil {
		<-i.done
	}
}

// Err returns the process exit error after Done closes.
func (i *Instance) Err() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.err
}

// Done is closed when the subprocess has exited.
func (i *Instance) Done() <-chan struct{} {
	if i == nil {
		return nil
	}
	return i.done
}

// Start launches Lantern with a dedicated data directory, optional country
// pool pinning (with --fallback-auto), and waits until its local SOCKS5 port
// accepts TCP connections.
func Start(parent context.Context, opts Options) (*Instance, error) {
	if strings.TrimSpace(opts.Binary) == "" {
		return nil, errors.New("lantern binary is missing from this build")
	}
	if _, err := os.Stat(opts.Binary); err != nil {
		return nil, fmt.Errorf("lantern binary unavailable: %w", err)
	}
	if strings.TrimSpace(opts.StateDir) == "" {
		return nil, errors.New("lantern state directory is required")
	}
	logFn := opts.Log
	if logFn == nil {
		logFn = func(string) {}
	}
	country := NormalizeCountry(opts.Country)
	dataDir := filepath.Join(opts.StateDir, "lantern")
	if country != "" {
		dataDir = filepath.Join(opts.StateDir, "lantern-"+country)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}

	lists := NewListManager(opts.Binary, filepath.Join(opts.StateDir, "lantern-lists"), logFn)
	pinned := false
	if country != "" {
		pinned = lists.Prepare(parent, country, dataDir)
		if err := parent.Err(); err != nil {
			return nil, err
		}
		if !pinned {
			logFn("lantern: no " + country + " server returned right now; using automatic selection")
		}
	}

	deviceID, err := EnsureDeviceID(dataDir)
	if err != nil {
		return nil, err
	}

	addr := strings.TrimSpace(opts.SOCKSAddr)
	if addr == "" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		addr = ln.Addr().String()
		_ = ln.Close()
	}

	waitBudget := opts.WaitBudget
	if waitBudget <= 0 {
		waitBudget = 90 * time.Second
	}

	args := []string{
		"--data", dataDir,
		"--device-id", deviceID,
		"--locale", "fa-IR",
		"--timezone", "Asia/Tehran",
		"--log-level", "info",
		"--socks", addr,
		"--wait", fmt.Sprintf("%ds", int(waitBudget.Seconds())),
	}
	if pinned && country != "" {
		args = append(args, "--country", country, "--fallback-auto")
	}

	// parent only bounds startup: callers cancel it once the connection is up,
	// while the core has to keep running until Cancel or Stop.
	ctx, cancel := context.WithCancel(context.Background())
	stopStartupCancel := context.AfterFunc(parent, cancel)
	defer stopStartupCancel()
	cmd := coreprocess.Command(ctx, opts.Binary, args...)
	cmd.Dir = dataDir
	cmd.Env = append(os.Environ(), "HOME="+dataDir, "TMPDIR="+dataDir)

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	inst := &Instance{
		Addr:    addr,
		Country: country,
		Pinned:  pinned,
		cancel:  cancel,
		done:    make(chan struct{}),
	}

	go func() {
		defer pr.Close()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 4096), 64*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if country != "" && strings.HasPrefix(line, "@nd COUNTRY") && strings.Contains(line, "failed=") {
				lists.Forget(country)
			}
			logFn("lantern: " + line)
		}
	}()

	go func() {
		err := coreprocess.Run(cmd)
		_ = pw.Close()
		inst.mu.Lock()
		inst.err = err
		inst.mu.Unlock()
		close(inst.done)
	}()

	readyDeadline := time.Now().Add(waitBudget)
	for {
		select {
		case <-inst.done:
			if err := inst.Err(); err != nil {
				return nil, fmt.Errorf("lantern exited during startup: %w", err)
			}
			return nil, errors.New("lantern exited before opening its SOCKS port")
		case <-ctx.Done():
			inst.Stop()
			return nil, parent.Err()
		default:
		}
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			if !stopStartupCancel() {
				inst.Stop()
				return nil, parent.Err()
			}
			return inst, nil
		}
		if time.Now().After(readyDeadline) {
			inst.Stop()
			return nil, errors.New("lantern did not open its SOCKS port in time")
		}
		time.Sleep(150 * time.Millisecond)
	}
}
