package quickcheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Result is application-level reachability, not an assertion that the public IP
// changed or that all destinations are accessible.
type Result struct {
	Target    string
	Status    int
	Success   bool
	Detail    string
	Reachable bool // verified HTTPS returned an HTTP status, including a refusal
	Skipped   bool // shared startup budget ended before this target was attempted
	Took      time.Duration
	BodyBytes int64
}

type Target struct {
	Name, URL, Method string
	Want              int // zero accepts 2xx/3xx as a connectivity check, never a login check
	// Read is how much of the body must arrive; zero means 4 KiB. Some filters
	// let a handshake and the first packets through and then stop the
	// download, which only a larger read notices.
	Read int64
}

// No account/AI domains: direct controls must never contact those services.
func Targets() []Target {
	return []Target{
		{"YouTube", "https://www.youtube.com/generate_204", http.MethodGet, 204, 0},
		{"Google", "https://www.google.com/generate_204", http.MethodGet, 204, 0},
		{"Instagram", "https://www.instagram.com/", http.MethodHead, 0, 0},
		{"Telegram", "https://telegram.org/", http.MethodHead, 0, 0},
		{"Telegram Web", "https://web.telegram.org/a/", http.MethodHead, 0, 0},
		{"TikTok", "https://www.tiktok.com/", http.MethodHead, 0, 0},
		{"Discord", "https://discord.com/", http.MethodHead, 0, 0},
		{"X", "https://x.com/", http.MethodHead, 0, 0},
	}
}

// SiteTargets is the check a connected session runs on itself. Unlike Targets
// it downloads whole small files for the sites a filter cuts mid-transfer, so a
// route that only gets a handshake through fails here, and the proxy moves on
// to the next one.
func SiteTargets() []Target {
	out := Targets()
	for i := range out {
		if out[i].Name == "X" {
			out[i].Method, out[i].Read = http.MethodGet, 64<<10
		}
	}
	// About 63 KiB from a stable address, more than a stalled TLS record cut
	// lets through.
	return append(out, Target{Name: "YouTube images", URL: "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg",
		Method: http.MethodGet, Read: 128 << 10})
}

func Run(ctx context.Context, socksPort int, timeout time.Duration) []Result {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return runWithTLS(ctx, http.ProxyURL(proxy), timeout, nil, Targets())
}

// RunSites runs SiteTargets through the local SOCKS listener. A non-nil config
// lets the check trust the session's own constrained fronting CA; nil keeps the
// system certificate checks. No other application's trust changes.
func RunSites(ctx context.Context, socksPort int, timeout time.Duration, config *tls.Config) []Result {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return runWithTLS(ctx, http.ProxyURL(proxy), timeout, config, SiteTargets())
}

// RunDirect verifies ordinary-site controls without an HTTP/SOCKS proxy.
// The caller must account for any VPN/TUN already installed on the machine.
func RunDirect(ctx context.Context, timeout time.Duration) []Result {
	return run(ctx, nil, timeout)
}

func run(ctx context.Context, proxyFn func(*http.Request) (*url.URL, error), timeout time.Duration) []Result {
	return runWithTLS(ctx, proxyFn, timeout, nil, Targets())
}

func runWithTLS(ctx context.Context, proxyFn func(*http.Request) (*url.URL, error), timeout time.Duration, config *tls.Config, targets []Target) []Result {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	if config == nil {
		config = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		config = config.Clone()
	}
	transport := &http.Transport{
		Proxy:                  proxyFn,
		TLSClientConfig:        config,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	return runTargets(ctx, client, targets, timeout)
}

// Three workers share one overall budget. A slow target cannot serialize the
// checks or add a full timeout for every extra site. GET bodies are capped at
// the target's Read; the others use HEAD, no cookies and no redirect following.
func runTargets(parent context.Context, client *http.Client, targets []Target, budget time.Duration) []Result {
	probeClient := *client
	probeClient.Jar = nil
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &probeClient
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	out := make([]Result, len(targets))
	jobs := make(chan int, len(targets))
	for i, target := range targets {
		out[i] = Result{Target: target.Name, Skipped: true, Detail: "not checked: shared probe budget ended"}
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	workers := min(3, len(targets))
	if workers == 0 {
		return out
	}
	// Reserve time for every wave. Otherwise three silent first requests can
	// consume the entire shared budget and later sites never get an attempt.
	perTarget := budget / time.Duration((len(targets)+workers-1)/workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				attempt, stop := context.WithTimeout(ctx, perTarget)
				out[i] = checkTarget(attempt, client, targets[i])
				stop()
			}
		}()
	}
	wg.Wait()
	return out
}

func checkTarget(ctx context.Context, client *http.Client, target Target) Result {
	began := time.Now()
	res := Result{Target: target.Name}
	req, err := http.NewRequestWithContext(ctx, target.Method, target.URL, nil)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	req.Header.Set("Cache-Control", "no-store")
	// Wikimedia and other services reject the generic Go client User-Agent.
	// Identify the diagnostic instead of misreporting that refusal as a bad route.
	req.Header.Set("User-Agent", "KTest-Connectivity-Check/1.0 (+https://github.com/Nishef1/ktest)")
	response, err := client.Do(req)
	if err != nil {
		res.Detail = err.Error()
	} else {
		res.Reachable = true
		res.Status = response.StatusCode
		limit := target.Read
		if limit <= 0 {
			limit = 4096
		}
		readBytes, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, limit))
		res.BodyBytes = readBytes
		_ = response.Body.Close()
		res.Success = readErr == nil && (response.StatusCode == target.Want && target.Want != 0 || (target.Want == 0 && response.StatusCode >= 200 && response.StatusCode < 300))
		if res.Success {
			res.Detail = fmt.Sprintf("TLS verified; HTTP %d (%s connectivity probe)", res.Status, target.Method)
		} else if readErr != nil {
			res.Detail = fmt.Sprintf("TLS verified; HTTP %d; response body incomplete: %v", res.Status, readErr)
		} else {
			res.Detail = fmt.Sprintf("TLS verified; HTTP %d; service access not confirmed", res.Status)
		}
	}
	res.Took = time.Since(began)
	return res
}
