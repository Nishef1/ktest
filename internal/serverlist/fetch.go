package serverlist

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBody = 4 << 20

type Fetched struct {
	Servers []Server
	Skipped int
	Name    string
}

func Fetch(ctx context.Context, rawURL string, dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool) (Fetched, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Fetched{}, errors.New("the subscription link is not valid")
	}
	u.Fragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Fetched{}, errors.New("the subscription link is not valid")
	}
	request.Header.Set("User-Agent", "KTest")
	transport := &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2: true, TLSHandshakeTimeout: 12 * time.Second, DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || via[0].URL.Scheme == "https" && next.URL.Scheme != "https" {
			return errors.New("the subscription redirects to an unsafe address")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		var failure *url.Error
		if errors.As(err, &failure) {
			err = failure.Err
		}
		return Fetched{}, fmt.Errorf("the subscription could not be downloaded: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Fetched{}, fmt.Errorf("the subscription server answered HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return Fetched{}, fmt.Errorf("the subscription download stopped: %w", err)
	}
	if len(body) > maxBody {
		return Fetched{}, errors.New("the subscription is larger than 4 MB")
	}
	out := Fetched{Name: title(response.Header.Get("Profile-Title"))}
	out.Servers, out.Skipped = ParseList(string(body))
	if len(out.Servers) == 0 {
		if out.Skipped > 0 {
			return out, fmt.Errorf("none of the %d servers in this subscription can be used", out.Skipped)
		}
		return out, errors.New("this subscription has no server links")
	}
	return out, nil
}

func title(raw string) string {
	if encoded, ok := strings.CutPrefix(raw, "base64:"); ok {
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return ""
		}
		raw = string(decoded)
	}
	return clean(raw, 60)
}
