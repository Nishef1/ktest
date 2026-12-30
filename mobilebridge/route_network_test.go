package mobilebridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestRouteProbeTLSVerifiesExistingPublicCAWithoutItsPrivateKey(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, androidFrontCADirectory)
	ca, err := front.Create(caDir, []string{"probe.youtube.com"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Leaf("probe.youtube.com")
	if err != nil {
		t.Fatal(err)
	}
	certBefore, err := os.ReadFile(filepath.Join(caDir, front.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(caDir, front.KeyFile)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	upstream := smartproxy.Upstream{Name: "Front fixture", Takeover: func(context.Context, string, string, []byte) (smartproxy.Session, error) {
		t.Error("building diagnostic roots invoked the takeover")
		return nil, errors.New("unexpected takeover")
	}}
	for _, tc := range []struct {
		name     string
		upstream smartproxy.Upstream
		trusted  bool
	}{
		{"ordinary route cannot trust app CA", smartproxy.Upstream{Name: "ordinary"}, false},
		{"takeover trusts existing public CA", upstream, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := routeProbeTLS(tc.upstream, dir)
			if config == nil || config.InsecureSkipVerify || config.MinVersion < tls.VersionTLS12 {
				t.Fatalf("diagnostic TLS verification was weakened: %+v", config)
			}
			if tc.trusted && config.RootCAs == nil {
				t.Fatal("takeover diagnostic omitted its existing public CA roots")
			}
			config = config.Clone()
			config.ServerName = "probe.youtube.com"
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", server.Listener.Addr().String(), config)
			if err == nil {
				conn.Close()
			}
			if tc.trusted {
				if err != nil {
					t.Fatalf("existing CA did not verify the local takeover certificate: %v", err)
				}
			} else {
				var unknown x509.UnknownAuthorityError
				if !errors.As(err, &unknown) {
					t.Fatalf("ordinary route unexpectedly trusted the app CA, or failed for another reason: %v", err)
				}
			}
		})
	}
	config := routeProbeTLS(upstream, dir)
	config.ServerName = "outside.example"
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", server.Listener.Addr().String(), config)
	if err == nil {
		conn.Close()
		t.Fatal("diagnostic accepted a certificate for the wrong hostname")
	}
	var hostname x509.HostnameError
	if !errors.As(err, &hostname) {
		t.Fatalf("wrong-host fixture did not reach hostname verification: %v", err)
	}
	certAfter, err := os.ReadFile(filepath.Join(caDir, front.CertFile))
	if err != nil || string(certAfter) != string(certBefore) {
		t.Fatalf("diagnostic changed the existing public CA: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(caDir, front.KeyFile)); !os.IsNotExist(err) {
		t.Fatalf("diagnostic regenerated or accessed an unexpected private key file: %v", err)
	}
}

func TestRouteProbeTLSDoesNotGenerateMissingOrRepairInvalidCA(t *testing.T) {
	upstream := smartproxy.Upstream{Name: "Front fixture", Takeover: func(context.Context, string, string, []byte) (smartproxy.Session, error) {
		t.Error("building diagnostic roots invoked the takeover")
		return nil, errors.New("unexpected takeover")
	}}
	for _, partial := range []bool{false, true} {
		name := "missing"
		if partial {
			name = "invalid public certificate"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			caDir := filepath.Join(dir, androidFrontCADirectory)
			const original = "invalid CA fixture; do not replace"
			if partial {
				if err := os.Mkdir(caDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(caDir, front.CertFile), []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
			}
			config := routeProbeTLS(upstream, dir)
			if config == nil || config.InsecureSkipVerify || config.RootCAs != nil {
				t.Fatalf("unavailable CA caused invented trust or bypassed verification: %+v", config)
			}
			if !partial {
				if _, err := os.Lstat(caDir); !os.IsNotExist(err) {
					t.Fatalf("diagnostic generated missing CA storage: %v", err)
				}
				return
			}
			cert, err := os.ReadFile(filepath.Join(caDir, front.CertFile))
			if err != nil || string(cert) != original {
				t.Fatalf("diagnostic repaired or replaced an invalid public CA: %v", err)
			}
			entries, err := os.ReadDir(caDir)
			if err != nil || len(entries) != 1 || entries[0].Name() != front.CertFile {
				t.Fatalf("diagnostic generated extra CA material: %v, %v", entries, err)
			}
		})
	}
}

func TestRouteNetworkTokenRejectsEmptyIdentity(t *testing.T) {
	if err := SetRouteNetworkToken(""); err == nil {
		t.Fatal("empty network identity was accepted")
	}
}
