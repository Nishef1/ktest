package front

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	CertFile = "ktest-ca.crt"
	KeyFile  = "ktest-ca.key"
	caName   = "ktest local CA (limited to fronted sites)"
)

func DefaultDir() (string, error) {
	if d := os.Getenv("KTEST_CA_DIR"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "ktest", "ca"), nil
}

type CA struct {
	Dir  string
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*leaf
}

type leaf struct {
	cert    *tls.Certificate
	expires time.Time
}

func Exists(dir string) bool {
	_, err1 := os.Stat(filepath.Join(dir, CertFile))
	_, err2 := os.Stat(filepath.Join(dir, KeyFile))
	return err1 == nil && err2 == nil
}

func Create(dir string, permitted []string) (*CA, error) {
	if Exists(dir) {
		return nil, fmt.Errorf("a CA already exists in %s", dir)
	}
	if len(permitted) == 0 {
		return nil, errors.New("a CA without any permitted domain would be unconstrained")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: caName, Organization: []string{"ktest"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.AddDate(2, 0, 0),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomains:         permitted,
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	return Load(dir)
}

func Load(dir string) (*CA, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("CA files are not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the CA key does not belong to the CA certificate")
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("the CA is not name-constrained; refusing to use it (delete the folder and create a new one)")
	}
	return &CA{Dir: dir, cert: cert, der: cb.Bytes, key: key, leaves: map[string]*leaf{}}, nil
}

func (c *CA) CertPath() string { return filepath.Join(c.Dir, CertFile) }

func (c *CA) Name() string { return c.cert.Subject.CommonName }

func (c *CA) Fingerprint() string {
	sum := sha1.Sum(c.der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func (c *CA) Expires() time.Time { return c.cert.NotAfter }

// ValidAt includes the CA's activation time, not just its expiry date.
func (c *CA) ValidAt(now time.Time) bool {
	return !now.Before(c.cert.NotBefore) && now.Before(c.cert.NotAfter)
}

func (c *CA) Permitted() []string { return append([]string(nil), c.cert.PermittedDNSDomains...) }

func (c *CA) Permits(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	match := func(domain string) bool {
		domain = strings.ToLower(domain)
		if strings.HasPrefix(domain, ".") {
			return strings.HasSuffix(host, domain)
		}
		return host == domain || strings.HasSuffix(host, "."+domain)
	}
	for _, d := range c.cert.ExcludedDNSDomains {
		if match(d) {
			return false
		}
	}
	for _, d := range c.cert.PermittedDNSDomains {
		if match(d) {
			return true
		}
	}
	return false
}

func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !c.Permits(host) {
		return nil, fmt.Errorf("%s is outside the CA's name constraints", host)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if !c.ValidAt(now) {
		return nil, errors.New("local CA is not currently valid")
	}
	if l, ok := c.leaves[host]; ok && l.expires.Sub(now) > 12*time.Hour && !l.expires.After(c.cert.NotAfter) {
		return l.cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    maxTime(now.Add(-time.Hour), c.cert.NotBefore),
		NotAfter:     minTime(now.Add(72*time.Hour), c.cert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c.leaves[host] = &leaf{cert: cert, expires: tmpl.NotAfter}
	if len(c.leaves) > 2048 {
		for h, l := range c.leaves {
			if h != host && l.expires.Sub(now) < 24*time.Hour {
				delete(c.leaves, h)
			}
		}
		// Fresh hostnames can exceed the limit even when none have expired.
		if len(c.leaves) > 2048 {
			for h := range c.leaves {
				if h != host {
					delete(c.leaves, h)
					break
				}
			}
		}
	}
	return cert, nil
}

func (c *CA) TrustedBySystem() bool {
	l, err := c.Leaf("www.youtube.com")
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(l.Certificate[0])
	if err != nil {
		return false
	}
	_, err = cert.Verify(x509.VerifyOptions{DNSName: "www.youtube.com"})
	return err == nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
