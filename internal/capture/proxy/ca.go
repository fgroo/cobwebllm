package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CA struct {
	CertPath string
	KeyPath  string

	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func LoadOrCreateCA(dataDir string) (*CA, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dataDir, "cobwebllm-ca.crt")
	keyPath := filepath.Join(dataDir, "cobwebllm-ca.key")

	ca := &CA{CertPath: certPath, KeyPath: keyPath, cache: make(map[string]*tls.Certificate)}
	if err := ca.load(); err == nil {
		return ca, nil
	}
	if err := ca.generate(); err != nil {
		return nil, err
	}
	return ca, nil
}

func (c *CA) load() error {
	certPEM, err := os.ReadFile(c.CertPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(c.KeyPath)
	if err != nil {
		return err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return fmt.Errorf("ungültige CA-Zertifikatsdatei")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return fmt.Errorf("ungültige CA-Schlüsseldatei")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return err
	}
	c.rootCert = cert
	c.rootKey = key
	return nil
}

func (c *CA) generate() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "CobwebLLM Local Root CA",
			Organization: []string{"CobwebLLM Local Security"},
		},
		NotBefore:             time.Now().Add(-10 * time.Minute),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(c.CertPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(c.KeyPath, keyPEM, 0o600); err != nil {
		return err
	}

	c.rootCert = parsed
	c.rootKey = priv
	return nil
}

func (c *CA) CertForHost(host string) (*tls.Certificate, error) {
	h := host
	if strings.Contains(h, ":") {
		if stripped, _, err := net.SplitHostPort(h); err == nil {
			h = stripped
		}
	}
	h = strings.ToLower(strings.TrimSpace(h))

	c.mu.RLock()
	if cert, ok := c.cache[h]; ok {
		c.mu.RUnlock()
		return cert, nil
	}
	c.mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: h},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &priv.PublicKey, c.rootKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{der, c.rootCert.Raw}, PrivateKey: priv}
	c.mu.Lock()
	c.cache[h] = tlsCert
	c.mu.Unlock()
	return tlsCert, nil
}
