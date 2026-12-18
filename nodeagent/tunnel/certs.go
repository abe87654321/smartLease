package tunnel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxCertFileBytes = 1 << 20
	devCertValidity  = 90 * 24 * time.Hour
)

// LoadLeaseCertificate loads a platform-issued per-lease certificate/key pair.
// The private key file must be a regular 0600 file (not a symlink on Unix) and
// the leaf certificate must be valid for expectedDomain.
func LoadLeaseCertificate(certFile, keyFile, expectedDomain string) (tls.Certificate, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return tls.Certificate{}, fmt.Errorf("%w: cert and key files are required", ErrInvalidCertificate)
	}
	expectedDomain = normalizeDomain(expectedDomain)
	if expectedDomain == "" {
		return tls.Certificate{}, fmt.Errorf("%w: expected domain is required", ErrInvalidCertificate)
	}
	certPEM, err := readCertFile(certFile, false)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: read cert file: %v", ErrInvalidCertificate, err)
	}
	keyPEM, err := readCertFile(keyFile, true)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: read key file: %v", ErrInvalidCertificate, err)
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: key pair invalid", ErrInvalidCertificate)
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, fmt.Errorf("%w: certificate chain is empty", ErrInvalidCertificate)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: parse leaf certificate", ErrInvalidCertificate)
	}
	if err := validateLeafForDomain(leaf, expectedDomain); err != nil {
		return tls.Certificate{}, err
	}
	pair.Leaf = leaf
	return pair, nil
}

func readCertFile(path string, secret bool) ([]byte, error) {
	var f *os.File
	var err error
	if secret {
		f, err = openNoFollow(path)
	} else {
		f, err = os.Open(path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if secret && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("private key permissions %o are too open (want 0600)", info.Mode().Perm())
	}
	if info.Size() > maxCertFileBytes {
		return nil, errors.New("file too large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCertFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCertFileBytes {
		return nil, errors.New("file too large")
	}
	return raw, nil
}

func validateLeafForDomain(leaf *x509.Certificate, domain string) error {
	if leaf == nil {
		return fmt.Errorf("%w: missing leaf certificate", ErrInvalidCertificate)
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return fmt.Errorf("%w: certificate is not valid for %s", ErrInvalidCertificate, domain)
	}
	if len(leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%w: certificate is not valid for server auth", ErrInvalidCertificate)
		}
	}
	return nil
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// CertStore holds per-lease server certificates and selects them by TLS SNI
// ServerName. Unknown names are rejected so a certificate for one lease can
// never be served for another lease's domain.
type CertStore struct {
	now func() time.Time

	mu          sync.RWMutex
	byDomain    map[string]certEntry
	leaseDomain map[string]string
}

type certEntry struct {
	leaseID string
	domain  string
	cert    tls.Certificate
}

// NewCertStore builds an empty certificate store. now defaults to time.Now.
func NewCertStore(now func() time.Time) *CertStore {
	if now == nil {
		now = time.Now
	}
	return &CertStore{
		now:         now,
		byDomain:    make(map[string]certEntry),
		leaseDomain: make(map[string]string),
	}
}

// AddLeaseCertificate binds a tls.Certificate to leaseID's endpoint domain.
// The certificate must have a private key, be currently valid, and cover the
// derived lease domain. A domain already bound to another lease is rejected.
func (s *CertStore) AddLeaseCertificate(leaseID, regionID, endpointDomain string, cert tls.Certificate) error {
	domain, err := LeaseDomain(leaseID, regionID, endpointDomain)
	if err != nil {
		return err
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("%w: certificate chain is empty", ErrInvalidCertificate)
	}
	if cert.PrivateKey == nil {
		return fmt.Errorf("%w: certificate has no private key", ErrInvalidCertificate)
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("%w: parse leaf certificate", ErrInvalidCertificate)
		}
		leaf = parsed
		cert.Leaf = parsed
	}
	if err := validateLeafForDomain(leaf, domain); err != nil {
		return err
	}
	now := s.now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("%w: certificate is not valid at the current time", ErrInvalidCertificate)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.byDomain[domain]; ok && existing.leaseID != leaseID {
		return fmt.Errorf("%w: domain %s is already bound to another lease", ErrInvalidCertificate, domain)
	}
	if oldDomain, ok := s.leaseDomain[leaseID]; ok && oldDomain != domain {
		delete(s.byDomain, oldDomain)
	}
	s.byDomain[domain] = certEntry{leaseID: leaseID, domain: domain, cert: cert}
	s.leaseDomain[leaseID] = domain
	return nil
}

// LoadLeaseCertificate loads certFile/keyFile strictly and binds the
// certificate to leaseID's derived endpoint domain.
func (s *CertStore) LoadLeaseCertificate(leaseID, regionID, endpointDomain, certFile, keyFile string) error {
	domain, err := LeaseDomain(leaseID, regionID, endpointDomain)
	if err != nil {
		return err
	}
	cert, err := LoadLeaseCertificate(certFile, keyFile, domain)
	if err != nil {
		return err
	}
	return s.AddLeaseCertificate(leaseID, regionID, endpointDomain, cert)
}

// GetCertificate selects the per-lease certificate for the ClientHello SNI.
func (s *CertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, ErrUnknownServerName
	}
	name := normalizeDomain(hello.ServerName)
	if name == "" || net.ParseIP(name) != nil {
		return nil, ErrUnknownServerName
	}
	s.mu.RLock()
	entry, ok := s.byDomain[name]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrUnknownServerName
	}
	leaf := entry.cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(entry.cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("%w: parse leaf certificate", ErrInvalidCertificate)
		}
		leaf = parsed
	}
	now := s.now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("%w: certificate is not valid at the current time", ErrInvalidCertificate)
	}
	certCopy := entry.cert
	return &certCopy, nil
}

// TLSConfig returns a server TLS configuration backed by s.GetCertificate.
// The minimum version is TLS 1.2.
func (s *CertStore) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		GetCertificate:   s.GetCertificate,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

// RemoveLease withdraws the SNI certificate binding for leaseID.
func (s *CertStore) RemoveLease(leaseID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	domain, ok := s.leaseDomain[leaseID]
	if !ok {
		return
	}
	if entry, ok := s.byDomain[domain]; ok && entry.leaseID == leaseID {
		delete(s.byDomain, domain)
	}
	delete(s.leaseDomain, leaseID)
}

// DevCA is a development/test-only local certificate authority for per-lease
// node gateway certificates and the dev frps TLS link. The production CA and
// production endpoint domain remain an open owner decision
// (IMPLEMENTATION.md §12.1).
type DevCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	now     func() time.Time
}

// NewDevCA generates a self-signed ECDSA P-256 development CA.
func NewDevCA(now func() time.Time) (*DevCA, error) {
	if now == nil {
		now = time.Now
	}
	t := now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tunnel: generate dev CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "compute-lease dev CA", Organization: []string{"compute-lease dev"}},
		NotBefore:             t.Add(-time.Minute),
		NotAfter:              t.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tunnel: create dev CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tunnel: parse dev CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &DevCA{cert: cert, key: key, certPEM: certPEM, now: now}, nil
}

// CertPEM returns a copy of the development CA certificate PEM.
func (ca *DevCA) CertPEM() []byte {
	return append([]byte(nil), ca.certPEM...)
}

// CertPool returns a pool containing the development CA certificate.
func (ca *DevCA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// IssueLeaseCert issues a per-lease server certificate valid for the lease's
// endpoint domain.
func (ca *DevCA) IssueLeaseCert(leaseID, regionID, endpointDomain string) (certPEM, keyPEM []byte, err error) {
	domain, err := LeaseDomain(leaseID, regionID, endpointDomain)
	if err != nil {
		return nil, nil, err
	}
	return ca.issue([]string{domain}, nil)
}

// IssueServerCert issues a development server certificate for the dev frps
// TLS link (for example DNS name frps.dev.test and IP 127.0.0.1).
func (ca *DevCA) IssueServerCert(dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one DNS name or IP is required", ErrInvalidConfig)
	}
	names := make([]string, 0, len(dnsNames))
	for _, name := range dnsNames {
		name = normalizeDomain(name)
		if err := validateDNSName(name); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		names = append(names, name)
	}
	for _, ip := range ips {
		if ip == nil {
			return nil, nil, fmt.Errorf("%w: nil IP SAN", ErrInvalidConfig)
		}
	}
	return ca.issue(names, ips)
}

func (ca *DevCA) issue(dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	t := ca.now().UTC()
	commonName := "compute-lease lease"
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             t.Add(-time.Minute),
		NotAfter:              t.Add(devCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), dnsNames...),
		IPAddresses:           append([]net.IP(nil), ips...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel: create leaf certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel: marshal leaf key: %w", err)
	}
	defer clear(keyDER)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("tunnel: generate serial number: %w", err)
	}
	if n.Sign() == 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
