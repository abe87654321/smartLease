package tunnel_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/tunnel"
)

var certTestNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func newTestDevCA(t *testing.T) *tunnel.DevCA {
	t.Helper()
	ca, err := tunnel.NewDevCA(func() time.Time { return certTestNow })
	if err != nil {
		t.Fatalf("NewDevCA: %v", err)
	}
	return ca
}

func issueLeasePair(t *testing.T, ca *tunnel.DevCA, leaseID, region string) (tls.Certificate, []byte, []byte, string) {
	t.Helper()
	domain, err := tunnel.LeaseDomain(leaseID, region, "")
	if err != nil {
		t.Fatalf("LeaseDomain: %v", err)
	}
	certPEM, keyPEM, err := ca.IssueLeaseCert(leaseID, region, "")
	if err != nil {
		t.Fatalf("IssueLeaseCert: %v", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return pair, certPEM, keyPEM, domain
}

func TestDevCAIssuesPerLeaseCertificates(t *testing.T) {
	ca := newTestDevCA(t)
	pool := ca.CertPool()
	if pool == nil || len(ca.CertPEM()) == 0 {
		t.Fatal("DevCA missing cert/PEM")
	}
	block, _ := pem.Decode(ca.CertPEM())
	if block == nil {
		t.Fatal("DevCA PEM missing CERTIFICATE block")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid {
		t.Fatalf("CA certificate is not marked as CA")
	}

	pairA, certAPEM, keyAPEM, domainA := issueLeasePair(t, ca, "ls_AA", "cn-gd")
	_, _, _, domainB := issueLeasePair(t, ca, "ls_BB", "us-east")
	if domainA == domainB {
		t.Fatalf("distinct leases got the same domain %q", domainA)
	}
	leafA, err := x509.ParseCertificate(pairA.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leafA.DNSNames) != 1 || leafA.DNSNames[0] != domainA {
		t.Fatalf("leaf DNSNames = %v, want [%s]", leafA.DNSNames, domainA)
	}
	if err := leafA.VerifyHostname(domainA); err != nil {
		t.Fatalf("VerifyHostname(%s): %v", domainA, err)
	}
	if leafA.IsCA {
		t.Fatal("lease certificate must not be a CA")
	}
	if !strings.Contains(string(certAPEM), "BEGIN CERTIFICATE") || !strings.Contains(string(keyAPEM), "PRIVATE KEY") {
		t.Fatal("issued PEM blocks missing")
	}
	if _, err := tls.X509KeyPair(certAPEM, keyAPEM); err != nil {
		t.Fatalf("issued pair invalid: %v", err)
	}
	if _, _, err := ca.IssueLeaseCert("ls_BB", "zz-nowhere", ""); err == nil {
		t.Fatal("IssueLeaseCert accepted unknown region")
	}
}

func TestCertStoreSelectsPerLeaseCertificateBySNI(t *testing.T) {
	ca := newTestDevCA(t)
	store := tunnel.NewCertStore(func() time.Time { return certTestNow })
	pairA, _, _, domainA := issueLeasePair(t, ca, "ls_AA", "cn-gd")
	pairB, _, _, domainB := issueLeasePair(t, ca, "ls_BB", "us-east")
	if err := store.AddLeaseCertificate("ls_AA", "cn-gd", "", pairA); err != nil {
		t.Fatalf("add A: %v", err)
	}
	if err := store.AddLeaseCertificate("ls_BB", "us-east", "", pairB); err != nil {
		t.Fatalf("add B: %v", err)
	}

	get := func(sni string) (*tls.Certificate, error) {
		return store.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
	}
	gotA, err := get(domainA)
	if err != nil || gotA == nil || string(gotA.Certificate[0]) != string(pairA.Certificate[0]) {
		t.Fatalf("lease A SNI selection failed: cert=%v err=%v", gotA != nil, err)
	}
	gotA2, err := get(strings.ToUpper(domainA) + ".")
	if err != nil || string(gotA2.Certificate[0]) != string(pairA.Certificate[0]) {
		t.Fatalf("uppercase/trailing-dot SNI failed: %v", err)
	}
	gotB, err := get(domainB)
	if err != nil || string(gotB.Certificate[0]) != string(pairB.Certificate[0]) {
		t.Fatalf("lease B SNI selection failed: err=%v", err)
	}
	for _, bad := range []string{"", "unknown.example.test", "127.0.0.1"} {
		if _, err := get(bad); !errors.Is(err, tunnel.ErrUnknownServerName) {
			t.Fatalf("SNI %q error = %v, want ErrUnknownServerName", bad, err)
		}
	}

	// A certificate for one lease cannot be registered for another lease.
	if err := store.AddLeaseCertificate("ls_CC", "cn-gd", "", pairB); !errors.Is(err, tunnel.ErrInvalidCertificate) {
		t.Fatalf("wrong-domain cert error = %v, want ErrInvalidCertificate", err)
	}
	// Two lease IDs that normalize to the same DNS label cannot hijack the
	// domain already bound to another lease.
	if err := store.AddLeaseCertificate("ls-aa", "cn-gd", "", pairA); !errors.Is(err, tunnel.ErrInvalidCertificate) && !errors.Is(err, tunnel.ErrInvalidConfig) {
		t.Fatalf("duplicate domain error = %v", err)
	}

	// Real TLS handshakes use the SDK's SNI selection and root verification.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", store.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}(c)
		}
	}()

	handshake := func(sni string) (*x509.Certificate, error) {
		clientCfg := &tls.Config{RootCAs: ca.CertPool(), ServerName: sni, MinVersion: tls.VersionTLS12}
		conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0], nil
	}
	leafA, err := handshake(domainA)
	if err != nil || leafA.VerifyHostname(domainA) != nil || string(leafA.Raw) != string(pairA.Certificate[0]) {
		t.Fatalf("handshake A: leaf=%v err=%v", leafA != nil, err)
	}
	leafB, err := handshake(domainB)
	if err != nil || leafB.VerifyHostname(domainB) != nil || string(leafB.Raw) != string(pairB.Certificate[0]) {
		t.Fatalf("handshake B: leaf=%v err=%v", leafB != nil, err)
	}
	if _, err := handshake("unknown.example.test"); err == nil {
		t.Fatal("handshake with unknown SNI unexpectedly succeeded")
	}

	// Removing a lease immediately withdraws its SNI certificate.
	store.RemoveLease("ls_AA")
	if _, err := get(domainA); !errors.Is(err, tunnel.ErrUnknownServerName) {
		t.Fatalf("removed lease SNI error = %v", err)
	}
	if _, err := get(domainB); err != nil {
		t.Fatalf("lease B affected by A removal: %v", err)
	}

	// Expired certificates are not served.
	currentNow := certTestNow
	clockStore := tunnel.NewCertStore(func() time.Time { return currentNow })
	if err := clockStore.AddLeaseCertificate("ls_AA", "cn-gd", "", pairA); err != nil {
		t.Fatalf("add to clock store: %v", err)
	}
	currentNow = certTestNow.AddDate(0, 0, 120)
	if _, err := clockStore.GetCertificate(&tls.ClientHelloInfo{ServerName: domainA}); !errors.Is(err, tunnel.ErrInvalidCertificate) {
		t.Fatalf("expired cert error = %v, want ErrInvalidCertificate", err)
	}
	// An already-expired certificate is rejected at registration time.
	if err := tunnel.NewCertStore(func() time.Time { return certTestNow.AddDate(0, 0, 120) }).AddLeaseCertificate("ls_AA", "cn-gd", "", pairA); !errors.Is(err, tunnel.ErrInvalidCertificate) {
		t.Fatalf("register expired cert error = %v, want ErrInvalidCertificate", err)
	}
}

func TestCertStoreLoadsStrictPerLeaseFiles(t *testing.T) {
	ca := newTestDevCA(t)
	pair, certPEM, keyPEM, domain := issueLeasePair(t, ca, "ls_FILE", "cn-gd")
	dir := t.TempDir()
	certFile := filepath.Join(dir, "lease.crt")
	keyFile := filepath.Join(dir, "lease.key")
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := tunnel.LoadLeaseCertificate(certFile, keyFile, domain)
	if err != nil {
		t.Fatalf("LoadLeaseCertificate: %v", err)
	}
	if len(loaded.Certificate) == 0 || string(loaded.Certificate[0]) != string(pair.Certificate[0]) {
		t.Fatal("loaded certificate differs from issued certificate")
	}
	if _, err := tunnel.LoadLeaseCertificate(certFile, keyFile, "other.example.test"); !errors.Is(err, tunnel.ErrInvalidCertificate) {
		t.Fatalf("wrong expected domain error = %v", err)
	}

	store := tunnel.NewCertStore(func() time.Time { return certTestNow })
	if err := store.LoadLeaseCertificate("ls_FILE", "cn-gd", "", certFile, keyFile); err != nil {
		t.Fatalf("CertStore.LoadLeaseCertificate: %v", err)
	}
	if _, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: domain}); err != nil {
		t.Fatalf("loaded lease not served: %v", err)
	}

	// Mismatched key is rejected by X509KeyPair validation.
	_, _, otherKeyPEM, _ := issueLeasePair(t, ca, "ls_OTHER", "cn-gd")
	badKey := filepath.Join(dir, "other.key")
	if err := os.WriteFile(badKey, otherKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.LoadLeaseCertificate(certFile, badKey, domain); !errors.Is(err, tunnel.ErrInvalidCertificate) {
		t.Fatalf("mismatched key error = %v", err)
	}

	if runtime.GOOS != "windows" {
		// Too-open private key permissions are rejected on Unix.
		looseKey := filepath.Join(dir, "loose.key")
		if err := os.WriteFile(looseKey, keyPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(looseKey, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := tunnel.LoadLeaseCertificate(certFile, looseKey, domain); !errors.Is(err, tunnel.ErrInvalidCertificate) {
			t.Fatalf("loose key error = %v", err)
		}
		// Symlinks to key files are rejected via O_NOFOLLOW.
		link := filepath.Join(dir, "link.key")
		if err := os.Symlink(keyFile, link); err != nil {
			t.Fatal(err)
		}
		if _, err := tunnel.LoadLeaseCertificate(certFile, link, domain); !errors.Is(err, tunnel.ErrInvalidCertificate) {
			t.Fatalf("symlink key error = %v", err)
		}
	}
}

func TestDevCAIssuesServerCertificateForFRPS(t *testing.T) {
	ca := newTestDevCA(t)
	certPEM, keyPEM, err := ca.IssueServerCert([]string{"frps.dev.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("frps.dev.test"); err != nil {
		t.Fatalf("VerifyHostname DNS: %v", err)
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("VerifyHostname IP: %v", err)
	}
	if _, _, err := ca.IssueServerCert(nil, nil); err == nil {
		t.Fatal("IssueServerCert accepted no names")
	}
}
