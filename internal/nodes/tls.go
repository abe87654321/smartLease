package nodes

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// ServerTLSConfig builds the mTLS server configuration for the node control
// channel. Client certificates must chain to clientCAs.
func ServerTLSConfig(serverCert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
}

// ClientTLSConfig builds the mTLS client configuration used by node agents.
func ClientTLSConfig(clientCert tls.Certificate, rootCAs *x509.CertPool, serverName string) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    rootCAs,
		ServerName: serverName,
	}
	if len(clientCert.Certificate) > 0 {
		cfg.Certificates = []tls.Certificate{clientCert}
	}
	return cfg
}

// ParseCertPool parses one or more PEM certificates into a pool.
func ParseCertPool(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("nodes: no PEM certificates found")
	}
	return pool, nil
}

// LoadServerTLSConfig loads the server certificate/key and client CA bundle
// for the node control channel.
func LoadServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("nodes: load server key pair: %w", err)
	}
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("nodes: read client CA: %w", err)
	}
	pool, err := ParseCertPool(caPEM)
	if err != nil {
		return nil, err
	}
	return ServerTLSConfig(cert, pool), nil
}

// LoadClientTLSConfig loads a node client certificate/key and the server CA
// bundle for the control channel.
func LoadClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("nodes: load node key pair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("nodes: read server CA: %w", err)
	}
	pool, err := ParseCertPool(caPEM)
	if err != nil {
		return nil, err
	}
	return ClientTLSConfig(cert, pool, serverName), nil
}
