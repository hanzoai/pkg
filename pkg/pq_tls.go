// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultZAPTLSDir is the mounted Secret/hanzo-pq-zap-tls directory in k3s.
const DefaultZAPTLSDir = "/etc/hanzo/pq-zap-tls"

// ErrPurePQRequired is returned fail-closed whenever a ZAP listener or peer
// fails strict Pure-PQ mTLS 1.3 invariants (TLS 1.3 + ML-KEM-1024 + ML-DSA-65/87).
var ErrPurePQRequired = errors.New("pkg: Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) required")

// LoadPurePQServerTLSConfig loads a fail-closed Pure-PQ mTLS 1.3 server TLS
// configuration from tlsDir ({ca.crt, tls.crt, tls.key}).
func LoadPurePQServerTLSConfig(tlsDir string) (*tls.Config, error) {
	if strings.TrimSpace(tlsDir) == "" {
		tlsDir = DefaultZAPTLSDir
	}
	caPath := filepath.Join(tlsDir, "ca.crt")
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read ca.crt: %w", ErrPurePQRequired, err)
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(tlsDir, "tls.crt"),
		filepath.Join(tlsDir, "tls.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: load Pure-PQ server cert/key: %w", ErrPurePQRequired, err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: no valid CA certificates in %s", ErrPurePQRequired, caPath)
	}
	return BuildPurePQServerTLSConfig(cert, clientCAs)
}

// BuildPurePQServerTLSConfig constructs a fail-closed Pure-PQ mTLS 1.3 server
// TLS config enforcing ML-KEM-1024 key exchange and FIPS 204 ML-DSA-65/87 leaf
// certificates on both server and client peers.
func BuildPurePQServerTLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	if clientCAs == nil {
		return nil, fmt.Errorf("%w: nil client CA pool", ErrPurePQRequired)
	}
	if err := verifyPurePQCert(cert); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              clientCAs,
		VerifyConnection:       verifyPurePQPeer,
	}, nil
}

func verifyPurePQPeer(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("%w: negotiated TLS 0x%x", ErrPurePQRequired, cs.Version)
	}
	if cs.CurveID != tls.MLKEM1024 {
		return fmt.Errorf("%w: negotiated group %v", ErrPurePQRequired, cs.CurveID)
	}
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("%w: peer presented no certificates", ErrPurePQRequired)
	}
	return verifyPurePQLeaf(cs.PeerCertificates[0])
}

func verifyPurePQCert(cert tls.Certificate) error {
	if cert.Leaf != nil {
		return verifyPurePQLeaf(cert.Leaf)
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("%w: empty certificate chain", ErrPurePQRequired)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("%w: parse leaf certificate: %w", ErrPurePQRequired, err)
	}
	return verifyPurePQLeaf(leaf)
}

func verifyPurePQLeaf(cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrPurePQRequired)
	}
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("%w: certificate key algorithm %s", ErrPurePQRequired, cert.PublicKeyAlgorithm)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub == nil || (pub.Parameters() != mldsa.MLDSA65() && pub.Parameters() != mldsa.MLDSA87()) {
		return fmt.Errorf("%w: unsupported ML-DSA parameters", ErrPurePQRequired)
	}
	return nil
}
