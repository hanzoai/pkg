// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultZAPTLSDir is the mounted Secret/hanzo-pq-zap-tls directory in k3s.
	DefaultZAPTLSDir = "/etc/hanzo/pq-zap-tls"
	// DefaultZAPTLSCert is the canonical Pure-PQ mTLS certificate path.
	DefaultZAPTLSCert = "/etc/hanzo/pq-zap-tls/tls.crt"
	// DefaultZAPTLSKey is the canonical Pure-PQ mTLS private key path.
	DefaultZAPTLSKey = "/etc/hanzo/pq-zap-tls/tls.key"
	// DefaultZAPTLSCA is the canonical Pure-PQ mTLS CA bundle path.
	DefaultZAPTLSCA = "/etc/hanzo/pq-zap-tls/ca.crt"
	// DefaultZAPServerName is the canonical SNI / DNS SAN issued by the ONE Hanzo
	// PQ CA (Secret/hanzo-pq-zap-tls).
	DefaultZAPServerName = "hanzo-pq-zap.internal"
)

// ErrPurePQRequired is returned fail-closed whenever a listener, outbound
// transport, or peer fails strict Pure-PQ mTLS 1.3 invariants
// (TLS 1.3 + ML-KEM-1024 + full-chain FIPS 204 ML-DSA-65/87).
var ErrPurePQRequired = errors.New("pkg: Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) required")

// ResolveZAPTLSPaths resolves the Pure-PQ mTLS certificate, key, and CA paths.
// When tlsDir is non-empty, files are resolved inside tlsDir ({tls.crt,
// tls.key, ca.crt}). Otherwise, canonical HANZO_ZAP_TLS_{CERT,KEY,CA} env vars
// override the built-in defaults under /etc/hanzo/pq-zap-tls.
func ResolveZAPTLSPaths(tlsDir string) (certPath, keyPath, caPath string) {
	if dir := strings.TrimSpace(tlsDir); dir != "" {
		return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	}
	certPath = DefaultZAPTLSCert
	if v := strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_CERT")); v != "" {
		certPath = v
	}
	keyPath = DefaultZAPTLSKey
	if v := strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_KEY")); v != "" {
		keyPath = v
	}
	caPath = DefaultZAPTLSCA
	if v := strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_CA")); v != "" {
		caPath = v
	}
	return certPath, keyPath, caPath
}

// ResolveZAPServerName resolves the canonical Pure-PQ TLS SNI server name from
// explicit argument, HANZO_ZAP_TLS_SERVER_NAME, or DefaultZAPServerName.
func ResolveZAPServerName(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if v := strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_SERVER_NAME")); v != "" {
		return v
	}
	return DefaultZAPServerName
}

// LoadPurePQServerTLSConfig loads a fail-closed Pure-PQ mTLS 1.3 server TLS
// configuration from tlsDir (or canonical HANZO_ZAP_TLS_{CERT,KEY,CA} /
// /etc/hanzo/pq-zap-tls defaults when tlsDir is empty).
func LoadPurePQServerTLSConfig(tlsDir string) (*tls.Config, error) {
	cert, pool, err := loadPurePQBundle(tlsDir)
	if err != nil {
		return nil, err
	}
	return BuildPurePQServerTLSConfig(cert, pool)
}

// BuildPurePQServerTLSConfig constructs a fail-closed Pure-PQ mTLS 1.3 server
// TLS config enforcing ML-KEM-1024 key exchange and full-chain FIPS 204
// ML-DSA-65/87 certificates on both server and client peers.
func BuildPurePQServerTLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	if clientCAs == nil {
		return nil, fmt.Errorf("%w: nil client CA pool", ErrPurePQRequired)
	}
	if err := verifyPurePQCert(cert); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientCAs,
		VerifyConnection: verifyPurePQPeer,
	}, nil
}

// LoadPurePQClientTLSConfig loads a fail-closed Pure-PQ mTLS 1.3 client TLS
// configuration with TLS 1.3 session caching (LRU ClientSessionCache) so
// ML-KEM-1024 handshakes are amortized across pooled persistent connections.
func LoadPurePQClientTLSConfig(tlsDir, serverName string) (*tls.Config, error) {
	cert, roots, err := loadPurePQBundle(tlsDir)
	if err != nil {
		return nil, err
	}
	return BuildPurePQClientTLSConfig(cert, roots, ResolveZAPServerName(serverName))
}

// BuildPurePQClientTLSConfig constructs a fail-closed Pure-PQ mTLS 1.3 client
// TLS config pinning ML-KEM-1024, full-chain ML-DSA-65/87 verification, and
// LRU TLS 1.3 session caching.
func BuildPurePQClientTLSConfig(cert tls.Certificate, roots *x509.CertPool, serverName string) (*tls.Config, error) {
	if roots == nil {
		return nil, fmt.Errorf("%w: nil root CA pool", ErrPurePQRequired)
	}
	if err := verifyPurePQCert(cert); err != nil {
		return nil, err
	}
	sn := strings.TrimSpace(serverName)
	if sn == "" {
		sn = DefaultZAPServerName
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.MLKEM1024},
		Certificates:       []tls.Certificate{cert},
		RootCAs:            roots,
		ServerName:         sn,
		ClientSessionCache: tls.NewLRUClientSessionCache(128),
		VerifyConnection:   verifyPurePQPeer,
	}, nil
}

// NewPurePQHTTPTransport constructs a pooled persistent HTTP/1.1+HTTP/2
// transport pinned strictly to Pure-PQ mTLS 1.3 (ML-KEM-1024 + full-chain
// ML-DSA-65/87) with TLS 1.3 session caching.
func NewPurePQHTTPTransport(tlsCfg *tls.Config) (*http.Transport, error) {
	hardened, err := validateAndHardenPurePQClientTLS(tlsCfg)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       hardened,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}, nil
}

// NewPurePQHTTPClient builds an http.Client backed by NewPurePQHTTPTransport.
func NewPurePQHTTPClient(tlsCfg *tls.Config, timeout time.Duration) (*http.Client, error) {
	tr, err := NewPurePQHTTPTransport(tlsCfg)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

// NewPurePQHTTPClientFromEnv loads the canonical Pure-PQ mTLS 1.3 bundle from
// HANZO_ZAP_TLS_{CERT,KEY,CA,SERVER_NAME} (defaulting to
// /etc/hanzo/pq-zap-tls/{tls.crt,tls.key,ca.crt} and hanzo-pq-zap.internal)
// and builds a pooled Pure-PQ http.Client.
func NewPurePQHTTPClientFromEnv(timeout time.Duration) (*http.Client, error) {
	cfg, err := LoadPurePQClientTLSConfig("", "")
	if err != nil {
		return nil, err
	}
	return NewPurePQHTTPClient(cfg, timeout)
}

// ValidatePurePQHTTPURL rejects plaintext http:// and non-TLS network URLs
// fail-closed. Only https:// (Pure-PQ TLS 1.3) or local unix:// / http+unix://
// UDS endpoints are accepted.
func ValidatePurePQHTTPURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: empty endpoint URL", ErrPurePQRequired)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid endpoint URL %q: %w", ErrPurePQRequired, trimmed, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "unix", "http+unix":
		return nil
	default:
		return fmt.Errorf("%w: plaintext or non-PQ scheme %q forbidden in %q", ErrPurePQRequired, u.Scheme, trimmed)
	}
}

// ValidatePurePQKVURL accepts canonical Pure-PQ ZAP KV URLs (zap://) as well
// as compatibility aliases (zap+pq://, zap+purepq://), all of which enforce
// Pure-PQ mTLS 1.3 (ML-KEM-1024 + full-chain ML-DSA-65/87) in hanzokv/go/v9.
// Plaintext and non-PQ schemes (kv://, redis://, http://, https://,
// zap+plain://, zap+tls://) are rejected fail-closed.
func ValidatePurePQKVURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: empty KV_URL", ErrPurePQRequired)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid KV_URL %q: %w", ErrPurePQRequired, trimmed, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "zap", "zap+pq", "zap+purepq":
		if strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("%w: KV_URL missing host in %q", ErrPurePQRequired, trimmed)
		}
		return nil
	default:
		return fmt.Errorf("%w: KV_URL must use zap:// (or zap+pq://, zap+purepq://) (got %q)", ErrPurePQRequired, trimmed)
	}
}

func loadPurePQBundle(tlsDir string) (tls.Certificate, *x509.CertPool, error) {
	certPath, keyPath, caPath := ResolveZAPTLSPaths(tlsDir)
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%w: read CA %s: %w", ErrPurePQRequired, caPath, err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%w: load Pure-PQ cert/key (%s, %s): %w", ErrPurePQRequired, certPath, keyPath, err)
	}
	if err := verifyPurePQCert(cert); err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, fmt.Errorf("%w: no valid CA certificates in %s", ErrPurePQRequired, caPath)
	}
	return cert, pool, nil
}

func validateAndHardenPurePQClientTLS(cfg *tls.Config) (*tls.Config, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nil client TLS config", ErrPurePQRequired)
	}
	if cfg.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: InsecureSkipVerify is prohibited", ErrPurePQRequired)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: MinVersion must be TLS 1.3 (got 0x%x)", ErrPurePQRequired, cfg.MinVersion)
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion != tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: MaxVersion must be TLS 1.3 (got 0x%x)", ErrPurePQRequired, cfg.MaxVersion)
	}
	if len(cfg.CurvePreferences) == 0 {
		return nil, fmt.Errorf("%w: CurvePreferences must pin MLKEM1024", ErrPurePQRequired)
	}
	for _, curve := range cfg.CurvePreferences {
		if curve != tls.MLKEM1024 {
			return nil, fmt.Errorf("%w: non-PQ curve %v in CurvePreferences", ErrPurePQRequired, curve)
		}
	}
	if cfg.RootCAs == nil {
		return nil, fmt.Errorf("%w: RootCAs must be configured", ErrPurePQRequired)
	}
	if len(cfg.Certificates) == 0 && cfg.GetClientCertificate == nil {
		return nil, fmt.Errorf("%w: mTLS client certificate is required", ErrPurePQRequired)
	}
	for _, cert := range cfg.Certificates {
		if err := verifyPurePQCert(cert); err != nil {
			return nil, err
		}
	}
	cloned := cfg.Clone()
	cloned.MinVersion = tls.VersionTLS13
	cloned.MaxVersion = tls.VersionTLS13
	cloned.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	if cloned.ClientSessionCache == nil {
		cloned.ClientSessionCache = tls.NewLRUClientSessionCache(128)
	}
	origVerify := cloned.VerifyConnection
	cloned.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyPurePQPeer(cs); err != nil {
			return err
		}
		if origVerify != nil {
			return origVerify(cs)
		}
		return nil
	}
	return cloned, nil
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
	for _, cert := range cs.PeerCertificates {
		if err := verifyPurePQLeaf(cert); err != nil {
			return err
		}
	}
	if len(cs.VerifiedChains) == 0 {
		return fmt.Errorf("%w: peer presented no verified certificate chain", ErrPurePQRequired)
	}
	for _, chain := range cs.VerifiedChains {
		allPQ := len(chain) > 0
		for _, cert := range chain {
			if err := verifyPurePQLeaf(cert); err != nil {
				allPQ = false
				break
			}
		}
		if allPQ {
			return nil
		}
	}
	return fmt.Errorf("%w: no full-chain Pure-PQ ML-DSA-65/87 verified certificate chain", ErrPurePQRequired)
}

func verifyPurePQCert(cert tls.Certificate) error {
	if len(cert.Certificate) == 0 && cert.Leaf == nil {
		return fmt.Errorf("%w: empty certificate chain", ErrPurePQRequired)
	}
	if cert.Leaf != nil {
		if err := verifyPurePQLeaf(cert.Leaf); err != nil {
			return err
		}
	}
	for _, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: parse certificate in chain: %w", ErrPurePQRequired, err)
		}
		if err := verifyPurePQLeaf(parsed); err != nil {
			return err
		}
	}
	return nil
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
