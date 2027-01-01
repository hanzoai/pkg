// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func newTestPurePQPKI(t *testing.T) (caPool *x509.CertPool, srvCert, cliCert tls.Certificate) {
	t.Helper()
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA ML-DSA-65: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-pq-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.PublicKey(), caPriv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, dnsNames []string, ips []net.IP, ext []x509.ExtKeyUsage) tls.Certificate {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate leaf ML-DSA-65: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dnsNames,
			IPAddresses:  ips,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  ext,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, priv.PublicKey(), caPriv)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse leaf cert: %v", err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        leaf,
		}
	}

	srvCert = makeLeaf(
		2,
		"hanzo-pq-zap.internal",
		[]string{"hanzo-pq-zap.internal", "localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
	cliCert = makeLeaf(
		3,
		"pkg-client",
		nil,
		nil,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	)
	return caPool, srvCert, cliCert
}

func newPurePQTestServer(t *testing.T, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	caPool, srvCert, cliCert := newTestPurePQPKI(t)
	srvTLS, err := BuildPurePQServerTLSConfig(srvCert, caPool)
	if err != nil {
		t.Fatalf("BuildPurePQServerTLSConfig: %v", err)
	}
	cliTLS, err := BuildPurePQClientTLSConfig(cliCert, caPool, "hanzo-pq-zap.internal")
	if err != nil {
		t.Fatalf("BuildPurePQClientTLSConfig: %v", err)
	}
	cli, err := NewPurePQHTTPClient(cliTLS, 5*time.Second)
	if err != nil {
		t.Fatalf("NewPurePQHTTPClient: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	return srv, cli
}

func TestIAMVerifier_MLDSA65_StaticAndJWKS(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	jwksSrv, pqClient := newPurePQTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "AKP",
				"alg": AlgMLDSA65,
				"use": "sig",
				"kid": "iam-pq-pkg-1",
				"pub": pubB64,
			}},
		})
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC)
	v := NewIAMVerifier(IAMVerifierConfig{
		Service:    DefaultAuthService,
		Issuers:    []string{DefaultIAMIssuer},
		JWKSURLs:   []string{jwksSrv.URL},
		HTTPClient: pqClient,
		Now:        func() time.Time { return now },
	})

	sign := func(claims Claims, kid string) string {
		tok := jwt.NewWithClaims(SigningMethodMLDSA65, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatalf("sign MLDSA65: %v", err)
		}
		return s
	}

	validClaims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    DefaultIAMIssuer,
			Subject:   "hanzo/alice",
			Audience:  jwt.ClaimStrings{DefaultAuthService},
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Owner: "hanzo",
		Org:   "hanzo",
	}
	raw := sign(validClaims, "iam-pq-pkg-1")

	got, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("verify valid MLDSA65 token: %v", err)
	}
	if got.Owner != "hanzo" || got.SuperAdmin() {
		t.Fatalf("unexpected verified claims: %+v", got)
	}

	// Plaintext http:// JWKS URL MUST fail closed.
	vPlain := NewIAMVerifier(IAMVerifierConfig{
		Service:    DefaultAuthService,
		Issuers:    []string{DefaultIAMIssuer},
		JWKSURLs:   []string{"http://127.0.0.1:8000/.well-known/jwks.json"},
		HTTPClient: pqClient,
		Now:        func() time.Time { return now },
	})
	if _, err := vPlain.Verify(context.Background(), raw); err == nil {
		t.Fatalf("plaintext http:// JWKS URL unexpectedly accepted")
	}

	// Tampered signature MUST fail.
	parts := strings.Split(raw, ".")
	if parts[2][0] == 'A' {
		parts[2] = "B" + parts[2][1:]
	} else {
		parts[2] = "A" + parts[2][1:]
	}
	if _, err := v.Verify(context.Background(), strings.Join(parts, ".")); err == nil {
		t.Fatalf("tampered MLDSA65 signature unexpectedly accepted")
	}

	// Expired token MUST fail.
	expired := validClaims
	expired.ExpiresAt = jwt.NewNumericDate(now.Add(-1 * time.Minute))
	if _, err := v.Verify(context.Background(), sign(expired, "iam-pq-pkg-1")); err == nil {
		t.Fatalf("expired token unexpectedly accepted")
	}

	// Wrong audience MUST fail.
	wrongAud := validClaims
	wrongAud.Audience = jwt.ClaimStrings{"other.hanzo.ai"}
	if _, err := v.Verify(context.Background(), sign(wrongAud, "iam-pq-pkg-1")); err == nil {
		t.Fatalf("wrong audience unexpectedly accepted")
	}

	// Untrusted issuer MUST fail.
	wrongIss := validClaims
	wrongIss.Issuer = "https://evil.example"
	if _, err := v.Verify(context.Background(), sign(wrongIss, "iam-pq-pkg-1")); err == nil {
		t.Fatalf("untrusted issuer unexpectedly accepted")
	}
}

func TestIAMVerifier_RS256_UnconditionallyRejected(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	const kid = "legacy-rsa-kid-1"

	now := time.Now().UTC()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": DefaultRegistryIssuer,
		"sub": "acme/ci",
		"aud": DefaultAuthService,
		"exp": now.Add(15 * time.Minute).Unix(),
		"nbf": now.Unix(),
		"iat": now.Unix(),
		"access": []Access{{
			Type:    "package",
			Name:    "@acme/*",
			Actions: []string{"pull", "push"},
		}},
	})
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(rsaKey)
	if err != nil {
		t.Fatalf("sign RS256 token: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hanzo-pkg"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatalf("create RSA cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	// 1. RSA PEM bundle MUST be rejected (ML-DSA-65 only) and RS256 token MUST fail.
	vPEM := NewIAMVerifier(IAMVerifierConfig{Service: DefaultAuthService})
	if err := vPEM.AddPEM(certPEM); err == nil {
		t.Fatalf("AddPEM unexpectedly accepted RSA-only PEM bundle")
	}
	if _, err := vPEM.Verify(context.Background(), signed); err == nil {
		t.Fatalf("Pure-PQ verifier unexpectedly accepted RS256 token")
	}

	// 2. Even if a Pure-PQ TLS JWKS endpoint returns a matching RSA JWK, RS256 MUST be rejected.
	jwksSrv, pqClient := newPurePQTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": kid,
				"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			}},
		})
	}))
	defer jwksSrv.Close()

	vJWKS := NewIAMVerifier(IAMVerifierConfig{
		Service:    DefaultAuthService,
		JWKSURLs:   []string{jwksSrv.URL},
		HTTPClient: pqClient,
	})
	if _, err := vJWKS.Verify(context.Background(), signed); err == nil {
		t.Fatalf("Pure-PQ verifier unexpectedly accepted RS256 token via JWKS")
	}
}

func TestIAMVerifier_AddPEM_MLDSA65(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hanzo-iam-mldsa65"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		t.Fatalf("create ML-DSA-65 cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	v := NewIAMVerifier(IAMVerifierConfig{Service: DefaultAuthService})
	if err := v.AddPEM(certPEM); err != nil {
		t.Fatalf("AddPEM ML-DSA-65: %v", err)
	}

	tok := jwt.NewWithClaims(SigningMethodMLDSA65, Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    DefaultIAMIssuer,
			Subject:   "hanzo/ci",
			Audience:  jwt.ClaimStrings{DefaultAuthService},
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Owner: "hanzo",
		Org:   "hanzo",
	})
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign MLDSA65: %v", err)
	}
	if _, err := v.Verify(context.Background(), signed); err != nil {
		t.Fatalf("verify MLDSA65 via PEM cert: %v", err)
	}
}

func TestIAMVerifier_RejectsAlgorithmConfusion(t *testing.T) {
	v := NewIAMVerifier(IAMVerifierConfig{Service: DefaultAuthService})

	// Symmetric HS256 token MUST be rejected.
	hsTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": DefaultIAMIssuer,
		"aud": DefaultAuthService,
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("secret"))
	if err != nil {
		t.Fatalf("sign HS256: %v", err)
	}
	if _, err := v.Verify(context.Background(), hsTok); err == nil {
		t.Fatalf("HS256 token unexpectedly accepted")
	}

	// Unsigned "none" token MUST be rejected.
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": DefaultIAMIssuer,
		"aud": DefaultAuthService,
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	if _, err := v.Verify(context.Background(), noneTok); err == nil {
		t.Fatalf("alg=none token unexpectedly accepted")
	}
}

func TestSuperAdminAndOrgIsolation(t *testing.T) {
	// Org admin (owner="acme", isAdmin=true) is NEVER SuperAdmin.
	orgAdmin := &Claims{
		Owner:   "acme",
		Org:     "acme",
		IsAdmin: true,
		Access: []Access{
			{Type: "package", Name: "@acme/*", Actions: []string{"pull", "push", "delete"}},
			{Type: "package", Name: "@hanzo/*", Actions: []string{"pull", "push", "delete"}},
		},
	}
	if orgAdmin.SuperAdmin() {
		t.Fatalf("org admin (owner=acme, isAdmin=true) must NOT be SuperAdmin")
	}
	if !orgAdmin.AllowsScope("@acme", "push") {
		t.Fatalf("org admin should be allowed in @acme")
	}
	if orgAdmin.AllowsScope("@hanzo", "push") {
		t.Fatalf("org admin must be blocked from mutating @hanzo")
	}

	// Canonical SuperAdmin (owner=="admin"), regardless of isAdmin.
	superAdmin := &Claims{Owner: "admin", IsAdmin: false}
	if !superAdmin.SuperAdmin() {
		t.Fatalf("owner=admin must be SuperAdmin")
	}
	if !superAdmin.AllowsScope("@acme", "push") || !superAdmin.AllowsScope("@hanzo", "delete") {
		t.Fatalf("SuperAdmin must be authorized across all org namespaces")
	}
}

func TestNilVerifierFailsClosed(t *testing.T) {
	h, err := NewHandler(NewMemoryStore(), nil, Config{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/generic/acme/app/1.0.0/bin.tar.gz", strings.NewReader("data"))
	req.Header.Set("Authorization", "Bearer anything")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil verifier status = %d, want 401", rec.Code)
	}
	want := `Bearer realm="https://hanzo.id/v1/iam/registry/token",service="pkg.hanzo.ai"`
	if got := rec.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestPurePQServerAndClientTLS_MLKEM1024_FullChainMLDSA(t *testing.T) {
	caPool, srvCert, cliCert := newTestPurePQPKI(t)

	srvTLS, err := BuildPurePQServerTLSConfig(srvCert, caPool)
	if err != nil {
		t.Fatalf("BuildPurePQServerTLSConfig: %v", err)
	}
	cliTLS, err := BuildPurePQClientTLSConfig(cliCert, caPool, "hanzo-pq-zap.internal")
	if err != nil {
		t.Fatalf("BuildPurePQClientTLSConfig: %v", err)
	}
	if cliTLS.ClientSessionCache == nil {
		t.Fatalf("BuildPurePQClientTLSConfig must enable ClientSessionCache")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvErrCh := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer func() { _ = raw.Close() }()
		sc := tls.Server(raw, srvTLS)
		srvErrCh <- sc.Handshake()
	}()

	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer func() { _ = rawClient.Close() }()
	cc := tls.Client(rawClient, cliTLS)
	if err := cc.Handshake(); err != nil {
		t.Fatalf("client PQ TLS handshake failed: %v", err)
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server PQ TLS handshake failed: %v", err)
	}
	cs := cc.ConnectionState()
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.MLKEM1024 {
		t.Fatalf("negotiated version=0x%x curve=%v, want TLS1.3 MLKEM1024", cs.Version, cs.CurveID)
	}

	// Non-PQ URL validation must fail closed.
	if err := ValidatePurePQHTTPURL("http://s3.zt:9005"); err == nil {
		t.Fatalf("expected http:// to be rejected")
	}
	if err := ValidatePurePQKVURL("redis://127.0.0.1:6379/0"); err == nil {
		t.Fatalf("expected redis:// to be rejected")
	}
	if err := ValidatePurePQKVURL("zap+pq://127.0.0.1:9182/3"); err != nil {
		t.Fatalf("expected zap+pq:// to be accepted: %v", err)
	}
}

func TestResolveZAPTLSDefaultsAndCanonicalEnv(t *testing.T) {
	t.Setenv("HANZO_ZAP_TLS_CERT", "")
	t.Setenv("HANZO_ZAP_TLS_KEY", "")
	t.Setenv("HANZO_ZAP_TLS_CA", "")
	t.Setenv("HANZO_ZAP_TLS_SERVER_NAME", "")

	cert, key, ca := ResolveZAPTLSPaths("")
	if cert != DefaultZAPTLSCert || key != DefaultZAPTLSKey || ca != DefaultZAPTLSCA {
		t.Fatalf("default paths = (%q, %q, %q), want (%q, %q, %q)", cert, key, ca, DefaultZAPTLSCert, DefaultZAPTLSKey, DefaultZAPTLSCA)
	}
	if sn := ResolveZAPServerName(""); sn != DefaultZAPServerName {
		t.Fatalf("default server name = %q, want %q", sn, DefaultZAPServerName)
	}

	dir := t.TempDir()
	wantCert := filepath.Join(dir, "custom.crt")
	wantKey := filepath.Join(dir, "custom.key")
	wantCA := filepath.Join(dir, "custom-ca.crt")
	t.Setenv("HANZO_ZAP_TLS_CERT", wantCert)
	t.Setenv("HANZO_ZAP_TLS_KEY", wantKey)
	t.Setenv("HANZO_ZAP_TLS_CA", wantCA)
	t.Setenv("HANZO_ZAP_TLS_SERVER_NAME", "custom.internal")

	cert, key, ca = ResolveZAPTLSPaths("")
	if cert != wantCert || key != wantKey || ca != wantCA {
		t.Fatalf("env paths = (%q, %q, %q), want (%q, %q, %q)", cert, key, ca, wantCert, wantKey, wantCA)
	}
	if sn := ResolveZAPServerName(""); sn != "custom.internal" {
		t.Fatalf("env server name = %q, want custom.internal", sn)
	}

	// Explicit tlsDir takes precedence over env vars.
	dirCert, dirKey, dirCA := ResolveZAPTLSPaths(dir)
	if dirCert != filepath.Join(dir, "tls.crt") || dirKey != filepath.Join(dir, "tls.key") || dirCA != filepath.Join(dir, "ca.crt") {
		t.Fatalf("explicit dir paths = (%q, %q, %q)", dirCert, dirKey, dirCA)
	}

	// Verify file-backed LoadPurePQServerTLSConfig/LoadPurePQClientTLSConfig via canonical env.
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA ML-DSA-65: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-pq-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.PublicKey(), caPriv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate leaf ML-DSA-65: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "custom.internal"},
		DNSNames:     []string{"custom.internal"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPriv.PublicKey(), caPriv)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatalf("marshal ML-DSA-65 PKCS8 key: %v", err)
	}
	if err := os.WriteFile(wantCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(wantCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(wantKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := LoadPurePQServerTLSConfig(""); err != nil {
		t.Fatalf("LoadPurePQServerTLSConfig via HANZO_ZAP_TLS_*: %v", err)
	}
	cliCfg, err := LoadPurePQClientTLSConfig("", "")
	if err != nil {
		t.Fatalf("LoadPurePQClientTLSConfig via HANZO_ZAP_TLS_*: %v", err)
	}
	if cliCfg.ServerName != "custom.internal" {
		t.Fatalf("client ServerName = %q, want custom.internal", cliCfg.ServerName)
	}
}

func TestValidatePurePQKVURL_CanonicalZapAndRejectLegacy(t *testing.T) {
	accepted := []string{
		"zap://hanzod.zt/0",
		"zap://hanzod.zt",
		"ZAP://hanzod.zt/3",
		"zap://hanzod.zt:9182/3",
		"zap+pq://hanzod.zt/3",
		"zap+purepq://127.0.0.1:9182/3",
	}
	for _, raw := range accepted {
		if err := ValidatePurePQKVURL(raw); err != nil {
			t.Fatalf("ValidatePurePQKVURL(%q) = %v, want nil", raw, err)
		}
	}

	rejected := []string{
		"",
		"   ",
		"zap://",
		"zap:///0",
		"kv://hanzod.zt/0",
		"kvs://hanzod.zt/0",
		"redis://127.0.0.1:6379/0",
		"rediss://hanzod.zt/0",
		"http://hanzod.zt/0",
		"https://hanzod.zt/0",
		"zap+plain://hanzod.zt/0",
		"zap+tls://hanzod.zt/0",
		"tcp://hanzod.zt:9182",
	}
	for _, raw := range rejected {
		err := ValidatePurePQKVURL(raw)
		if err == nil {
			t.Fatalf("ValidatePurePQKVURL(%q) = nil, want ErrPurePQRequired", raw)
		}
		if !errors.Is(err, ErrPurePQRequired) {
			t.Fatalf("ValidatePurePQKVURL(%q) err = %v, want ErrPurePQRequired", raw, err)
		}
	}
}

func writeTestPurePQEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA ML-DSA-65: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-pq-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.PublicKey(), caPriv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate leaf ML-DSA-65: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: DefaultZAPServerName},
		DNSNames:     []string{DefaultZAPServerName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPriv.PublicKey(), caPriv)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	t.Setenv("HANZO_ZAP_TLS_CERT", certPath)
	t.Setenv("HANZO_ZAP_TLS_KEY", keyPath)
	t.Setenv("HANZO_ZAP_TLS_CA", caPath)
	t.Setenv("HANZO_ZAP_TLS_SERVER_NAME", DefaultZAPServerName)
	t.Setenv("PKG_S3_ACCESS_KEY", "test-ak")
	t.Setenv("PKG_S3_SECRET_KEY", "test-sk")
	t.Setenv("S3_ADMIN_ENDPOINT", "")
	t.Setenv("S3_ENDPOINT", "")
}

func TestNewS3StoreFromEnv_CanonicalZapScheme(t *testing.T) {
	writeTestPurePQEnv(t)

	accepted := []struct {
		endpoint string
		kvURL    string
		wantHost string
	}{
		{endpoint: "zap://s3.zt", kvURL: "zap://hanzod.zt/0", wantHost: "s3.zt"},
		{endpoint: "zap://s3.zt/", kvURL: "zap://hanzod.zt/3", wantHost: "s3.zt"},
		{endpoint: "zap+pq://s3.zt", kvURL: "zap+pq://hanzod.zt/3", wantHost: "s3.zt"},
		{endpoint: "zap+purepq://s3.zt:9005", kvURL: "zap+purepq://hanzod.zt:9182/3", wantHost: "s3.zt:9005"},
		{endpoint: "https://s3-http.zt:9005", kvURL: "", wantHost: "s3-http.zt:9005"},
	}
	for _, tc := range accepted {
		t.Run("accept_"+tc.endpoint, func(t *testing.T) {
			t.Setenv("PKG_S3_ENDPOINT", tc.endpoint)
			t.Setenv("PKG_KV_URL", tc.kvURL)
			t.Setenv("KV_URL", "")
			st, err := NewS3StoreFromEnv()
			if err != nil {
				t.Fatalf("NewS3StoreFromEnv(ep=%q, kv=%q): %v", tc.endpoint, tc.kvURL, err)
			}
			defer func() { _ = st.Close() }()
			u := st.client.EndpointURL()
			if u.Scheme != "https" || u.Host != tc.wantHost {
				t.Fatalf("S3 endpoint URL = %s, want https://%s", u.String(), tc.wantHost)
			}
			if tc.kvURL != "" && st.kv == nil {
				t.Fatalf("expected KV client initialized for %q", tc.kvURL)
			}
		})
	}

	rejectedEndpoints := []string{
		"http://s3.zt",
		"tcp://s3.zt:9005",
		"kv://s3.zt",
		"redis://s3.zt",
		"zap+plain://s3.zt",
		"zap+tls://s3.zt",
		"zap://",
	}
	for _, ep := range rejectedEndpoints {
		t.Run("reject_ep_"+ep, func(t *testing.T) {
			t.Setenv("PKG_S3_ENDPOINT", ep)
			t.Setenv("PKG_KV_URL", "")
			t.Setenv("KV_URL", "")
			_, err := NewS3StoreFromEnv()
			if err == nil || !errors.Is(err, ErrPurePQRequired) {
				t.Fatalf("NewS3StoreFromEnv(ep=%q) err = %v, want ErrPurePQRequired", ep, err)
			}
		})
	}

	rejectedKV := []string{
		"kv://hanzod.zt/0",
		"redis://hanzod.zt/0",
		"http://hanzod.zt/0",
		"https://hanzod.zt/0",
		"zap+plain://hanzod.zt/0",
		"zap+tls://hanzod.zt/0",
	}
	for _, kvURL := range rejectedKV {
		t.Run("reject_kv_"+kvURL, func(t *testing.T) {
			t.Setenv("PKG_S3_ENDPOINT", "zap://s3.zt")
			t.Setenv("PKG_KV_URL", kvURL)
			t.Setenv("KV_URL", "")
			_, err := NewS3StoreFromEnv()
			if err == nil || !errors.Is(err, ErrPurePQRequired) {
				t.Fatalf("NewS3StoreFromEnv(kv=%q) err = %v, want ErrPurePQRequired", kvURL, err)
			}
		})
	}
}
