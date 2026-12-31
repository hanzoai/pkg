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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestIAMVerifier_MLDSA65_StaticAndJWKS(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
		HTTPClient: jwksSrv.Client(),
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

func TestIAMVerifier_RS256_PEMAndJWKS(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	kid := LibtrustKeyID(&rsaKey.PublicKey)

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

	// 1. Verify via PEM cert bundle.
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

	vPEM := NewIAMVerifier(IAMVerifierConfig{Service: DefaultAuthService})
	if err := vPEM.AddPEM(certPEM); err != nil {
		t.Fatalf("AddPEM: %v", err)
	}
	claims, err := vPEM.Verify(context.Background(), signed)
	if err != nil {
		t.Fatalf("verify RS256 via PEM: %v", err)
	}
	if !claims.AllowsScope("@acme", "push") || claims.AllowsScope("@hanzo", "push") {
		t.Fatalf("unexpected RS256 scope enforcement: %+v", claims.Access)
	}

	// 2. Verify via remote JWKS endpoint.
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"alg": AlgRS256,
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
		HTTPClient: jwksSrv.Client(),
	})
	if _, err := vJWKS.Verify(context.Background(), signed); err != nil {
		t.Fatalf("verify RS256 via JWKS: %v", err)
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

func TestPurePQServerTLS_MLKEM1024_MLDSA65(t *testing.T) {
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
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, dnsNames []string, ext []x509.ExtKeyUsage) tls.Certificate {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate leaf ML-DSA-65: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dnsNames,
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

	srvCert := makeLeaf(2, "hanzo-pq-zap.internal", []string{"hanzo-pq-zap.internal"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	cliCert := makeLeaf(3, "pkg-client", nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	srvTLS, err := BuildPurePQServerTLSConfig(srvCert, caPool)
	if err != nil {
		t.Fatalf("BuildPurePQServerTLSConfig: %v", err)
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	srvErrCh := make(chan error, 1)
	go func() {
		sc := tls.Server(c1, srvTLS)
		srvErrCh <- sc.Handshake()
	}()

	cliTLS := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		Certificates:           []tls.Certificate{cliCert},
		RootCAs:                caPool,
		ServerName:             "hanzo-pq-zap.internal",
	}
	cc := tls.Client(c2, cliTLS)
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
}
