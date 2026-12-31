// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// DefaultAuthRealm is the canonical Hanzo IAM registry token realm.
	DefaultAuthRealm = "https://hanzo.id/v1/iam/registry/token"
	// DefaultAuthService is the canonical package registry service audience.
	DefaultAuthService = "pkg.hanzo.ai"
	// DefaultIAMIssuer is the canonical Hanzo IAM OIDC issuer URL.
	DefaultIAMIssuer = "https://hanzo.id"
	// DefaultRegistryIssuer is the fixed issuer emitted by Hanzo IAM's
	// registry token endpoint.
	DefaultRegistryIssuer = "hanzo-iam"

	// AlgMLDSA65 is the FIPS 204 Pure-PQ ML-DSA-65 JWT algorithm identifier.
	AlgMLDSA65 = "MLDSA65"
	// AlgRS256 is the RSA-SHA256 JWT algorithm identifier.
	AlgRS256 = "RS256"

	defaultJWKSCacheTTL = 5 * time.Minute
	maxJWKSBytes        = 1 << 20 // 1 MiB
)

// SigningMethodMLDSA65 implements jwt.SigningMethod for Pure-PQ FIPS 204
// ML-DSA-65 signatures using Go 1.27.5 stdlib crypto/mldsa.
var SigningMethodMLDSA65 = &mldsa65SigningMethod{}

type mldsa65SigningMethod struct{}

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod {
		return SigningMethodMLDSA65
	})
}

func (m *mldsa65SigningMethod) Alg() string { return AlgMLDSA65 }

func (m *mldsa65SigningMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub == nil {
		return jwt.ErrInvalidKeyType
	}
	if pub.Parameters() != mldsa.MLDSA65() {
		return fmt.Errorf("pkg: expected ML-DSA-65 public key, got %v", pub.Parameters())
	}
	if err := mldsa.Verify(pub, []byte(signingString), sig, nil); err != nil {
		return fmt.Errorf("%w: %v", jwt.ErrSignatureInvalid, err)
	}
	return nil
}

func (m *mldsa65SigningMethod) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok || priv == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("pkg: expected ML-DSA-65 private key, got %v", priv.PublicKey().Parameters())
	}
	return priv.Sign(rand.Reader, []byte(signingString), nil)
}

// Access is one package or namespace grant carried in a Hanzo IAM token.
type Access struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

// OrgList unmarshals the Hanzo IAM `orgs` claim whether encoded as
// `["acme","hanzo"]` or `[{"org":"acme","role":"owner"}]`.
type OrgList []string

func (o *OrgList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*o = nil
		return nil
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		var s string
		if err := json.Unmarshal(item, &s); err == nil {
			if s = strings.ToLower(strings.TrimSpace(s)); s != "" && !slices.Contains(out, s) {
				out = append(out, s)
			}
			continue
		}
		var obj struct {
			Org string `json:"org"`
		}
		if err := json.Unmarshal(item, &obj); err == nil {
			if s = strings.ToLower(strings.TrimSpace(obj.Org)); s != "" && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	*o = out
	return nil
}

// Claims are the verified Hanzo IAM bearer JWT claims.
type Claims struct {
	jwt.RegisteredClaims
	Owner   string   `json:"owner,omitempty"`
	Org     string   `json:"org,omitempty"`
	Orgs    OrgList  `json:"orgs,omitempty"`
	IsAdmin bool     `json:"isAdmin,omitempty"`
	Access  []Access `json:"access,omitempty"`
}

// SuperAdmin implements the single canonical Hanzo SuperAdmin predicate:
// SuperAdmin iff owner == "admin". Org admin (IsAdmin) is self-service for a
// tenant org and is NEVER treated as platform SuperAdmin.
func (c *Claims) SuperAdmin() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.Owner) == "admin"
}

// EffectiveOrgs returns every normalized organization namespace bound to this
// token. When explicit org claims (`orgs`, `org`, `owner`) are absent, the org
// prefix of `sub` ("<org>/<user>") is extracted if valid.
func (c *Claims) EffectiveOrgs() []string {
	if c == nil {
		return nil
	}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, o := range c.Orgs {
		add(o)
	}
	add(c.Org)
	add(c.Owner)
	if len(out) == 0 {
		if org, _, ok := strings.Cut(strings.TrimSpace(c.Subject), "/"); ok && ValidOrg(strings.ToLower(org)) {
			add(org)
		}
	}
	return out
}

// HasOrg reports whether the token carries membership in org.
func (c *Claims) HasOrg(org string) bool {
	org = strings.ToLower(strings.TrimSpace(org))
	if c == nil || org == "" {
		return false
	}
	return slices.Contains(c.EffectiveOrgs(), org)
}

// AllowsOrg reports whether the token authorizes action ("pull"/"read",
// "push"/"write", "delete") in organization namespace org (e.g. npm `@<org>/*`,
// generic `/generic/<org>/*`, Go modules under `<org>`, Cargo/PyPI org scope).
func (c *Claims) AllowsOrg(org, action string) bool {
	if c == nil {
		return false
	}
	org = strings.ToLower(strings.TrimSpace(org))
	if !ValidOrg(org) {
		return false
	}
	normAction := normalizeAction(action)

	if len(c.Access) > 0 {
		granted := false
		for _, a := range c.Access {
			if a.Type != "package" && a.Type != "repository" && a.Type != "org" {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(a.Name))
			nameMatches := name == "*" ||
				name == org ||
				name == org+"/*" ||
				name == "@"+org+"/*" ||
				strings.HasPrefix(name, org+"/") ||
				strings.HasPrefix(name, "@"+org+"/")
			if !nameMatches {
				continue
			}
			for _, act := range a.Actions {
				if act == "*" || normalizeAction(act) == normAction {
					granted = true
					break
				}
			}
			if granted {
				break
			}
		}
		if !granted {
			return false
		}
		// Org-namespace boundary enforcement: non-SuperAdmin tokens carrying org
		// membership cannot mutate outside their org(s), even with broad scopes.
		if normAction == "push" || normAction == "delete" {
			if c.SuperAdmin() {
				return true
			}
			orgs := c.EffectiveOrgs()
			if len(orgs) > 0 && !slices.Contains(orgs, org) {
				return false
			}
		}
		return true
	}

	if c.SuperAdmin() {
		return true
	}
	return c.HasOrg(org)
}

// AllowsScope checks authorization for an npm scope ("@<org>" or "<org>").
func (c *Claims) AllowsScope(scope, action string) bool {
	return c.AllowsOrg(strings.TrimPrefix(strings.TrimSpace(scope), "@"), action)
}

func normalizeAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "read", "pull", "get":
		return "pull"
	case "write", "push", "publish", "put":
		return "push"
	case "delete", "unpublish":
		return "delete"
	default:
		return strings.ToLower(strings.TrimSpace(action))
	}
}

// Verifier validates a Hanzo IAM bearer JWT and returns verified Claims.
type Verifier interface {
	Verify(ctx context.Context, rawToken string) (*Claims, error)
}

// VerifierFunc adapts a function to Verifier.
type VerifierFunc func(ctx context.Context, rawToken string) (*Claims, error)

func (f VerifierFunc) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	return f(ctx, rawToken)
}

// IAMVerifierConfig configures IAMVerifier.
type IAMVerifierConfig struct {
	// Service is the required JWT audience (`aud`), default "pkg.hanzo.ai".
	Service string
	// Issuers is the allowlist of trusted JWT `iss` values. Defaults to
	// ["hanzo-iam", "https://hanzo.id"].
	Issuers []string
	// JWKSURLs is the list of remote JWKS endpoints (e.g.,
	// "https://hanzo.id/v1/iam/registry/jwks", "https://hanzo.id/.well-known/jwks.json").
	JWKSURLs []string
	// HTTPClient is used to fetch remote JWKS documents. When nil, a pooled
	// Pure-PQ mTLS 1.3 client (ML-KEM-1024 + ML-DSA-65/87 + ClientSessionCache)
	// is lazily initialized on first JWKS refresh.
	HTTPClient *http.Client
	// AllowLegacyRS256 permits legacy RSA-SHA256 tokens (e.g. external edge
	// tokens). Defaults to false (Pure-PQ FIPS 204 MLDSA65 ONLY).
	AllowLegacyRS256 bool
	// CacheTTL bounds how long fetched JWKS keys stay cached (default 5m).
	CacheTTL time.Duration
	// Now overrides the clock for JWT expiry checks in tests.
	Now func() time.Time
}

type verifiedKey struct {
	alg string
	pub crypto.PublicKey
}

// IAMVerifier verifies Hanzo IAM bearer JWTs signed with Pure-PQ MLDSA65
// (FIPS 204) by default, with optional explicit opt-in to legacy RS256. All
// other algorithms (including "none" and symmetric HMAC such as HS256) are
// rejected fail-closed.
type IAMVerifier struct {
	service          string
	issuers          []string
	jwksURLs         []string
	allowLegacyRS256 bool
	httpClient       *http.Client
	httpClientMu     sync.Mutex
	cacheTTL         time.Duration
	now              func() time.Time

	mu          sync.RWMutex
	staticKeys  map[string]verifiedKey
	remoteKeys  map[string]verifiedKey
	lastRefresh time.Time
}

// NewIAMVerifier constructs an IAMVerifier enforcing Pure-PQ MLDSA65 by default
// (and RS256 only when AllowLegacyRS256 is explicitly enabled).
func NewIAMVerifier(cfg IAMVerifierConfig) *IAMVerifier {
	svc := strings.TrimSpace(cfg.Service)
	if svc == "" {
		svc = DefaultAuthService
	}
	var issuers []string
	for _, iss := range cfg.Issuers {
		if s := strings.TrimRight(strings.TrimSpace(iss), "/"); s != "" && !slices.Contains(issuers, s) {
			issuers = append(issuers, s)
		}
	}
	if len(issuers) == 0 {
		issuers = []string{DefaultRegistryIssuer, DefaultIAMIssuer}
	}
	var urls []string
	for _, u := range cfg.JWKSURLs {
		if s := strings.TrimSpace(u); s != "" {
			urls = append(urls, s)
		}
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultJWKSCacheTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &IAMVerifier{
		service:          svc,
		issuers:          issuers,
		jwksURLs:         urls,
		allowLegacyRS256: cfg.AllowLegacyRS256,
		httpClient:       cfg.HTTPClient,
		cacheTTL:         ttl,
		now:              nowFn,
		staticKeys:       make(map[string]verifiedKey),
		remoteKeys:       make(map[string]verifiedKey),
	}
}

func (v *IAMVerifier) getHTTPClient() (*http.Client, error) {
	v.httpClientMu.Lock()
	defer v.httpClientMu.Unlock()
	if v.httpClient != nil {
		return v.httpClient, nil
	}
	hc, err := NewPurePQHTTPClientFromEnv(10 * time.Second)
	if err != nil {
		return nil, err
	}
	v.httpClient = hc
	return hc, nil
}

// AddMLDSA65Key registers a static FIPS 204 ML-DSA-65 public key under kid.
func (v *IAMVerifier) AddMLDSA65Key(kid string, pub *mldsa.PublicKey) error {
	if pub == nil || pub.Parameters() != mldsa.MLDSA65() {
		return errors.New("pkg: invalid ML-DSA-65 public key")
	}
	v.mu.Lock()
	v.staticKeys[kid] = verifiedKey{alg: AlgMLDSA65, pub: pub}
	v.mu.Unlock()
	return nil
}

// AddRSAKey registers a static RSA public key under kid.
func (v *IAMVerifier) AddRSAKey(kid string, pub *rsa.PublicKey) error {
	if pub == nil {
		return errors.New("pkg: nil RSA public key")
	}
	if kid == "" {
		kid = LibtrustKeyID(pub)
	}
	v.mu.Lock()
	v.staticKeys[kid] = verifiedKey{alg: AlgRS256, pub: pub}
	if lt := LibtrustKeyID(pub); lt != "" && lt != kid {
		v.staticKeys[lt] = verifiedKey{alg: AlgRS256, pub: pub}
	}
	v.mu.Unlock()
	return nil
}

// LoadPEMFile loads one or more PEM-encoded X.509 certificates or PKIX public
// keys (ML-DSA-65 or RSA) into the verifier's static trust set.
func (v *IAMVerifier) LoadPEMFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("pkg: read auth cert bundle %s: %w", path, err)
	}
	return v.AddPEM(data)
}

// AddPEM parses PEM-encoded X.509 certificates or public keys (ML-DSA-65 or RSA)
// and adds them to the static key ring.
func (v *IAMVerifier) AddPEM(pemBytes []byte) error {
	added := 0
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		var pub any
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			pub = cert.PublicKey
		} else if pk, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			pub = pk
		} else if rk, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
			pub = rk
		} else {
			continue
		}
		switch k := pub.(type) {
		case *rsa.PublicKey:
			if err := v.AddRSAKey("", k); err == nil {
				added++
			}
		case *mldsa.PublicKey:
			if k.Parameters() == mldsa.MLDSA65() {
				sum := sha256.Sum256(k.Bytes())
				kid := base64.RawURLEncoding.EncodeToString(sum[:16])
				if err := v.AddMLDSA65Key(kid, k); err == nil {
					added++
				}
			}
		}
	}
	if added == 0 {
		return errors.New("pkg: no valid ML-DSA-65 or RSA public keys found in PEM bundle")
	}
	return nil
}

// Verify parses and cryptographically verifies rawToken using Pure-PQ MLDSA65
// (and RS256 only if AllowLegacyRS256 is explicitly enabled), enforcing issuer,
// audience, expiry, and not-before claims fail-closed.
func (v *IAMVerifier) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, errors.New("pkg: empty bearer token")
	}

	validMethods := []string{AlgMLDSA65}
	if v.allowLegacyRS256 {
		validMethods = append(validMethods, AlgRS256)
	}

	claims := &Claims{}
	tok, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(t *jwt.Token) (any, error) {
			alg := t.Method.Alg()
			if alg != AlgMLDSA65 && (!v.allowLegacyRS256 || alg != AlgRS256) {
				return nil, fmt.Errorf("pkg: disallowed token algorithm %q", alg)
			}
			kid, _ := t.Header["kid"].(string)
			return v.resolveKey(ctx, alg, kid)
		},
		jwt.WithValidMethods(validMethods),
		jwt.WithAudience(v.service),
		jwt.WithTimeFunc(v.now),
		jwt.WithLeeway(5*time.Second),
	)
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("pkg: invalid bearer token: %w", err)
	}

	iss := strings.TrimRight(strings.TrimSpace(claims.Issuer), "/")
	if iss == "" || !slices.Contains(v.issuers, iss) {
		return nil, fmt.Errorf("pkg: untrusted token issuer %q", claims.Issuer)
	}
	return claims, nil
}

func (v *IAMVerifier) resolveKey(ctx context.Context, alg, kid string) (crypto.PublicKey, error) {
	if k, ok := v.lookupKey(alg, kid); ok {
		return k, nil
	}
	if len(v.jwksURLs) == 0 {
		return nil, fmt.Errorf("pkg: no matching %s key for kid %q", alg, kid)
	}
	if err := v.refreshJWKS(ctx); err != nil {
		return nil, err
	}
	if k, ok := v.lookupKey(alg, kid); ok {
		return k, nil
	}
	return nil, fmt.Errorf("pkg: unknown %s key id %q", alg, kid)
}

func (v *IAMVerifier) lookupKey(alg, kid string) (crypto.PublicKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if kid != "" {
		if k, ok := v.staticKeys[kid]; ok && k.alg == alg {
			return k.pub, true
		}
		if v.now().Sub(v.lastRefresh) < v.cacheTTL {
			if k, ok := v.remoteKeys[kid]; ok && k.alg == alg {
				return k.pub, true
			}
		}
		return nil, false
	}

	var matched crypto.PublicKey
	count := 0
	for _, k := range v.staticKeys {
		if k.alg == alg {
			matched = k.pub
			count++
		}
	}
	if count == 1 {
		return matched, true
	}
	if v.now().Sub(v.lastRefresh) < v.cacheTTL {
		matched = nil
		count = 0
		for _, k := range v.remoteKeys {
			if k.alg == alg {
				matched = k.pub
				count++
			}
		}
		if count == 1 {
			return matched, true
		}
	}
	return nil, false
}

func (v *IAMVerifier) refreshJWKS(ctx context.Context) error {
	fetched := make(map[string]verifiedKey)
	var firstErr error
	for _, u := range v.jwksURLs {
		keys, err := v.fetchOneJWKS(ctx, u)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for kid, k := range keys {
			fetched[kid] = k
		}
	}
	if len(fetched) == 0 {
		if firstErr != nil {
			return fmt.Errorf("pkg: refresh JWKS: %w", firstErr)
		}
		return errors.New("pkg: JWKS endpoints returned zero usable keys")
	}
	v.mu.Lock()
	v.remoteKeys = fetched
	v.lastRefresh = v.now()
	v.mu.Unlock()
	return nil
}

type jwkDoc struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string   `json:"kty"`
	Alg string   `json:"alg"`
	Use string   `json:"use"`
	Kid string   `json:"kid"`
	Crv string   `json:"crv"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	Pub string   `json:"pub"`
	X   string   `json:"x"`
	X5C []string `json:"x5c"`
}

func (v *IAMVerifier) fetchOneJWKS(ctx context.Context, jwksURL string) (map[string]verifiedKey, error) {
	if err := ValidatePurePQHTTPURL(jwksURL); err != nil {
		return nil, err
	}
	hc, err := v.getHTTPClient()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS %s answered HTTP %d", jwksURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, err
	}
	var doc jwkDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode JWKS %s: %w", jwksURL, err)
	}
	out := make(map[string]verifiedKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		alg, pub, ok := parseJWK(k)
		if !ok {
			continue
		}
		if alg == AlgRS256 && !v.allowLegacyRS256 {
			continue
		}
		kid := strings.TrimSpace(k.Kid)
		if kid == "" {
			if rk, isRSA := pub.(*rsa.PublicKey); isRSA {
				kid = LibtrustKeyID(rk)
			}
		}
		if kid != "" {
			out[kid] = verifiedKey{alg: alg, pub: pub}
		}
	}
	return out, nil
}

func parseJWK(k jwkEntry) (string, crypto.PublicKey, bool) {
	if len(k.X5C) > 0 {
		if der, err := base64.StdEncoding.DecodeString(k.X5C[0]); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				switch pub := cert.PublicKey.(type) {
				case *mldsa.PublicKey:
					if pub.Parameters() == mldsa.MLDSA65() {
						return AlgMLDSA65, pub, true
					}
				case *rsa.PublicKey:
					return AlgRS256, pub, true
				}
			}
		}
	}

	kty := strings.ToUpper(strings.TrimSpace(k.Kty))
	alg := strings.ToUpper(strings.TrimSpace(k.Alg))
	crv := strings.ToUpper(strings.TrimSpace(k.Crv))

	if alg == "MLDSA65" || alg == "ML-DSA-65" || crv == "MLDSA65" || crv == "ML-DSA-65" || kty == "MLDSA" || kty == "AKP" {
		rawB64 := strings.TrimSpace(k.Pub)
		if rawB64 == "" {
			rawB64 = strings.TrimSpace(k.X)
		}
		if rawB64 == "" {
			return "", nil, false
		}
		raw, err := decodeBase64Flexible(rawB64)
		if err != nil {
			return "", nil, false
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return "", nil, false
		}
		return AlgMLDSA65, pub, true
	}

	if kty == "RSA" && (alg == "" || alg == AlgRS256) && k.N != "" && k.E != "" {
		nBytes, err1 := decodeBase64Flexible(k.N)
		eBytes, err2 := decodeBase64Flexible(k.E)
		if err1 != nil || err2 != nil || len(nBytes) == 0 || len(eBytes) == 0 {
			return "", nil, false
		}
		n := new(big.Int).SetBytes(nBytes)
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 {
			return "", nil, false
		}
		return AlgRS256, &rsa.PublicKey{N: n, E: e}, true
	}

	return "", nil, false
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// LibtrustKeyID computes the colon-quad key id of an RSA public key.
func LibtrustKeyID(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	s := strings.TrimRight(base32.StdEncoding.EncodeToString(sum[:30]), "=")
	var b strings.Builder
	b.Grow(len(s) + len(s)/4)
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(':')
		}
		end := min(i+4, len(s))
		b.WriteString(s[i:end])
	}
	return b.String()
}

// extractBearerToken extracts a Hanzo IAM JWT from an HTTP Authorization
// header. It accepts:
//   - "Bearer <jwt>" (npm/Bun, Go, Cargo, PyPI, Generic)
//   - "Basic <base64(__token__:<jwt>)>" (Twine / uv / pip token upload)
//   - "<raw-jwt>" (Cargo sparse registry bare token header)
//
// No local passwords or static credential files are ever accepted.
func extractBearerToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return ""
	}
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	if len(authz) > 6 && strings.EqualFold(authz[:6], "Basic ") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authz[6:]))
		if err != nil {
			return ""
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if !ok || strings.TrimSpace(user) != "__token__" {
			return ""
		}
		return strings.TrimSpace(pass)
	}
	// Bare JWT (3 dot-separated segments, e.g. Cargo sparse auth header).
	if strings.Count(authz, ".") == 2 && !strings.ContainsAny(authz, " \t\r\n") {
		return authz
	}
	return ""
}
