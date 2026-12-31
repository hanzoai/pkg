// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Config configures a multi-ecosystem package registry Handler.
type Config struct {
	// PublicURL is the external origin (e.g. "https://pkg.hanzo.ai") used when
	// rendering npm tarball URLs, Cargo config.json, and PyPI simple links.
	// When empty, derived from X-Forwarded-Proto/Host or r.Host.
	PublicURL string
	// BasePath is an optional URL mount prefix (e.g. "/v1/pkg") stripped before
	// routing when mounted directly inside hanzoai/cloud.
	BasePath string
	// Realm is the WWW-Authenticate Bearer realm advertised on 401 challenges
	// (default DefaultAuthRealm).
	Realm string
	// Service is the WWW-Authenticate Bearer service advertised on 401
	// challenges (default DefaultAuthService).
	Service string
	// DefaultOrg is the fallback tenant org permitted to publish unscoped npm
	// packages. When empty, only SuperAdmin (owner == "admin") may publish
	// unscoped npm packages.
	DefaultOrg string
	// AllowPublicRead permits unauthenticated GET/HEAD package reads while
	// keeping all publish and delete operations IAM-authenticated. Defaults to
	// false (fail-closed).
	AllowPublicRead bool
	// AllowOverwrite permits replacing an already-published version. Defaults to
	// false (immutable versions).
	AllowOverwrite bool
	// MaxPackageBytes bounds any uploaded package artifact (default 256 MiB).
	MaxPackageBytes int64
}

// Handler is a stateless, embeddable http.Handler serving npm/Bun, Go module
// proxy (GOPROXY), Cargo sparse index, PyPI, generic artifacts, /healthz, and
// /readyz.
type Handler struct {
	store           Store
	verifier        Verifier
	publicURL       string
	basePath        string
	realm           string
	service         string
	defaultOrg      string
	allowPublicRead bool
	allowOverwrite  bool
	maxPackageBytes int64
	draining        atomic.Bool
}

// NewHandler constructs a package registry Handler backed by store and auth.
// When auth is nil, every route requiring authentication fails closed with
// 401 Unauthorized.
func NewHandler(store Store, auth Verifier, cfg Config) (*Handler, error) {
	if store == nil {
		return nil, errors.New("pkg: store is required")
	}
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		realm = DefaultAuthRealm
	}
	service := strings.TrimSpace(cfg.Service)
	if service == "" {
		service = DefaultAuthService
	}
	basePath := strings.TrimRight(strings.TrimSpace(cfg.BasePath), "/")
	if basePath != "" && !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	maxBytes := cfg.MaxPackageBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPackageBytes
	}
	return &Handler{
		store:           store,
		verifier:        auth,
		publicURL:       strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/"),
		basePath:        basePath,
		realm:           realm,
		service:         service,
		defaultOrg:      strings.ToLower(strings.TrimSpace(cfg.DefaultOrg)),
		allowPublicRead: cfg.AllowPublicRead,
		allowOverwrite:  cfg.AllowOverwrite,
		maxPackageBytes: maxBytes,
	}, nil
}

// SetDraining toggles graceful shutdown draining. While draining, /readyz
// answers 503 Service Unavailable.
func (h *Handler) SetDraining(draining bool) {
	h.draining.Store(draining)
}

// ServeHTTP routes health probes and all 5 package protocols.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	reqPath := r.URL.Path

	if reqPath == "/healthz" {
		h.handleHealthz(w, r)
		return
	}
	if reqPath == "/readyz" {
		h.handleReadyz(w, r)
		return
	}

	if h.basePath != "" {
		if reqPath == h.basePath+"/healthz" {
			h.handleHealthz(w, r)
			return
		}
		if reqPath == h.basePath+"/readyz" {
			h.handleReadyz(w, r)
			return
		}
		if strings.HasPrefix(reqPath, h.basePath+"/") {
			reqPath = strings.TrimPrefix(reqPath, h.basePath)
			rawPath = strings.TrimPrefix(rawPath, h.basePath)
		} else if reqPath == h.basePath {
			reqPath = "/"
			rawPath = "/"
		}
	}

	if hasPathTraversal(rawPath, reqPath) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}

	switch {
	case reqPath == "/-/ping":
		h.handleNPMPing(w, r)
	case reqPath == "/-/v1/search":
		h.handleNPMSearch(w, r)
	case strings.HasPrefix(reqPath, "/go/"):
		h.handleGo(w, r, reqPath)
	case strings.HasPrefix(reqPath, "/cargo/"):
		h.handleCargo(w, r, reqPath)
	case reqPath == "/pypi" || strings.HasPrefix(reqPath, "/pypi/"):
		h.handlePyPI(w, r, reqPath)
	case strings.HasPrefix(reqPath, "/generic/"):
		h.handleGeneric(w, r, reqPath)
	default:
		h.handleNPM(w, r, rawPath, reqPath)
	}
}

// ---------------------------------------------------------------------------
// Health & Readiness
// ---------------------------------------------------------------------------

func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}
}

func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if h.draining.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"draining"}` + "\n"))
		}
		return
	}
	if err := h.store.Ping(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "not_ready",
				"error":  err.Error(),
			})
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"status":"ready"}` + "\n"))
	}
}

// ---------------------------------------------------------------------------
// Auth & Org Boundary Helpers
// ---------------------------------------------------------------------------

func (h *Handler) requireAuth(w http.ResponseWriter, r *http.Request) (*Claims, bool) {
	if h.verifier == nil {
		h.writeUnauthorized(w, "authentication required")
		return nil, false
	}
	tok := extractBearerToken(r)
	if tok == "" {
		h.writeUnauthorized(w, "missing bearer token")
		return nil, false
	}
	claims, err := h.verifier.Verify(r.Context(), tok)
	if err != nil {
		h.writeUnauthorized(w, "invalid bearer token")
		return nil, false
	}
	return claims, true
}

func (h *Handler) requireReadOrg(w http.ResponseWriter, r *http.Request, org string) bool {
	if h.allowPublicRead {
		return true
	}
	claims, ok := h.requireAuth(w, r)
	if !ok {
		return false
	}
	if org == "" {
		if claims.SuperAdmin() || len(claims.EffectiveOrgs()) > 0 {
			return true
		}
		h.writeJSONError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if !claims.AllowsOrg(org, "pull") {
		h.writeJSONError(w, http.StatusForbidden, "org access denied")
		return false
	}
	return true
}

func (h *Handler) writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service=%q`, h.realm, h.service))
	h.writeJSONError(w, http.StatusUnauthorized, msg)
}

func (h *Handler) writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *Handler) originURL(r *http.Request) string {
	if h.publicURL != "" {
		return h.publicURL + h.basePath
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = h.service
	}
	return scheme + "://" + host + h.basePath
}

type ownerRecord struct {
	OwnerOrg string `json:"owner_org"`
}

// authorizeNamedPackage enforces org-namespace isolation for ecosystems whose
// package names are flat (Cargo crates and PyPI distributions):
//  1. If the package already has a recorded owner org, the caller MUST be
//     authorized for that org (or SuperAdmin).
//  2. If X-Hanzo-Org header is provided, it MUST be valid and authorized.
//  3. If the package name starts with "<org>-", that org prefix is enforced
//     so tenant "acme" cannot publish "hanzo-*" crates/packages.
//  4. Otherwise, SuperAdmin is assigned "admin", DefaultOrg if matched, or the
//     caller's single effective org.
func (h *Handler) authorizeNamedPackage(ctx context.Context, claims *Claims, r *http.Request, ownerKey, pkgName string) (string, int, string) {
	if existingRaw, err := h.store.GetMeta(ctx, ownerKey); err == nil {
		var rec ownerRecord
		if json.Unmarshal(existingRaw, &rec) == nil && rec.OwnerOrg != "" {
			if claims.SuperAdmin() || claims.AllowsOrg(rec.OwnerOrg, "push") {
				return rec.OwnerOrg, 0, ""
			}
			return "", http.StatusForbidden, "package owned by another organization"
		}
	}

	if hdrOrg := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hanzo-Org"))); hdrOrg != "" {
		if !ValidOrg(hdrOrg) {
			return "", http.StatusBadRequest, "invalid X-Hanzo-Org header"
		}
		if !claims.AllowsOrg(hdrOrg, "push") {
			return "", http.StatusForbidden, "org access denied"
		}
		return hdrOrg, 0, ""
	}

	lowerName := strings.ToLower(pkgName)
	if prefix, _, hasSep := strings.Cut(lowerName, "-"); hasSep && ValidOrg(prefix) {
		if claims.SuperAdmin() {
			return prefix, 0, ""
		}
		if claims.AllowsOrg(prefix, "push") {
			return prefix, 0, ""
		}
		return "", http.StatusForbidden, "package namespace prefix belongs to another organization"
	}

	if claims.SuperAdmin() {
		return "admin", 0, ""
	}
	if h.defaultOrg != "" && claims.AllowsOrg(h.defaultOrg, "push") {
		return h.defaultOrg, 0, ""
	}
	orgs := claims.EffectiveOrgs()
	if len(orgs) == 1 && claims.AllowsOrg(orgs[0], "push") {
		return orgs[0], 0, ""
	}
	return "", http.StatusForbidden, "specify X-Hanzo-Org or use <org>-<name> namespace"
}

func (h *Handler) readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, h.maxPackageBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > h.maxPackageBytes {
		return nil, errors.New("payload exceeds maximum package size")
	}
	return data, nil
}

func (h *Handler) verifyRequestChecksums(r *http.Request, data []byte) error {
	sha256Exp := firstNonEmpty(
		r.Header.Get("X-Checksum-SHA256"),
		r.Header.Get("X-Digest-SHA256"),
	)
	sha512Exp := firstNonEmpty(
		r.Header.Get("X-Checksum-SHA512"),
		r.Header.Get("X-Digest-SHA512"),
	)
	if dig := strings.TrimSpace(r.Header.Get("Digest")); dig != "" {
		lower := strings.ToLower(dig)
		switch {
		case strings.HasPrefix(lower, "sha-256="):
			if sha256Exp == "" {
				sha256Exp = "sha256-" + dig[len("sha-256="):]
			}
		case strings.HasPrefix(lower, "sha256="):
			if sha256Exp == "" {
				sha256Exp = dig[len("sha256="):]
			}
		case strings.HasPrefix(lower, "sha-512="):
			if sha512Exp == "" {
				sha512Exp = "sha512-" + dig[len("sha-512="):]
			}
		case strings.HasPrefix(lower, "sha512="):
			if sha512Exp == "" {
				sha512Exp = dig[len("sha512="):]
			}
		}
	}
	return VerifyChecksums(data, sha256Exp, sha512Exp)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Path Traversal Protection
// ---------------------------------------------------------------------------

// hasPathTraversal rejects traversal attempts ("..", "%2e%2e", backslashes,
// NUL bytes) and rejects encoded slashes ("%2f") everywhere EXCEPT in npm
// scoped package paths ("/@<scope>%2f<name>" or "/@<scope>%2f<name>/-/<file>").
func hasPathTraversal(rawEscaped, decoded string) bool {
	lowerRaw := strings.ToLower(rawEscaped)
	if strings.Contains(lowerRaw, "%00") || strings.ContainsRune(decoded, '\x00') {
		return true
	}
	if strings.Contains(lowerRaw, "%5c") || strings.ContainsRune(rawEscaped, '\\') || strings.ContainsRune(decoded, '\\') {
		return true
	}
	if strings.Contains(lowerRaw, "%2e%2e") || strings.Contains(lowerRaw, ".%2e") || strings.Contains(lowerRaw, "%2e.") {
		return true
	}
	if hasDotSegment(rawEscaped) || hasDotSegment(decoded) {
		return true
	}
	if strings.Contains(lowerRaw, "%2f") {
		if !isAllowedNPMScopedEncodedPath(rawEscaped) {
			return true
		}
	}
	return false
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isAllowedNPMScopedEncodedPath(raw string) bool {
	if !strings.HasPrefix(raw, "/@") {
		return false
	}
	rest := raw[2:]
	lowerRest := strings.ToLower(rest)
	idx := strings.Index(lowerRest, "%2f")
	if idx <= 0 {
		return false
	}
	scope := rest[:idx]
	after := rest[idx+3:]
	// Must not contain any additional encoded slashes.
	if strings.Contains(strings.ToLower(after), "%2f") {
		return false
	}
	if !ValidOrg(scope) {
		return false
	}
	if name, tarballPart, hasSlash := strings.Cut(after, "/"); hasSlash {
		if !ValidNPMName(name) {
			return false
		}
		if !strings.HasPrefix(tarballPart, "-/") {
			return false
		}
		file := strings.TrimPrefix(tarballPart, "-/")
		return !strings.Contains(file, "/") && ValidFilename(file)
	}
	return ValidNPMName(after)
}

// ---------------------------------------------------------------------------
// 1. npm / Bun Protocol
// ---------------------------------------------------------------------------

type npmPublishPayload struct {
	ID          string                     `json:"_id,omitempty"`
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	DistTags    map[string]string          `json:"dist-tags,omitempty"`
	Versions    map[string]json.RawMessage `json:"versions,omitempty"`
	Attachments map[string]npmAttachment   `json:"_attachments,omitempty"`
}

type npmAttachment struct {
	ContentType string `json:"content_type,omitempty"`
	Data        string `json:"data"`
	Length      int64  `json:"length,omitempty"`
}

type npmPackument struct {
	ID          string                     `json:"_id"`
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	OwnerOrg    string                     `json:"_hanzo_org,omitempty"`
	DistTags    map[string]string          `json:"dist-tags"`
	Versions    map[string]json.RawMessage `json:"versions"`
	Time        map[string]string          `json:"time"`
}

func npmStorePrefix(scope, name string) string {
	if scope != "" {
		return "scopes/" + scope + "/" + name
	}
	return "unscoped/" + name
}

func npmMetaKey(scope, name string) string {
	return "npm/meta/" + npmStorePrefix(scope, name) + "/packument.json"
}

func npmBlobKey(scope, name, tarball string) string {
	return "npm/blobs/" + npmStorePrefix(scope, name) + "/" + tarball
}

func (h *Handler) handleNPMPing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	}
}

func (h *Handler) handleNPMSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var claims *Claims
	if !h.allowPublicRead {
		var ok bool
		claims, ok = h.requireAuth(w, r)
		if !ok {
			return
		}
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("text")))
	size := 20
	if s := r.URL.Query().Get("size"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 && v <= 250 {
			size = v
		}
	}
	from := 0
	if f := r.URL.Query().Get("from"); f != "" {
		if v, err := strconv.Atoi(f); err == nil && v >= 0 {
			from = v
		}
	}

	keys, err := h.store.List(r.Context(), "npm/meta/")
	if err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "list failed")
		return
	}

	type searchPkg struct {
		Name        string `json:"name"`
		Scope       string `json:"scope,omitempty"`
		Version     string `json:"version"`
		Description string `json:"description,omitempty"`
		Date        string `json:"date,omitempty"`
	}
	type searchObj struct {
		Package     searchPkg `json:"package"`
		SearchScore float64   `json:"searchScore"`
	}

	var matches []searchObj
	for _, k := range keys {
		if !strings.HasSuffix(k, "/packument.json") {
			continue
		}
		raw, err := h.store.GetMeta(r.Context(), k)
		if err != nil {
			continue
		}
		var doc npmPackument
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		scope := ""
		if strings.HasPrefix(doc.Name, "@") {
			if sc, _, ok := strings.Cut(doc.Name[1:], "/"); ok {
				scope = sc
			}
		}
		if claims != nil && !claims.SuperAdmin() {
			owner := scope
			if owner == "" {
				owner = doc.OwnerOrg
			}
			if owner != "" && !claims.AllowsOrg(owner, "pull") {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(doc.Name), q) &&
			!strings.Contains(strings.ToLower(doc.Description), q) {
			continue
		}
		ver := doc.DistTags["latest"]
		if ver == "" {
			for v := range doc.Versions {
				if v > ver {
					ver = v
				}
			}
		}
		matches = append(matches, searchObj{
			Package: searchPkg{
				Name:        doc.Name,
				Scope:       scope,
				Version:     ver,
				Description: doc.Description,
				Date:        doc.Time["modified"],
			},
			SearchScore: 1.0,
		})
	}
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].Package.Name < matches[j].Package.Name
	})
	total := len(matches)
	if from > len(matches) {
		matches = nil
	} else {
		end := min(from+size, len(matches))
		matches = matches[from:end]
	}
	if matches == nil {
		matches = []searchObj{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"objects": matches,
		"total":   total,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *Handler) handleNPM(w http.ResponseWriter, r *http.Request, rawPath, reqPath string) {
	// Normalize "/@scope%2Fname" (standard npm/bun URL encoding) into "/@scope/name".
	effective := reqPath
	if strings.HasPrefix(rawPath, "/@") && strings.Contains(strings.ToLower(rawPath), "%2f") {
		if unescaped, err := url.PathUnescape(rawPath); err == nil {
			effective = unescaped
		}
	}

	trimmed := strings.TrimPrefix(effective, "/")
	if trimmed == "" {
		h.writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	scope, pkgName, tarball, ok := parseNPMRoute(trimmed)
	if !ok {
		h.writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	if tarball != "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleNPMTarballGet(w, r, scope, pkgName, tarball)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.handleNPMPackumentGet(w, r, scope, pkgName)
	case http.MethodPut:
		h.handleNPMPublish(w, r, scope, pkgName)
	default:
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func parseNPMRoute(trimmed string) (scope, name, tarball string, ok bool) {
	parts := strings.Split(trimmed, "/")
	if strings.HasPrefix(parts[0], "@") {
		sc := strings.TrimPrefix(parts[0], "@")
		if !ValidOrg(sc) {
			return "", "", "", false
		}
		switch len(parts) {
		case 2:
			if !ValidNPMName(parts[1]) {
				return "", "", "", false
			}
			return sc, parts[1], "", true
		case 4:
			if !ValidNPMName(parts[1]) || parts[2] != "-" || !ValidFilename(parts[3]) {
				return "", "", "", false
			}
			return sc, parts[1], parts[3], true
		default:
			return "", "", "", false
		}
	}
	switch len(parts) {
	case 1:
		if !ValidNPMName(parts[0]) {
			return "", "", "", false
		}
		return "", parts[0], "", true
	case 3:
		if !ValidNPMName(parts[0]) || parts[1] != "-" || !ValidFilename(parts[2]) {
			return "", "", "", false
		}
		return "", parts[0], parts[2], true
	default:
		return "", "", "", false
	}
}

func (h *Handler) handleNPMPackumentGet(w http.ResponseWriter, r *http.Request, scope, name string) {
	if !h.requireReadOrg(w, r, scope) {
		return
	}
	raw, err := h.store.GetMeta(r.Context(), npmMetaKey(scope, name))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			h.writeJSONError(w, http.StatusNotFound, "package not found")
			return
		}
		h.writeJSONError(w, http.StatusInternalServerError, "read packument failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-Sha256", SHA256Hex(raw))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (h *Handler) handleNPMTarballGet(w http.ResponseWriter, r *http.Request, scope, name, tarball string) {
	if !h.requireReadOrg(w, r, scope) {
		return
	}
	h.serveBlob(w, r, npmBlobKey(scope, name, tarball), "application/octet-stream")
}

func (h *Handler) handleNPMPublish(w http.ResponseWriter, r *http.Request, scope, name string) {
	claims, ok := h.requireAuth(w, r)
	if !ok {
		return
	}
	ownerOrg := scope
	if scope != "" {
		if !claims.AllowsScope(scope, "push") {
			h.writeJSONError(w, http.StatusForbidden, "scope access denied")
			return
		}
	} else {
		switch {
		case claims.SuperAdmin():
			ownerOrg = "admin"
		case h.defaultOrg != "" && claims.AllowsOrg(h.defaultOrg, "push"):
			ownerOrg = h.defaultOrg
		default:
			h.writeJSONError(w, http.StatusForbidden, "unscoped npm publish requires SuperAdmin or default org")
			return
		}
	}

	body, err := h.readLimited(r.Body)
	if err != nil {
		h.writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	var payload npmPublishPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "invalid npm publish JSON")
		return
	}

	fullName := name
	if scope != "" {
		fullName = "@" + scope + "/" + name
	}
	if payload.Name != "" && payload.Name != fullName {
		h.writeJSONError(w, http.StatusBadRequest, "package name mismatch")
		return
	}
	if len(payload.Versions) == 0 {
		h.writeJSONError(w, http.StatusBadRequest, "no versions in publish payload")
		return
	}

	// Load existing packument (if any) to merge versions and check immutability.
	var doc npmPackument
	if existing, err := h.store.GetMeta(r.Context(), npmMetaKey(scope, name)); err == nil {
		_ = json.Unmarshal(existing, &doc)
	}
	if doc.DistTags == nil {
		doc.DistTags = make(map[string]string)
	}
	if doc.Versions == nil {
		doc.Versions = make(map[string]json.RawMessage)
	}
	if doc.Time == nil {
		doc.Time = make(map[string]string)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if doc.Time["created"] == "" {
		doc.Time["created"] = now
	}
	doc.ID = fullName
	doc.Name = fullName
	doc.OwnerOrg = ownerOrg
	if payload.Description != "" {
		doc.Description = payload.Description
	}

	for ver := range payload.Versions {
		if !ValidVersion(ver) {
			h.writeJSONError(w, http.StatusBadRequest, "invalid version: "+ver)
			return
		}
		if !h.allowOverwrite {
			if _, exists := doc.Versions[ver]; exists {
				h.writeJSONError(w, http.StatusConflict, "version already published: "+ver)
				return
			}
		}
	}

	// Decode & verify attachments before writing any blobs.
	type pendingBlob struct {
		tarball   string
		data      []byte
		sha512SRI string
		sha256Hex string
		sha1Hex   string
		ct        string
	}
	decodedAtts := make(map[string]pendingBlob, len(payload.Attachments))
	for attKey, att := range payload.Attachments {
		if strings.Contains(attKey, "..") || strings.ContainsAny(attKey, "\\\x00") {
			h.writeJSONError(w, http.StatusBadRequest, "invalid attachment filename")
			return
		}
		tbFile := attKey
		if scope != "" {
			tbFile = strings.TrimPrefix(tbFile, "@"+scope+"/")
		}
		if strings.Contains(tbFile, "/") || !ValidFilename(tbFile) {
			h.writeJSONError(w, http.StatusBadRequest, "invalid attachment filename")
			return
		}
		rawTarball, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.Data))
		if err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "invalid base64 attachment data")
			return
		}
		if int64(len(rawTarball)) > h.maxPackageBytes {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, "tarball exceeds max size")
			return
		}
		if err := h.verifyRequestChecksums(r, rawTarball); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "tarball checksum mismatch")
			return
		}
		s1 := sha1.Sum(rawTarball)
		ct := att.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		decodedAtts[tbFile] = pendingBlob{
			tarball:   tbFile,
			data:      rawTarball,
			sha512SRI: SHA512SRI(rawTarball),
			sha256Hex: SHA256Hex(rawTarball),
			sha1Hex:   hex.EncodeToString(s1[:]),
			ct:        ct,
		}
	}

	// Match attachments to versions, verify declared dist.integrity / dist.shasum,
	// and populate canonical tarball URLs and digests.
	origin := h.originURL(r)
	updatedVersions := make(map[string]json.RawMessage, len(payload.Versions))
	for ver, rawVer := range payload.Versions {
		var verMap map[string]any
		if err := json.Unmarshal(rawVer, &verMap); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "invalid version metadata for "+ver)
			return
		}
		distMap, _ := verMap["dist"].(map[string]any)
		if distMap == nil {
			distMap = make(map[string]any)
		}

		// Locate corresponding attachment.
		var matched *pendingBlob
		expectedFile := name + "-" + ver + ".tgz"
		if pb, ok := decodedAtts[expectedFile]; ok {
			matched = &pb
		} else if len(decodedAtts) == 1 && len(payload.Versions) == 1 {
			for _, pb := range decodedAtts {
				pbCopy := pb
				matched = &pbCopy
			}
		}

		if matched != nil {
			if declaredSRI, _ := distMap["integrity"].(string); strings.TrimSpace(declaredSRI) != "" {
				if err := VerifySRI(matched.data, declaredSRI); err != nil {
					h.writeJSONError(w, http.StatusBadRequest, "npm dist.integrity mismatch")
					return
				}
			}
			if declaredShasum, _ := distMap["shasum"].(string); strings.TrimSpace(declaredShasum) != "" {
				if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(declaredShasum))), []byte(matched.sha1Hex)) != 1 {
					h.writeJSONError(w, http.StatusBadRequest, "npm dist.shasum mismatch")
					return
				}
			}
			distMap["integrity"] = matched.sha512SRI
			distMap["shasum"] = matched.sha1Hex
			distMap["sha256"] = matched.sha256Hex
			distMap["tarball"] = origin + "/" + fullName + "/-/" + matched.tarball
		}
		verMap["dist"] = distMap
		encodedVer, err := json.Marshal(verMap)
		if err != nil {
			h.writeJSONError(w, http.StatusInternalServerError, "marshal version failed")
			return
		}
		updatedVersions[ver] = encodedVer
	}

	// Store verified tarballs.
	for _, pb := range decodedAtts {
		if _, err := h.store.Put(r.Context(), npmBlobKey(scope, name, pb.tarball), bytes.NewReader(pb.data), int64(len(pb.data)), pb.ct); err != nil {
			h.writeJSONError(w, http.StatusInternalServerError, "store tarball failed")
			return
		}
	}

	// Persist merged packument metadata.
	for ver, enc := range updatedVersions {
		doc.Versions[ver] = enc
		doc.Time[ver] = now
	}
	for tag, ver := range payload.DistTags {
		doc.DistTags[tag] = ver
	}
	doc.Time["modified"] = now

	docBytes, err := json.Marshal(doc)
	if err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "marshal packument failed")
		return
	}
	if err := h.store.PutMeta(r.Context(), npmMetaKey(scope, name), docBytes, "application/json"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store packument failed")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true,
		"id": fullName,
	})
}

// ---------------------------------------------------------------------------
// 2. Go Module Proxy (GOPROXY)
// ---------------------------------------------------------------------------

func goZipKey(mod, ver string) string  { return "go/blobs/" + mod + "/" + ver + ".zip" }
func goModKey(mod, ver string) string  { return "go/meta/" + mod + "/" + ver + ".mod" }
func goInfoKey(mod, ver string) string { return "go/meta/" + mod + "/" + ver + ".info" }
func goListKey(mod string) string      { return "go/meta/" + mod + "/list" }

func (h *Handler) handleGo(w http.ResponseWriter, r *http.Request, reqPath string) {
	rest := strings.TrimPrefix(reqPath, "/go/")

	// GET /go/<mod>/@latest
	if strings.HasSuffix(rest, "/@latest") {
		mod := strings.TrimSuffix(rest, "/@latest")
		if !ValidGoModule(mod) {
			h.writeJSONError(w, http.StatusBadRequest, "invalid go module path")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !h.requireReadOrg(w, r, OrgForGoModule(mod)) {
			return
		}
		listBytes, err := h.store.GetMeta(r.Context(), goListKey(mod))
		if err != nil {
			h.writeJSONError(w, http.StatusNotFound, "module not found")
			return
		}
		lines := splitNonEmptyLines(string(listBytes))
		if len(lines) == 0 {
			h.writeJSONError(w, http.StatusNotFound, "module has no versions")
			return
		}
		latest := lines[len(lines)-1]
		h.serveMeta(w, r, goInfoKey(mod, latest), "application/json")
		return
	}

	mod, tail, ok := strings.Cut(rest, "/@v/")
	if !ok || !ValidGoModule(mod) || tail == "" || strings.Contains(tail, "/") {
		h.writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	if tail == "list" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !h.requireReadOrg(w, r, OrgForGoModule(mod)) {
			return
		}
		h.serveMeta(w, r, goListKey(mod), "text/plain; charset=utf-8")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !h.requireReadOrg(w, r, OrgForGoModule(mod)) {
			return
		}
		switch {
		case strings.HasSuffix(tail, ".info"):
			ver := strings.TrimSuffix(tail, ".info")
			if !ValidVersion(ver) {
				h.writeJSONError(w, http.StatusBadRequest, "invalid version")
				return
			}
			h.serveMeta(w, r, goInfoKey(mod, ver), "application/json")
		case strings.HasSuffix(tail, ".mod"):
			ver := strings.TrimSuffix(tail, ".mod")
			if !ValidVersion(ver) {
				h.writeJSONError(w, http.StatusBadRequest, "invalid version")
				return
			}
			h.serveMeta(w, r, goModKey(mod, ver), "text/plain; charset=utf-8")
		case strings.HasSuffix(tail, ".zip"):
			ver := strings.TrimSuffix(tail, ".zip")
			if !ValidVersion(ver) {
				h.writeJSONError(w, http.StatusBadRequest, "invalid version")
				return
			}
			h.serveBlob(w, r, goZipKey(mod, ver), "application/zip")
		default:
			h.writeJSONError(w, http.StatusNotFound, "not found")
		}
	case http.MethodPut:
		h.handleGoPublish(w, r, mod, tail)
	default:
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleGoPublish(w http.ResponseWriter, r *http.Request, mod, ver string) {
	if !ValidVersion(ver) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid go module version")
		return
	}
	claims, ok := h.requireAuth(w, r)
	if !ok {
		return
	}
	org := OrgForGoModule(mod)
	if org == "" {
		if !claims.SuperAdmin() {
			h.writeJSONError(w, http.StatusForbidden, "module org namespace required")
			return
		}
	} else if !claims.AllowsOrg(org, "push") {
		h.writeJSONError(w, http.StatusForbidden, "org access denied for module")
		return
	}

	if !h.allowOverwrite {
		if _, err := h.store.GetMeta(r.Context(), goInfoKey(mod, ver)); err == nil {
			h.writeJSONError(w, http.StatusConflict, "module version already exists")
			return
		}
	}

	var (
		zipBytes  []byte
		modBytes  []byte
		infoBytes []byte
		err       error
	)

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	switch {
	case strings.HasPrefix(ct, "application/json"):
		body, rerr := h.readLimited(r.Body)
		if rerr != nil {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, rerr.Error())
			return
		}
		var req struct {
			Zip    string `json:"zip"`
			Mod    string `json:"mod"`
			Info   string `json:"info"`
			SHA256 string `json:"sha256"`
			SHA512 string `json:"sha512"`
		}
		if err = json.Unmarshal(body, &req); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "invalid go publish JSON")
			return
		}
		zipBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.Zip))
		if err != nil || len(zipBytes) == 0 {
			h.writeJSONError(w, http.StatusBadRequest, "invalid base64 zip payload")
			return
		}
		if err = VerifyChecksums(zipBytes, req.SHA256, req.SHA512); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "go module zip checksum mismatch")
			return
		}
		if req.Mod != "" {
			modBytes = []byte(req.Mod)
		}
		if req.Info != "" {
			infoBytes = []byte(req.Info)
		}
	case strings.HasPrefix(ct, "multipart/form-data"):
		if err = r.ParseMultipartForm(32 << 20); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "invalid multipart form")
			return
		}
		zf, _, ferr := r.FormFile("zip")
		if ferr != nil {
			h.writeJSONError(w, http.StatusBadRequest, "missing zip form field")
			return
		}
		zipBytes, err = h.readLimited(zf)
		_ = zf.Close()
		if err != nil {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		if err = VerifyChecksums(zipBytes, r.FormValue("sha256"), r.FormValue("sha512")); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "go module zip checksum mismatch")
			return
		}
		if mf, _, ferr := r.FormFile("mod"); ferr == nil {
			modBytes, _ = io.ReadAll(io.LimitReader(mf, MaxMetaBytes))
			_ = mf.Close()
		} else if mv := r.FormValue("mod"); mv != "" {
			modBytes = []byte(mv)
		}
		if iv := r.FormValue("info"); iv != "" {
			infoBytes = []byte(iv)
		}
	default:
		zipBytes, err = h.readLimited(r.Body)
		if err != nil {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
	}

	if len(zipBytes) == 0 {
		h.writeJSONError(w, http.StatusBadRequest, "empty go module zip")
		return
	}
	if err := h.verifyRequestChecksums(r, zipBytes); err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "go module zip checksum mismatch")
		return
	}

	// Validate zip structure and extract go.mod if not provided explicitly.
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "invalid go module zip archive")
		return
	}
	if len(modBytes) == 0 {
		unescapedMod := unescapeGoPath(mod)
		wantPath := unescapedMod + "@" + ver + "/go.mod"
		for _, f := range zr.File {
			if f.Name == wantPath || f.Name == "go.mod" {
				if rc, oerr := f.Open(); oerr == nil {
					modBytes, _ = io.ReadAll(io.LimitReader(rc, MaxMetaBytes))
					_ = rc.Close()
					break
				}
			}
		}
		if len(modBytes) == 0 {
			modBytes = []byte("module " + unescapedMod + "\n")
		}
	}
	if len(infoBytes) == 0 {
		infoBytes, _ = json.Marshal(map[string]string{
			"Version": ver,
			"Time":    time.Now().UTC().Format(time.RFC3339),
		})
	}

	if _, err := h.store.Put(r.Context(), goZipKey(mod, ver), bytes.NewReader(zipBytes), int64(len(zipBytes)), "application/zip"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store zip failed")
		return
	}
	if err := h.store.PutMeta(r.Context(), goModKey(mod, ver), modBytes, "text/plain; charset=utf-8"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store go.mod failed")
		return
	}
	if err := h.store.PutMeta(r.Context(), goInfoKey(mod, ver), infoBytes, "application/json"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store .info failed")
		return
	}

	// Update sorted version list.
	var versions []string
	if existing, err := h.store.GetMeta(r.Context(), goListKey(mod)); err == nil {
		versions = splitNonEmptyLines(string(existing))
	}
	if !slices.Contains(versions, ver) {
		versions = append(versions, ver)
		sort.Strings(versions)
	}
	listData := []byte(strings.Join(versions, "\n") + "\n")
	if err := h.store.PutMeta(r.Context(), goListKey(mod), listData, "text/plain; charset=utf-8"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store version list failed")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-Sha256", SHA256Hex(zipBytes))
	w.Header().Set("X-Checksum-Sha512", SHA512Hex(zipBytes))
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(infoBytes)
}

func splitNonEmptyLines(s string) []string {
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// 3. Cargo Sparse Index (RFC 2789)
// ---------------------------------------------------------------------------

type cargoIndexEntry struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []json.RawMessage   `json:"deps"`
	Cksum       string              `json:"cksum"`
	Features    map[string][]string `json:"features"`
	Yanked      bool                `json:"yanked"`
	Links       *string             `json:"links,omitempty"`
	RustVersion *string             `json:"rust_version,omitempty"`
}

func cargoIndexKey(crate string) string {
	lower := strings.ToLower(crate)
	return "cargo/index/" + CargoIndexPrefix(lower) + "/" + lower
}

func cargoBlobKey(crate, ver string) string {
	return "cargo/blobs/" + strings.ToLower(crate) + "/" + ver + ".crate"
}

func cargoOwnerKey(crate string) string {
	return "cargo/owners/" + strings.ToLower(crate) + ".json"
}

func (h *Handler) handleCargo(w http.ResponseWriter, r *http.Request, reqPath string) {
	rest := strings.TrimPrefix(reqPath, "/cargo/")

	// GET /cargo/config.json
	if rest == "config.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		origin := h.originURL(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"dl":            origin + "/cargo/api/v1/crates/{crate}/{version}/download",
				"api":           origin + "/cargo",
				"auth-required": !h.allowPublicRead,
			})
		}
		return
	}

	// PUT /cargo/api/v1/crates/new
	if rest == "api/v1/crates/new" {
		if r.Method != http.MethodPut {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleCargoPublish(w, r)
		return
	}

	// GET /cargo/api/v1/crates/<name>/<ver>/download
	if strings.HasPrefix(rest, "api/v1/crates/") && strings.HasSuffix(rest, "/download") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(rest, "api/v1/crates/"), "/download")
		name, ver, ok := strings.Cut(inner, "/")
		if !ok || !ValidCrateName(name) || !ValidVersion(ver) || strings.Contains(ver, "/") {
			h.writeJSONError(w, http.StatusBadRequest, "invalid crate download path")
			return
		}
		ownerOrg := h.lookupOwnerOrg(r.Context(), cargoOwnerKey(name))
		if !h.requireReadOrg(w, r, ownerOrg) {
			return
		}
		h.serveBlob(w, r, cargoBlobKey(name, ver), "application/octet-stream")
		return
	}

	// GET /cargo/<prefix>/<crate> (RFC 2789 sparse index)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		h.writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	prefix := rest[:idx]
	crate := rest[idx+1:]
	if !ValidCrateName(crate) || prefix != CargoIndexPrefix(crate) {
		h.writeJSONError(w, http.StatusNotFound, "invalid sparse index path")
		return
	}
	ownerOrg := h.lookupOwnerOrg(r.Context(), cargoOwnerKey(crate))
	if !h.requireReadOrg(w, r, ownerOrg) {
		return
	}
	h.serveMeta(w, r, cargoIndexKey(crate), "text/plain; charset=utf-8")
}

func (h *Handler) handleCargoPublish(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireAuth(w, r)
	if !ok {
		return
	}
	body, err := h.readLimited(r.Body)
	if err != nil {
		h.writeCargoError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if len(body) < 8 {
		h.writeCargoError(w, http.StatusBadRequest, "truncated cargo publish payload")
		return
	}

	metaLen := int(binary.LittleEndian.Uint32(body[0:4]))
	if metaLen <= 0 || 4+metaLen+4 > len(body) {
		h.writeCargoError(w, http.StatusBadRequest, "invalid cargo metadata length")
		return
	}
	metaBytes := body[4 : 4+metaLen]
	crateLenOffset := 4 + metaLen
	crateLen := int(binary.LittleEndian.Uint32(body[crateLenOffset : crateLenOffset+4]))
	if crateLen <= 0 || crateLenOffset+4+crateLen != len(body) {
		h.writeCargoError(w, http.StatusBadRequest, "invalid cargo crate length")
		return
	}
	crateBytes := body[crateLenOffset+4:]

	var meta struct {
		Name        string              `json:"name"`
		Vers        string              `json:"vers"`
		Deps        []json.RawMessage   `json:"deps"`
		Features    map[string][]string `json:"features"`
		Links       *string             `json:"links"`
		RustVersion *string             `json:"rust_version"`
		Cksum       string              `json:"cksum"`
	}
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		h.writeCargoError(w, http.StatusBadRequest, "invalid cargo metadata JSON")
		return
	}
	if !ValidCrateName(meta.Name) || !ValidVersion(meta.Vers) {
		h.writeCargoError(w, http.StatusBadRequest, "invalid crate name or version")
		return
	}

	ownerOrg, status, msg := h.authorizeNamedPackage(r.Context(), claims, r, cargoOwnerKey(meta.Name), meta.Name)
	if status != 0 {
		h.writeCargoError(w, status, msg)
		return
	}

	cksum := SHA256Hex(crateBytes)
	if meta.Cksum != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(meta.Cksum))), []byte(cksum)) != 1 {
		h.writeCargoError(w, http.StatusBadRequest, "crate sha256 checksum mismatch")
		return
	}
	if err := h.verifyRequestChecksums(r, crateBytes); err != nil {
		h.writeCargoError(w, http.StatusBadRequest, "crate checksum header mismatch")
		return
	}

	// Read existing sparse index entries and check duplicate versions.
	var existingLines []string
	if rawIdx, err := h.store.GetMeta(r.Context(), cargoIndexKey(meta.Name)); err == nil {
		for _, line := range splitNonEmptyLines(string(rawIdx)) {
			var entry cargoIndexEntry
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Vers == meta.Vers {
				if !h.allowOverwrite {
					h.writeCargoError(w, http.StatusConflict, "crate version already exists")
					return
				}
				continue
			}
			existingLines = append(existingLines, line)
		}
	}

	deps := meta.Deps
	if deps == nil {
		deps = []json.RawMessage{}
	}
	features := meta.Features
	if features == nil {
		features = map[string][]string{}
	}
	entry := cargoIndexEntry{
		Name:        meta.Name,
		Vers:        meta.Vers,
		Deps:        deps,
		Cksum:       cksum,
		Features:    features,
		Yanked:      false,
		Links:       meta.Links,
		RustVersion: meta.RustVersion,
	}
	entryJSON, err := json.Marshal(entry)
	if err != nil {
		h.writeCargoError(w, http.StatusInternalServerError, "marshal index entry failed")
		return
	}

	if _, err := h.store.Put(r.Context(), cargoBlobKey(meta.Name, meta.Vers), bytes.NewReader(crateBytes), int64(len(crateBytes)), "application/octet-stream"); err != nil {
		h.writeCargoError(w, http.StatusInternalServerError, "store crate failed")
		return
	}
	existingLines = append(existingLines, string(entryJSON))
	indexData := []byte(strings.Join(existingLines, "\n") + "\n")
	if err := h.store.PutMeta(r.Context(), cargoIndexKey(meta.Name), indexData, "text/plain; charset=utf-8"); err != nil {
		h.writeCargoError(w, http.StatusInternalServerError, "store sparse index failed")
		return
	}
	if ownerBytes, err := json.Marshal(ownerRecord{OwnerOrg: ownerOrg}); err == nil {
		_ = h.store.PutMeta(r.Context(), cargoOwnerKey(meta.Name), ownerBytes, "application/json")
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-Sha256", cksum)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"warnings":{"invalid_categories":[],"invalid_badges":[],"other":[]}}` + "\n"))
}

func (h *Handler) writeCargoError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"detail": detail}},
	})
}

// ---------------------------------------------------------------------------
// 4. PyPI (PEP 503 Simple API + Twine Upload)
// ---------------------------------------------------------------------------

type pypiFileEntry struct {
	Filename       string `json:"filename"`
	Version        string `json:"version"`
	SHA256         string `json:"sha256"`
	SHA512         string `json:"sha512"`
	RequiresPython string `json:"requires_python,omitempty"`
	UploadedAt     string `json:"uploaded_at"`
}

type pypiProjectMeta struct {
	Name     string          `json:"name"`
	OwnerOrg string          `json:"owner_org"`
	Files    []pypiFileEntry `json:"files"`
}

type pypiFileSidecar struct {
	Project  string `json:"project"`
	OwnerOrg string `json:"owner_org"`
	SHA256   string `json:"sha256"`
	SHA512   string `json:"sha512"`
}

func pypiMetaKey(normName string) string    { return "pypi/meta/" + normName + "/files.json" }
func pypiOwnerKey(normName string) string   { return "pypi/owners/" + normName + ".json" }
func pypiBlobKey(filename string) string    { return "pypi/blobs/" + filename }
func pypiSidecarKey(filename string) string { return "pypi/files/" + filename + ".json" }

func (h *Handler) handlePyPI(w http.ResponseWriter, r *http.Request, reqPath string) {
	// POST /pypi/ or POST /pypi
	if reqPath == "/pypi" || reqPath == "/pypi/" {
		if r.Method != http.MethodPost {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handlePyPIUpload(w, r)
		return
	}

	// GET /pypi/packages/<file>
	if strings.HasPrefix(reqPath, "/pypi/packages/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		file := strings.TrimPrefix(reqPath, "/pypi/packages/")
		if strings.Contains(file, "/") || !ValidFilename(file) {
			h.writeJSONError(w, http.StatusBadRequest, "invalid package filename")
			return
		}
		var sidecar pypiFileSidecar
		if raw, err := h.store.GetMeta(r.Context(), pypiSidecarKey(file)); err == nil {
			_ = json.Unmarshal(raw, &sidecar)
		}
		if !h.requireReadOrg(w, r, sidecar.OwnerOrg) {
			return
		}
		if sidecar.SHA256 != "" {
			w.Header().Set("X-Checksum-Sha256", sidecar.SHA256)
		}
		if sidecar.SHA512 != "" {
			w.Header().Set("X-Checksum-Sha512", sidecar.SHA512)
		}
		h.serveBlob(w, r, pypiBlobKey(file), "application/octet-stream")
		return
	}

	// GET /pypi/simple/<pkg>/ (or /pypi/simple/<pkg> or /pypi/simple/)
	if reqPath == "/pypi/simple" || reqPath == "/pypi/simple/" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !h.requireReadOrg(w, r, "") {
			return
		}
		h.handlePyPISimpleRoot(w, r)
		return
	}
	if strings.HasPrefix(reqPath, "/pypi/simple/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawPkg := strings.TrimSuffix(strings.TrimPrefix(reqPath, "/pypi/simple/"), "/")
		if strings.Contains(rawPkg, "/") || !ValidPyPIName(rawPkg) {
			h.writeJSONError(w, http.StatusBadRequest, "invalid pypi project name")
			return
		}
		h.handlePyPISimpleProject(w, r, NormalizePyPIName(rawPkg))
		return
	}

	h.writeJSONError(w, http.StatusNotFound, "not found")
}

func (h *Handler) handlePyPISimpleRoot(w http.ResponseWriter, r *http.Request) {
	keys, err := h.store.List(r.Context(), "pypi/meta/")
	if err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "list pypi projects failed")
		return
	}
	var names []string
	for _, k := range keys {
		if strings.HasSuffix(k, "/files.json") {
			inner := strings.TrimSuffix(strings.TrimPrefix(k, "pypi/meta/"), "/files.json")
			if inner != "" && !strings.Contains(inner, "/") {
				names = append(names, inner)
			}
		}
	}
	sort.Strings(names)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Simple Index</title></head><body>\n")
	for _, name := range names {
		esc := html.EscapeString(name)
		fmt.Fprintf(&b, "<a href=\"%s/\">%s</a><br/>\n", esc, esc)
	}
	b.WriteString("</body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, b.String())
	}
}

func (h *Handler) handlePyPISimpleProject(w http.ResponseWriter, r *http.Request, normName string) {
	raw, err := h.store.GetMeta(r.Context(), pypiMetaKey(normName))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			h.writeJSONError(w, http.StatusNotFound, "project not found")
			return
		}
		h.writeJSONError(w, http.StatusInternalServerError, "read pypi project failed")
		return
	}
	var proj pypiProjectMeta
	if err := json.Unmarshal(raw, &proj); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "corrupt project metadata")
		return
	}
	if !h.requireReadOrg(w, r, proj.OwnerOrg) {
		return
	}

	origin := h.originURL(r)

	// PEP 691 JSON Simple API when explicitly requested via Accept header.
	if strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json") {
		type pep691File struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires-python,omitempty"`
		}
		files := make([]pep691File, 0, len(proj.Files))
		for _, f := range proj.Files {
			files = append(files, pep691File{
				Filename: f.Filename,
				URL:      origin + "/pypi/packages/" + f.Filename,
				Hashes: map[string]string{
					"sha256": f.SHA256,
					"sha512": f.SHA512,
				},
				RequiresPython: f.RequiresPython,
			})
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":  map[string]string{"api-version": "1.1"},
				"name":  proj.Name,
				"files": files,
			})
		}
		return
	}

	// PEP 503 HTML Simple API.
	var b strings.Builder
	escProj := html.EscapeString(proj.Name)
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for %s</title></head><body><h1>Links for %s</h1>\n", escProj, escProj)
	for _, f := range proj.Files {
		escFile := html.EscapeString(f.Filename)
		href := html.EscapeString(origin + "/pypi/packages/" + f.Filename + "#sha256=" + f.SHA256)
		if f.RequiresPython != "" {
			fmt.Fprintf(&b, "<a href=\"%s\" data-requires-python=\"%s\">%s</a><br/>\n", href, html.EscapeString(f.RequiresPython), escFile)
		} else {
			fmt.Fprintf(&b, "<a href=\"%s\">%s</a><br/>\n", href, escFile)
		}
	}
	b.WriteString("</body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, b.String())
	}
}

func (h *Handler) handlePyPIUpload(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireAuth(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "invalid multipart upload")
		return
	}
	if action := strings.TrimSpace(r.FormValue(":action")); action != "" && action != "file_upload" {
		h.writeJSONError(w, http.StatusBadRequest, "unsupported :action "+action)
		return
	}

	rawName := strings.TrimSpace(r.FormValue("name"))
	ver := strings.TrimSpace(r.FormValue("version"))
	if !ValidPyPIName(rawName) || !ValidVersion(ver) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid pypi name or version")
		return
	}
	normName := NormalizePyPIName(rawName)

	ownerOrg, status, msg := h.authorizeNamedPackage(r.Context(), claims, r, pypiOwnerKey(normName), normName)
	if status != 0 {
		h.writeJSONError(w, status, msg)
		return
	}

	file, fh, err := r.FormFile("content")
	if err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "missing content file part")
		return
	}
	data, err := h.readLimited(file)
	_ = file.Close()
	if err != nil {
		h.writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if strings.Contains(fh.Filename, "/") || strings.Contains(fh.Filename, "\\") || strings.Contains(fh.Filename, "..") {
		h.writeJSONError(w, http.StatusBadRequest, "invalid distribution filename")
		return
	}
	filename := fh.Filename
	if !ValidFilename(filename) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid distribution filename")
		return
	}

	// Verify both form digests (Twine sha256_digest / sha512_digest) and headers.
	if err := VerifyChecksums(data, r.FormValue("sha256_digest"), r.FormValue("sha512_digest")); err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "pypi digest mismatch")
		return
	}
	if err := h.verifyRequestChecksums(r, data); err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "pypi checksum header mismatch")
		return
	}

	var proj pypiProjectMeta
	if existing, err := h.store.GetMeta(r.Context(), pypiMetaKey(normName)); err == nil {
		_ = json.Unmarshal(existing, &proj)
	}
	proj.Name = normName
	proj.OwnerOrg = ownerOrg

	kept := make([]pypiFileEntry, 0, len(proj.Files)+1)
	for _, f := range proj.Files {
		if f.Filename == filename {
			if !h.allowOverwrite {
				h.writeJSONError(w, http.StatusConflict, "distribution file already exists")
				return
			}
			continue
		}
		kept = append(kept, f)
	}

	sha256Hex := SHA256Hex(data)
	sha512Hex := SHA512Hex(data)
	if _, err := h.store.Put(r.Context(), pypiBlobKey(filename), bytes.NewReader(data), int64(len(data)), "application/octet-stream"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store pypi distribution failed")
		return
	}

	kept = append(kept, pypiFileEntry{
		Filename:       filename,
		Version:        ver,
		SHA256:         sha256Hex,
		SHA512:         sha512Hex,
		RequiresPython: strings.TrimSpace(r.FormValue("requires_python")),
		UploadedAt:     time.Now().UTC().Format(time.RFC3339),
	})
	sort.Slice(kept, func(i, j int) bool { return kept[i].Filename < kept[j].Filename })
	proj.Files = kept

	projBytes, _ := json.Marshal(proj)
	if err := h.store.PutMeta(r.Context(), pypiMetaKey(normName), projBytes, "application/json"); err != nil {
		h.writeJSONError(w, http.StatusInternalServerError, "store pypi metadata failed")
		return
	}
	sidecarBytes, _ := json.Marshal(pypiFileSidecar{
		Project:  normName,
		OwnerOrg: ownerOrg,
		SHA256:   sha256Hex,
		SHA512:   sha512Hex,
	})
	_ = h.store.PutMeta(r.Context(), pypiSidecarKey(filename), sidecarBytes, "application/json")
	if ownerBytes, err := json.Marshal(ownerRecord{OwnerOrg: ownerOrg}); err == nil {
		_ = h.store.PutMeta(r.Context(), pypiOwnerKey(normName), ownerBytes, "application/json")
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-Sha256", sha256Hex)
	w.Header().Set("X-Checksum-Sha512", sha512Hex)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"ok":       "true",
		"name":     normName,
		"version":  ver,
		"filename": filename,
		"sha256":   sha256Hex,
		"sha512":   sha512Hex,
	})
}

// ---------------------------------------------------------------------------
// 5. Generic Artifacts (/generic/<org>/<pkg>/<ver>/<file>)
// ---------------------------------------------------------------------------

type genericMeta struct {
	Org         string `json:"org"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	File        string `json:"file"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
	SHA256      string `json:"sha256"`
	SHA512      string `json:"sha512"`
	UploadedAt  string `json:"uploaded_at"`
}

func genericBlobKey(org, pkgName, ver, file string) string {
	return "generic/blobs/" + org + "/" + pkgName + "/" + ver + "/" + file
}

func genericMetaKey(org, pkgName, ver, file string) string {
	return "generic/meta/" + org + "/" + pkgName + "/" + ver + "/" + file + ".json"
}

func (h *Handler) handleGeneric(w http.ResponseWriter, r *http.Request, reqPath string) {
	rest := strings.TrimPrefix(reqPath, "/generic/")
	parts := strings.Split(rest, "/")
	if len(parts) != 4 {
		h.writeJSONError(w, http.StatusNotFound, "generic path must be /generic/<org>/<pkg>/<ver>/<file>")
		return
	}
	org, pkgName, ver, file := parts[0], parts[1], parts[2], parts[3]
	if !ValidOrg(org) || !ValidGenericSegment(pkgName) || !ValidVersion(ver) || !ValidFilename(file) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid generic artifact path")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !h.requireReadOrg(w, r, org) {
			return
		}
		ct := "application/octet-stream"
		if raw, err := h.store.GetMeta(r.Context(), genericMetaKey(org, pkgName, ver, file)); err == nil {
			var gm genericMeta
			if json.Unmarshal(raw, &gm) == nil {
				if gm.ContentType != "" {
					ct = gm.ContentType
				}
				if gm.SHA256 != "" {
					w.Header().Set("X-Checksum-Sha256", gm.SHA256)
				}
				if gm.SHA512 != "" {
					w.Header().Set("X-Checksum-Sha512", gm.SHA512)
				}
			}
		}
		h.serveBlob(w, r, genericBlobKey(org, pkgName, ver, file), ct)

	case http.MethodPut:
		claims, ok := h.requireAuth(w, r)
		if !ok {
			return
		}
		if !claims.AllowsOrg(org, "push") {
			h.writeJSONError(w, http.StatusForbidden, "org access denied")
			return
		}
		if !h.allowOverwrite {
			if _, err := h.store.Stat(r.Context(), genericBlobKey(org, pkgName, ver, file)); err == nil {
				h.writeJSONError(w, http.StatusConflict, "artifact already exists")
				return
			}
		}
		data, err := h.readLimited(r.Body)
		if err != nil {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		if err := h.verifyRequestChecksums(r, data); err != nil {
			h.writeJSONError(w, http.StatusBadRequest, "artifact checksum mismatch")
			return
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/octet-stream"
		}
		if _, err := h.store.Put(r.Context(), genericBlobKey(org, pkgName, ver, file), bytes.NewReader(data), int64(len(data)), ct); err != nil {
			h.writeJSONError(w, http.StatusInternalServerError, "store artifact failed")
			return
		}
		gm := genericMeta{
			Org:         org,
			Package:     pkgName,
			Version:     ver,
			File:        file,
			Size:        int64(len(data)),
			ContentType: ct,
			SHA256:      SHA256Hex(data),
			SHA512:      SHA512Hex(data),
			UploadedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		gmBytes, _ := json.Marshal(gm)
		if err := h.store.PutMeta(r.Context(), genericMetaKey(org, pkgName, ver, file), gmBytes, "application/json"); err != nil {
			h.writeJSONError(w, http.StatusInternalServerError, "store artifact metadata failed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Checksum-Sha256", gm.SHA256)
		w.Header().Set("X-Checksum-Sha512", gm.SHA512)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(gmBytes)

	case http.MethodDelete:
		claims, ok := h.requireAuth(w, r)
		if !ok {
			return
		}
		if !claims.AllowsOrg(org, "delete") {
			h.writeJSONError(w, http.StatusForbidden, "org access denied")
			return
		}
		if err := h.store.Delete(r.Context(), genericBlobKey(org, pkgName, ver, file)); err != nil {
			if errors.Is(err, ErrNotFound) {
				h.writeJSONError(w, http.StatusNotFound, "artifact not found")
				return
			}
			h.writeJSONError(w, http.StatusInternalServerError, "delete artifact failed")
			return
		}
		_ = h.store.DeleteMeta(r.Context(), genericMetaKey(org, pkgName, ver, file))
		w.WriteHeader(http.StatusNoContent)

	default:
		h.writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// ---------------------------------------------------------------------------
// Shared Streaming & Metadata Helpers
// ---------------------------------------------------------------------------

func (h *Handler) lookupOwnerOrg(ctx context.Context, ownerKey string) string {
	raw, err := h.store.GetMeta(ctx, ownerKey)
	if err != nil {
		return ""
	}
	var rec ownerRecord
	if json.Unmarshal(raw, &rec) != nil {
		return ""
	}
	return rec.OwnerOrg
}

func (h *Handler) serveMeta(w http.ResponseWriter, r *http.Request, key, contentType string) {
	data, err := h.store.GetMeta(r.Context(), key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			h.writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		h.writeJSONError(w, http.StatusInternalServerError, "read metadata failed")
		return
	}
	sum := SHA256Hex(data)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("ETag", `"`+sum+`"`)
	w.Header().Set("X-Checksum-Sha256", sum)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (h *Handler) serveBlob(w http.ResponseWriter, r *http.Request, key, defaultCT string) {
	if r.Method == http.MethodHead {
		info, err := h.store.Stat(r.Context(), key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				h.writeJSONError(w, http.StatusNotFound, "not found")
				return
			}
			h.writeJSONError(w, http.StatusInternalServerError, "stat failed")
			return
		}
		ct := info.ContentType
		if ct == "" {
			ct = defaultCT
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
		if info.SHA256 != "" && w.Header().Get("X-Checksum-Sha256") == "" {
			w.Header().Set("X-Checksum-Sha256", info.SHA256)
		}
		if info.SHA512 != "" && w.Header().Get("X-Checksum-Sha512") == "" {
			w.Header().Set("X-Checksum-Sha512", info.SHA512)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	rc, info, err := h.store.Get(r.Context(), key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			h.writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		h.writeJSONError(w, http.StatusInternalServerError, "read failed")
		return
	}
	defer func() { _ = rc.Close() }()

	ct := info.ContentType
	if ct == "" {
		ct = defaultCT
	}
	w.Header().Set("Content-Type", ct)
	if info.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	}
	if info.SHA256 != "" && w.Header().Get("X-Checksum-Sha256") == "" {
		w.Header().Set("X-Checksum-Sha256", info.SHA256)
	}
	if info.SHA512 != "" && w.Header().Get("X-Checksum-Sha512") == "" {
		w.Header().Set("X-Checksum-Sha512", info.SHA512)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}
