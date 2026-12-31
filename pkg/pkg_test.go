// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"archive/zip"
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testEnv struct {
	store    *MemoryStore
	verifier *IAMVerifier
	handler  *Handler
	priv     *mldsa.PrivateKey
}

func newTestEnv(t *testing.T, cfg Config) *testEnv {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	v := NewIAMVerifier(IAMVerifierConfig{
		Service: DefaultAuthService,
		Issuers: []string{DefaultIAMIssuer, DefaultRegistryIssuer},
	})
	if err := v.AddMLDSA65Key("test-pq-1", priv.PublicKey()); err != nil {
		t.Fatalf("AddMLDSA65Key: %v", err)
	}
	store := NewMemoryStore()
	if cfg.PublicURL == "" {
		cfg.PublicURL = "https://pkg.hanzo.ai"
	}
	h, err := NewHandler(store, v, cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return &testEnv{store: store, verifier: v, handler: h, priv: priv}
}

func (e *testEnv) mintToken(t *testing.T, owner string, isAdmin bool, access []Access) string {
	t.Helper()
	now := time.Now().UTC()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    DefaultIAMIssuer,
			Subject:   owner + "/dev",
			Audience:  jwt.ClaimStrings{DefaultAuthService},
			ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute)),
			NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Owner:   owner,
		Org:     owner,
		IsAdmin: isAdmin,
		Access:  access,
	}
	tok := jwt.NewWithClaims(SigningMethodMLDSA65, claims)
	tok.Header["kid"] = "test-pq-1"
	signed, err := tok.SignedString(e.priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func (e *testEnv) do(t *testing.T, method, target, token, contentType string, body []byte, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestHealthzAndReadyz(t *testing.T) {
	env := newTestEnv(t, Config{BasePath: "/v1/pkg"})

	if rec := env.do(t, http.MethodGet, "/healthz", "", "", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, "/v1/pkg/healthz", "", "", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("/v1/pkg/healthz = %d, want 200", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, "/readyz", "", "", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("/readyz = %d, want 200", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, "/v1/pkg/-/ping", "", "", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("/v1/pkg/-/ping = %d, want 200", rec.Code)
	}

	env.store.SetPingError(errors.New("s3 unreachable"))
	if rec := env.do(t, http.MethodGet, "/readyz", "", "", nil, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz with store error = %d, want 503", rec.Code)
	}
	env.store.SetPingError(nil)

	env.handler.SetDraining(true)
	if rec := env.do(t, http.MethodGet, "/readyz", "", "", nil, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz while draining = %d, want 503", rec.Code)
	}
}

func TestNPM_PublishGetSearchIntegrityAndOrgScope(t *testing.T) {
	env := newTestEnv(t, Config{})
	acmeTok := env.mintToken(t, "acme", true, nil)
	superTok := env.mintToken(t, "admin", false, nil)

	if rec := env.do(t, http.MethodGet, "/-/ping", "", "", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /-/ping = %d, want 200", rec.Code)
	}

	tarball := []byte("fake-tgz-payload-for-acme-ui-1.0.0")
	makePublish := func(name, ver, integrity string) []byte {
		t.Helper()
		file := name + "-" + ver + ".tgz"
		payload := map[string]any{
			"_id":         name,
			"name":        name,
			"description": "Acme UI component kit",
			"dist-tags":   map[string]string{"latest": ver},
			"versions": map[string]any{
				ver: map[string]any{
					"name":    name,
					"version": ver,
					"dist": map[string]any{
						"integrity": integrity,
					},
				},
			},
			"_attachments": map[string]any{
				file: map[string]any{
					"content_type": "application/octet-stream",
					"data":         base64.StdEncoding.EncodeToString(tarball),
					"length":       len(tarball),
				},
			},
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal npm payload: %v", err)
		}
		return raw
	}

	// Tampered integrity MUST be rejected (400).
	badBody := makePublish("@acme/ui", "1.0.0", "sha512-"+base64.StdEncoding.EncodeToString(make([]byte, 64)))
	if rec := env.do(t, http.MethodPut, "/@acme%2Fui", acmeTok, "application/json", badBody, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered npm integrity = %d, want 400", rec.Code)
	}

	// Cross-org publish (@hanzo/ui by acme org admin) MUST be rejected (403).
	crossOrg := makePublish("@hanzo/ui", "1.0.0", SHA512SRI(tarball))
	if rec := env.do(t, http.MethodPut, "/@hanzo/ui", acmeTok, "application/json", crossOrg, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-org npm publish = %d, want 403", rec.Code)
	}

	// Unscoped publish by tenant MUST be rejected (403); SuperAdmin succeeds (201).
	unscoped := makePublish("hanzo-cli", "0.1.0", SHA512SRI(tarball))
	if rec := env.do(t, http.MethodPut, "/hanzo-cli", acmeTok, "application/json", unscoped, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant unscoped npm publish = %d, want 403", rec.Code)
	}
	if rec := env.do(t, http.MethodPut, "/hanzo-cli", superTok, "application/json", unscoped, nil); rec.Code != http.StatusCreated {
		t.Fatalf("superAdmin unscoped npm publish = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}

	// Valid scoped publish using standard npm URL-encoded "%2F" path.
	goodBody := makePublish("@acme/ui", "1.0.0", SHA512SRI(tarball))
	if rec := env.do(t, http.MethodPut, "/@acme%2Fui", acmeTok, "application/json", goodBody, nil); rec.Code != http.StatusCreated {
		t.Fatalf("npm publish @acme/ui = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}

	// Duplicate immutable version MUST fail with 409.
	if rec := env.do(t, http.MethodPut, "/@acme/ui", acmeTok, "application/json", goodBody, nil); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate npm version = %d, want 409", rec.Code)
	}

	// Packument GET (both raw slash and %2F forms).
	rec := env.do(t, http.MethodGet, "/@acme/ui", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /@acme/ui = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "https://pkg.hanzo.ai/@acme/ui/-/ui-1.0.0.tgz") {
		t.Fatalf("packument missing tarball URL: %s", rec.Body.String())
	}

	// Tarball GET returns exact bytes and SHA-256 header.
	rec = env.do(t, http.MethodGet, "/@acme/ui/-/ui-1.0.0.tgz", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tarball) {
		t.Fatalf("GET tarball = %d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Checksum-Sha256"); got != SHA256Hex(tarball) {
		t.Fatalf("tarball X-Checksum-Sha256 = %q, want %q", got, SHA256Hex(tarball))
	}

	// Unscoped tarball GET by SuperAdmin.
	rec = env.do(t, http.MethodGet, "/hanzo-cli/-/hanzo-cli-0.1.0.tgz", superTok, "", nil, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tarball) {
		t.Fatalf("GET unscoped tarball = %d", rec.Code)
	}

	// Search returns only org-visible matches for acme.
	rec = env.do(t, http.MethodGet, "/-/v1/search?text=ui", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /-/v1/search = %d", rec.Code)
	}
	var sr struct {
		Total   int `json:"total"`
		Objects []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sr); err != nil {
		t.Fatalf("unmarshal search: %v", err)
	}
	if sr.Total != 1 || len(sr.Objects) != 1 || sr.Objects[0].Package.Name != "@acme/ui" {
		t.Fatalf("unexpected search results: %+v", sr)
	}
}

func makeGoModuleZip(t *testing.T, mod, ver, goMod string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f1, err := zw.Create(mod + "@" + ver + "/go.mod")
	if err != nil {
		t.Fatalf("zip create go.mod: %v", err)
	}
	_, _ = f1.Write([]byte(goMod))
	f2, err := zw.Create(mod + "@" + ver + "/lib.go")
	if err != nil {
		t.Fatalf("zip create lib.go: %v", err)
	}
	_, _ = f2.Write([]byte("package lib\n"))
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestGoProxy_PublishAndFetch(t *testing.T) {
	env := newTestEnv(t, Config{})
	acmeTok := env.mintToken(t, "acme", true, nil)

	mod := "github.com/acme/sdk"
	ver := "v1.2.3"
	goMod := "module github.com/acme/sdk\n\ngo 1.27.5\n"
	zipBytes := makeGoModuleZip(t, mod, ver, goMod)

	// Checksum mismatch MUST fail (400).
	rec := env.do(t, http.MethodPut, "/go/"+mod+"/@v/"+ver, acmeTok, "application/zip", zipBytes, map[string]string{
		"X-Checksum-SHA256": strings.Repeat("0", 64),
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("go bad checksum = %d, want 400", rec.Code)
	}

	// Cross-org module publish MUST fail (403).
	hanzoZip := makeGoModuleZip(t, "hanzo.ai/core", "v0.1.0", "module hanzo.ai/core\n")
	if rec := env.do(t, http.MethodPut, "/go/hanzo.ai/core/@v/v0.1.0", acmeTok, "application/zip", hanzoZip, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-org go publish = %d, want 403", rec.Code)
	}

	// Valid publish with SHA-256 + SHA-512 verification.
	rec = env.do(t, http.MethodPut, "/go/"+mod+"/@v/"+ver, acmeTok, "application/zip", zipBytes, map[string]string{
		"X-Checksum-SHA256": SHA256Hex(zipBytes),
		"X-Checksum-SHA512": SHA512Hex(zipBytes),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT go module = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}

	// GET list, .info, .mod, .zip.
	if rec := env.do(t, http.MethodGet, "/go/"+mod+"/@v/list", acmeTok, "", nil, nil); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != ver {
		t.Fatalf("GET list = %d body=%q", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodGet, "/go/"+mod+"/@v/"+ver+".info", acmeTok, "", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Version":"v1.2.3"`) {
		t.Fatalf("GET .info = %d body=%q", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodGet, "/go/"+mod+"/@v/"+ver+".mod", acmeTok, "", nil, nil); rec.Code != http.StatusOK || rec.Body.String() != goMod {
		t.Fatalf("GET .mod = %d body=%q", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodGet, "/go/"+mod+"/@v/"+ver+".zip", acmeTok, "", nil, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), zipBytes) {
		t.Fatalf("GET .zip = %d len=%d", rec.Code, rec.Body.Len())
	}
}

func makeCargoPublishBody(t *testing.T, meta map[string]any, crateBytes []byte) []byte {
	t.Helper()
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal cargo meta: %v", err)
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(metaBytes)))
	buf.Write(metaBytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(crateBytes)))
	buf.Write(crateBytes)
	return buf.Bytes()
}

func TestCargo_SparseIndexAndPublish(t *testing.T) {
	if CargoIndexPrefix("a") != "1" || CargoIndexPrefix("ab") != "2" ||
		CargoIndexPrefix("abc") != "3/a" || CargoIndexPrefix("acme-sdk") != "ac/me" {
		t.Fatalf("unexpected CargoIndexPrefix values")
	}

	env := newTestEnv(t, Config{})
	acmeTok := env.mintToken(t, "acme", true, nil)

	// GET /cargo/config.json
	rec := env.do(t, http.MethodGet, "/cargo/config.json", "", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/cargo/api/v1/crates/{crate}/{version}/download") {
		t.Fatalf("GET /cargo/config.json = %d body=%s", rec.Code, rec.Body.String())
	}

	crateBytes := []byte("fake-cargo-crate-archive-bytes")
	goodPayload := makeCargoPublishBody(t, map[string]any{
		"name":     "acme-sdk",
		"vers":     "0.1.0",
		"deps":     []any{},
		"features": map[string][]string{"default": {}},
	}, crateBytes)

	// Cross-org crate prefix MUST fail (403).
	crossPayload := makeCargoPublishBody(t, map[string]any{
		"name": "hanzo-core",
		"vers": "0.1.0",
	}, crateBytes)
	if rec := env.do(t, http.MethodPut, "/cargo/api/v1/crates/new", acmeTok, "application/octet-stream", crossPayload, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-org cargo publish = %d, want 403", rec.Code)
	}

	// Bad checksum header MUST fail (400).
	if rec := env.do(t, http.MethodPut, "/cargo/api/v1/crates/new", acmeTok, "application/octet-stream", goodPayload, map[string]string{
		"X-Checksum-SHA256": strings.Repeat("f", 64),
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad cargo checksum = %d, want 400", rec.Code)
	}

	// Valid publish.
	if rec := env.do(t, http.MethodPut, "/cargo/api/v1/crates/new", acmeTok, "application/octet-stream", goodPayload, map[string]string{
		"X-Checksum-SHA256": SHA256Hex(crateBytes),
	}); rec.Code != http.StatusOK {
		t.Fatalf("PUT cargo crate = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// GET sparse index /cargo/ac/me/acme-sdk.
	rec = env.do(t, http.MethodGet, "/cargo/ac/me/acme-sdk", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sparse index = %d (%s)", rec.Code, rec.Body.String())
	}
	var entry cargoIndexEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(rec.Body.String())), &entry); err != nil {
		t.Fatalf("unmarshal sparse index line: %v", err)
	}
	if entry.Name != "acme-sdk" || entry.Vers != "0.1.0" || entry.Cksum != SHA256Hex(crateBytes) {
		t.Fatalf("unexpected sparse index entry: %+v", entry)
	}

	// GET crate download.
	rec = env.do(t, http.MethodGet, "/cargo/api/v1/crates/acme-sdk/0.1.0/download", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), crateBytes) {
		t.Fatalf("GET crate download = %d", rec.Code)
	}
}

func makePyPIMultipart(t *testing.T, fields map[string]string, filename string, content []byte) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	fw, err := mw.CreateFormFile("content", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	_, _ = fw.Write(content)
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

func TestPyPI_UploadSimpleIndexAndDownload(t *testing.T) {
	env := newTestEnv(t, Config{})
	acmeTok := env.mintToken(t, "acme", true, nil)

	wheel := []byte("fake-wheel-bytes-acme-sdk-1.0.0")
	wheelName := "acme_sdk-1.0.0-py3-none-any.whl"

	// Bad sha256_digest MUST fail (400).
	ctBad, bodyBad := makePyPIMultipart(t, map[string]string{
		":action":       "file_upload",
		"name":          "Acme_SDK",
		"version":       "1.0.0",
		"sha256_digest": strings.Repeat("a", 64),
	}, wheelName, wheel)
	if rec := env.do(t, http.MethodPost, "/pypi/", acmeTok, ctBad, bodyBad, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad pypi digest = %d, want 400", rec.Code)
	}

	// Cross-org upload MUST fail (403).
	ctCross, bodyCross := makePyPIMultipart(t, map[string]string{
		":action":       "file_upload",
		"name":          "hanzo-sdk",
		"version":       "1.0.0",
		"sha256_digest": SHA256Hex(wheel),
	}, "hanzo_sdk-1.0.0-py3-none-any.whl", wheel)
	if rec := env.do(t, http.MethodPost, "/pypi/", acmeTok, ctCross, bodyCross, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-org pypi upload = %d, want 403", rec.Code)
	}

	// Valid Twine upload using Basic base64("__token__:<jwt>").
	ctGood, bodyGood := makePyPIMultipart(t, map[string]string{
		":action":         "file_upload",
		"name":            "Acme_SDK",
		"version":         "1.0.0",
		"sha256_digest":   SHA256Hex(wheel),
		"requires_python": ">=3.11",
	}, wheelName, wheel)
	req := httptest.NewRequest(http.MethodPost, "/pypi/", bytes.NewReader(bodyGood))
	req.Header.Set("Content-Type", ctGood)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("__token__:"+acmeTok)))
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /pypi/ = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// GET PEP 503 HTML simple index.
	rec = env.do(t, http.MethodGet, "/pypi/simple/acme-sdk/", acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "#sha256="+SHA256Hex(wheel)) {
		t.Fatalf("GET /pypi/simple/acme-sdk/ = %d body=%s", rec.Code, rec.Body.String())
	}

	// GET PEP 691 JSON simple index (PEP 503 name normalization Acme.SDK -> acme-sdk).
	rec = env.do(t, http.MethodGet, "/pypi/simple/Acme.SDK/", acmeTok, "", nil, map[string]string{
		"Accept": "application/vnd.pypi.simple.v1+json",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), wheelName) {
		t.Fatalf("GET PEP 691 JSON = %d body=%s", rec.Code, rec.Body.String())
	}

	// GET wheel download.
	rec = env.do(t, http.MethodGet, "/pypi/packages/"+wheelName, acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wheel) {
		t.Fatalf("GET /pypi/packages/%s = %d", wheelName, rec.Code)
	}
}

func TestGeneric_PutGetDeleteAndIsolation(t *testing.T) {
	env := newTestEnv(t, Config{})
	acmeTok := env.mintToken(t, "acme", true, nil)
	superTok := env.mintToken(t, "admin", false, nil)

	artifact := []byte("compiled-release-binary-bytes")
	target := "/generic/acme/cli/1.0.0/cli-linux-arm64.tar.gz"

	// Bad SHA-512 MUST fail (400).
	if rec := env.do(t, http.MethodPut, target, acmeTok, "application/gzip", artifact, map[string]string{
		"X-Checksum-SHA512": strings.Repeat("0", 128),
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("generic bad sha512 = %d, want 400", rec.Code)
	}

	// Cross-org PUT MUST fail (403).
	if rec := env.do(t, http.MethodPut, "/generic/hanzo/cli/1.0.0/cli.tar.gz", acmeTok, "application/gzip", artifact, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("generic cross-org PUT = %d, want 403", rec.Code)
	}

	// Valid PUT with both SHA-256 and SHA-512 verification.
	rec := env.do(t, http.MethodPut, target, acmeTok, "application/gzip", artifact, map[string]string{
		"X-Checksum-SHA256": SHA256Hex(artifact),
		"X-Checksum-SHA512": SHA512Hex(artifact),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT generic = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}

	// GET returns exact artifact + digests.
	rec = env.do(t, http.MethodGet, target, acmeTok, "", nil, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), artifact) {
		t.Fatalf("GET generic = %d", rec.Code)
	}
	if rec.Header().Get("X-Checksum-Sha256") != SHA256Hex(artifact) || rec.Header().Get("X-Checksum-Sha512") != SHA512Hex(artifact) {
		t.Fatalf("missing checksum headers on generic GET")
	}

	// SuperAdmin can read and delete across orgs.
	if rec := env.do(t, http.MethodDelete, target, superTok, "", nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE generic = %d, want 204", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, target, acmeTok, "", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted generic = %d, want 404", rec.Code)
	}
}

func TestPathTraversalRejected(t *testing.T) {
	env := newTestEnv(t, Config{AllowPublicRead: true})
	cases := []string{
		"/../etc/passwd",
		"/%2e%2e/etc/passwd",
		"/generic/acme/app/1.0.0/..%2fsecret",
		"/generic/acme/app/1.0.0/foo%2fbar",
		"/go/github.com/acme/sdk/@v/../../etc/passwd",
		"/cargo/../../etc/passwd",
		"/pypi/packages/..%5csecret.whl",
		"/@acme%2f..%2fsecret",
		"/generic/acme/app/1.0.0/a%00b",
	}
	for _, target := range cases {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("traversal path %q returned %d, want 400", target, rec.Code)
		}
	}
}
