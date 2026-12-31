# Hanzo Package Registry (`hanzo.ai/pkg`)

Stateless, pure-Go (Go 1.27.5) multi-ecosystem package registry library, plugin, and optional standalone server serving **`pkg.hanzo.ai`** and **`pkg.zt`**.

Designed to mount directly as a thin `http.Handler` plugin inside **`hanzoai/cloud`** (zero extra pods, zero SQL database, zero PVCs) or run standalone via `cmd/pkg` over Pure-PQ mTLS 1.3 ZAP (`:9653`) and optional HTTP/h2c.

## Architecture

- **Embeddable Go Plugin (`hanzo.ai/pkg/pkg`)**:
  - `pkg.NewHandler(store, auth, cfg)` returns a standard `http.Handler` ready to mount at root `/` or under a prefix (`Config{BasePath: "/v1/pkg"}`).
  - Pure Go, zero SQL database, zero embedded key-value files, zero local PVCs.
- **Stateless Persistence**:
  - Artifacts and metadata stored in **Hanzo S3** (`github.com/hanzos3/go`, `S3_ENDPOINT=https://s3-http.zt:9005`, pooled Pure-PQ mTLS 1.3 transport).
  - Optional read-through metadata cache in **`hanzod :9182` Pure-PQ ZAP KV `302`** (`github.com/hanzokv/go/v9`, `KV_URL=zap+pq://127.0.0.1:9182/3`).
  - Hermetic `pkg.MemoryStore` for unit tests.
- **Hanzo IAM Authentication Only (`hanzo.id`)**:
  - Fail-closed bearer JWT verification enforcing **Pure-PQ `MLDSA65` ONLY** (Go 1.27.5 stdlib `crypto/mldsa`). Classical `RS256`, symmetric `HS256`, and `none` tokens are unconditionally rejected.
  - Enforces org-namespace isolation (`@<org>/*`, `/generic/<org>/*`, Go module org paths, Cargo/PyPI org ownership) and the canonical SuperAdmin predicate (`owner == "admin"`, never `isAdmin`).
- **Pure-PQ mTLS 1.3 ZAP (`:9653`)**:
  - Standalone `cmd/pkg` enforces TLS 1.3 + `ML-KEM-1024` + full-chain FIPS 204 `ML-DSA-65/87` (`PKG_ZAP_LISTEN=:9653`, optional `unix://` UDS on `PKG_HTTP_LISTEN`; plaintext TCP rejected fail-closed) over `zap-proto.io/http`.
  - Auto-loads `/etc/hanzo/pq-zap-tls/{tls.crt,tls.key,ca.crt}` with `ServerName=hanzo-pq-zap.internal`; override only via canonical `HANZO_ZAP_TLS_{CERT,KEY,CA,SERVER_NAME}`.

## Supported Package Protocols

| Ecosystem | Endpoints | Integrity & Isolation |
| :--- | :--- | :--- |
| **npm / Bun** | `GET /-/ping`, `GET /-/v1/search`, `GET/PUT /<pkg>` & `/@<scope>/<name>`, `GET /<pkg>/-/<tarball>.tgz`, `GET /@<scope>/<name>/-/<tarball>.tgz` | SHA-512 SRI (`dist.integrity`), SHA-256, SHA-1 (`dist.shasum`), `@<org>/*` scope isolation |
| **Go (`GOPROXY`)** | `GET /go/<mod>/@v/list`, `.info`, `.mod`, `.zip`, `@latest`, `PUT /go/<mod>/@v/<ver>` | Zip validation, `go.mod` extraction, SHA-256/SHA-512 verification, module org isolation |
| **Cargo (Sparse RFC 2789)** | `GET /cargo/config.json`, `GET /cargo/<prefix>/<crate>`, `PUT /cargo/api/v1/crates/new`, `GET /cargo/api/v1/crates/<name>/<ver>/download` | Cargo binary wire format, SHA-256 `cksum` verification, crate org ownership |
| **PyPI (PEP 503 / 691)** | `GET /pypi/simple/<pkg>/`, `POST /pypi/`, `GET /pypi/packages/<file>` | Twine multipart upload (`Bearer` or `Basic __token__:<jwt>`), SHA-256/SHA-512 verification |
| **Generic Artifacts** | `GET/HEAD/PUT/DELETE /generic/<org>/<pkg>/<ver>/<file>` | SHA-256/SHA-512 verification, strict `<org>` isolation |
| **Probes** | `GET /healthz`, `GET /readyz` | Deep S3 + KV readiness with SIGTERM drain |

## Embedding in `hanzoai/cloud`

```go
store, err := pkg.NewS3StoreFromEnv()
verifier := pkg.NewIAMVerifier(pkg.IAMVerifierConfig{
    Service:  pkg.DefaultAuthService,
    JWKSURLs: []string{"https://hanzo.id/v1/iam/registry/jwks", "https://hanzo.id/.well-known/jwks.json"},
})
h, err := pkg.NewHandler(store, verifier, pkg.Config{
    PublicURL: "https://pkg.hanzo.ai",
    BasePath:  "/v1/pkg",
})
mux.Handle("/v1/pkg/", h)
```

## License

Dual-licensed under MIT OR Apache-2.0. Copyright 2026 Hanzo AI, Inc. · San Francisco, CA (`https://hanzo.ai`).
