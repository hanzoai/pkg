# hanzoai/pkg (`module hanzo.ai/pkg`)

Stateless, pure-Go (Go 1.27.5) multi-ecosystem package registry library, plugin, and optional standalone server serving `pkg.hanzo.ai` and `pkg.zt`.

## Architecture

Pure-Go, zero-PVC, zero-SQL-DB package registry designed to mount directly as a thin `http.Handler` plugin inside `hanzoai/cloud` (zero extra pods) or run standalone via `cmd/pkg`.

## Layout

- `pkg/store.go` — Stateless `Store` interface, `ObjectMeta`, strict protocol/path validators, RFC 2789 Cargo sparse index prefixing, PEP 503 PyPI normalization, and constant-time SHA-256/SHA-512/SRI checksum verification.
- `pkg/s3_store.go` — Production `S3Store` backed by Hanzo S3 (`github.com/hanzos3/go`, pooled Pure-PQ mTLS 1.3) with optional `hanzod :9182` Pure-PQ ZAP KV `302` (`github.com/hanzokv/go/v9 v9.23.0`) metadata cache and deep `/readyz` checks.
- `pkg/memory_store.go` — Concurrency-safe hermetic `MemoryStore` for unit tests.
- `pkg/auth.go` — Fail-closed Hanzo IAM JWT/JWKS verifier enforcing Pure-PQ `MLDSA65` ONLY (Go 1.27.5 stdlib `crypto/mldsa`; `RS256`, `HS256`, and `none` unconditionally rejected), org-namespace isolation (`@<org>/*`), and canonical SuperAdmin (`owner == "admin"`, never `isAdmin`).
- `pkg/pq_tls.go` — Fail-closed Pure-PQ mTLS 1.3 server/client TLS and pooled HTTP transport (`ML-KEM-1024` + full-chain `ML-DSA-65/87`). Built-in defaults `/etc/hanzo/pq-zap-tls/{tls.crt,tls.key,ca.crt}` + `hanzo-pq-zap.internal`, overridable only via `HANZO_ZAP_TLS_{CERT,KEY,CA,SERVER_NAME}`.
- `pkg/handler.go` — Embeddable `http.Handler` (`NewHandler(store, auth, cfg)`) implementing npm/Bun, Go `GOPROXY`, Cargo sparse index, PyPI (PEP 503/691 + Twine), Generic artifacts, `/healthz`, `/readyz`, and strict path-traversal rejection.
- `pkg/pkg_test.go`, `pkg/auth_test.go` — Hermetic unit tests covering all 5 protocols, integrity checks, org isolation, Pure-PQ `MLDSA65` auth (with unconditional `RS256`/`HS256`/`none` rejection), SuperAdmin, canonical TLS defaults/overrides, Pure-PQ TLS 1.3 handshake, and traversal rejection.
- `cmd/pkg/main.go` — Thin optional standalone server wrapping `pkg.NewHandler` over Pure-PQ mTLS 1.3 ZAP (`PKG_ZAP_LISTEN=:9653`) + optional `unix://` UDS (`PKG_HTTP_LISTEN`) with SIGTERM drain.

## CI / Builds

All builds and tests run in Hanzo Factory CI (`hanzo.yml` -> `hanzoai/ci/.github/workflows/build.yml@v1`). Multi-arch images (`linux/amd64`, `linux/arm64`) publish to `oci.hanzo.ai/hanzoai/pkg`. Deployment specs live in `hanzo-inc/universe`.
