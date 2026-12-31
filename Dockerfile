# syntax=docker/dockerfile:1
# Multi-arch standalone Hanzo Package Registry (`hanzoai/pkg`).
# Produces a static, distroless (`scratch`) non-root binary (`linux/amd64` + `linux/arm64`).

ARG GO_VERSION=1.27.5

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG GIT_COMMIT=unknown

ENV GOTOOLCHAIN=auto \
    GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    GOPROXY=https://pkg.hanzo.ai/v1/packages/hanzoai/go,https://proxy.golang.org,direct \
    GOPRIVATE=hanzo.ai/*,github.com/hanzoai/*,github.com/hanzokv/*,zap-proto.io/* \
    GONOSUMDB=hanzo.ai/*,github.com/hanzoai/*,github.com/hanzokv/*,zap-proto.io/*

RUN apk add --no-cache ca-certificates git && update-ca-certificates

WORKDIR /src
COPY go.mod go.sum ./

# Resolve github.com/hanzokv/go via hanzoai/kv-go using process-scoped
# GIT_CONFIG_COUNT and BuildKit secrets (never persisted in image layers).
RUN --mount=type=secret,id=package_token \
    --mount=type=secret,id=gh_token \
    --mount=type=cache,target=/go/pkg/mod \
    set -eu; \
    export GIT_TERMINAL_PROMPT=0; \
    if [ -s /run/secrets/package_token ]; then \
      TOK="$(cat /run/secrets/package_token)"; \
      export GIT_CONFIG_COUNT=2 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:${TOK}@git.hanzo.ai/hanzoai/kv-go.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/hanzokv/go" \
             GIT_CONFIG_KEY_1="url.https://x-access-token:${TOK}@git.hanzo.ai/.insteadOf" \
             GIT_CONFIG_VALUE_1="https://git.hanzo.ai/"; \
    elif [ -s /run/secrets/gh_token ]; then \
      TOK="$(cat /run/secrets/gh_token)"; \
      export GIT_CONFIG_COUNT=2 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:${TOK}@github.com/hanzoai/kv-go.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/hanzokv/go" \
             GIT_CONFIG_KEY_1="url.https://x-access-token:${TOK}@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_1="https://github.com/"; \
    fi; \
    go mod download

COPY . .

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    mkdir -p /out/tmp; \
    go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${GIT_COMMIT}" \
      -o /out/pkg ./cmd/pkg

FROM scratch

LABEL org.opencontainers.image.title="Hanzo Package Registry"
LABEL org.opencontainers.image.description="Stateless, S3-backed multi-ecosystem package registry (npm/Bun, Go, Cargo, PyPI, Generic) with Pure-PQ mTLS 1.3 ZAP and Hanzo IAM auth"
LABEL org.opencontainers.image.vendor="Hanzo AI, Inc."
LABEL org.opencontainers.image.source="https://factory.hanzo.ai/hanzoai/pkg"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65500:65500 /out/tmp /tmp
COPY --from=builder /out/pkg /bin/pkg

USER 65500:65500
EXPOSE 9653 4873

ENTRYPOINT ["/bin/pkg"]
