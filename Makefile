.PHONY: help fmt vet test build lint clean

GO ?= go
BIN ?= bin/pkg

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-16s\033[0m %s\n", $$1, $$2}'

fmt: ## Format Go sources
	gofmt -s -w .

vet: ## Run go vet across all packages
	$(GO) vet ./...

test: ## Run unit tests with race detector
	$(GO) test -race -count=1 ./...

build: ## Build static pkg binary
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags="-s -w" -o $(BIN) ./cmd/pkg

lint: ## Validate tracked YAML manifests and Go formatting
	@set -e; \
	unformatted=$$(gofmt -l .); \
	[ -z "$$unformatted" ] || { echo "unformatted Go files: $$unformatted" >&2; exit 1; }; \
	files=$$(git ls-files '*.yml' '*.yaml'); \
	[ -n "$$files" ] || exit 0; \
	python3 -c 'import sys,yaml;[list(yaml.safe_load_all(open(f))) for f in sys.argv[1:]]' $$files

clean: ## Remove local build output
	rm -rf bin
