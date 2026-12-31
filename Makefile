# Common development tasks. Run "make help" for a list.

IMAGE   ?= ghcr.io/kevinklaes/eso-vaultwarden-provider
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
VW_URL  ?= http://127.0.0.1:8222

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build the binary into ./bin
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/eso-vaultwarden-provider ./cmd/eso-vaultwarden-provider

.PHONY: test
test: ## Run the unit tests with the race detector
	go test -race -count=1 ./...

.PHONY: cover
cover: ## Run the unit tests and print coverage per package
	go test -count=1 -cover ./cmd/... ./internal/bwcrypto/ ./internal/metrics/ ./internal/policy/ ./internal/server/ ./internal/vault/

.PHONY: fuzz
fuzz: ## Fuzz the encrypted-string parser for 30 seconds
	go test ./internal/bwcrypto/ -run '^$$' -fuzz FuzzParseEncString -fuzztime 30s

.PHONY: lint
lint: ## Check formatting and run go vet
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }
	go vet ./...
	go vet -tags integration ./test/...

.PHONY: vaultwarden
vaultwarden: ## Start a throwaway Vaultwarden for the integration tests (needs Docker)
	docker run --rm -d --name eso-vw-test -p 8222:80 \
	  -e SIGNUPS_ALLOWED=true -e I_REALLY_WANT_VOLATILE_STORAGE=true \
	  -e LOGIN_RATELIMIT_MAX_BURST=10000 -e LOGIN_RATELIMIT_SECONDS=1 \
	  -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=10000 -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
	  vaultwarden/server:latest

.PHONY: integration
integration: ## Run the integration tests against VW_URL (see "make vaultwarden")
	VW_URL=$(VW_URL) go test -count=1 -tags integration ./test/integration/

.PHONY: e2e
e2e: ## Run the end-to-end test in the current kind cluster (see test/e2e/README.md)
	./test/e2e/run.sh

.PHONY: image
image: ## Build the container image
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

.PHONY: release-scripts
release-scripts: ## Test the release scripts in hack/ (no network)
	sh hack/release-scripts-test.sh

.PHONY: specs
specs: ## Check the specs in openspec/ (needs Node 22.20.0 or later)
	./scripts/check-specs.sh

.PHONY: manifests
manifests: ## Render the example overlay, to check the manifests
	kubectl kustomize deploy/examples/overlay > /dev/null
	kubectl kustomize deploy/examples/flux > /dev/null
