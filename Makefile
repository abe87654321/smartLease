SHELL := sh
.SHELLFLAGS := -eu -c

GO ?= go
BIN := $(CURDIR)/bin
ifeq ($(OS),Windows_NT)
EXE := .exe
NPX ?= npx.cmd
else
EXE :=
NPX ?= npx
endif

# Pinned tool versions (IMPLEMENTATION.md §2).
OAPI_CODEGEN_VERSION ?= v2.9.0
SQLC_VERSION ?= v1.31.1
GOOSE_VERSION ?= v3.30.2
STATICCHECK_VERSION ?= v0.8.2
GOVULNCHECK_VERSION ?= v1.11.0
REDOCLY_VERSION ?= 2.94.0

OAPI_CODEGEN := $(BIN)/oapi-codegen$(EXE)
SQLC := $(BIN)/sqlc$(EXE)
GOOSE := $(BIN)/goose$(EXE)
STATICCHECK := $(BIN)/staticcheck$(EXE)
GOVULNCHECK := $(BIN)/govulncheck$(EXE)

.PHONY: tools gen lint test test-int test-sec check dev clean

tools: $(OAPI_CODEGEN) $(SQLC) $(GOOSE) $(STATICCHECK) $(GOVULNCHECK)

$(BIN):
	mkdir -p $(BIN)

$(OAPI_CODEGEN): | $(BIN)
	GOBIN=$(BIN) $(GO) install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION)

$(SQLC): | $(BIN)
	GOBIN=$(BIN) $(GO) install github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)

$(GOOSE): | $(BIN)
	GOBIN=$(BIN) $(GO) install github.com/pressly/goose/v3/cmd/goose@$(GOOSE_VERSION)

$(STATICCHECK): | $(BIN)
	GOBIN=$(BIN) $(GO) install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)

$(GOVULNCHECK): | $(BIN)
	GOBIN=$(BIN) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

# Generate server/client types from the OpenAPI spec and typed queries from SQL.
# Inputs arrive in later tasks; skip cleanly until they exist.
gen:
	@if [ -f api/openapi.yaml ] && [ -f api/oapi-codegen.yaml ]; then \
		$(MAKE) $(OAPI_CODEGEN); \
		$(OAPI_CODEGEN) -config api/oapi-codegen.yaml api/openapi.yaml; \
	else \
		echo "gen: api/openapi.yaml not present yet - skipping oapi-codegen"; \
	fi
	@if [ -f sqlc.yaml ] && [ -d db/queries ]; then \
		$(MAKE) $(SQLC); \
		$(SQLC) generate; \
	else \
		echo "gen: sqlc.yaml not present yet - skipping sqlc"; \
	fi

lint: $(STATICCHECK) $(GOVULNCHECK)
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt required:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	$(GO) vet ./...
	$(STATICCHECK) ./...
	$(GOVULNCHECK) ./...
	@if [ -f api/openapi.yaml ]; then \
		$(NPX) --yes @redocly/cli@$(REDOCLY_VERSION) lint api/openapi.yaml; \
	fi

# Unit tests only (no Docker, no security suite).
test:
	$(GO) test -skip '^Test(Int_|Sec_)' ./...

# Integration tests: testcontainers (Postgres).
test-int:
	$(GO) test -run '^TestInt_' ./...

# Security invariant suite (SI-1..SI-20).
test-sec:
	@set -- tests/security/*_test.go; \
	if [ -f "$$1" ]; then \
		$(GO) test -run '^TestSec_' ./tests/security/...; \
	else \
		echo "test-sec: no security tests yet"; \
	fi

check: gen lint test test-int test-sec

dev:
	docker compose up --build

clean:
	rm -rf $(BIN)
