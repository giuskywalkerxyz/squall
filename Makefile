# squall — developer tasks. Run `make help` for the list.

BIN     := bin/squall
PKG     := ./...
GO      ?= go

.DEFAULT_GOAL := help

.PHONY: help build test race vet fmt fmt-check lab clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

build: ## Build the squall binary into bin/
	$(GO) build -o $(BIN) .

test: ## Run the full test suite
	$(GO) test $(PKG) -count=1

race: ## Run the full test suite under the race detector
	$(GO) test -race $(PKG) -count=1

vet: ## Run go vet
	$(GO) vet $(PKG)

fmt: ## Format all Go sources in place
	gofmt -w .

fmt-check: ## Fail if any Go source is not gofmt-clean
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "not gofmt-clean:"; echo "$$unformatted"; exit 1; \
	fi

lab: build ## Build then start the local lab target (Ctrl-C to stop)
	$(BIN) lab

clean: ## Remove build artifacts
	rm -rf bin dist
