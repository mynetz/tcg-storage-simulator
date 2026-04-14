.PHONY: all test test-race vet lint fmt fmt-check tidy tidy-check cover fuzz verify clean help

GO         ?= go
GOLINT     ?= golangci-lint

## help: show available targets
help:
	@awk 'BEGIN{FS=":"} /^## / {sub(/## /,""); print}' $(MAKEFILE_LIST)

## all: run tests
all: test

## test: run unit tests
test:
	$(GO) test ./...

## test-race: run unit tests with the race detector
test-race:
	$(GO) test -race ./...

## vet: run go vet on all packages
vet:
	$(GO) vet ./...

## lint: run golangci-lint
lint:
	$(GOLINT) run

## fmt: format all Go source files
fmt:
	$(GO) fmt ./...

## fmt-check: fail if any file needs formatting (CI)
fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt would change:"; gofmt -l .; exit 1; }

## tidy: tidy go.mod / go.sum
tidy:
	$(GO) mod tidy

## tidy-check: fail if go.mod/go.sum are not tidy (CI)
tidy-check:
	$(GO) mod tidy
	@git diff --exit-code go.mod go.sum || { echo "go.mod/go.sum not tidy"; exit 1; }

## cover: produce a coverage summary
cover:
	$(GO) test -covermode=atomic -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

## fuzz: run each Fuzz* target for 10s
fuzz:
	@set -e; for pkg in $$($(GO) list ./...); do \
		targets=$$($(GO) test -list='^Fuzz' $$pkg 2>/dev/null | grep '^Fuzz' || true); \
		for target in $$targets; do \
			echo ">> fuzzing $$pkg $$target"; \
			$(GO) test -run='^$$' -fuzz=^$$target$$ -fuzztime=10s $$pkg; \
		done; \
	done

## verify: run all checks (test-race, vet, lint, fmt, tidy, cover, fuzz)
verify: tidy fmt vet lint test-race cover fuzz

## clean: remove build artefacts
clean:
	rm -f coverage.out
