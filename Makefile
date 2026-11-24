VERSION      ?= dev
# Where servers fetch the team baseline at runtime (empty: use the embedded copy).
BASELINE_URL ?=
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.baselineURL=$(BASELINE_URL)
ARCHES  := amd64 arm64
SHA256  := $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo "shasum -a 256")

.PHONY: test lint build dist clean baseline-check baseline-suggest

test:
	go test -race -cover ./...

lint:
	test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	golangci-lint run ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/patchctl ./cmd/patchctl

dist:
	rm -rf dist && mkdir -p dist
	set -e; for arch in $(ARCHES); do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
	    -o dist/patchctl_linux_$$arch ./cmd/patchctl; \
	done
	cd dist && $(SHA256) patchctl_linux_* > checksums.txt

clean:
	rm -rf bin dist

baseline-check:
	go run ./cmd/patchctl baseline check baseline.json

# Raise baseline minimums to the newest upstream security fixes, then review
# `git diff baseline.json` and open a PR.
baseline-suggest:
	go run ./cmd/patchctl baseline suggest --baseline baseline.json --no-cache --write baseline.json
