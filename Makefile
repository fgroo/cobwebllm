VERSION := $(shell tr -d '[:space:]' < VERSION)
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X cobwebllm/internal/buildinfo.Version=$(VERSION) -X cobwebllm/internal/buildinfo.Commit=$(COMMIT)
GOOS_ARCH := linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64
VENV ?= $(CURDIR)/.venv-wiretest

.PHONY: build test gofmt lint vet cross wiretest ci release clean

build: ## ./cobwebllm for this platform, stamped with VERSION and commit
	go build -ldflags "$(LDFLAGS)" -o cobwebllm .

test: ## host tests
	go test ./... -count=1
	go test -race ./internal/... -count=1

gofmt: ## fail on unformatted Go files
	@test -z "$$(gofmt -l .)" || { echo 'gofmt needed:'; gofmt -l .; exit 1; }

lint: ## shared code carries no OS knowledge; UI carries no version
	python3 scripts/ci/lint-platform.py

vet:
	go vet ./...

cross: ## build and vet for every supported GOOS/GOARCH
	@for t in $(GOOS_ARCH); do os=$${t%/*}; arch=$${t#*/}; echo "  $$t"; \
		GOOS=$$os GOARCH=$$arch go build ./... || exit 1; \
		GOOS=$$os GOARCH=$$arch go vet ./... || exit 1; done

$(VENV)/bin/python:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q httpx requests

wiretest: $(VENV)/bin/python ## do the runtime hooks really filter on the wire?
	WIRE_PYTHON=$(VENV)/bin/python python3 hooks/test/wiretest.py

ci: gofmt lint test vet cross wiretest ## every gate
	@echo "ci: all gates passed ($(VERSION), $(COMMIT))"

release: build ## binaries and archives for every target in dist/
	@mkdir -p dist
	@set -e; for t in $(GOOS_ARCH); do os=$${t%/*}; arch=$${t#*/}; ext=""; [ "$$os" = windows ] && ext=".exe"; \
		echo "  cobwebllm-$$os-$$arch$$ext"; \
		flags="$(LDFLAGS)"; [ "$$os" = windows ] && flags="$$flags -H=windowsgui -s -w"; \
		GOOS=$$os GOARCH=$$arch go build -ldflags "$$flags" -o dist/cobwebllm-$$os-$$arch$$ext .; done
	@cd dist && set -e; for f in cobwebllm-*; do \
		case $$f in *.exe) python3 -m zipfile -c $$(basename $$f .exe)-$(VERSION).zip $$f ;; \
		*) tar -czf $$f-$(VERSION).tar.gz $$f ;; esac; done
	@ls -1 dist | sed 's/^/  /'

install: build ## install for this user: binary, sidecar, service (watchdog), menu entry
	scripts/linux/install.sh $(INSTALL_ARGS)

uninstall: ## remove everything the installer created (settings and CA stay)
	scripts/linux/uninstall.sh

clean:
	rm -f cobwebllm
	rm -rf dist
