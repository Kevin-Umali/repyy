BINARY := bin/repyy
BENCH_DIR ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/repyy/bench
GO_DIRS := cmd internal test
# x-release-please-start-version
VERSION ?= 0.10.1
# x-release-please-end

.PHONY: build test check bench bench-noise security intel install clean site-dev site-check site-build site-preview site-format

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/repyy

test:
	go test -race -shuffle=on ./...

check: check-go-format
	go vet ./...
	go test -race -shuffle=on ./...

bench: build
	python3 scripts/hard_benchmark/run.py --binary $(BINARY) --work "$(BENCH_DIR)" fixtures config --check

bench-noise: build
	python3 scripts/hard_benchmark/run.py --binary $(BINARY) --work "$(BENCH_DIR)" --output "$(BENCH_DIR)/noise/results.json" noise --check

security:
	go run golang.org/x/vuln/cmd/govulncheck@v1.7.0 ./...

intel:
	go run ./cmd/repyy-intelgen

install:
	go install -trimpath -ldflags "-s -w -X main.version=$(VERSION)" ./cmd/repyy

clean:
	rm -f $(BINARY)

site-dev:
	npm --prefix site run dev

site-check:
	npm --prefix site run check

site-build:
	npm --prefix site run build

site-preview:
	npm --prefix site run preview

site-format:
	npm --prefix site run format

# Generated reports and inert test fixtures retain their exact bytes.
.PHONY: format format-check check-go-format
format:
	gofmt -w $(GO_DIRS)
	npx --yes prettier@3.7.4 --write . --ignore-unknown
	uvx ruff==0.16.0 format scripts site/check_docs.py
	go run mvdan.cc/sh/v3/cmd/shfmt@v3.12.0 -w -i 2 scripts/*.sh

check-go-format:
	@files="$$(gofmt -l $(GO_DIRS))" || exit 1; \
	if test -n "$$files"; then printf 'Run gofmt on:\n%s\n' "$$files"; exit 1; fi

format-check: check-go-format
	npx --yes prettier@3.7.4 --check . --ignore-unknown
	uvx ruff==0.16.0 format --check scripts site/check_docs.py
	go run mvdan.cc/sh/v3/cmd/shfmt@v3.12.0 -d -i 2 scripts/*.sh
