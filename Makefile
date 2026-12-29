SHELL := /bin/sh
CARGO ?= cargo

.PHONY: all build release test tamper fmt clippy claims ci demo bench clean

all: build

build:
	$(CARGO) build

release:
	$(CARGO) build --release

test:
	$(CARGO) test --all-targets

tamper:
	$(CARGO) test --test tamper -- --nocapture

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --all-targets --all-features -- -D warnings

claims:
	python3 scripts/check_claims.py

ci: fmt clippy claims test
	@echo "CI target OK: fmt + clippy + claim check + all tests (including the ledger tamper suite)"

demo: release
	./scripts/demo.sh

# Local ledger microbenchmark only. The boxd capture/fork/acquisition evidence
# program (N>=100 / N>=20) is TODO(evidence) — see docs/evidence-program.md.
bench: release
	./scripts/bench.sh

clean:
	$(CARGO) clean
