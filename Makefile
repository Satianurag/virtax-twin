SHELL := /bin/sh
CARGO ?= cargo

.PHONY: all build release test tamper fmt clippy claims ci demo bench evidence video clean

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

# Local ledger microbenchmark only (scope: local-microbench:not-tier1-evidence).
bench: release
	./scripts/bench.sh

# Boxd evidence program (runs on the boxd machine, e.g. twin-a, with virtax 0.1.26):
# capture/fork trials, in-fork AVML acquisition + Volatility 3/YARA analysis,
# failure injection, CSV rows + results/boxd/summary.md. See docs/evidence-program.md.
# Raw logs go to evidence/evidence-program/ (gitignored). Override MODE / CF_N / AA_N.
evidence:
	./scripts/bench-evidence.sh

# Demo video (<= 180 s, 1280x720 H.264) rendered from real run evidence:
# claims check -> ImageMagick frames -> ffmpeg -> docs/media/{virtax-twin-demo.mp4,poster.png,beat-sheet.md}
video:
	python3 scripts/make-video.py

clean:
	$(CARGO) clean
