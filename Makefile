SHELL := /bin/bash
.PHONY: setup fmt lint test check bench wallet-demo quickstart node app-no-ssh-e2e

setup:
	./scripts/dev-setup.sh

fmt:
	cargo fmt --all

lint:
	./scripts/check-core.sh lint

test:
	./scripts/check-core.sh test

check:
	./scripts/check-core.sh all

bench:
	cargo test -p transaction-circuit compressed_level5_radix2_roundtrip_benchmark --release -- --ignored --nocapture
	cargo run -p wallet-bench -- --smoke --json
	( cd consensus/bench && go run ./cmd/netbench --smoke --json )

wallet-demo:
	./scripts/wallet-demo.sh --out wallet-demo-artifacts

# Build the native operator node binary.
node:
	cargo build -p hegemon-node --bin hegemon-node --no-default-features --release

app-no-ssh-e2e:
	./scripts/check-app-no-ssh-e2e.sh

# Offline v0.12 engineering artifacts. No publishing or authorization step.
.PHONY: v012-source v012-build v012-package v012-qualify v012-candidate
v012-source:
	python3 -I -B scripts/check_v012_release.py source

v012-build: v012-source
	python3 -I -B scripts/build_smzl_candidate.py --mode release --pins config/mainnet/0.12/smzl.pins.json --network-manifest config/mainnet/0.12/smzl.json

v012-package:
	python3 -I -B scripts/package_v012_candidate.py create --output-dir target/v012-package

v012-qualify:
	python3 -I -B scripts/check_v012_release.py qualify --package-dir target/v012-package --output-dir target/v012-qualification

v012-candidate: v012-build
	$(MAKE) v012-package
	$(MAKE) v012-qualify
