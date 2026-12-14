.PHONY: node-minimum-check test test-resume coverage-race browser-smoke browser-compat precommit diagnostic performance go-test go-test-short go-test-race go-vet go-vulncheck ts-ci ts-ensure-deps ts-audit ts-package-cache-preflight ts-test ts-test-short ts-browser-ensure ts-browser-e2e ts-cover-check ts-lint ts-build ts-package-check native-addon-test swift-package-check swift-security-check swift-source-guard swift-public-api-check swift-build swift-test swift-cover-check swift-check swift-final-check rust-fmt-check rust-clippy rust-test rust-test-short rust-doc rust-msrv-check rust-fetch rust-package-check rust-publish-preflight rust-package-offline-check rust-audit rust-audit-offline rust-deny rust-cover-check rust-fuzz-build rust-fuzz-check rust-semver-check rust-check rust-release-check release-check release-policy-check release-version-check release-test security-makefile-check security-dependency-check security-package-check source-inventory readme-localization-check example-source-check example-check fmt fmt-check lint lint-check install-hooks precommit precommit-source precommit-go precommit-ts precommit-swift precommit-rust check final-network-preflight final-public-ca-preflight final-go-preflight final-ts-preflight final-swift-preflight final-rust-preflight final-offline-contracts final-package-validation final-integration-lanes final-post-validation final-go-check final-race-check final-ts-check final-swift-check final-rust-check stability-source-check stability-swift-check stability-rust-check stability-check flowersec-test-contract go-cover-check-short go-cover-check nightly-check transport-v4-binding-check transport-v4-vectors transport-v4-schema-check

export GOTOOLCHAIN := local

.PHONY: transport-v4-signature-check transport-v4-dh-check transport-v4-noise-rust-check transport-v4-noise-check transport-v4-record-check transport-v4-ready-check transport-v4-rekey-check transport-v4-cbor-go-check transport-v4-cbor-rust-check
.PHONY: transport-v4-cbor-swift-check transport-v4-cbor-ts-check

transport-v4-binding-check:
	node scripts/check-transport-v4-binding.mjs --require-external
	node --test scripts/transport-v4-binding-dependencies.test.mjs

transport-v4-vectors: ts-ensure-deps
	node scripts/generate-transport-v4-vectors.mjs

transport-v4-schema-check: ts-ensure-deps
	node --test scripts/transport-v4-bytes.test.mjs
	node testdata/unicode15_1/generate_normalization.mjs --check
	node testdata/unicode15_1/generate_idna.mjs --check
	node --test scripts/transport-v4-unicode.test.mjs scripts/transport-v4-idna.test.mjs scripts/transport-v4-host.test.mjs
	node --test scripts/transport-v4-fragment-state.test.mjs
	node --test scripts/transport-v4-unary-fragments.test.mjs
	node --test scripts/transport-v4-streaming-messages.test.mjs
	node --test scripts/transport-v4-stream-state.test.mjs
	node --test scripts/transport-v4-api-results.test.mjs
	node --test scripts/transport-v4-duplex-results.test.mjs
	node --test scripts/transport-v4-publication-state.test.mjs
	node --test scripts/transport-v4-resources.test.mjs
	node --test scripts/transport-v4-resource-costs.test.mjs
	node --test scripts/transport-v4-time.test.mjs
	node --test scripts/transport-v4-crypto-usage.test.mjs
	node --test scripts/transport-v4-rekey-credit.test.mjs
	node --test scripts/transport-v4-rekey-capacity.test.mjs
	node --test scripts/transport-v4-resume.test.mjs
	node --test scripts/transport-v4-activation-delegation.test.mjs
	node --test scripts/transport-v4-write-state.test.mjs
	node --test scripts/transport-v4-application-headers.test.mjs
	node --test scripts/transport-v4-application-errors.test.mjs
	node --test scripts/transport-v4-application-sdk-errors.test.mjs
	node --test scripts/transport-v4-revocation.test.mjs
	node --test scripts/transport-v4-namespace-closure.test.mjs
	node --test scripts/transport-v4-credential-policies.test.mjs
	node --test scripts/transport-v4-hello-context.test.mjs
	node --test scripts/transport-v4-admission-context.test.mjs
	node --test scripts/transport-v4-revocation-records.test.mjs
	node --test scripts/transport-v4-capacity.test.mjs
	node --test scripts/transport-v4-revocation-state.test.mjs
	node scripts/check-transport-v4-schema.mjs
	$(MAKE) transport-v4-cbor-go-check
	$(MAKE) transport-v4-cbor-rust-check
	$(MAKE) transport-v4-cbor-swift-check
	$(MAKE) transport-v4-cbor-ts-check
	$(MAKE) transport-v4-signature-check
	$(MAKE) transport-v4-dh-check
	$(MAKE) transport-v4-noise-check
	$(MAKE) transport-v4-record-check
	$(MAKE) transport-v4-ready-check
	$(MAKE) transport-v4-rekey-check
	$(MAKE) transport-v4-resources-check
	$(MAKE) transport-v4-time-check
	$(MAKE) transport-v4-crypto-usage-check
	$(MAKE) transport-v4-rekey-credit-check

.PHONY: transport-v4-rekey-credit-check
transport-v4-rekey-credit-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-rekey-credit.test.mjs scripts/transport-v4-rekey-capacity.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4RekeyCredit'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_rekey_credit
	cd flowersec-ts && node ./node_modules/@typescript/native/bin/tsc -p tsconfig.v4-reference.json
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v4/rekeyCreditReference.test.ts
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter TransportV4RekeyCreditTests

.PHONY: transport-v4-crypto-usage-check
transport-v4-crypto-usage-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-crypto-usage.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4CryptoUsage'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_crypto_usage
	cd flowersec-ts && node ./node_modules/@typescript/native/bin/tsc -p tsconfig.v4-reference.json
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v4/cryptoUsageReference.test.ts
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter TransportV4CryptoUsageTests

.PHONY: transport-v4-time-check
transport-v4-time-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-time.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Time'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_time
	cd flowersec-ts && node ./node_modules/@typescript/native/bin/tsc -p tsconfig.v4-reference.json
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v4/timeReference.test.ts
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter TransportV4TimeTests

.PHONY: transport-v4-resources-check
transport-v4-resources-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-resources.test.mjs scripts/transport-v4-resource-costs.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Resource'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_resources
	cd flowersec-ts && node ./node_modules/@typescript/native/bin/tsc -p tsconfig.v4-reference.json
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v4/resourceReference.test.ts
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter TransportV4ResourceTests

transport-v4-cbor-go-check:
	node scripts/toolchains.mjs --check-runtime go
	go -C flowersec-go test ./internal/protocolv4 -run '^(TestCBOR|FuzzCBORReference)'

transport-v4-cbor-rust-check:
	node scripts/toolchains.mjs --check-runtime rust
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_cbor
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_cbor_shape
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_cbor_variants
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_cbor_relations
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_idna --test transport_v4_cbor_text
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_cbor_oracles
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_domains --test transport_v4_application

transport-v4-cbor-swift-check:
	node scripts/toolchains.mjs --check-runtime swift
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter 'TransportV4(CBOR|Shape|Rules|IDNA|Text|Oracle|Composition|Domain|Application)Tests'

transport-v4-cbor-ts-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime node
	cd flowersec-ts && node ./node_modules/@typescript/native/bin/tsc -p tsconfig.v4-reference.json
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v4/cborReference.test.ts src/v4/cborShapeReference.test.ts src/v4/cborRulesReference.test.ts src/v4/idnaReference.test.ts src/v4/cborTextReference.test.ts src/v4/cborOracleReference.test.ts src/v4/cborCompositionReference.test.ts src/v4/domainReference.test.ts src/v4/applicationReference.test.ts

transport-v4-rekey-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-rekey.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Rekey'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_rekey
	cd flowersec-ts && npx vitest run src/v4/rekeyReference.test.ts
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4RekeyTests

transport-v4-ready-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-ready.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Ready'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_ready
	cd flowersec-ts && npx vitest run src/v4/readyReference.test.ts
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4ReadyTests

transport-v4-record-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-records.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Record'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_records
	cd flowersec-ts && npx vitest run src/v4/recordReference.test.ts
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4RecordTests

transport-v4-noise-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-noise.test.mjs scripts/transport-v4-noise-vendor.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4Noise'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_noise

transport-v4-noise-rust-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime node rust
	node scripts/generate-transport-v4-vectors.mjs --check
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_noise

transport-v4-dh-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-dh.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4ProfileDHReference$$'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_profile_dh
	cd flowersec-ts && npx vitest run src/v4/profileDHReference.test.ts
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4ProfileDHTests

transport-v4-signature-check: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/generate-transport-v4-vectors.mjs --check
	node --test scripts/transport-v4-signatures.test.mjs
	node --test scripts/transport-v4-strict-ed25519.test.mjs
	go -C flowersec-go test ./internal/protocolv4 -run '^TestV4(SignatureVectors|StrictSignature.*)$$'
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --test transport_v4_signatures --test transport_v4_strict_signatures
	cd flowersec-ts && npx vitest run src/v4/signatureVectors.test.ts src/v4/strictEd25519Reference.test.ts
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4SignatureTests
	SWIFTPM_CACHE_PATH="$(SWIFTPM_CACHE_PATH)" python3 scripts/test-swift-protocol.py TransportV4StrictSignatureTests

FLOWERSEC_TEST_HOST ?= ./scripts/test-host.sh
PERFORMANCE_BUDGET ?= 10m
SWIFTPM_CACHE_PATH := $(CURDIR)/.flowersec/swiftpm-cache
RUST_MSRV_TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(abspath $(CARGO_TARGET_DIR))/msrv,$(CURDIR)/.flowersec/rust-msrv-target)

SWIFT_SOURCE_GUARD_PATTERN := Redeven|redeven|RedevenFlowersec|RedevenRPCClient|FlowersecDirectClient|FlowersecDirectSession|FlowersecDirectError|RuntimeFS|RuntimeGit|RuntimeTerminal|RuntimeFlower|RuntimeTypedRPC|RuntimeJSONValue|RuntimeRPCPayload|FlowerMessage|TerminalSession|MonitorSnapshot|direct runtime
SWIFT_SOURCE_GUARD_PATHS := flowersec-swift/Sources Package.swift README.md flowersec-swift/README.md docs examples .github
SWIFT_SOURCE_GUARD_PRUNE := .build .git .swiftpm dist node_modules
SWIFT_SOURCE_GUARD_FILE_GLOBS := -name '*.go' -o -name '*.json' -o -name '*.md' -o -name '*.mjs' -o -name '*.swift' -o -name '*.ts' -o -name '*.tsx' -o -name '*.txt' -o -name '*.yaml' -o -name '*.yml'

node-minimum-check:
	./scripts/test-node-minimum.sh

.PHONY: go-minimum-check main-compatibility-check
go-minimum-check:
	./scripts/test-go-minimum.sh

main-compatibility-check:
	node scripts/toolchains.mjs --check-runtime go node rust swift
	$(MAKE) ts-ensure-deps
	node --test scripts/security-dependencies.test.mjs scripts/runtime-build.test.mjs
	$(MAKE) go-minimum-check
	$(MAKE) node-minimum-check
	$(MAKE) rust-msrv-check rust-test

test:
	node scripts/toolchains.mjs --check-runtime go node rust swift
	go -C flowersec-go run ./internal/cmd/flowersec-test run --suite acceptance

test-resume:
	node scripts/toolchains.mjs --check-runtime go node rust swift
	go -C flowersec-go run ./internal/cmd/flowersec-test resume --suite acceptance

coverage-race:
	go -C flowersec-go run ./internal/cmd/flowersec-test run --suite coverage-race

.PHONY: security-v5-model-check security-v5-acceptance security-v5-go security-v5-rust security-v5-ts security-v5-swift
security-v5-model-check:
	python3 scripts/check-v5-security-models.py

security-v5-acceptance: security-v5-model-check security-v5-go security-v5-rust security-v5-ts security-v5-swift

security-v5-go:
	node scripts/toolchains.mjs --check-runtime node go
	go -C flowersec-go/adapters/sqlite test -timeout=2m -count=1 .
	go -C flowersec-go test -timeout=2m -count=1 ./internal/protocolv3 ./internal/tunnelv3 ./internal/transportsecurity ./internal/sessionv3 ./internal/artifactv3 ./internal/admissionv3
	go -C flowersec-go test -timeout=2m -count=1 -run '^Test(ConnectionController|TunnelPairing|Invitation|DirectIngress|HTTPDirect|IssueHTTPDirect|PrivateLoopback|PublicArtifactParserRejectsPrivateLoopback)' .
	go -C flowersec-go test -timeout=2m -count=1 ./internal/httpdirectv1

security-v5-rust:
	node scripts/toolchains.mjs --check-runtime node rust
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --all-features --lib session_v3
	cargo test --manifest-path flowersec-rust/Cargo.toml --locked --all-features --lib rust_consumes_transport_v5_crypto_vectors

security-v5-ts: ts-build
	cd flowersec-ts && ./node_modules/.bin/vitest run src/v3 src/browser/httpDirectV1.test.ts src/browser/privateLoopbackV1.test.ts

security-v5-swift:
	node scripts/toolchains.mjs --check-runtime node swift
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --filter 'TransportV3(HandshakeVector|Crypto|Session)Tests'

browser-smoke:
	go -C flowersec-go run ./internal/cmd/flowersec-test run --suite browser-smoke

browser-compat:
	go -C flowersec-go run ./internal/cmd/flowersec-test run --suite browser-compat

diagnostic:
	$(FLOWERSEC_TEST_HOST) run --suite diagnostic

performance:
	@test -n "$(REPORT)" || { echo "REPORT=/absolute/path/performance-report.md is required" >&2; exit 2; }
	$(FLOWERSEC_TEST_HOST) run --suite performance --report "$(REPORT)" --budget "$(PERFORMANCE_BUDGET)"

go-test:
	cd flowersec-go && go test -timeout=5m $$(../scripts/list-default-go-test-packages.sh)
	cd tools/releasenotes && go test -timeout=5m ./...
	cd tools/stabilitycheck && go test -timeout=5m ./...

go-test-short:
	cd flowersec-go && go test -short -timeout=5m $$(../scripts/list-default-go-test-packages.sh)
	cd tools/releasenotes && go test -short -timeout=5m ./...
	cd tools/stabilitycheck && go test -short -timeout=5m ./...

go-test-race:
	cd flowersec-go && go test -race -timeout=5m $$(../scripts/list-default-go-test-packages.sh)
	cd tools/releasenotes && go test -race -timeout=5m ./...
	cd tools/stabilitycheck && go test -race -timeout=5m ./...

go-vet:
	cd flowersec-go && go vet ./...
	cd tools/releasenotes && go vet ./...
	cd tools/stabilitycheck && go vet ./...

go-vulncheck:
	node scripts/check-go-security.mjs

ts-test:
	cd flowersec-ts && npm test

ts-test-short: ts-ensure-deps
	cd flowersec-ts && npx vitest run --exclude 'src/**/*.integration.test.ts'

ts-browser-ensure:
	cd flowersec-ts && npm run ensure:browser

ts-browser-e2e:
	cd flowersec-ts && npm run test:browser:chromium

native-addon-test:
	node --test flowersec-node-native/index.test.cjs
	cd flowersec-ts && npm run typecheck:native-integration
	node scripts/server-parity-native-addon.mjs --test-native-integration

ts-cover-check:
	cd flowersec-ts && npm run test:coverage

ts-ci:
	cd flowersec-ts && npm ci --audit=false

ts-ensure-deps:
	@if [ ! -x flowersec-ts/node_modules/.bin/eslint ] || [ ! -x flowersec-ts/node_modules/.bin/vitest ] || [ ! -x flowersec-ts/node_modules/.bin/tsc ] || [ ! -x flowersec-ts/node_modules/.bin/tsc6 ] || [ ! -x flowersec-ts/node_modules/.bin/tsx ] || [ ! -f flowersec-ts/node_modules/@typescript/native/package.json ] || [ ! -f flowersec-ts/node_modules/typescript/package.json ] || [ ! -f flowersec-ts/node_modules/@vitest/coverage-v8/package.json ] || [ ! -f flowersec-ts/node_modules/ajv/package.json ] || [ ! -f flowersec-ts/node_modules/ajv-formats/package.json ] || [ ! -f flowersec-ts/node_modules/ajv-formats-draft2019/package.json ]; then \
		echo "flowersec-ts dependencies missing or incomplete; running npm ci --audit=false"; \
		cd flowersec-ts && npm ci --audit=false; \
	fi

ts-audit:
	cd flowersec-ts && npm audit --audit-level=info --include=prod --include=dev --include=optional --include=peer

ts-package-cache-preflight:
	node scripts/prepare-ts-package-cache.mjs

ts-lint:
	cd flowersec-ts && npm run lint

ts-build: ts-ensure-deps
	node scripts/toolchains.mjs --check-runtime typescript
	cd flowersec-ts && rm -rf dist && npm run build

ts-package-check:
	cd flowersec-ts && npm run verify:package

swift-package-check:
	swift package --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file describe >/dev/null

swift-security-check:
	node scripts/check-swift-security.mjs

swift-source-guard:
	@status=1; \
	if command -v rg >/dev/null 2>&1; then \
		if rg -n --glob '!.build/**' --glob '!.git/**' --glob '!.swiftpm/**' --glob '!dist/**' --glob '!node_modules/**' '$(SWIFT_SOURCE_GUARD_PATTERN)' $(SWIFT_SOURCE_GUARD_PATHS); then \
			status=0; \
		else \
			status=$$?; \
		fi; \
	else \
		matches=$$(find $(SWIFT_SOURCE_GUARD_PATHS) $$(printf ' -name %s -o' $(SWIFT_SOURCE_GUARD_PRUNE) | sed 's/ -o$$//') -prune -o -type f \( $(SWIFT_SOURCE_GUARD_FILE_GLOBS) \) -exec grep -InE '$(SWIFT_SOURCE_GUARD_PATTERN)' {} +); \
		if [ -n "$$matches" ]; then \
			printf "%s\n" "$$matches"; \
			status=0; \
		else \
			status=1; \
		fi; \
	fi; \
	if [ "$$status" = "0" ]; then \
		echo "Swift SDK contains downstream product semantics"; \
		exit 1; \
	fi; \
	if [ "$$status" != "1" ]; then \
		echo "Swift source guard scan failed"; \
		exit "$$status"; \
	fi

swift-build:
	swift build --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file

swift-public-api-check:
	node scripts/test-swift-public-api-surface.mjs

swift-test:
	# Xcode 26.4 can retain a stale test-bundle resource seal after swift-build.
	@if [ "$$(uname -s)" = "Darwin" ]; then swift package --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file clean; fi
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --enable-code-coverage

swift-cover-check:
	@coverage_path=$$(swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --show-codecov-path); \
		node scripts/check-swift-coverage.mjs "$$coverage_path" 79 80

swift-check:
	$(MAKE) swift-package-check
	$(MAKE) swift-security-check
	$(MAKE) swift-source-guard
	$(MAKE) swift-build
	$(MAKE) swift-test
	$(MAKE) swift-cover-check

swift-final-check:
	$(MAKE) swift-source-guard
	swift build --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file
	@# Xcode 26.4 can retain a stale test-bundle resource seal after swift-build.
	@if [ "$$(uname -s)" = "Darwin" ]; then swift package --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file clean; fi
	swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --enable-code-coverage
	@coverage_path=$$(swift test --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file --show-codecov-path); \
		node scripts/check-swift-coverage.mjs "$$coverage_path" 79 80

rust-fmt-check:
	cd flowersec-rust && cargo fmt -p flowersec -p flowersec-noise-reference --check
	cargo fmt --manifest-path flowersec-native-transport/Cargo.toml --check
	cd flowersec-rust && cargo fmt --manifest-path fuzz/Cargo.toml --check

rust-clippy:
	cd flowersec-rust && cargo clippy --all-targets --all-features -- -D warnings

rust-test:
	cd flowersec-rust && cargo test --all-features
	cargo test --manifest-path flowersec-native-transport/Cargo.toml --locked --all-features

rust-test-short:
	cd flowersec-rust && cargo test --all-features --lib
	cd flowersec-rust && cargo test --all-features --doc
	cargo test --manifest-path flowersec-native-transport/Cargo.toml --locked --all-features --lib

rust-doc:
	cd flowersec-rust && RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

rust-msrv-check:
	cd flowersec-rust && rustup run 1.88.0 cargo check --locked --all-targets --all-features --target-dir "$(RUST_MSRV_TARGET_DIR)"
	rustup run 1.88.0 cargo check --manifest-path flowersec-native-transport/Cargo.toml --locked --all-targets --all-features --target-dir "$(RUST_MSRV_TARGET_DIR)"
	rustup run 1.88.0 cargo check --manifest-path flowersec-node-native/Cargo.toml --locked --all-targets --all-features --target-dir "$(RUST_MSRV_TARGET_DIR)"
	rustup run 1.88.0 cargo check --manifest-path examples/rust/Cargo.toml --locked --all-targets --all-features --target-dir "$(RUST_MSRV_TARGET_DIR)"

rust-fetch:
	cd flowersec-rust && cargo fetch --locked
	cd flowersec-rust && cargo fetch --locked --manifest-path fuzz/Cargo.toml
	cargo fetch --locked --manifest-path examples/rust/Cargo.toml

rust-package-check:
	cargo package --manifest-path flowersec-native-transport/Cargo.toml --locked --allow-dirty
	cargo publish --manifest-path flowersec-native-transport/Cargo.toml --locked --dry-run --allow-dirty
	cargo package --manifest-path flowersec-rust/Cargo.toml --locked --allow-dirty --list -p flowersec

rust-publish-preflight:
	cargo publish --manifest-path flowersec-native-transport/Cargo.toml --locked --dry-run --allow-dirty
	cargo package --manifest-path flowersec-rust/Cargo.toml --locked --allow-dirty --list -p flowersec

rust-package-offline-check:
	cargo package --allow-dirty --offline --manifest-path flowersec-native-transport/Cargo.toml --locked
	cargo package --allow-dirty --offline --manifest-path flowersec-rust/Cargo.toml --locked --list -p flowersec

rust-audit:
	node scripts/check-rust-security.mjs

rust-audit-offline:
	node scripts/check-rust-security.mjs --offline

rust-deny: rust-audit

rust-cover-check:
	cd flowersec-rust && cargo llvm-cov --all-features --fail-under-lines 85

rust-fuzz-build:
	cd flowersec-rust && cargo check --manifest-path fuzz/Cargo.toml --bins

rust-fuzz-check:
	cd flowersec-rust && cargo +$$(node ../scripts/toolchains.mjs --get rust.nightly) fuzz run artifact -- -max_total_time=10

rust-semver-check:
	@version=$$(sed -n 's/^version = "\([^"]*\)"/\1/p' flowersec-rust/Cargo.toml | head -1); \
	current="flowersec-rust/v$$version"; \
	previous=$$(git tag --list 'flowersec-rust/v*' --sort=-v:refname | grep -Fvx "$$current" | head -1); \
	if [ -z "$$previous" ]; then \
		echo "Rust semver check skipped: no previous flowersec-rust tag"; \
	else \
		cd flowersec-rust && cargo semver-checks check-release --manifest-path Cargo.toml --baseline-rev "$$previous"; \
	fi

rust-check: rust-fmt-check rust-clippy rust-test rust-doc rust-msrv-check rust-package-check rust-fuzz-build

rust-release-check: rust-check rust-audit rust-deny rust-cover-check rust-semver-check

rust-final-check: rust-fmt-check rust-clippy rust-test rust-doc rust-msrv-check rust-cover-check rust-fuzz-build rust-semver-check

release-check:
	node scripts/check-release-version-consistency.mjs

example-source-check:
	node --test scripts/sdk-examples.test.mjs
	find examples/ts -type f -name '*.mjs' -print0 | xargs -0 -n1 node --check

example-check: example-source-check
	cd flowersec-go && go test -run '^$$' .
	node flowersec-ts/node_modules/@typescript/native/bin/tsc --project examples/ts/tsconfig.json
	cargo check --locked --offline --manifest-path examples/rust/Cargo.toml
	swift test --package-path examples/swift --cache-path "$(SWIFTPM_CACHE_PATH)" --skip-update --only-use-versions-from-resolved-file
	node scripts/test-sdk-examples-e2e.mjs

fmt:
	gofmt -w flowersec-go

fmt-check:
	@if [ -n "$$(gofmt -l flowersec-go)" ]; then \
		echo "gofmt needed; run 'make fmt'"; \
		gofmt -l flowersec-go; \
		exit 1; \
	fi

lint: fmt go-vet ts-lint

lint-check: fmt-check go-vet ts-lint

install-hooks:
	./scripts/install-git-hooks.sh

release-policy-check:
	./scripts/check-release-workflow-policy.sh
	$(MAKE) release-version-check
	$(MAKE) release-test

release-version-check:
	node scripts/check-release-version-consistency.mjs

release-test:
	node --test scripts/check-release-version-consistency.test.mjs scripts/release.test.mjs

security-makefile-check:
	node scripts/check-security-makefile.mjs Makefile

security-dependency-check:
	node --test scripts/security-dependencies.test.mjs scripts/check-dependency-contracts.test.mjs scripts/go-security.test.mjs scripts/go-toolchain-policy.test.mjs scripts/container-release-policy.test.mjs scripts/toolchains.test.mjs scripts/rust-security.test.mjs scripts/swift-security.test.mjs scripts/prepare-ts-package-cache.test.mjs scripts/security-makefile.test.mjs scripts/run-final-stage.test.mjs scripts/run-final-lanes.test.mjs scripts/run-precommit-wave.test.mjs scripts/test-architecture-contract.mjs
	node scripts/check-go-toolchain-policy.mjs
	node scripts/check-toolchain-policy.mjs
	node scripts/generate-source-inventory.mjs --check

security-package-check: ts-build
	node --test scripts/source-inventory.test.mjs

source-inventory:
	node scripts/generate-source-inventory.mjs

readme-localization-check:
	node --test scripts/check-readme-localizations.test.mjs
	node ./scripts/check-readme-localizations.mjs

precommit-go:
	node scripts/toolchains.mjs --check-runtime go
	$(MAKE) fmt-check
	$(MAKE) go-vet
	$(MAKE) go-test-short
	$(MAKE) go-cover-check-short

precommit-ts:
	node scripts/toolchains.mjs --check-runtime node
	$(MAKE) ts-ensure-deps
	$(MAKE) ts-lint
	$(MAKE) ts-build
	$(MAKE) ts-test-short

precommit-swift:
	node scripts/toolchains.mjs --check-runtime swift
	$(MAKE) swift-package-check
	$(MAKE) swift-security-check
	$(MAKE) swift-source-guard

precommit-rust:
	node scripts/toolchains.mjs --check-runtime rust
	$(MAKE) rust-fmt-check
	$(MAKE) rust-clippy
	$(MAKE) rust-test-short
	$(MAKE) stability-rust-check

precommit:
	node scripts/toolchains.mjs --check-runtime go node rust swift
	$(MAKE) precommit-source

precommit-source:
	node scripts/toolchains.mjs --check-runtime go node rust swift
	node scripts/run-precommit-wave.mjs dependencies $(MAKE) ts-ensure-deps
	node scripts/run-precommit-wave.mjs static $(MAKE) flowersec-test-contract security-makefile-check
	node scripts/run-precommit-wave.mjs static $(MAKE) security-makefile-check security-dependency-check release-policy-check readme-localization-check stability-source-check example-source-check
	$(MAKE) native-addon-test
	$(MAKE) precommit-ts
	node scripts/run-precommit-wave.mjs languages $(MAKE) precommit-go precommit-swift
	$(MAKE) precommit-rust

stability-source-check:
	cd tools/stabilitycheck && go run . verify-source

stability-swift-check:
	cd tools/stabilitycheck && go run . verify-swift
	node scripts/test-swift-public-api-surface.mjs --reuse-verified-graph

stability-rust-check:
	cd tools/stabilitycheck && go run . verify-rust

stability-check: stability-source-check stability-swift-check stability-rust-check

flowersec-test-contract:
	cd flowersec-go && go test -timeout=5m ./internal/cmd/flowersec-test ./internal/transporttest/linuxnetlab
	cd flowersec-go && go test -timeout=5m -run '^(TestCapacityCoordinatorConfigHoldsExactReleaseSessionCount|TestStreamCapacityWebSocketResourcesCoverAllPhysicalStreams|TestStreamCapacityUsesTightBridgeCopyBufferOnly)$$' ./internal/transporttest/tunnelworkload

go-cover-check-short:
	cd tools/stabilitycheck && go run . verify-go-coverage-short

go-cover-check:
	cd tools/stabilitycheck && go run . verify-go-coverage

nightly-check:
	$(MAKE) security-v5-model-check
	$(MAKE) ts-ci
	$(MAKE) stability-check
	$(MAKE) rust-release-check
	$(MAKE) rust-fuzz-check
	$(MAKE) diagnostic

check: security-makefile-check
	node scripts/toolchains.mjs --check-runtime go node rust swift
	$(MAKE) go-minimum-check
	$(MAKE) node-minimum-check
	$(MAKE) release-policy-check
	$(MAKE) readme-localization-check
	$(MAKE) example-source-check
	node scripts/run-final-stage.mjs 595 preflight $(MAKE) final-network-preflight
	CARGO_NET_OFFLINE=true GOPROXY=off GOSUMDB=off npm_config_offline=true node scripts/run-final-stage.mjs 300 contracts $(MAKE) final-offline-contracts
	CARGO_NET_OFFLINE=true GOPROXY=off GOSUMDB=off npm_config_offline=true node scripts/run-final-stage.mjs 300 packages $(MAKE) final-package-validation
	$(MAKE) final-integration-lanes
	CARGO_NET_OFFLINE=true GOPROXY=off GOSUMDB=off npm_config_offline=true node scripts/run-final-stage.mjs 595 post $(MAKE) final-post-validation

final-network-preflight: final-public-ca-preflight
	node scripts/run-final-lanes.mjs $(MAKE) final-go-preflight final-ts-preflight final-swift-preflight final-rust-preflight

final-public-ca-preflight:
	go -C flowersec-go run ./internal/cmd/flowersec-test preflight-public-ca

final-go-preflight:
	$(MAKE) go-vulncheck
	node scripts/check-go-security.mjs --prepare-offline-toolchain

final-ts-preflight:
	$(MAKE) ts-ci
	$(MAKE) ts-audit
	$(MAKE) ts-package-cache-preflight
	$(MAKE) ts-browser-ensure

final-swift-preflight:
	$(MAKE) swift-security-check
	node --test scripts/run-ios-simulator-test.test.mjs
	node scripts/run-ios-simulator-test.mjs --preflight

final-rust-preflight:
	$(MAKE) rust-fetch
	$(MAKE) rust-audit
	$(MAKE) rust-publish-preflight

final-offline-contracts:
	$(MAKE) security-dependency-check
	$(MAKE) stability-source-check

final-package-validation:
	$(MAKE) security-package-check
	$(MAKE) ts-package-check
	$(MAKE) swift-package-check
	$(MAKE) rust-package-offline-check

final-integration-lanes:
	CARGO_NET_OFFLINE=true GOPROXY=off GOSUMDB=off npm_config_offline=true node scripts/run-final-stage.mjs 595 race $(MAKE) final-race-check
	CARGO_NET_OFFLINE=true GOPROXY=off GOSUMDB=off npm_config_offline=true node scripts/run-final-stage.mjs 595 languages node scripts/run-final-lanes.mjs $(MAKE) final-go-check final-ts-check final-swift-check final-rust-check
	node scripts/run-final-stage.mjs 595 browser $(MAKE) browser-smoke
	$(MAKE) native-addon-test

final-post-validation:
	$(MAKE) example-check

final-go-check:
	$(MAKE) flowersec-test-contract
	$(MAKE) go-vet
	$(MAKE) go-test
	$(MAKE) go-cover-check

final-race-check:
	$(MAKE) go-test-race

final-ts-check:
	$(MAKE) ts-lint
	$(MAKE) ts-build
	$(MAKE) ts-test
	$(MAKE) ts-cover-check

final-swift-check:
	$(MAKE) swift-final-check
	$(MAKE) stability-swift-check

final-rust-check:
	CARGO_NET_OFFLINE=true $(MAKE) rust-final-check
	CARGO_NET_OFFLINE=true $(MAKE) stability-rust-check
