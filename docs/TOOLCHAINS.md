# Engineering toolchains

[`toolchains.json`](../toolchains.json) is the authority for exact engineering
toolchain versions. Development, primary CI, acceptance, security analysis, and
publication use these versions. The published SDK minimum versions are separate
compatibility promises.

Pinned GitHub Actions control their own bundled JavaScript runtime. Repository
commands use the Node version selected by `actions/setup-node` from this policy.

| Role | Configuration | Execution |
| --- | --- | --- |
| Go | `go.version` | Engineering modules and workspace, local push gates, security tools, probes, and the container builder; workflows that need Go read `tools/releasenotes/go.mod` from the checked-out revision |
| Go minimum | `go.minimum` | Published core and SQLite modules, and the standalone parity consumer |
| Rust | `rust.version` | Root `rust-toolchain.toml`, local gates, native addons, probes, and publication |
| Rust minimum | `rust.msrv` | Dedicated MSRV checks for all three published Rust crates |
| Rust fuzzing | `rust.nightly` | Explicit fuzz target using a dated nightly |
| Protocol models | `securityModels` | TLA+ release jar and SHA-256, Tamarin, Maude and Z3 for the v5 model and nightly checks. See [v5 security acceptance](V5_SECURITY_ACCEPTANCE.md). |
| Node | `node.version` | `.nvmrc`, primary CI, local gates, and publication |
| Node minimum | `node.minimum` | Published SDK engine requirements and local compatibility tests in `make check` |
| Swift | `swift.version`, `swift.xcode` | Explicit Xcode selection on macOS, including CodeQL; signed Swift release on Linux |
| Swift package minimum | `swift.toolsVersion` | Swift package manifests |
| TypeScript compiler | `typescript.version` | Explicit `@typescript/native/bin/tsc` entry point |
| TypeScript lint API | `typescript.apiVersion` | The `typescript` dependency alias consumed by lint tooling |
| TypeScript compatibility compiler | `typescript.compatibilityVersion` | Locked compiler behind the API wrapper and explicit `tsc6` consumer checks |

## Local setup

The repository lint job checks Go declarations without installing a compiler.
Before pushing `main`, `make main-compatibility-check` verifies the actual
toolchains and dependency floors, builds the runtime for the image platforms,
and compares the linked module versions with the runtime-image SBOM. This
comparison covers application dependencies, not the container base image.

Install the exact Go version from the configuration and put its `bin` directory
first in `PATH`. Use `nvm install` followed by `nvm use` from the repository root
to select Node. Rustup reads the root `rust-toolchain.toml` automatically;
install the separately declared minimum or nightly toolchain when running those
explicit checks. On macOS select the configured Xcode using `DEVELOPER_DIR`.
On Linux install the configured Swift release with signature verification.

Check the environment before development:

```sh
node scripts/toolchains.mjs --check-runtime go node rust swift
make ts-ci
node scripts/toolchains.mjs --check-runtime typescript
make install-hooks
```

Runtime checks report the expected version, actual version, and setup guidance.
They do not modify a developer's global toolchain selection. Make disables Go
automatic toolchain switching. Arbitrary direct compiler commands outside the
engineering gates remain subject to the caller's environment.

Install the separately declared Go and Node minimums alongside the primary runtimes.
Set `FLOWERSEC_GO_MINIMUM_BIN` to the absolute `go` executable for the Go SDK
minimum when running `make go-minimum-check`, `make main-compatibility-check`,
or `make check`. This lane exercises the endpoint, issuer, relay, and SQLite
adapter with workspace mode and automatic toolchain switching disabled.

Set `FLOWERSEC_NODE_MINIMUM_BIN` to its absolute executable path before
`make node-minimum-check` or `make check`. The compatibility lane selects that
executable for itself and its children; it does not change the primary runtime
or install a compiler. `make rust-msrv-check` uses the separately installed
minimum Rust compiler for the published crates and Rust SDK example.

## Consistency enforcement

`make precommit`, `make test`, and `make check` validate the actual toolchain
versions before executing work. The primary language precommit lanes also
validate their own toolchains. TypeScript builds validate the explicit compiler
entry point after dependencies are installed.

`scripts/check-toolchain-policy.mjs` checks native manifests, runtime gate
wiring, host initialization, minimum-version coverage, and the absence of
floating Rust selectors. The Go and workflow policy checks compare declarations
against the same configuration. Regression tests mutate declarations and remove
guards to ensure drift fails the gate. A passing schema check alone does not
authorize changing a supported minimum.

Some tools require native files or bootstrap literals, including `go.mod`,
`.nvmrc`, `rust-toolchain.toml`, workflow setup inputs, Docker image references,
and the Linux host installer. These are checked projections of the central
configuration, not independent version policies.

## Updating toolchains

Change the authoritative configuration and its checked projections together in
one feature worktree. Verify upstream downloads, update archive checksums and
container digests with the version, refresh affected dependency inventories,
and run the focused policy tests plus the normal precommit and acceptance gates.
Compiler changes also require the affected language and compatibility checks.
Release continues to perform publication and ref validation without running tests.

Keep existing SDK minimums unless a separate product decision changes support.
Dependabot proposals require the same consistency checks; floating selectors
such as `stable`, `nightly`, or `latest` are not upgrade mechanisms for the
primary toolchain.
