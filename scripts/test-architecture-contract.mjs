#!/usr/bin/env node

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import "./test-transport-v3-contract.mjs";
import "./test-transport-v5-contract.mjs";
import { verifyBinding } from "./check-transport-v4-binding.mjs";
import "./check-transport-v4-schema.mjs";
import "./transport-v4-tooling.test.mjs";
import "./transport-v4-metadata.test.mjs";
import "./transport-v4-services.test.mjs";
import "./transport-v4-contract-query.test.mjs";
import "./transport-v4-fragments.test.mjs";
import "./transport-v4-fragment-state.test.mjs";
import "./transport-v4-stream-state.test.mjs";
import "./transport-v4-api-results.test.mjs";
import "./transport-v4-resources.test.mjs";
import "./transport-v4-resource-costs.test.mjs";
import "./transport-v4-time.test.mjs";
import "./transport-v4-crypto-usage.test.mjs";
import "./transport-v4-rekey-credit.test.mjs";
import "./transport-v4-rekey-capacity.test.mjs";
import "./transport-v4-resume.test.mjs";
import "./transport-v4-activation-delegation.test.mjs";
import "./transport-v4-application-headers.test.mjs";
import "./transport-v4-application-errors.test.mjs";
import "./transport-v4-application-sdk-errors.test.mjs";
import "./transport-v4-revocation.test.mjs";
import "./transport-v4-namespace-closure.test.mjs";
import "./transport-v4-credential-policies.test.mjs";
import "./transport-v4-hello-context.test.mjs";
import "./transport-v4-admission-context.test.mjs";
import "./transport-v4-revocation-records.test.mjs";
import "./transport-v4-capacity.test.mjs";
import "./transport-v4-revocation-state.test.mjs";
import "./transport-v4-signatures.test.mjs";
import "./transport-v4-strict-ed25519.test.mjs";
import "./transport-v4-dh.test.mjs";
import "./transport-v4-noise.test.mjs";
import "./transport-v4-noise-vendor.test.mjs";
import "./transport-v4-records.test.mjs";
import "./transport-v4-ready.test.mjs";
import "./transport-v4-rekey.test.mjs";
import "./transport-v4-write-state.test.mjs";
import "./transport-v4-binding-dependencies.test.mjs";
import "./transport-v4-unicode.test.mjs";
import "./transport-v4-idna.test.mjs";
import "./transport-v4-host.test.mjs";
import { checkV4Inventory } from "./transport-v4-inventory.mjs";
import { readToolchains } from "./toolchains.mjs";

const root = path.resolve(import.meta.dirname, "..");
console.log(`Transport v4 reference status: ${JSON.stringify(verifyBinding())}`);
checkV4Inventory(root);
const read = (relative) => fs.readFileSync(path.join(root, relative), "utf8");
const exists = (relative) => fs.existsSync(path.join(root, relative));
const run = (command, args) => spawnSync(command, args, {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
});
const sourceFiles = (...patterns) => {
  const result = run("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", ...patterns]);
  assert.equal(result.status, 0, result.stderr);
  const files = new Set(result.stdout.split("\0").filter((file) => file && exists(file)));
  assert.ok(files.size, `no source files matched ${patterns.join(", ")}`);
  return files;
};

const makefile = read("Makefile");
const registry = read("flowersec-go/internal/cmd/flowersec-test/registry.go");
const capabilities = JSON.parse(read("stability/language_capabilities.json"));
const apiManifest = JSON.parse(read("stability/api_contract_manifest.json"));
const packageJSON = JSON.parse(read("flowersec-ts/package.json"));

assert.equal(read("flowersec-go/go.mod").match(/^module (.+)$/m)?.[1], "github.com/floegence/flowersec/flowersec-go/v8");
assert.match(packageJSON.version, /^8\.\d+\.\d+$/u);
assert.equal(packageJSON.engines.node, `>=${readToolchains(root).node.minimum}`);
assert.deepEqual(packageJSON.bin, { "flowersec-ts-cli": "./dist/cli.js" });
assert.equal(read("Package.swift").match(/^\/\/ Flowersec release major: (\d+)$/m)?.[1], "8");
assert.equal(read("flowersec-rust/Cargo.toml").match(/^version = "([^"]+)"$/m)?.[1], packageJSON.version);

const rustlsFeatures = run("cargo", [
  "tree", "--locked", "--manifest-path", "flowersec-rust/Cargo.toml",
  "-e", "features", "-i", "rustls",
]);
assert.equal(rustlsFeatures.status, 0, rustlsFeatures.stderr);
assert.doesNotMatch(rustlsFeatures.stdout, /feature "tls12"/u);

const retiredPaths = [
  "docs/TRANSPORT_V2_ARCHITECTURE.md",
  "docs/TRANSPORT_V2_WIRE.md",
  "stability/transport_v2_contract.json",
  "testdata/transport_v2",
  "flowersec-rust/src/transport_v2.rs",
  "flowersec-ts/src/v2",
  "flowersec-go/internal/protocolv2",
  "flowersec-swift/Sources/Flowersec/TransportV2.swift",
  "reference/presets",
  "tools/idlgen",
  "flowersec-go/internal/testgen",
];
for (const relative of retiredPaths) {
  assert.equal(exists(relative), false, `retired path remains: ${relative}`);
}

const markdown = sourceFiles("*.md");
assert.ok(markdown.has("README.md"));
const referenceDocuments = new Set([
  "docs/TRANSPORT_V3_ARCHITECTURE.md", "docs/TRANSPORT_V3_DESIGN.md",
  "docs/TRANSPORT_V3_WIRE.md", "docs/TRANSPORT_V4_BINDING.md",
]);
for (const relative of markdown) {
  if (relative === "AGENTS.md" || relative.endsWith("THIRD_PARTY_NOTICES.md")) continue;
  const source = read(relative);
  assert.doesNotMatch(source, /\bV2\b|\bv2\b|deprecated\s+.*V3|legacy\s+(?:API|runtime|connector|artifact)/iu,
    `${relative} describes retired public behavior`);
  assert.doesNotMatch(source, /Flowersec 2\.3\.|Flowersec 3\.2\.|@floegence\/flowersec-core@(?:2|3)\./u,
    `${relative} contains stale package-version guidance`);
  if (!referenceDocuments.has(relative)) {
    assert.doesNotMatch(source, /flowersec(?:-direct|-tunnel)?\/[234]\b/u, `${relative} advertises a retired wire profile`);
  }
}

assert.equal(capabilities.version, 5);
assert.equal(capabilities.deployment_profiles.version, 5);
assert.equal(capabilities.deployment_profiles.application_wire, "flowersec/5");
assert.equal(capabilities.portable_capabilities.length, 16);
assert.equal(capabilities.portable_capabilities.some(({ id }) => id.includes("v2")), false);
const controlPlane = capabilities.portable_capabilities.find(({ id }) => id === "controlplane_issue_authorize");
assert.ok(controlPlane);
assert.equal(controlPlane.implementations.go.status, "supported");
assert.equal(controlPlane.implementations.go.entrypoint, "flowersec-go/v8/controlplane");
assert.doesNotMatch(JSON.stringify(capabilities), /flowersec-go\/(?:v[1-6]\/)?controlplane/u);
const proxy = capabilities.portable_capabilities.find(({ id }) => id === "browser_proxy_runtime");
assert.ok(proxy);
for (const [language, testID] of [
  ["go", "server/go-proxy"],
  ["typescript", "server/typescript-proxy"],
  ["rust", "server/rust-proxy"],
]) {
  assert.equal(proxy.implementations[language].status, "supported");
  assert.deepEqual(proxy.implementations[language].test_ids, [testID]);
  assert.match(registry, new RegExp(`"${testID.replaceAll("/", "\\/")}"`, "u"));
}
assert.equal(proxy.implementations.swift.status, "unsupported");
for (const unit of capabilities.server_parity_contract.units.filter((item) => item["deployment-role"] === "proxy-server")) {
  assert.equal(unit.status, "supported");
  assert.equal(unit.test_ids.length, 1);
}

for (const subpath of apiManifest.ts.subpaths) {
  for (const symbol of [...subpath.runtime_exports, ...subpath.type_exports]) {
    assert.doesNotMatch(symbol, /V2|V3|^v2$/u, `versioned TypeScript symbol remains: ${symbol}`);
  }
}
assert.deepEqual(apiManifest.ts.bins, [{
  name: "flowersec-ts-cli",
  path: "./dist/cli.js",
  source: "flowersec-ts/src/cli.ts",
  requires_shebang: true,
}]);
assert.deepEqual(apiManifest.native_abi, {
  package: "@floegence/flowersec-node-native",
  contract_version: 5,
  wire_version: 5,
  runtime_exports: ["bindRawQuic", "bindWebTransport", "connectRawQuic", "connectWebTransport", "contractVersion"],
});
assert.equal(apiManifest.rust.compile_entries.some((entry) => /flowersec::v[23]::/u.test(entry)), false);
assert.equal(apiManifest.swift.symbols.some(({ name }) => /V2|V3/u.test(name)), false);

const cli = read("flowersec-ts/src/cli.ts");
assert.equal(cli.startsWith("#!/usr/bin/env node\n"), true);
assert.match(cli, /required\(values, "certificate"\)/u);
assert.match(cli, /required\(values, "private-key"\)/u);
assert.match(cli, /createArtifactLease/u);
assert.match(cli, /createAcceptor/u);
assert.doesNotMatch(cli, /connectV3|createAcceptorV3|node\.v2/u);

const nodeEntrypoint = read("flowersec-ts/src/node/index.ts");
assert.match(nodeEntrypoint, /export \{ ProxyServer, ProxyServerError \}/u);
assert.match(nodeEntrypoint, /export type \{ ProxyServerOptions \}/u);
const nativeDeclaration = read("flowersec-node-native/index.d.ts");
assert.match(nativeDeclaration, /readonly wireVersion: 5;/u);
assert.match(nativeDeclaration, /readonly path: "authenticated_tunnel";\s+readonly wireVersion: 1;/u);
const nativeExportNames = [...nativeDeclaration.matchAll(/^export\s+(?:declare\s+)?function\s+(\w+)\s*\(/gmu)].map(match => match[1]);
assert.deepEqual([...new Set(nativeExportNames)].sort(),
  apiManifest.native_abi.runtime_exports, "native declaration and ABI manifest must expose the same functions");
assert.doesNotMatch(nativeDeclaration, /RawQuicV2|RawQuicV3/u);

assert.match(makefile, /^precommit:\n\tnode scripts\/toolchains\.mjs --check-runtime go node rust swift\n\t\$\(MAKE\) precommit-source$/m);
assert.match(makefile, /^test:\n\tnode scripts\/toolchains\.mjs --check-runtime go node rust swift\n\tgo -C flowersec-go run \.\/internal\/cmd\/flowersec-test run --suite acceptance$/m);
assert.doesNotMatch(makefile, /transport-v2|reference\/presets/u);
const pushMain = read("scripts/push-main.sh");
assert.equal((pushMain.match(/^make test$/gm) ?? []).length, 1);
assert.doesNotMatch(pushMain, /^make (?:precommit|check)$/m);
assert.doesNotMatch(read("scripts/release.sh"), /\bmake\b|flowersec-test|test-host-init/u);

const generatedReadme = run(process.execPath, ["scripts/generate-readme-capabilities.mjs", "--check"]);
assert.equal(generatedReadme.status, 0, generatedReadme.stderr);

const productionFiles = sourceFiles(
  ":(glob)flowersec-go/**/*.go",
  ":(glob)flowersec-rust/src/**/*.rs",
  ":(glob)flowersec-swift/Sources/**/*.swift",
  ":(glob)flowersec-ts/src/**/*.ts",
  ":(glob)flowersec-native-transport/src/**/*.rs",
  ":(glob)flowersec-node-native/src/**/*.rs",
);
for (const required of ["flowersec-go/connector.go", "flowersec-rust/src/lib.rs", "flowersec-swift/Sources/Flowersec/TransportV3.swift", "flowersec-ts/src/cli.ts", "flowersec-native-transport/src/lib.rs", "flowersec-node-native/src/lib.rs"]) {
  assert.ok(productionFiles.has(required), `source scan omitted ${required}`);
}
for (const relative of productionFiles) {
  if (/(?:_test\.go|\.test\.ts)$/u.test(relative)) continue;
  const source = read(relative);
  assert.doesNotMatch(source,
    /--ignore-certificate-errors|NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized\s*:\s*false|danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/u,
    `${relative} enables insecure TLS verification`);
  assert.doesNotMatch(source,
    /(?:export|public|pub)\s+(?:type\s+|class\s+|struct\s+|enum\s+|func\s+|fn\s+|const\s+)?\w*V2\b/u,
    `${relative} exposes a retired V2 symbol`);
  assert.doesNotMatch(source,
    /SessionUnreliable(?:Unavailable|TooLarge|Dropped)|LegacyUnreliableSessionErrorCode|absoluteUnixMilliseconds/u,
    `${relative} contains a removed Flowersec compatibility API`);
}

assert.doesNotMatch(read("flowersec-go/proxy_server.go"), /func \(server \*ProxyServer\) Register\(/u);
assert.doesNotMatch(read("flowersec-go/connector.go"), /func \(err \*UnreliableMessageError\) Unwrap\(/u);
assert.doesNotMatch(read("docs/API_CONTRACT.md"), /UnreliableMessageError[^\n]*unwrap/iu);
assert.doesNotMatch(read("flowersec-ts/src/v3/security.ts"), /get disposition\(|absoluteUnixMilliseconds/u);
assert.doesNotMatch(read("flowersec-rust/src/proxy_server.rs"), /pub fn register\(/u);
assert.doesNotMatch(read("flowersec-rust/src/transport.rs"),
  /UnreliableMessageError::(?:InvalidInput|Expired|DroppedBudget|Failed)/u);
const proxyPublicEntrypoint = read("flowersec-ts/src/proxy/index.ts");
assert.match(proxyPublicEntrypoint, /registerProxyAppWindowWithServiceWorkerRuntime/u);
assert.doesNotMatch(proxyPublicEntrypoint,
  /RuntimeFetchMessage|parseRuntimeRequest|flowersec-proxy:fetch|response_flow_control|external_origin/u);

process.stdout.write("Flowersec 8 architecture contract (flowersec/5) is internally consistent\n");
