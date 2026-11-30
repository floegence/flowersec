import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { prepareServerParityNativeAddon } from "./server-parity-native-addon.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
function run(command, args, env = process.env) {
  execFileSync(command, args, { cwd: root, env, stdio: ["ignore", "inherit", "inherit"] });
}

function matrix(test, carriers, env) {
  for (const carrier of carriers) {
    run("go", ["-C", "flowersec-go", "test", "-timeout=4m", "-count=1", "-run", `^${test}$`, "."], {
      ...env,
      FLOWERSEC_TEST_ENDPOINT_WEBTRANSPORT: carrier === "webtransport" ? "1" : "0",
      FLOWERSEC_TEST_ENDPOINT_RAW_QUIC: carrier === "quic" ? "1" : "0",
    });
  }
}

const carriers = ["wss", "quic", "webtransport"];
const target = path.resolve(root, process.env.CARGO_TARGET_DIR || "flowersec-rust/target");
switch (process.argv[2]) {
  case "rust":
    run("cargo", ["build", "--locked", "--manifest-path", "flowersec-rust/Cargo.toml", "--example", "server_parity_peer", "--target-dir", target]);
    matrix("TestAuthenticatedTunnelRustInterop", carriers, {
      ...process.env, FLOWERSEC_TEST_ENDPOINT_RUST_PEER: path.join(target, "debug/examples/server_parity_peer"),
    });
    break;
  case "node": {
    run("npm", ["--prefix", "flowersec-ts", "run", "build"]);
    const addon = await prepareServerParityNativeAddon(root, true);
    try {
      matrix("TestAuthenticatedTunnelNodeInterop", carriers, {
        ...process.env, ...addon.environment, FLOWERSEC_TEST_NODE_ENDPOINT_AUTH: "1", FLOWERSEC_SERVER_PARITY_PEER: "1",
      });
    } finally {
      await addon.cleanup();
    }
    break;
  }
  case "browser":
    run("npm", ["--prefix", "flowersec-ts", "run", "build"]);
    matrix("TestAuthenticatedTunnelNodeInterop", ["wss", "webtransport"], { ...process.env, FLOWERSEC_TEST_BROWSER_ENDPOINT_AUTH: "1" });
    break;
  case "swift": {
    if (process.platform !== "darwin") throw new Error("Apple WSS interop requires macOS");
    const args = ["build", "--package-path", "examples/swift", "--disable-automatic-resolution"];
    run("swift", args);
    const bin = execFileSync("swift", [...args, "--show-bin-path"], { cwd: root, encoding: "utf8" }).trim();
    matrix("TestAuthenticatedTunnelSwiftInterop", ["wss"], { ...process.env, FLOWERSEC_TEST_ENDPOINT_SWIFT_PEER: path.join(bin, "FlowersecSwiftClientExample") });
    break;
  }
  default: throw new Error("choose rust, node, browser or swift");
}
