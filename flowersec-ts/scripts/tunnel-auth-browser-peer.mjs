import { X509Certificate, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { build } from "esbuild";
import { chromium } from "playwright";

const request = JSON.parse(readFileSync(0, "utf8"));
const spki = new X509Certificate(request.root).publicKey.export({ type: "spki", format: "der" });
const thumbprint = createHash("sha256").update(spki).digest("base64");
const bundle = await build({
  stdin: {
    contents: 'export * from "../src/browser/index.ts"; export { verifyEndpointStream } from "./tunnel-auth-byte-stream.mjs";',
    resolveDir: import.meta.dirname,
  },
  bundle: true, write: false, globalName: "sdk", format: "iife", platform: "browser", logLevel: "silent",
});
const browser = await chromium.launch({
  chromiumSandbox: true,
  ...(process.env.FLOWERSEC_TEST_CHROME_CHANNEL === "chrome" ? { channel: "chrome" } : { executablePath: chromium.executablePath() }),
  args: [`--ignore-certificate-errors-spki-list=${thumbprint}`],
});
try {
  const page = await browser.newPage();
  await page.goto(request.origin);
  await page.addScriptTag({ content: bundle.outputFiles[0].text });
  await page.exposeFunction("confirmRPC", () => process.stdout.write("ready\n"));
  await page.evaluate(async request => {
    const { EndpointIdentity, EndpointPublicKey, TunnelAuth, TunnelAuthLease, parseTunnelAuthArtifact, RPCHandlers, connectAuthenticatedTunnel } = globalThis.sdk;
    const bytes = encoded => Uint8Array.from(atob(encoded), value => value.charCodeAt(0));
    const local = EndpointIdentity.importPrivate(bytes(request.identity));
    const peer = EndpointPublicKey.importPublic(bytes(request.peer));
    const auth = request.role === 1
      ? request.mutual ? TunnelAuth.mutualInitiator(local, peer) : TunnelAuth.initiator(peer)
      : request.mutual ? TunnelAuth.mutualResponder(local, peer) : TunnelAuth.responder(local);
    const artifact = parseTunnelAuthArtifact(request.ticket);
    if (artifact.lookupKey() !== request.lookupKey) throw new Error("credential lookup mismatch");
    let spends = 0;
    const lease = new TunnelAuthLease(artifact, async () => { spends++; });
    const handlers = new RPCHandlers();
    handlers.handleRPC(7001, async payload => ({ payload }));
    const session = await connectAuthenticatedTunnel(lease, auth, {
      suite: request.suite, expectedChannel: "work", expectedAudience: "relay", rpcHandlers: handlers, connectTimeoutMs: 8000,
    });
    try {
      if (spends !== 1) throw new Error("unexpected credential spend count");
      await session.probeLiveness();
      await session.rekey();
      const result = await session.rpc.call(7002, "browser-to-go", payload => payload);
      if (!result.ok || result.payload !== "browser-to-go") throw new Error("browser RPC failed");
      await globalThis.confirmRPC();
      await globalThis.sdk.verifyEndpointStream(session);
      await session.waitTermination({ signal: AbortSignal.timeout(8000) });
    } finally {
      await session.close();
    }
  }, request);
} finally {
  await browser.close();
}
