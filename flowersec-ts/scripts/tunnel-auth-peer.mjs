import { readFileSync } from "node:fs";
import { verifyEndpointStream } from "./tunnel-auth-byte-stream.mjs";
import { connectAuthenticatedTunnel, EndpointIdentity, EndpointPublicKey, parseTunnelAuthArtifact, RPCHandlers, TunnelAuth, TunnelAuthLease } from "../dist/node/index.js";

const request = JSON.parse(readFileSync(0, "utf8"));
const local = EndpointIdentity.importPrivate(Buffer.from(request.identity, "base64"));
const peer = EndpointPublicKey.importPublic(Buffer.from(request.peer, "base64"));
const auth = request.role === 1
  ? request.mutual ? TunnelAuth.mutualInitiator(local, peer) : TunnelAuth.initiator(peer)
  : request.mutual ? TunnelAuth.mutualResponder(local, peer) : TunnelAuth.responder(local);
const artifact = parseTunnelAuthArtifact(request.ticket);
if (artifact.lookupKey() !== request.lookupKey) throw new Error("credential lookup mismatch");
let spends = 0;
const lease = new TunnelAuthLease(artifact, async () => { spends++; });
const rpcHandlers = new RPCHandlers();
rpcHandlers.handleRPC(7001, async payload => ({ payload }));
const session = await connectAuthenticatedTunnel(lease, auth, {
  suite: request.suite, expectedChannel: "work", expectedAudience: "relay", roots: request.root,
  origin: request.origin, webTransport: request.webTransport, rpcHandlers, connectTimeoutMs: 8000,
});
try {
  if (spends !== 1) throw new Error("unexpected credential spend count");
  await session.probeLiveness({ signal: AbortSignal.timeout(3000) });
  await session.rekey();
  const result = await session.rpc.call(7002, "node-to-go", payload => payload);
  if (!result.ok || result.payload !== "node-to-go") throw new Error("RPC round trip failed");
  process.stdout.write("ready\n");
  await verifyEndpointStream(session);
  await session.waitTermination({ signal: AbortSignal.timeout(8000) });
} finally {
  await session.close();
}
