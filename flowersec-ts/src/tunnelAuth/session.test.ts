import { expect, test } from "vitest";
import { createMemoryCarrierPairV3 } from "../v3/carrier.js";
import { nodeSessionRuntimeV3 } from "../v3/nodeSessionRuntime.js";
import { establishSessionV3, type SessionConfigV3 } from "../v3/session.js";
import { TunnelAuth } from "./credentials.js";
import { EndpointIdentity } from "./hpke.js";

const alice = EndpointIdentity.generate();
const bob = EndpointIdentity.generate();

function establish(auth: TunnelAuth, peerAuth: TunnelAuth, suite: 1 | 2 | 3) {
  const carrier = createMemoryCarrierPairV3({ kind: "websocket", path: "tunnel", inboundBidirectionalStreamCapacity: 6 });
  function config(endpointAuth: TunnelAuth): SessionConfigV3 {
    const client = endpointAuth.role === 1;
    return {
      role: client ? "client" : "server", path: "tunnel", endpointAuth, suite, enableHybridKeyExchange: suite === 3,
      rendezvousGroupID: "group", listenerAudience: "relay", channelID: "channel", maxInboundStreams: 4,
      sessionContractHash: new Uint8Array(32).fill(9), localAdmissionBinding: new Uint8Array(32).fill(endpointAuth.role),
      peerAdmissionBinding: new Uint8Array(32), localEndpointInstanceID: client ? "alice" : "bob",
      expectedPeerEndpointInstanceID: client ? "bob" : "alice", runtime: nodeSessionRuntimeV3, closeTimeoutMs: 500,
    };
  }
  return [establishSessionV3(carrier[0], config(auth)), establishSessionV3(carrier[1], config(peerAuth))] as const;
}

for (const suite of [1, 2, 3] as const) {
  for (const mode of ["responder", "mutual"]) {
    test(`${mode} authenticates and transfers a stream after rekey with suite ${suite}`, async () => {
      const clientAuth = mode === "mutual" ? TunnelAuth.mutualInitiator(alice, bob.publicKey()) : TunnelAuth.initiator(bob.publicKey());
      const serverAuth = mode === "mutual" ? TunnelAuth.mutualResponder(bob, alice.publicKey()) : TunnelAuth.responder(bob);
      const [client, server] = await Promise.all(establish(clientAuth, serverAuth, suite));
      try {
        await client.rekey();
        const [outgoing, incoming] = await Promise.all([server.openStream("sample"), client.acceptStream()]);
        await outgoing.write(Uint8Array.of(13, 21));
        expect(await incoming.stream.read()).toEqual(Uint8Array.of(13, 21));
        await incoming.stream.write(Uint8Array.of(34));
        expect(await outgoing.read()).toEqual(Uint8Array.of(34));
      } finally {
        await Promise.all([client.close(), server.close()]);
      }
    });
  }
}

test("an independently pinned initiator is required before either session is returned", async () => {
  const client = TunnelAuth.mutualInitiator(alice, bob.publicKey());
  const server = TunnelAuth.mutualResponder(bob, EndpointIdentity.generate().publicKey());
  const results = await Promise.allSettled(establish(client, server, 1));
  expect(results.map(result => result.status)).toEqual(["rejected", "rejected"]);
});
