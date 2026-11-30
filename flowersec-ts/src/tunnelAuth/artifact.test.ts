import { readFileSync } from "node:fs";
import { expect, test, vi } from "vitest";
import { claimConnectionLeaseV3, retireArtifactLeaseV3 } from "../v3/artifactLease.js";
import { bindEndpointLease, parseTunnelAuthArtifact, TunnelAuthLease } from "./artifact.js";
import { TunnelAuth } from "./credentials.js";
import { EndpointIdentity } from "./hpke.js";

test("authenticated ingress preflight preserves ownership until exactly one claim", async () => {
  const vectors = JSON.parse(readFileSync(new URL("../../../testdata/tunnel_auth_v1/transcript.json", import.meta.url), "utf8")) as
    { mode: string; suite: number; legs: { ticket: string }[] }[];
  const ticket = vectors.find(vector => vector.mode === "responder" && vector.suite === 1)!.legs[0]!.ticket;
  const spend = vi.fn(async () => undefined);
  const retire = vi.fn(async () => undefined);
  const lease = new TunnelAuthLease(parseTunnelAuthArtifact(ticket), spend, retire);
  const auth = TunnelAuth.initiator(EndpointIdentity.generate().publicKey());
  const first = bindEndpointLease(lease, auth, {});
  expect(() => claimConnectionLeaseV3(first, "wss://other.example/flowersec/tunnel-auth/v1")).toThrowError(
    expect.objectContaining({ code: "tunnel_ingress_mismatch" }),
  );
  expect(retire).not.toHaveBeenCalled();
  const claim = claimConnectionLeaseV3(bindEndpointLease(lease, auth, {}));
  expect(() => claimConnectionLeaseV3(first)).toThrow();
  expect(() => bindEndpointLease(lease, auth, {})).toThrow();
  await retireArtifactLeaseV3(claim);
  expect(retire).toHaveBeenCalledOnce();
  expect(spend).not.toHaveBeenCalled();
});
