import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { admissionBindingV3, buildEndpointAdmission, decodeTunnelAuthArtifactJSON } from "../v3/artifact.js";
import {
  computeClientConfirmV3, computeHandshakeH0V3, computeHandshakeH1V3, computeHandshakeH2V3,
  computeHandshakeH3V3, computeServerConfirmV3, decodeClientFinishedV3, decodeClientInitV3,
  decodeServerFinishedV3, deriveHandshakePRKV3, deriveSessionPRKV3, encodeClientFinishedCoreV3,
  encodeControlPrefaceV3, encodeServerFinishedCoreV3,
} from "../v3/handshake.js";
import { deriveControlMaterial, deriveEpochZero, DirectionV3, InnerTypeV3, sealRecordWireV3Internal } from "../v3/protocol.js";
import { tunnelAuthV1 } from "../v3/wireProfile.js";
import { parseTunnelAuthArtifact } from "./artifact.js";
import { bindingInfo, EndpointIdentity, respond, type Binding } from "./hpke.js";

type Leg = { ticket: string; lookup_key: string; admission_hex: string; binding_hex: string };
type Vector = {
  mode: Binding["mode"]; suite: Binding["suite"]; legs: [Leg, Leg]; info_hex: string; secret_hex: string;
  shared_hex: string; init_hex: string; server_hex: string; client_hex: string; session_prk_hex: string;
  h0_hex: string; h1_hex: string; h2_hex: string; h3_hex: string; first_record_hex: string;
};

function fixture<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`../../../testdata/tunnel_auth_v1/${name}.json`, import.meta.url), "utf8")) as T;
}

const vectors = fixture<Vector[]>("transcript");
const identities = fixture<{ mode: Binding["mode"]; recipient_private: string; sender_private: string }[]>("hpke");
const hex = (raw: Uint8Array) => Buffer.from(raw).toString("hex");
const bytes = (encoded: string) => new Uint8Array(Buffer.from(encoded, "hex"));

it.each(vectors)("matches Go admission, Finished and first control record for $mode suite $suite", async vector => {
  const wire = tunnelAuthV1;
  for (const leg of vector.legs) {
    expect(parseTunnelAuthArtifact(leg.ticket).lookupKey()).toBe(leg.lookup_key);
    const frame = buildEndpointAdmission(decodeTunnelAuthArtifactJSON(leg.ticket), "edge");
    expect(hex(frame)).toBe(leg.admission_hex);
    expect(hex(admissionBindingV3(frame, wire))).toBe(leg.binding_hex);
  }
  const initRaw = bytes(vector.init_hex);
  const serverRaw = bytes(vector.server_hex);
  const clientRaw = bytes(vector.client_hex);
  const init = decodeClientInitV3(initRaw, wire);
  const server = decodeServerFinishedV3(serverRaw, vector.suite, wire);
  const client = decodeClientFinishedV3(clientRaw, wire);
  expect(hex(init.clientAdmissionBinding)).toBe(vector.legs[0].binding_hex);
  expect(hex(server.core.serverAdmissionBinding)).toBe(vector.legs[1].binding_hex);
  const binding = {
    mode: vector.mode, suite: vector.suite, channelID: init.channelID, rendezvousGroupID: "group",
    listenerAudience: "relay", clientEndpointID: init.clientEndpointInstanceID,
    serverEndpointID: server.core.serverEndpointInstanceID, contractHash: init.sessionContractHash,
  };
  expect(hex(bindingInfo(binding))).toBe(vector.info_hex);
  const identity = identities.find(value => value.mode === vector.mode)!;
  const local = EndpointIdentity.importPrivate(bytes(identity.recipient_private));
  const peer = identity.sender_private ? EndpointIdentity.importPrivate(bytes(identity.sender_private)).publicKey() : undefined;
  const secret = await respond(binding, init.hpkeEnc!, local, peer);
  expect(hex(secret)).toBe(vector.secret_hex);
  const prk = deriveHandshakePRKV3(secret, bytes(vector.shared_hex));
  const h0 = computeHandshakeH0V3(encodeControlPrefaceV3(wire), initRaw, wire);
  const h1 = computeHandshakeH1V3(h0, encodeServerFinishedCoreV3(server.core, vector.suite, wire), wire);
  const h2 = computeHandshakeH2V3(h1, serverRaw, encodeClientFinishedCoreV3(client.handshakeID, wire), wire);
  const h3 = computeHandshakeH3V3(h2, clientRaw, wire);
  expect([h0, h1, h2, h3].map(hex)).toEqual([vector.h0_hex, vector.h1_hex, vector.h2_hex, vector.h3_hex]);
  expect(hex(computeServerConfirmV3(prk, h1, wire))).toBe(hex(server.serverConfirm));
  expect(hex(computeClientConfirmV3(prk, h2, wire))).toBe(hex(client.clientConfirm));
  const sessionPRK = deriveSessionPRKV3(h3, prk);
  expect(hex(sessionPRK)).toBe(vector.session_prk_hex);
  const direction = DirectionV3.ClientToServer;
  const roots = deriveEpochZero(sessionPRK, direction, wire);
  const material = deriveControlMaterial(roots.controlRoot, h3, direction, 0, wire);
  const record = sealRecordWireV3Internal(vector.suite, material, h3, 0n, direction, 0, 0n, InnerTypeV3.SessionReady, new Uint8Array(), wire);
  expect(hex(record)).toBe(vector.first_record_hex);
});
