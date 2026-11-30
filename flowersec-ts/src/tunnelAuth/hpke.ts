import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { x25519 } from "@noble/curves/ed25519.js";
import { base64urlEncode } from "../utils/base64url.js";
import { concatBytes, u32be } from "../utils/bin.js";
import { jcsUTF8V3 } from "../v3/jcs.js";
import { tunnelAuthProfile } from "../v3/wireProfile.js";

export { tunnelAuthProfile };
export class EndpointHandshakeError extends Error {
  constructor() { super("tunnel endpoint authentication failed"); }
}
const text = new TextEncoder();
const exporter = text.encode("flowersec-tunnel-auth-v1-auth-secret");
const infoLabel = text.encode("flowersec-tunnel-auth-v1-hpke\0");
const kem = new DhkemX25519HkdfSha256();
const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes128Gcm() });

let capability: Promise<void> | undefined;

export async function requireEndpointCrypto(): Promise<void> {
  capability ??= (async () => {
    const recipient = await kem.generateKeyPair();
    const context = await suite.createSenderContext({ recipientPublicKey: recipient.publicKey });
    new Uint8Array(await context.export(exporter, 32)).fill(0);
  })().catch(error => {
    capability = undefined;
    throw error;
  });
  return capability;
}

export type Binding = Readonly<{
  mode: "responder" | "mutual";
  suite: 1 | 2 | 3;
  channelID: string;
  rendezvousGroupID: string;
  listenerAudience: string;
  clientEndpointID: string;
  serverEndpointID: string;
  contractHash: Uint8Array;
}>;

export function bindingInfo(binding: Binding): Uint8Array {
  const identifiers = [binding.channelID, binding.rendezvousGroupID, binding.listenerAudience, binding.clientEndpointID, binding.serverEndpointID];
  if (identifiers.some(value => typeof value !== "string" || value.length < 1 || value.length > 128 || /[^A-Za-z0-9._~-]/.test(value)) ||
      binding.clientEndpointID === binding.serverEndpointID || binding.contractHash.length !== 32 ||
      ![1, 2, 3].includes(binding.suite) || !["responder", "mutual"].includes(binding.mode)) {
    throw new Error("invalid tunnel endpoint binding");
  }
  const payload = jcsUTF8V3({
    auth_mode: binding.mode, channel_id: binding.channelID, client_endpoint_instance_id: binding.clientEndpointID,
    contract_hash_b64u: base64urlEncode(binding.contractHash), listener_audience: binding.listenerAudience,
    profile: tunnelAuthProfile, rendezvous_group_id: binding.rendezvousGroupID, server_endpoint_instance_id: binding.serverEndpointID,
    suite: binding.suite,
  });
  return concatBytes([infoLabel, u32be(payload.length), payload]);
}

function checkPublic(raw: Uint8Array): void {
  if (raw.length !== 32 || raw[31]! > 127 ||
      (raw[31] === 127 && raw[0]! >= 237 && raw.subarray(1, 31).every(octet => octet === 255))) {
    throw new Error("invalid endpoint public key");
  }
  const probe = new Uint8Array(32);
  probe[0] = 8;
  try {
    x25519.getSharedSecret(probe, raw).fill(0);
  } catch {
    throw new Error("invalid endpoint public key");
  }
}

export class EndpointPublicKey {
  readonly #raw: Uint8Array;
  private constructor(raw: Uint8Array) { this.#raw = raw; }
  static importPublic(raw: Uint8Array): EndpointPublicKey {
    const copy = new Uint8Array(raw);
    checkPublic(copy);
    return new EndpointPublicKey(copy);
  }
  exportPublic(): Uint8Array { return new Uint8Array(this.#raw); }
}

export class EndpointIdentity {
  readonly #raw: Uint8Array;
  readonly #public: EndpointPublicKey;
  private constructor(raw: Uint8Array) {
    this.#raw = raw;
    this.#public = EndpointPublicKey.importPublic(x25519.getPublicKey(raw));
  }
  static generate(): EndpointIdentity { return new EndpointIdentity(x25519.utils.randomSecretKey()); }
  static importPrivate(raw: Uint8Array): EndpointIdentity {
    if (raw.length !== 32) throw new Error("invalid endpoint identity");
    return new EndpointIdentity(new Uint8Array(raw));
  }
  publicKey(): EndpointPublicKey { return this.#public; }
  exportPrivate(): Uint8Array { return new Uint8Array(this.#raw); }
}

async function privateKey(identity: EndpointIdentity): Promise<CryptoKey> {
  const raw = identity.exportPrivate();
  try {
    return await kem.deserializePrivateKey(raw);
  } finally {
    raw.fill(0);
  }
}

function distinct(local: EndpointIdentity, peer: EndpointPublicKey): boolean {
  const other = peer.exportPublic();
  return local.publicKey().exportPublic().some((value, index) => value !== other[index]);
}

export async function initiate(binding: Binding, peer: EndpointPublicKey, local?: EndpointIdentity): Promise<{enc: Uint8Array; secret: Uint8Array}> {
  try {
    const info = bindingInfo(binding);
    if ((binding.mode === "mutual") !== (local !== undefined) || (local && !distinct(local, peer))) throw new Error();
    const recipientPublicKey = await kem.deserializePublicKey(peer.exportPublic());
    const channel = await suite.createSenderContext({ info, recipientPublicKey, ...(local ? { senderKey: await privateKey(local) } : {}) });
    return { enc: new Uint8Array(channel.enc), secret: new Uint8Array(await channel.export(exporter, 32)) };
  } catch {
    throw new EndpointHandshakeError();
  }
}

export async function respond(binding: Binding, encapsulation: Uint8Array, local: EndpointIdentity, peer?: EndpointPublicKey): Promise<Uint8Array> {
  try {
    const info = bindingInfo(binding);
    const enc = new Uint8Array(encapsulation);
    checkPublic(enc);
    if ((binding.mode === "mutual") !== (peer !== undefined) || (peer && !distinct(local, peer))) throw new Error();
    const recipientKey = await privateKey(local);
    const channel = await suite.createRecipientContext({ info, enc, recipientKey, ...(peer ? { senderPublicKey: await kem.deserializePublicKey(peer.exportPublic()) } : {}) });
    return new Uint8Array(await channel.export(exporter, 32));
  } catch {
    throw new EndpointHandshakeError();
  }
}
