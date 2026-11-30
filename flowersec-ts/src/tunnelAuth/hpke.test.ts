import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { bindingInfo, EndpointIdentity, EndpointPublicKey, initiate, respond } from "./hpke.js";
import type { Binding } from "./hpke.js";

const binding: Binding = {
  mode: "mutual", suite: 3, channelID: "work", rendezvousGroupID: "group", listenerAudience: "ingress",
  clientEndpointID: "left", serverEndpointID: "right", contractHash: new Uint8Array(32),
};

describe("tunnel endpoint authentication", () => {
  const vectors = JSON.parse(readFileSync(new URL("../../../testdata/tunnel_auth_v1/hpke.json", import.meta.url), "utf8")) as Array<{
    mode: Binding["mode"]; sender_private: string; recipient_private: string; enc: string; profile_exported: string;
  }>;
  it.each(vectors)("matches the shared $mode profile exporter", async vector => {
    const server = EndpointIdentity.importPrivate(Buffer.from(vector.recipient_private, "hex"));
    const peer = vector.sender_private ? EndpointIdentity.importPrivate(Buffer.from(vector.sender_private, "hex")).publicKey() : undefined;
    const exported = await respond({ ...binding, mode: vector.mode }, Buffer.from(vector.enc, "hex"), server, peer);
    expect(Buffer.from(exported).toString("hex")).toBe(vector.profile_exported);
  });
  it.each([
    ["37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431", "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8", "", "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee"],
    ["23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76", "fdea67cf831f1ca98d8e27b1f6abeb5b7745e9d35348b80fa407ff6958f9137e", "8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b", "28c70088017d70c896a8420f04702c5a321d9cbf0279fba899b59e51bac72c85"],
  ])("matches the RFC 9180 receiver vector for %s", async (enc, recipient, sender, exported) => {
    const kem = new DhkemX25519HkdfSha256();
    const cipher = new CipherSuite({ kem, aead: new Aes128Gcm(), kdf: new HkdfSha256() });
    const recipientKey = await kem.deserializePrivateKey(Buffer.from(recipient, "hex"));
    const channel = await cipher.createRecipientContext({
      recipientKey, enc: Buffer.from(enc, "hex"), info: new TextEncoder().encode("Ode on a Grecian Urn"),
      ...(sender ? { senderPublicKey: await kem.deserializePublicKey(Buffer.from(sender, "hex")) } : {}),
    });
    expect(Buffer.from(await channel.export(new Uint8Array(), 32)).toString("hex")).toBe(exported);
  });

  it("binds the same canonical context as Go", () => {
    const info = bindingInfo(binding);
    const prefix = new TextEncoder().encode("flowersec-tunnel-auth-v1-hpke\0");
    expect(info.slice(0, prefix.length)).toEqual(prefix);
    expect(new DataView(info.buffer, info.byteOffset).getUint32(prefix.length)).toBe(info.length - prefix.length - 4);
    expect(new TextDecoder().decode(info.slice(prefix.length + 4))).toBe('{"auth_mode":"mutual","channel_id":"work","client_endpoint_instance_id":"left","contract_hash_b64u":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","listener_audience":"ingress","profile":"flowersec-tunnel-auth/1","rendezvous_group_id":"group","server_endpoint_instance_id":"right","suite":3}');
  });

  it.each(["responder", "mutual"] as const)("derives fresh, context-bound secrets in %s mode", async mode => {
    const server = EndpointIdentity.generate();
    const client = mode === "mutual" ? EndpointIdentity.generate() : undefined;
    const relation = { ...binding, mode };
    const sent = await initiate(relation, server.publicKey(), client);
    expect(await respond(relation, sent.enc, server, client?.publicKey())).toEqual(sent.secret);
    expect(await respond({ ...relation, channelID: "other" }, sent.enc, server, client?.publicKey())).not.toEqual(sent.secret);
    expect((await initiate(relation, server.publicKey(), client)).enc).not.toEqual(sent.enc);
    await expect(respond(relation, new Uint8Array(32), server, client?.publicKey())).rejects.toThrow("tunnel endpoint authentication failed");
    expect(JSON.stringify([server, server.publicKey()])).toBe("[{},{}]");
  });

  it("rejects missing identities, equal mutual identities and ambiguous keys", async () => {
    const server = EndpointIdentity.generate();
    await expect(initiate(binding, server.publicKey())).rejects.toThrow();
    await expect(initiate(binding, server.publicKey(), server)).rejects.toThrow();
    for (const hex of ["00".repeat(32), "01" + "00".repeat(31), "ed" + "ff".repeat(30) + "7f", "ff".repeat(32)]) {
      expect(() => EndpointPublicKey.importPublic(Buffer.from(hex, "hex"))).toThrow("invalid endpoint public key");
    }
  });
});
