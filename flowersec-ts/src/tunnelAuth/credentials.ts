import { EndpointIdentity, EndpointPublicKey, initiate, respond, type Binding } from "./hpke.js";

const keys = new WeakMap<TunnelAuth, { identity: EndpointIdentity | undefined; peer: EndpointPublicKey | undefined }>();

export class TunnelAuth {
  declare private readonly authBrand: void;
  readonly role: 1 | 2;
  readonly mode: Binding["mode"];

  private constructor(role: 1 | 2, mode: Binding["mode"], identity?: EndpointIdentity, peer?: EndpointPublicKey) {
    if ((role === 2 || mode === "mutual") !== (identity instanceof EndpointIdentity) ||
        (role === 1 || mode === "mutual") !== (peer instanceof EndpointPublicKey)) {
      throw new Error("invalid tunnel endpoint identity");
    }
    if (identity && peer) {
      const local = identity.publicKey().exportPublic();
      if (peer.exportPublic().every((octet, index) => octet === local[index])) throw new Error("identical tunnel endpoint identities");
    }
    this.role = role;
    this.mode = mode;
    keys.set(this, { identity, peer });
    Object.freeze(this);
  }

  static initiator(peer: EndpointPublicKey): TunnelAuth { return new TunnelAuth(1, "responder", undefined, peer); }
  static responder(identity: EndpointIdentity): TunnelAuth { return new TunnelAuth(2, "responder", identity); }
  static mutualInitiator(identity: EndpointIdentity, peer: EndpointPublicKey): TunnelAuth { return new TunnelAuth(1, "mutual", identity, peer); }
  static mutualResponder(identity: EndpointIdentity, peer: EndpointPublicKey): TunnelAuth { return new TunnelAuth(2, "mutual", identity, peer); }

}

export function hasTunnelAuth(value: TunnelAuth): boolean {
  return keys.has(value);
}

export function initiateTunnelAuth(auth: TunnelAuth, binding: Binding) {
  const material = keys.get(auth);
  if (!material?.peer || auth.role !== 1 || binding.mode !== auth.mode) throw new Error("invalid endpoint auth role");
  return initiate(binding, material.peer, material.identity);
}

export function respondTunnelAuth(auth: TunnelAuth, binding: Binding, enc: Uint8Array) {
  const material = keys.get(auth);
  if (!material?.identity || auth.role !== 2 || binding.mode !== auth.mode) throw new Error("invalid endpoint auth role");
  return respond(binding, enc, material.identity, material.peer);
}
