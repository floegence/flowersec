import { FLOWERSEC_V3_CRYPTO_LABELS, FLOWERSEC_V3_PROFILE } from "./transportConstants.js";

export const tunnelAuthProfile = "flowersec-tunnel-auth/1";
export const endpointIngress = Object.freeze({
  websocket: "/flowersec/tunnel-auth/v1", webtransport: "/flowersec/webtransport/tunnel-auth/v1", subprotocol: "flowersec.tunnel-auth.v1",
});
type Labels = Readonly<Record<keyof typeof FLOWERSEC_V3_CRYPTO_LABELS, string>>;

const tunnelLabels = Object.freeze(Object.fromEntries(Object.entries(FLOWERSEC_V3_CRYPTO_LABELS).map(([name, label]) => [
  name, label.replace(/^flowersec-v5-/, "flowersec-tunnel-auth-v1-").replace(/^flowersec v5 /, "flowersec tunnel-auth v1 "),
]))) as Labels;

export const transportV5 = Object.freeze({
  name: FLOWERSEC_V3_PROFILE, version: 5, family: 0x53, digit: 0x35, lastHandshakeType: 4, labels: FLOWERSEC_V3_CRYPTO_LABELS,
} as const);

export const tunnelAuthV1 = Object.freeze({
  name: tunnelAuthProfile, version: 1, family: 0x54, digit: 0x31, lastHandshakeType: 3, labels: tunnelLabels,
} as const);

export type WireProfile = typeof transportV5 | typeof tunnelAuthV1;

export function writeFramePrefix(out: Uint8Array, kind: number, profile: WireProfile): void {
  out.set([0x46, profile.family, kind, profile.digit, profile.version]);
}

export function matchesFramePrefix(raw: Uint8Array, kind: number, profile: WireProfile): boolean {
  return raw[0] === 0x46 && raw[1] === profile.family && raw[2] === kind && raw[3] === profile.digit && raw[4] === profile.version;
}
