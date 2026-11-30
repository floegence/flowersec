import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlEncode } from "../utils/base64url.js";
import { decodeTunnelAuthArtifactJSON, type EndpointArtifact } from "../v3/artifact.js";
import { createArtifactLeaseV3Internal, type ArtifactLeaseV3 } from "../v3/artifactLease.js";
import type { ArtifactSourceV3, ArtifactSourceResultV3 } from "../v3/connectionController.js";
import { ArtifactParseErrorV3 } from "../v3/publicApi.js";
import { ConnectErrorV3 } from "../v3/security.js";
import { tunnelAuthProfile } from "../v3/wireProfile.js";
import { hasTunnelAuth, type TunnelAuth } from "./credentials.js";

const artifacts = new WeakMap<TunnelAuthArtifact, EndpointArtifact>();
type Spend = (signal?: AbortSignal) => Promise<void>;
type Cleanup = () => Promise<void>;
const leases = new WeakMap<TunnelAuthLease, { artifact: EndpointArtifact; spend: Spend; cleanup?: Cleanup }>();

export class TunnelAuthArtifact {
  declare private readonly artifactBrand: void;
  private constructor() {}

  static parse(raw: string | Uint8Array): TunnelAuthArtifact {
    try {
      const artifact = decodeTunnelAuthArtifactJSON(raw);
      const handle = new TunnelAuthArtifact();
      artifacts.set(handle, artifact);
      return handle;
    } catch {
      throw new ArtifactParseErrorV3("invalid_artifact");
    }
  }

  lookupKey(): string {
    const artifact = artifacts.get(this);
    if (!artifact) throw invalid();
    return `${tunnelAuthProfile}:${base64urlEncode(sha256(new TextEncoder().encode(artifact.path.token)))}`;
  }
}

export const parseTunnelAuthArtifact = TunnelAuthArtifact.parse;

export class TunnelAuthLease {
  declare private readonly leaseBrand: void;
  constructor(handle: TunnelAuthArtifact, spend: Spend, cleanup?: Cleanup) {
    const artifact = artifacts.get(handle);
    if (!artifact || typeof spend !== "function" || (cleanup !== undefined && typeof cleanup !== "function")) throw invalid();
    leases.set(this, { artifact, spend, ...(cleanup ? { cleanup } : {}) });
  }
}

export type TunnelAuthOptions = Readonly<{ suite?: 1 | 2 | 3; expectedChannel?: string; expectedAudience?: string }>;
export type TunnelAuthSource = Readonly<{
  acquire(options: Readonly<{signal: AbortSignal}>): Promise<Exclude<ArtifactSourceResultV3, {kind: "lease"}> | Readonly<{kind: "lease"; lease: TunnelAuthLease}>>;
}>;

export function bindEndpointLease(lease: TunnelAuthLease, auth: TunnelAuth, options: TunnelAuthOptions): ArtifactLeaseV3 {
  const state = leases.get(lease);
  if (!state || !hasTunnelAuth(auth)) throw invalid();
  const { artifact } = state;
  if (artifact.path.role !== auth.role || artifact.session.auth_mode !== auth.mode || artifact.session.default_suite !== (options.suite ?? 1) ||
      (options.expectedChannel !== undefined && options.expectedChannel !== artifact.session.channel_id) ||
      (options.expectedAudience !== undefined && options.expectedAudience !== artifact.path.listener_audience)) throw invalid();
  return createArtifactLeaseV3Internal(artifact, state.spend, state.cleanup, auth, () => leases.delete(lease));
}

export function bindEndpointSource(source: TunnelAuthSource, auth: TunnelAuth, options: TunnelAuthOptions): ArtifactSourceV3 {
  if (!source || typeof source.acquire !== "function" || !hasTunnelAuth(auth)) throw invalid();
  const policy: TunnelAuthOptions = {
    suite: options.suite ?? 1,
    ...(options.expectedChannel === undefined ? {} : { expectedChannel: options.expectedChannel }),
    ...(options.expectedAudience === undefined ? {} : { expectedAudience: options.expectedAudience }),
  };
  return {
    async acquire(operation) {
      const result = await source.acquire(operation);
      if (result.kind !== "lease") return result;
      try {
        return { kind: "lease", lease: bindEndpointLease(result.lease, auth, policy) };
      } catch {
        return { kind: "failure", code: "artifact_invalid", disposition: { kind: "terminal" } };
      }
    },
  };
}

function invalid() { return new ConnectErrorV3("artifact_invalid", { kind: "terminal" }); }
