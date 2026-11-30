import type { Session } from "../public/contract.js";
import { bindEndpointLease, bindEndpointSource, type TunnelAuthLease, type TunnelAuthOptions, type TunnelAuthSource } from "../tunnelAuth/artifact.js";
import type { TunnelAuth } from "../tunnelAuth/credentials.js";
import { endpointIngress } from "../v3/wireProfile.js";
import { SDK_DEFAULTS } from "../defaults.js";
import { connectorRPCLimits } from "../v3/connectorRPCLimits.js";
import { createRPCRouter, freezeRPCHandlers, RPCHandlers, type SessionHandlerBinding } from "../public/sessionHandlers.js";
import {
  claimArtifactLeaseV3,
  retireArtifactLeaseV3,
  type ArtifactLeaseV3,
  type KeyExchangeMode,
} from "../v3/artifactLease.js";
import {
  createConnectionControllerV3 as createCoreControllerV3,
  type ArtifactSourceV3,
  type ArtifactSourceResultV3,
  type ConnectionControllerOptionsV3 as CoreControllerOptionsV3,
  type ConnectionControllerV3,
  type RotationDriver,
} from "../v3/connectionController.js";
import {
  BrowserRuntimeCapabilityRegistryV3,
  createBrowserWebTransportCarrierV3,
} from "../v3/browserRuntime.js";
import {
  attemptClaimedArtifactLeaseV3,
  connectArtifactLeaseWithRuntimeV3,
  type SessionConnectorRuntimeV3,
} from "../v3/sessionConnector.js";
import { readyNativeAdmissionV3, readyWebSocketAdmissionV3, type WebSocketLikeV3 } from "../v3/runtimeAdapters.js";
import { TransportFailureV3, ConnectErrorV3, type RetryDispositionV3 } from "../v3/security.js";
import { browserSessionRuntimeV3 } from "../v3/browserSessionRuntime.js";
import {
  unwrapPrivateLoopbackArtifactLeaseV1,
  validatePrivateLoopbackOriginV1,
  type PrivateLoopbackArtifactLeaseV1,
  type PrivateLoopbackArtifactSourceV1,
} from "./privateLoopbackV1.js";

import {
  unwrapHTTPDirectArtifactLeaseV1, validateHTTPDirectOriginV1,
  type HTTPDirectArtifactLeaseV1, type HTTPDirectArtifactSourceV1,
} from "./httpDirectV1.js";

type RPCOptions = Readonly<{ rpcHandlers?: RPCHandlers | SessionHandlerBinding<RPCHandlers>; maxRpcFrameBytes?: number; maxConcurrentRpcRequests?: number }>;
type ControllerRPCOptions = Omit<RPCOptions, "rpcHandlers"> & Readonly<{ rpcHandlers?: RPCHandlers }>;
type TunnelOptions = Readonly<{ tunnelIngressURL?: string; keyExchange?: KeyExchangeMode; enableHybridKeyExchange?: boolean }>;

export type SessionOptionsV3 = RPCOptions & TunnelOptions & Readonly<{
  signal?: AbortSignal;
  connectTimeoutMs?: number;
}>;

export type ConnectionControllerOptionsV3 = ControllerRPCOptions & TunnelOptions & Readonly<{
  maximumAttempts?: number;
  connectTimeoutMs?: number;
}>;

export type PrivateLoopbackSessionOptionsV1 = RPCOptions & Readonly<{
  origin: string;
  signal?: AbortSignal;
  connectTimeoutMs?: number;
}>;

export type PrivateLoopbackConnectionControllerOptionsV1 = ControllerRPCOptions & Readonly<{
  origin: string;
  maximumAttempts?: number;
  connectTimeoutMs?: number;
}>;

export async function connectV3(
  lease: ArtifactLeaseV3,
  options: SessionOptionsV3 = {},
): Promise<Session> {
  return await connectArtifactLeaseWithRuntimeV3(lease, options, async () => {
    const registry = await BrowserRuntimeCapabilityRegistryV3.create();
    return browserRuntime(registry, options);
  });
}

export async function createConnectionControllerV3(
  source: ArtifactSourceV3,
  options: ConnectionControllerOptionsV3 = {},
): Promise<ConnectionControllerV3<Session>> {
  return createBrowserController(source, options);
}

export async function connectAuthenticatedTunnel(lease: TunnelAuthLease, auth: TunnelAuth, options: TunnelAuthOptions & Omit<SessionOptionsV3, "keyExchange" | "enableHybridKeyExchange"> = {}): Promise<Session> {
  return connectV3(bindEndpointLease(lease, auth, options), { ...options, keyExchange: "classic" });
}

export async function newAuthenticatedTunnelController(source: TunnelAuthSource, auth: TunnelAuth, options: TunnelAuthOptions & Omit<ConnectionControllerOptionsV3, "keyExchange" | "enableHybridKeyExchange"> = {}): Promise<ConnectionControllerV3<Session>> {
  return createBrowserController(bindEndpointSource(source, auth, options), { ...options, keyExchange: "classic" });
}

export async function createBrowserController(source: ArtifactSourceV3, options: ConnectionControllerOptionsV3, rotation?: RotationDriver<Session>): Promise<ConnectionControllerV3<Session>> {
  requireControllerHandlers(options);
  const registry = await BrowserRuntimeCapabilityRegistryV3.create();
  const runtime = browserRuntime(registry, options);
  const coreOptions: CoreControllerOptionsV3 = {
    keyExchange: options.keyExchange ?? "classic",
    connectTimeoutMs: options.connectTimeoutMs ?? SDK_DEFAULTS.transport.connectTimeoutMs,
    ...(runtime.tunnelIngressURL === undefined ? {} : { tunnelIngressURL: runtime.tunnelIngressURL }),
    capabilitySnapshot: runtime.capabilitySnapshot,
    projectSessionFailure,
    ...(options.maximumAttempts === undefined ? {} : { maximumAttempts: options.maximumAttempts }),
  };
  return createCoreControllerV3(
    source,
    async (context) => await attemptClaimedArtifactLeaseV3(context, runtime),
    coreOptions,
    rotation,
  );
}

export type HTTPDirectSessionOptionsV1 = PrivateLoopbackSessionOptionsV1;
export type HTTPDirectConnectionControllerOptionsV1 = PrivateLoopbackConnectionControllerOptionsV1;

type DirectProfile = Readonly<{
  validateOrigin: (raw: string) => string;
  unwrap: (lease: unknown) => Readonly<{endpoint: string; innerLease: ArtifactLeaseV3}>;
}>;
const privateProfile: DirectProfile = {
  validateOrigin: validatePrivateLoopbackOriginV1,
  unwrap: (lease) => unwrapPrivateLoopbackArtifactLeaseV1(lease as PrivateLoopbackArtifactLeaseV1),
};
const httpProfile: DirectProfile = {
  validateOrigin: validateHTTPDirectOriginV1,
  unwrap: (lease) => unwrapHTTPDirectArtifactLeaseV1(lease as HTTPDirectArtifactLeaseV1),
};

export async function connectPrivateLoopbackV1(lease: PrivateLoopbackArtifactLeaseV1, options: PrivateLoopbackSessionOptionsV1): Promise<Session> {
  return await connectDirectProfile(lease, options, privateProfile);
}
export async function connectHTTPDirectV1(lease: HTTPDirectArtifactLeaseV1, options: HTTPDirectSessionOptionsV1): Promise<Session> {
  return await connectDirectProfile(lease, options, httpProfile);
}
export async function createPrivateLoopbackConnectionControllerV1(source: PrivateLoopbackArtifactSourceV1, options: PrivateLoopbackConnectionControllerOptionsV1): Promise<ConnectionControllerV3<Session>> {
  return await createDirectProfileController(source, options, privateProfile);
}
export async function createHTTPDirectConnectionControllerV1(source: HTTPDirectArtifactSourceV1, options: HTTPDirectConnectionControllerOptionsV1): Promise<ConnectionControllerV3<Session>> {
  return await createDirectProfileController(source, options, httpProfile);
}

async function connectDirectProfile(lease: unknown, options: PrivateLoopbackSessionOptionsV1, profile: DirectProfile): Promise<Session> {
  let unwrapped: ReturnType<DirectProfile["unwrap"]>;
  try { unwrapped = profile.unwrap(lease); } catch { throw new ConnectErrorV3("artifact_invalid", {kind: "terminal"}); }
  return await connectArtifactLeaseWithRuntimeV3(unwrapped.innerLease, options, async () => {
    const origin = requireProfileOrigin(options.origin, profile);
    if (new URL(unwrapped.endpoint).origin.replace(/^ws:/, "http:") !== origin) {
      throw new ConnectErrorV3("artifact_invalid", {kind: "terminal"});
    }
    const registry = await BrowserRuntimeCapabilityRegistryV3.create();
    return directProfileBrowserRuntime(registry, options, origin);
  });
}

async function createDirectProfileController(
  source: Readonly<{acquire: (options: Readonly<{signal: AbortSignal}>) => Promise<unknown>}>,
  options: PrivateLoopbackConnectionControllerOptionsV1,
  profile: DirectProfile,
): Promise<ConnectionControllerV3<Session>> {
  requireControllerHandlers(options);
  const origin = requireProfileOrigin(options.origin, profile);
  const registry = await BrowserRuntimeCapabilityRegistryV3.create();
  const runtime = directProfileBrowserRuntime(registry, options, origin);
  const mappedSource: ArtifactSourceV3 = {
    acquire: async ({signal}) => await mapDirectProfileSourceResult(await source.acquire({signal}), origin, profile),
  };
  return createCoreControllerV3(mappedSource, async (context) => await attemptClaimedArtifactLeaseV3(context, runtime), {
    capabilitySnapshot: runtime.capabilitySnapshot,
    projectSessionFailure,
    ...(options.maximumAttempts === undefined ? {} : {maximumAttempts: options.maximumAttempts}),
  });
}
function requireProfileOrigin(raw: string, profile: DirectProfile): string {
  try { return profile.validateOrigin(raw); } catch { throw new ConnectErrorV3("artifact_invalid", {kind: "terminal"}); }
}

const invalidProfileSourceResult = (): ArtifactSourceResultV3 => ({
  kind: "failure",
  code: "artifact_invalid",
  disposition: { kind: "terminal" },
});

async function mapDirectProfileSourceResult(
  result: unknown,
  profileOrigin: string,
  profile: DirectProfile,
): Promise<ArtifactSourceResultV3> {
  let descriptors: Record<PropertyKey, PropertyDescriptor>;
  let keys: PropertyKey[];
  try {
    if (typeof result !== "object" || result === null || Array.isArray(result)) {
      return invalidProfileSourceResult();
    }
    descriptors = Object.getOwnPropertyDescriptors(result);
    keys = Reflect.ownKeys(result).sort((left, right) => String(left).localeCompare(String(right)));
  } catch {
    return invalidProfileSourceResult();
  }
  const values = keys.every((key) => typeof key === "string" && descriptors[key]?.enumerable === true &&
    Object.hasOwn(descriptors[key]!, "value"));
  const exactKeys = (expected: readonly string[]) => values && keys.length === expected.length &&
    keys.every((key, index) => key === expected[index]);
  const kind = descriptors.kind?.value;
  if (kind === "lease" && exactKeys(["kind", "lease"])) {
    let unwrapped: ReturnType<DirectProfile["unwrap"]>;
    try {
      unwrapped = profile.unwrap(descriptors.lease!.value);
    } catch {
      return invalidProfileSourceResult();
    }
    if (new URL(unwrapped.endpoint).origin.replace(/^ws:/, "http:") !== profileOrigin) {
      await retireInnerLease(unwrapped.innerLease);
      return invalidProfileSourceResult();
    }
    return { kind: "lease", lease: unwrapped.innerLease };
  }
  if (kind === "failure" && exactKeys(["code", "disposition", "kind"])) {
    return {
      kind: "failure",
      code: descriptors.code!.value as string,
      disposition: descriptors.disposition!.value as RetryDispositionV3,
    };
  }
  const deliveredLease = descriptors.lease?.value;
  try {
    const unwrapped = profile.unwrap(deliveredLease);
    await retireInnerLease(unwrapped.innerLease);
  } catch {
    // Malformed results without an authentic profile lease own no cleanup.
  }
  return invalidProfileSourceResult();
}

async function retireInnerLease(lease: ArtifactLeaseV3): Promise<void> {
  try {
    await retireArtifactLeaseV3(claimArtifactLeaseV3(lease));
  } catch {
    // Retirement is best-effort only when the lease is already terminal.
  }
}

function rpcOptions(options: RPCOptions) {
  const limits = connectorRPCLimits(options);
  const handlers = options.rpcHandlers === undefined ? undefined : freezeRPCHandlers(options.rpcHandlers);
  return { ...limits,
    ...(handlers === undefined ? {} : { createRPCRouter: () => createRPCRouter(handlers) }) };
}

function requireControllerHandlers(options: ControllerRPCOptions): void {
  if (options.rpcHandlers !== undefined && !(options.rpcHandlers instanceof RPCHandlers)) {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
}

function browserRuntime(
  registry: BrowserRuntimeCapabilityRegistryV3,
  options: SessionOptionsV3,
): SessionConnectorRuntimeV3 {
  const connectTimeoutMilliseconds = options.connectTimeoutMs ?? SDK_DEFAULTS.transport.connectTimeoutMs;
  if (!Number.isSafeInteger(connectTimeoutMilliseconds) || connectTimeoutMilliseconds < 1) {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  return {
    capabilitySnapshot: () => registry.snapshot(),
    connectTimeoutMilliseconds,
    protocolRuntime: browserSessionRuntimeV3,
    keyExchange: options.keyExchange ?? "classic",
    enableHybridKeyExchange: options.enableHybridKeyExchange === true,
    ...(options.tunnelIngressURL === undefined ? {} : { tunnelIngressURL: options.tunnelIngressURL }),
    ...rpcOptions(options),
    dial: async (candidate, artifact, attemptNow, capability, signal) => {
      if (candidate.carrier === "webtransport") {
        const carrier = await createBrowserWebTransportCarrierV3(
          candidate,
          attemptNow,
          capability,
          registry,
          artifact.session.max_inbound_streams + 2,
          signal,
        );
        return readyNativeAdmissionV3(candidate, carrier);
      }
      if (candidate.carrier !== "websocket" || candidate.tls.mode !== "ca") {
        throw new TransportFailureV3("tls_unsupported");
      }
      validateBrowserWebSocketURL(candidate.normalized_url, artifact.path.kind, artifact.v === 1);
      return await dialBrowserWebSocket(candidate, artifact, candidate.normalized_url, signal);
    },
  };
}

function directProfileBrowserRuntime(
  registry: BrowserRuntimeCapabilityRegistryV3,
  options: SessionOptionsV3,
  profileOrigin: string,
): SessionConnectorRuntimeV3 {
  const connectTimeoutMilliseconds = options.connectTimeoutMs ?? SDK_DEFAULTS.transport.connectTimeoutMs;
  if (!Number.isSafeInteger(connectTimeoutMilliseconds) || connectTimeoutMilliseconds < 1) {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  return {
    capabilitySnapshot: () => registry.snapshot(),
    connectTimeoutMilliseconds,
    protocolRuntime: browserSessionRuntimeV3,
    ...rpcOptions(options),
    dial: async (candidate, artifact, _attemptNow, _capability, signal) => {
      const targetURL = artifact.path.kind === "direct" && candidate.carrier === "websocket" &&
        candidate.tls.mode === "ca"
        ? profileWebSocketURL(candidate.normalized_url, profileOrigin)
        : undefined;
      if (targetURL === undefined) throw new TransportFailureV3("tls_unsupported");
      return await dialBrowserWebSocket(candidate, artifact, targetURL, signal);
    },
  };
}

async function dialBrowserWebSocket(
  candidate: Parameters<SessionConnectorRuntimeV3["dial"]>[0],
  artifact: Parameters<SessionConnectorRuntimeV3["dial"]>[1],
  targetURL: string,
  signal: AbortSignal,
): Promise<Awaited<ReturnType<SessionConnectorRuntimeV3["dial"]>>> {
  const Constructor = (globalThis as unknown as {
    WebSocket?: new (url: string, protocols?: string | string[]) => WebSocketLikeV3;
  }).WebSocket;
  if (Constructor === undefined) throw new TransportFailureV3("tls_unsupported");
  const protocol = artifact.v === 1 ? endpointIngress.subprotocol : artifact.path.kind === "direct" ? "flowersec.direct.v5" : "flowersec.tunnel.v5";
  let socket: WebSocketLikeV3;
  try { socket = new Constructor(targetURL, protocol); } catch (error) {
    throw new TransportFailureV3("connection_failed", undefined, error);
  }
  return await readyWebSocketAdmissionV3(candidate, artifact, socket, signal);
}

function profileWebSocketURL(candidateURL: string, profileOrigin: string): string | undefined {
  try {
    const candidate = new URL(candidateURL);
    const origin = new URL(profileOrigin);
    if (candidate.protocol !== "wss:" ||
        candidate.pathname !== "/flowersec/v5/direct" || candidate.search !== "" || candidate.hash !== "") return undefined;
    const port = candidate.port || "443";
    candidate.protocol = "ws:";
    candidate.port = port;
    if (candidate.origin.replace(/^ws:/, "http:") !== origin.origin) return undefined;
    return candidate.href;
  } catch {
    return undefined;
  }
}

function validateBrowserWebSocketURL(raw: string, path: "direct" | "tunnel", authenticated: boolean): void {
  let parsed: URL;
  try { parsed = new URL(raw); } catch { throw new TransportFailureV3("invalid_artifact"); }
  const expectedPath = authenticated ? endpointIngress.websocket : `/flowersec/v5/${path}`;
  if (parsed.href !== raw || parsed.protocol !== "wss:" || parsed.username !== "" || parsed.password !== "" ||
      parsed.pathname !== expectedPath || parsed.search !== "" || parsed.hash !== "") {
    throw new TransportFailureV3("invalid_artifact");
  }
}

function projectSessionFailure(error: Error): ConnectErrorV3 {
  const code = (error as { code?: unknown }).code;
  const retryable = new Set([
    "closed", "going_away", "timeout", "resource_exhausted", "stream_reset", "rekey_failed", "liveness_failed",
  ]).has(String(code));
  return new ConnectErrorV3("connection_failed", { kind: retryable ? "retryable" : "terminal" });
}
