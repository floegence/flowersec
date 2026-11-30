import type { NodeConnectionPath } from "./connectionPath.js";
import { bindEndpointLease, bindEndpointSource, type TunnelAuthLease, type TunnelAuthOptions, type TunnelAuthSource } from "../tunnelAuth/artifact.js";
import type { TunnelAuth } from "../tunnelAuth/credentials.js";
import type { Session } from "../public/contract.js";
import { SDK_DEFAULTS } from "../defaults.js";
import { connectorRPCLimits } from "../v3/connectorRPCLimits.js";
import type { ArtifactLeaseV3, KeyExchangeMode } from "../v3/artifactLease.js";
import {
  createConnectionControllerV3 as createCoreControllerV3,
  type ArtifactSourceV3,
  type ConnectionControllerOptionsV3 as CoreControllerOptionsV3,
  type ConnectionControllerV3,
} from "../v3/connectionController.js";
import {
  connectNodeWebSocketV3,
  detectNodeRuntimeCapabilityV3,
} from "../v3/nodeRuntime.js";
import {
  attemptClaimedArtifactLeaseV3,
  connectArtifactLeaseWithRuntimeV3,
  type SessionConnectorRuntimeV3,
} from "../v3/sessionConnector.js";
import { readyNativeAdmissionV3, readyWebSocketAdmissionV3 } from "../v3/runtimeAdapters.js";
import { ConnectErrorV3, TransportFailureV3 } from "../v3/security.js";
import { nodeSessionRuntimeV3 } from "../v3/nodeSessionRuntime.js";
import {
  createNativeRawQuicDriver,
  createNativeWebTransportDriver,
  tryLoadNativeTransportAddon,
} from "./nativeTransportAddon.js";
import { createNodeRawQuicClientV3 } from "./rawQuicAdapterV3.js";
import {
  createRPCRouter,
  freezeRPCHandlers,
  type FrozenRPCHandlers,
  RPCHandlers,
  type SessionHandlerBinding,
} from "./acceptor.js";

export type NodeTLSRootsV3 = string | Uint8Array | readonly (string | Uint8Array)[];

export type SessionOptionsV3 = Readonly<{
  keyExchange?: KeyExchangeMode;
  enableHybridKeyExchange?: boolean;
  webTransport?: boolean;
  origin?: string;
  roots?: NodeTLSRootsV3;
  connectionPath?: NodeConnectionPath;
  signal?: AbortSignal;
  connectTimeoutMs?: number;
  rpcHandlers?: RPCHandlers | SessionHandlerBinding<RPCHandlers>;
  maxRpcFrameBytes?: number;
  maxConcurrentRpcRequests?: number;
  /** Select this endpoint's authorized Tunnel URL without changing its TLS policy. */
  tunnelIngressURL?: string;
}>;

export type ConnectionControllerOptionsV3 = Readonly<{
  keyExchange?: KeyExchangeMode;
  enableHybridKeyExchange?: boolean;
  webTransport?: boolean;
  origin?: string;
  roots?: NodeTLSRootsV3;
  connectionPath?: NodeConnectionPath;
  connectTimeoutMs?: number;
  maximumAttempts?: number;
  rpcHandlers?: RPCHandlers;
  maxRpcFrameBytes?: number;
  maxConcurrentRpcRequests?: number;
  tunnelIngressURL?: string;
}>;

export async function connectV3(lease: ArtifactLeaseV3, options: SessionOptionsV3 = {}): Promise<Session> {
  validateWebTransportOptIn(options);
  return await connectArtifactLeaseWithRuntimeV3(
    lease, options, () => nodeRuntime(options),
  );
}

export function createConnectionControllerV3(
  source: ArtifactSourceV3,
  options: ConnectionControllerOptionsV3 = {},
): ConnectionControllerV3<Session> {
  validateWebTransportOptIn(options);
  if (options.rpcHandlers !== undefined && !(options.rpcHandlers instanceof RPCHandlers)) {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  const runtime = nodeRuntime(options);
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
  );
}

function validateWebTransportOptIn(options: { readonly webTransport?: boolean }): void {
  if ("webTransportProfile" in options) throw new TypeError("webTransportProfile was removed; use webTransport: true for draft02, or use a raw_quic candidate for Go-initiated connections");
  if (options.webTransport !== undefined && typeof options.webTransport !== "boolean") throw new TypeError("webTransport must be a boolean");
}

export async function connectAuthenticatedTunnel(lease: TunnelAuthLease, auth: TunnelAuth, options: TunnelAuthOptions & Omit<SessionOptionsV3, "keyExchange" | "enableHybridKeyExchange"> = {}): Promise<Session> {
  return connectV3(bindEndpointLease(lease, auth, options), { ...options, keyExchange: "classic" });
}

export function newAuthenticatedTunnelController(source: TunnelAuthSource, auth: TunnelAuth, options: TunnelAuthOptions & Omit<ConnectionControllerOptionsV3, "keyExchange" | "enableHybridKeyExchange"> = {}): ConnectionControllerV3<Session> {
  return createConnectionControllerV3(bindEndpointSource(source, auth, options), { ...options, keyExchange: "classic" });
}

function nodeRuntime(options: Readonly<{
  webTransport?: boolean;
  origin?: string;
  roots?: NodeTLSRootsV3;
  connectionPath?: NodeConnectionPath;
  connectTimeoutMs?: number;
  rpcHandlers?: RPCHandlers | SessionHandlerBinding<RPCHandlers>;
  maxRpcFrameBytes?: number;
  maxConcurrentRpcRequests?: number;
  tunnelIngressURL?: string;
  keyExchange?: KeyExchangeMode;
  enableHybridKeyExchange?: boolean;
}>): SessionConnectorRuntimeV3 {
  const connectTimeoutMilliseconds = options.connectTimeoutMs ?? SDK_DEFAULTS.transport.connectTimeoutMs;
  if (!Number.isSafeInteger(connectTimeoutMilliseconds) || connectTimeoutMilliseconds < 1) {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  if (options.connectionPath !== undefined && typeof options.connectionPath.connect !== "function") {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  const addon = options.connectionPath === undefined ? tryLoadNativeTransportAddon() : undefined;
  const rawQuic = addon === undefined ? undefined : createNativeRawQuicDriver(addon);
  const webTransport = addon !== undefined && options.webTransport === true ? createNativeWebTransportDriver(addon) : undefined;
  const capability = detectNodeRuntimeCapabilityV3(rawQuic !== undefined, options.origin !== undefined, webTransport !== undefined);
  const limits = connectorRPCLimits(options);
  let rpcSnapshot: FrozenRPCHandlers | undefined;
  try {
    rpcSnapshot = options.rpcHandlers === undefined ? undefined : freezeRPCHandlers(options.rpcHandlers);
  } catch {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
  return {
    capabilitySnapshot: () => capability,
    candidateEligible: (candidate) =>
      (options.connectionPath === undefined || candidate.carrier === "websocket") &&
      (candidate.carrier === "raw_quic" || options.origin !== undefined),
    connectTimeoutMilliseconds,
    protocolRuntime: nodeSessionRuntimeV3,
    keyExchange: options.keyExchange ?? "classic",
    enableHybridKeyExchange: options.enableHybridKeyExchange === true,
    ...limits,
    ...(options.tunnelIngressURL === undefined ? {} : { tunnelIngressURL: options.tunnelIngressURL }),
    ...(rpcSnapshot === undefined ? {} : { createRPCRouter: () => createRPCRouter(rpcSnapshot) }),
    dial: async (candidate, artifact, attemptNow, _capability, signal) => {
      if (candidate.carrier === "websocket") {
        if (options.origin === undefined) throw new TransportFailureV3("tls_unsupported");
        const socket = await connectNodeWebSocketV3(candidate, attemptNow, {
          origin: options.origin,
          signal,
          ...(options.connectionPath === undefined ? {} : { connectionPath: options.connectionPath }),
          ...(options.roots === undefined ? {} : { roots: options.roots }),
          timeoutMilliseconds: connectTimeoutMilliseconds,
        });
        return await readyWebSocketAdmissionV3(candidate, artifact, socket, signal);
      }
      const native = candidate.carrier === "raw_quic" ? rawQuic : webTransport;
      if (native !== undefined) {
        const carrier = await createNodeRawQuicClientV3(native, candidate, artifact, attemptNow, {
          signal,
          ...(options.origin === undefined ? {} : { origin: options.origin }),
          ...(options.roots === undefined ? {} : { roots: options.roots }),
          handshakeTimeoutMs: connectTimeoutMilliseconds,
        });
        return readyNativeAdmissionV3(candidate, carrier);
      }
      throw new TransportFailureV3("tls_unsupported");
    },
  };
}

function projectSessionFailure(error: Error): ConnectErrorV3 {
  const code = (error as { code?: unknown }).code;
  const retryable = new Set([
    "closed", "going_away", "timeout", "resource_exhausted", "stream_reset", "rekey_failed", "liveness_failed",
  ]).has(String(code));
  return new ConnectErrorV3("connection_failed", { kind: retryable ? "retryable" : "terminal" });
}
