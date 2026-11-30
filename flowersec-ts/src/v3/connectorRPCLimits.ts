import { rpcFrameLimit } from "../framing/jsonframe.js";
import { rpcConcurrency } from "../rpc/server.js";
import { ConnectErrorV3 } from "./security.js";

export function connectorRPCLimits(options: Readonly<{ maxRpcFrameBytes?: number; maxConcurrentRpcRequests?: number }>) {
  try {
    return {
      maxRpcFrameBytes: rpcFrameLimit(options.maxRpcFrameBytes),
      maxConcurrentRpcRequests: rpcConcurrency(options.maxConcurrentRpcRequests),
    };
  } catch {
    throw new ConnectErrorV3("artifact_invalid", { kind: "terminal" });
  }
}
