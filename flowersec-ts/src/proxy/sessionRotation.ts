import { SessionError, type ByteStream, type Session, type StreamOpenOptions } from "../public/contract.js";
import type { ArtifactV3 } from "../v3/artifact.js";
import { canonicalizeJCSV3, type JCSValue } from "../v3/jcs.js";
import { streamBudgetOwner } from "../v3/publicSession.js";
import type { RotationDriver } from "../v3/connectionController.js";
import { assertProxyRuntimeScope, PROXY_RUNTIME_SCOPE } from "./scope.js";
import type { ProxyRuntimeScope } from "./types.js";

type Generation = { session: Session; ended: AbortSignal; references: number; finish?: () => void };

export class DirectProxyRotation implements RotationDriver<Session> {
  readonly lifetime = new AbortController();
  authority: ProxyRuntimeScope | undefined;
  private binding: string | undefined;
  private previousToken: string | undefined;
  private current: Generation | undefined;
  private draining = Promise.resolve();
  private shutdown: Promise<void> | undefined;

  constructor(private readonly minimum: number, private readonly setupMs: number, private readonly drainMs: number,
    private readonly budget = streamBudgetOwner) {
    if (!Number.isSafeInteger(minimum) || minimum < 1 || minimum >= 1_048_576 ||
        !Number.isSafeInteger(setupMs) || setupMs < 1 || !Number.isSafeInteger(drainMs) || drainMs < 1 || drainMs > 2_147_483_647) {
      throw new TypeError("invalid proxy session rotation budget");
    }
  }

  accept(artifact: ArtifactV3): void {
    const path = artifact.path;
    if (path.kind !== "direct") throw new TypeError("rotating browser proxy requires a direct grant");
    const scope = artifact.scoped.find(entry => entry.scope === PROXY_RUNTIME_SCOPE.name);
    if (scope && scope.scope_version !== PROXY_RUNTIME_SCOPE.version) throw new TypeError("unsupported proxy scope version");
    const authority = scope && assertProxyRuntimeScope(scope.payload);
    const binding = canonicalizeJCSV3([artifact.session.channel_id, path.listener_audience, artifact.scoped] as JCSValue);
    if ((this.binding !== undefined && this.binding !== binding) || this.previousToken === path.routing_token) {
      throw new TypeError("incompatible proxy rotation grant");
    }
    this.binding = binding;
    this.authority = authority;
    this.previousToken = path.routing_token;
  }

  publish(session: Session): Promise<void> {
    const old = this.current;
    const ended = new AbortController();
    const terminate = () => ended.abort();
    void session.waitTermination().then(terminate, terminate);
    this.current = { session, ended: ended.signal, references: 0 };
    if (old) this.draining = this.retire(old);
    return this.budget(session).watch(this.minimum, this.setupMs);
  }

  canServe(session: Session): boolean {
    return this.current?.session === session && this.budget(session).available();
  }

  async openStream(kind: string, options?: StreamOpenOptions, onTermination?: () => void): Promise<ByteStream> {
    const generation = this.current;
    if (this.lifetime.signal.aborted || !generation || generation.ended.aborted) throw new SessionError("closed");
    if (!this.canServe(generation.session)) throw new SessionError("resource_exhausted");
    // A paused response has no pending read to observe its own session ending.
    if (onTermination) generation.ended.addEventListener("abort", onTermination, { once: true });
    generation.references++;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      if (onTermination) generation.ended.removeEventListener("abort", onTermination);
      if (--generation.references === 0) generation.finish?.();
    };
    try {
      const stream = await generation.session.openStream(kind, options);
      let eof = false, fin = false;
      return {
        kind: stream.kind,
        get terminalError() { return stream.terminalError; },
        async read(options) {
          const value = await stream.read(options);
          if (value === null) { eof = true; if (fin) release(); }
          return value;
        },
        write: (bytes, options) => stream.write(bytes, options),
        async closeWrite() { await stream.closeWrite(); fin = true; if (eof) release(); },
        async reset() { try { await stream.reset(); } finally { release(); } },
        async close() { try { await stream.close(); } finally { release(); } },
      };
    } catch (error) { release(); throw error; }
  }

  private async retire(generation: Generation): Promise<void> {
    if (generation.references > 0 && !this.lifetime.signal.aborted) {
      await new Promise<void>(resolve => {
        const timer = setTimeout(finish, this.drainMs);
        const lifetime = this.lifetime.signal;
        function finish() {
          clearTimeout(timer);
          lifetime.removeEventListener("abort", finish);
          delete generation.finish;
          resolve();
        }
        generation.finish = finish;
        lifetime.addEventListener("abort", finish, { once: true });
      });
    }
    await generation.session.close().catch(() => undefined);
  }

  slot(): Promise<void> { return this.draining; }

  stop(): Promise<void> {
    if (this.shutdown) return this.shutdown;
    this.lifetime.abort();
    this.shutdown = Promise.allSettled([this.draining, this.current?.session.close()]).then(() => undefined);
    this.current = undefined;
    return this.shutdown;
  }
}
