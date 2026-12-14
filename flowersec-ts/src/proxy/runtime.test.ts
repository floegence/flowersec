import { describe, expect, it, vi } from "vitest";

import { u32be } from "../utils/bin.js";
import { SessionError, type ByteStream, type Session, type SessionTermination, type StreamOpenOptions } from "../public/contract.js";
import { createProxyRuntime, createScopedProxyRuntime } from "./runtime.js";
import { DirectProxyRotation } from "./sessionRotation.js";
import { connectProxyBrowser } from "./integration.js";
import * as browserConnector from "../browser/connectSessionV3.js";
import { createArtifactLeaseV3Internal } from "../v3/artifactLease.js";
import type { ArtifactV3 } from "../v3/artifact.js";
import { registerProxyRuntimeServiceWorkerBridge, registerWithController } from "./serviceWorkerRuntime.js";

function concat(chunks: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; }
  return output;
}

function jsonFrame(value: unknown): Uint8Array {
  const payload = new TextEncoder().encode(JSON.stringify(value));
  return concat([u32be(payload.length), payload]);
}

class FakeStream implements ByteStream {
  readonly kind = "fake";
  terminalError = undefined;
  readonly writes: Uint8Array[] = [];
  readCalls = 0;
  closed = false;
  resetCalled = false;
  private readonly reads: Array<Uint8Array | Error | null>;

  constructor(reads: Array<Uint8Array | Error | null>, private readonly partialWrite = 3) { this.reads = reads; }
  async read(): Promise<Uint8Array | null> {
    this.readCalls++;
    const value = this.reads.shift() ?? null;
    if (value instanceof Error) throw value;
    return value;
  }
  async write(data: Uint8Array): Promise<number> {
    const count = Math.min(this.partialWrite, data.length);
    this.writes.push(data.subarray(0, count).slice());
    return count;
  }
  async closeWrite(): Promise<void> {}
  async reset(): Promise<void> { this.resetCalled = true; }
  async close(): Promise<void> { this.closed = true; }
}

class FakeSession implements Session {
  readonly rpc = {} as Session["rpc"];
  private terminate!: (end: SessionTermination) => void;
  private readonly termination = new Promise<SessionTermination>(resolve => { this.terminate = resolve; });
  readonly opens: Array<Readonly<{ kind: string; options: StreamOpenOptions | undefined }>> = [];
  constructor(private readonly streams: FakeStream[]) {}
  async openStream(kind: string, options?: StreamOpenOptions): Promise<ByteStream> {
    this.opens.push({ kind, options });
    const stream = this.streams.shift();
    if (stream === undefined) throw new Error("missing fake stream");
    return stream;
  }
  async acceptStream(): Promise<never> { throw new Error("unused"); }
  async rekey(): Promise<void> {}
  async probeLiveness(): Promise<number> { return 0; }
  async waitTermination(): Promise<SessionTermination> { return await this.termination; }
  async close(): Promise<void> { this.terminate({ error: new SessionError("closed") }); }
}

async function collectPort(port: MessagePort, terminal: string): Promise<Record<string, unknown>[]> {
  return await new Promise((resolve, reject) => {
    const values: Record<string, unknown>[] = [];
    const timer = setTimeout(() => reject(new Error("message collection timed out")), 1_000);
    port.onmessage = (event) => {
      values.push(event.data as Record<string, unknown>);
      if (event.data?.type === terminal || event.data?.type === "flowersec-proxy:response_error") {
        clearTimeout(timer);
        port.close();
        resolve(values);
      }
    };
    port.start();
  });
}

describe("Session proxy runtime", () => {
  it("pins half-closed streams through two generation changes", async () => {
    const rotation = new DirectProxyRotation(4096, 100, 5000, () => ({
      watch: () => new Promise<void>(() => undefined), available: () => true,
    }));
    let current = new FakeSession([new FakeStream([Uint8Array.of(1), null])]);
    void rotation.publish(current);
    try {
      for (const expected of [1, 2]) {
        const closed = vi.spyOn(current, "close");
        const pending = rotation.openStream("proxy.http");
        const next = new FakeSession([new FakeStream([Uint8Array.of(expected + 1), null])]);
        void rotation.publish(next);
        const stream = await pending;
        await stream.closeWrite();
        expect(closed).not.toHaveBeenCalled();
        expect(await stream.read()).toEqual(Uint8Array.of(expected));
        expect(await stream.read()).toBeNull();
        await stream.close();
        await rotation.slot();
        expect(closed).toHaveBeenCalledTimes(1);
        expect(current.opens).toHaveLength(1);
        current = next;
      }
    } finally { await rotation.stop(); }
  });
  it("checks worker availability before connecting with a single-use lease", async () => {
    const connector = vi.spyOn(browserConnector, "connectV3").mockResolvedValue(new FakeSession([]));
    const lease = createArtifactLeaseV3Internal({ scoped: [] } as unknown as ArtifactV3, async () => {});
    vi.stubGlobal("navigator", {});
    try {
      await expect(connectProxyBrowser(lease, { serviceWorker: { scriptUrl: "/sw.js" } })).rejects.toThrow("unavailable");
      expect(connector).not.toHaveBeenCalled();
      const handle = await connectProxyBrowser(lease);
      await handle.dispose();
    } finally { connector.mockRestore(); vi.unstubAllGlobals(); }
  });

  it.each(["http", "websocket"])("bounds outbound %s metadata before writing it", async kind => {
    const stream = new FakeStream([]);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]), maxJsonFrameBytes: 64 });
    const path = `/${"a".repeat(128)}`;
    try {
      await expect(kind === "http" ? runtime.fetch(path) : runtime.openWebSocketStream(path)).rejects.toBeDefined();
      expect(stream.writes).toHaveLength(0);
      expect(stream.resetCalled).toBe(true);
    } finally { runtime.dispose(); }
  });

  it("enforces acquisition paths even with a broader host policy", async () => {
    const session = new FakeSession([]);
    const connector = vi.spyOn(browserConnector, "connectV3").mockResolvedValue(session);
    const container = Object.assign(new EventTarget(), { controller: { postMessage: vi.fn() } });
    vi.stubGlobal("navigator", { serviceWorker: container });
    const lease = createArtifactLeaseV3Internal({ scoped: [{ scope: "proxy.runtime", scope_version: 2, critical: true,
      payload: { mode: "controller_bridge", controllerBridge: { allowedOrigins: ["https://app.example"] }, appBasePath: "/app", http: { additionalPathPrefixes: ["/assets/"] } } }] } as unknown as ArtifactV3, async () => {});
    try {
      const handle = await connectProxyBrowser(lease, { runtime: { pathPolicy: { allowedPathPrefixes: ["/"] } } });
      try {
        await expect(handle.runtime.fetch("/application")).rejects.toThrow(/scope/u);
        await expect(handle.runtime.openWebSocketStream("/assets/socket")).rejects.toThrow(/scope/u);
        expect(session.opens).toHaveLength(0);
        await expect(handle.runtime.fetch("/assets/icon")).rejects.toBeDefined();
        expect(session.opens).toHaveLength(1);
        expect(container.controller.postMessage).not.toHaveBeenCalled();
      } finally { await handle.dispose(); }
    } finally { connector.mockRestore(); vi.unstubAllGlobals(); }
  });
  it("binds a service worker container to one runtime until disposal", async () => {
    const container = new EventTarget() as ServiceWorkerContainer;
    vi.stubGlobal("navigator", { serviceWorker: container });
    try {
      const first = createProxyRuntime({ session: new FakeSession([]) });
      const next = new FakeSession([]);
      try { expect(() => createProxyRuntime({ session: next })).toThrow(/dispose/); }
      finally { first.dispose(); }
      const replacement = createProxyRuntime({ session: next });
      replacement.dispose();
    } finally { vi.unstubAllGlobals(); }
  });

  it("releases a contacted worker when disposed before its registration acknowledgement", () => {
    const posted: string[] = [];
    const controller = { postMessage(message: { type: string }, ports?: MessagePort[]) {
      posted.push(message.type);
      ports?.[0]?.postMessage({ type: "flowersec-proxy:register-runtime-ack", ok: true });
      ports?.[0]?.close();
    } };
    vi.stubGlobal("navigator", { serviceWorker: Object.assign(new EventTarget(), { controller }) });
    try {
      createProxyRuntime({ session: new FakeSession([]) }).dispose();
      expect(posted).toEqual(["flowersec-proxy:register-runtime", "flowersec-proxy:release-runtime"]);
    } finally { vi.unstubAllGlobals(); }
  });

  it("resets an unfinished upload when the server declines admission", async () => {
    let unblockUpload!: (error: Error) => void;
    class PendingUpload extends FakeStream {
      override async write(data: Uint8Array): Promise<number> {
        if (this.writes.length === 0) return super.write(data);
        return new Promise<number>((_resolve, reject) => { unblockUpload = reject; });
      }
      override async reset() { await super.reset(); unblockUpload(new Error("reset")); }
    }
    const stream = new PendingUpload([jsonFrame({ v: 1, request_id: "busy", ok: false, error: { code: "resource_exhausted" } })], 4096);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]) });
    const channel = new MessageChannel();
    try {
      const result = collectPort(channel.port2, "flowersec-proxy:response_end");
      runtime.dispatchFetch({ id: "busy", method: "POST", path: "/", headers: [], body: Uint8Array.of(1).buffer }, channel.port1);
      expect(await result).toContainEqual(expect.objectContaining({ code: "resource_exhausted" }));
      expect(stream.resetCalled).toBe(true);
    } finally { channel.port1.close(); channel.port2.close(); runtime.dispose(); }
  });

  it("forwards declared HTTP headers without expanding WebSocket access", async () => {
    const stream = new FakeStream([concat([
      jsonFrame({ v: 1, request_id: "platform", ok: true, status: 200, headers: [] }), u32be(0),
    ])]);
    const session = new FakeSession([stream]);
    const runtime = createProxyRuntime({
      session,
      pathPolicy: {
        allowedPathPrefixes: ["/app/", "/platform/api/"],
        allowedWebSocketPathPrefixes: ["/app/"],
      },
      extraRequestHeaders: ["X-Platform-CSRF"],
    });
    const channel = new MessageChannel();
    const collecting = collectPort(channel.port2, "flowersec-proxy:response_end");
    runtime.dispatchFetch({
      id: "platform", method: "POST", path: "/platform/api/catalog/query",
      headers: [
        { name: "Content-Type", value: "application/json" },
        { name: "X-Platform-CSRF", value: "proof" },
        { name: "Authorization", value: "secret" },
        { name: "X-Unlisted", value: "private" },
      ],
      body: new TextEncoder().encode("{}").buffer,
    }, channel.port1);
    expect(await collecting).toContainEqual(expect.objectContaining({ status: 200 }));
    expect(firstWrittenJSON(stream)).toMatchObject({ headers: [
      { name: "content-type", value: "application/json" },
      { name: "x-platform-csrf", value: "proof" },
    ] });
    await expect(runtime.openWebSocketStream("/platform/api/events")).rejects.toThrow(/not allowed/);
    for (const path of ["/private/", "/platform/api-other/", "/platform/api/../../private/"]) {
      const blocked = new MessageChannel();
      const result = collectPort(blocked.port2, "flowersec-proxy:response_error");
      runtime.dispatchFetch({ id: "denied", method: "GET", path, headers: [] }, blocked.port1);
      expect(await result).toContainEqual(expect.objectContaining({ status: 403 }));
    }
    expect(session.opens).toHaveLength(1);
    runtime.dispose();
  });

  it("canonicalizes HTTP and WebSocket paths before applying policy and sending upstream", async () => {
    for (const path of [
      "/safe/../admin",
      "/safe/./../admin",
      "/safe/%2e%2e/admin",
      "/safe\\..\\admin",
      "/%61dmin",
    ]) {
      const session = new FakeSession([]);
      const runtime = createProxyRuntime({ session, pathPolicy: { deniedPathPrefixes: ["/admin"] } });
      const channel = new MessageChannel();
      const collecting = collectPort(channel.port2, "flowersec-proxy:response_error");
      runtime.dispatchFetch({ id: path, method: "GET", path, headers: [] }, channel.port1);
      await expect(collecting).resolves.toEqual([
        expect.objectContaining({ status: 403, code: "policy_denied" }),
      ]);
      expect(session.opens).toEqual([]);
      await expect(runtime.openWebSocketStream(path)).rejects.toThrow(/denied/);
      runtime.dispose();
    }

    const httpStream = new FakeStream([concat([
      jsonFrame({ v: 1, request_id: "canonical", ok: true, status: 204, headers: [] }),
      u32be(0),
    ])]);
    const wsStream = new FakeStream([jsonFrame({ v: 1, ok: true, protocol: "" })]);
    const session = new FakeSession([httpStream, wsStream]);
    const runtime = createProxyRuntime({ session, pathPolicy: { allowedPathPrefixes: ["/api"] } });
    const channel = new MessageChannel();
    const collecting = collectPort(channel.port2, "flowersec-proxy:response_end");
    runtime.dispatchFetch({
      id: "canonical", method: "GET", path: "/public/../api//items?q=%7euser", headers: [],
    }, channel.port1);
    await collecting;
    expect(firstWrittenJSON(httpStream)).toMatchObject({ path: "/api/items?q=~user" });
    await runtime.openWebSocketStream("/public/../api//socket?q=1");
    expect(firstWrittenJSON(wsStream)).toMatchObject({ path: "/api/socket?q=1" });
    for (const path of ["/api/%2fadmin", "/api/%5cadmin"]) {
      const rejectedChannel = new MessageChannel();
      const rejected = collectPort(rejectedChannel.port2, "flowersec-proxy:response_error");
      runtime.dispatchFetch({ id: path, method: "GET", path, headers: [] }, rejectedChannel.port1);
      await expect(rejected).resolves.toEqual([
        expect.objectContaining({ status: 400, code: "invalid_request" }),
      ]);
      await expect(runtime.openWebSocketStream(path)).rejects.toThrow(/encoded separator/);
    }
    runtime.dispose();
  });

  it("streams an HTTP request with partial writes and returns bounded response messages", async () => {
    const securityHeaders = [{ name: "content-security-policy", value: "default-src 'self'" }, { name: "x-content-type-options", value: "nosniff" }, { name: "x-frame-options", value: "DENY" }];
    const response = concat([
      jsonFrame({ v: 1, request_id: "request-1", ok: true, status: 201, headers: [{ name: "content-type", value: "text/plain" }, ...securityHeaders] }),
      u32be(2), new Uint8Array([111, 107]), u32be(0),
    ]);
    const stream = new FakeStream([response, null]);
    const session = new FakeSession([stream]);
    const runtime = createProxyRuntime({ session, maxChunkBytes: 8, maxBodyBytes: 64 });
    const channel = new MessageChannel();
    const collecting = collectPort(channel.port2, "flowersec-proxy:response_end");
    runtime.dispatchFetch({
      id: "request-1",
      method: "POST",
      path: "/api?q=1",
      headers: [{ name: "content-type", value: "text/plain" }, { name: "authorization", value: "secret" }],
      body: new Uint8Array([1, 2, 3]).buffer,
    }, channel.port1);
    const messages = await collecting;

    expect(messages[0]!.headers).toEqual(expect.arrayContaining(securityHeaders));

    expect(session.opens).toEqual([{
      kind: "flowersec-proxy/http1",
      options: expect.objectContaining({
        metadata: expect.objectContaining({ values: { protocol: "flowersec.proxy.http", version: 2 } }),
      }),
    }]);
    expect(messages.map((message) => message.type)).toEqual([
      "flowersec-proxy:response_meta",
      "flowersec-proxy:response_chunk",
      "flowersec-proxy:response_end",
    ]);
    expect(new TextDecoder().decode(new Uint8Array(messages[1]!.data as ArrayBuffer))).toBe("ok");
    expect(new TextDecoder().decode(concat(stream.writes))).not.toContain("secret");
    expect(stream.closed).toBe(true);
    runtime.dispose();
  });

  it("redacts internal stream failures", async () => {
    const stream = new FakeStream([new Error("private endpoint detail")]);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]) });
    const channel = new MessageChannel();
    const collecting = collectPort(channel.port2, "flowersec-proxy:response_error");
    runtime.dispatchFetch({ id: "failure", method: "GET", path: "/", headers: [] }, channel.port1);
    const [failure] = await collecting;
    expect(failure).toMatchObject({ status: 502, code: "operation_failed", message: "proxy request failed" });
    expect(JSON.stringify(failure)).not.toContain("private endpoint detail");
    expect(stream.resetCalled).toBe(true);
    runtime.dispose();
  });

  it("does not read the next response chunk without Service Worker credit", async () => {
    const stream = new FakeStream([
      jsonFrame({ v: 1, request_id: "credit", ok: true, status: 200, headers: [] }),
      concat([u32be(1), Uint8Array.of(1)]),
      concat([u32be(1), Uint8Array.of(2)]),
      u32be(0),
    ]);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]), maxChunkBytes: 8, maxBodyBytes: 64 });
    const serviceWorker = Object.assign(new EventTarget(), { controller: { postMessage() {} } });
    const bridge = registerProxyRuntimeServiceWorkerBridge(
      runtime,
      serviceWorker as unknown as ServiceWorkerContainer,
    );
    await registerWithController(serviceWorker as unknown as ServiceWorkerContainer, serviceWorker.controller as unknown as ServiceWorker,
      undefined, async acknowledge => { acknowledge(); });
    const channel = new MessageChannel();
    channel.port2.start();
    const metadata = nextPortMessage(channel.port2);
    const request = new MessageEvent("message", {
      data: {
        type: "flowersec-proxy:fetch",
        req: {
          id: "credit", method: "GET", path: "/stream", headers: [],
          response_flow_control: "chunk_credit_v2",
        },
      },
      ports: [channel.port1],
    });
    Object.defineProperty(request, "source", { value: serviceWorker.controller });
    serviceWorker.dispatchEvent(request);
    await expect(metadata).resolves.toMatchObject({ type: "flowersec-proxy:response_meta", status: 200 });
    await eventLoopTurn();
    expect(stream.readCalls).toBe(1);

    let message = nextPortMessage(channel.port2);
    channel.port2.postMessage({ type: "flowersec-proxy:response_credit" });
    await expect(message).resolves.toMatchObject({ type: "flowersec-proxy:response_chunk" });
    await eventLoopTurn();
    expect(stream.readCalls).toBe(2);

    message = nextPortMessage(channel.port2);
    channel.port2.postMessage({ type: "flowersec-proxy:abort" });
    await expect(message).resolves.toMatchObject({
      type: "flowersec-proxy:response_error", status: 499, code: "canceled",
    });
    expect(stream.resetCalled).toBe(true);
    channel.port2.close();
    bridge.dispose();
    runtime.dispose();
  });

  it("opens WebSockets through a carrier-neutral ByteStream", async () => {
    const stream = new FakeStream([jsonFrame({ v: 1, ok: true, protocol: "chat" })]);
    const session = new FakeSession([stream]);
    const runtime = createProxyRuntime({ session });
    const opened = await runtime.openWebSocketStream("/socket", { protocols: ["chat"] });
    expect(opened).toEqual({ stream, protocol: "chat" });
    expect(session.opens[0]).toEqual({
      kind: "flowersec-proxy/ws",
      options: {
        signal: expect.any(AbortSignal),
        metadata: expect.objectContaining({ values: { protocol: "flowersec.proxy.websocket", version: 2 } }),
      },
    });
    runtime.dispose();
  });

  it.each(["stream", "metadata"])("disposal withdraws a WebSocket handshake awaiting %s", async stage => {
    let enter!: () => void;
    let release!: () => void;
    const entered = new Promise<void>(resolve => { enter = resolve; });
    const resume = new Promise<void>(resolve => { release = resolve; });
    const stream = new FakeStream([]);
    const reset = vi.spyOn(stream, "reset");
    const wait = async () => { enter(); await resume; };
    const session = new FakeSession([]);
    session.openStream = async () => { if (stage === "stream") await wait(); return stream; };
    stream.read = async () => { if (stage === "metadata") await wait(); return jsonFrame({ v: 1, ok: true }); };
    const runtime = createProxyRuntime({ session });
    try {
      const opening = runtime.openWebSocketStream("/socket");
      await entered;
      runtime.dispose();
      await expect(opening).rejects.toMatchObject({ code: "closed" });
      release();
      await eventLoopTurn();
      expect(reset).toHaveBeenCalledTimes(1);
    } finally { release(); runtime.dispose(); }
  });

  it("removes queued admission abort listeners on dequeue and runtime close", async () => {
    const add = vi.spyOn(AbortSignal.prototype, "addEventListener");
    const remove = vi.spyOn(AbortSignal.prototype, "removeEventListener");
    try {
      const first = new ControlledReadStream();
      const second = new FakeStream([concat([
        jsonFrame({ v: 1, request_id: "second", ok: true, status: 204, headers: [] }),
        u32be(0),
      ])]);
      const runtime = createProxyRuntime({
        session: new FakeSession([first, second]),
        maxConcurrentHttpStreams: 1,
        maxQueuedHttpRequests: 2,
      });
      const firstChannel = new MessageChannel();
      const secondChannel = new MessageChannel();
      const abortedChannel = new MessageChannel();
      const firstDone = collectPort(firstChannel.port2, "flowersec-proxy:response_end");
      const secondDone = collectPort(secondChannel.port2, "flowersec-proxy:response_end");
      const abortedDone = collectPort(abortedChannel.port2, "flowersec-proxy:response_error");
      runtime.dispatchFetch({ id: "first", method: "GET", path: "/first", headers: [] }, firstChannel.port1);
      runtime.dispatchFetch({ id: "second", method: "GET", path: "/second", headers: [] }, secondChannel.port1);
      runtime.dispatchFetch({ id: "aborted", method: "GET", path: "/aborted", headers: [] }, abortedChannel.port1);
      await eventLoopTurn();
      abortedChannel.port2.postMessage({ type: "flowersec-proxy:abort" });
      await expect(abortedDone).resolves.toEqual([
        expect.objectContaining({ status: 499, code: "canceled" }),
      ]);
      first.respond(concat([
        jsonFrame({ v: 1, request_id: "first", ok: true, status: 204, headers: [] }),
        u32be(0),
      ]));
      first.read = async () => null;
      await Promise.all([firstDone, secondDone]);
      const addedAfterDequeue = add.mock.calls.filter(([type]) => type === "abort").length;
      const removedAfterDequeue = remove.mock.calls.filter(([type]) => type === "abort").length;
      expect(removedAfterDequeue).toBe(addedAfterDequeue);

      const active = new ControlledReadStream();
      const closingRuntime = createProxyRuntime({
        session: new FakeSession([active]),
        maxConcurrentHttpStreams: 1,
        maxQueuedHttpRequests: 1,
      });
      const activeChannel = new MessageChannel();
      const queuedChannel = new MessageChannel();
      activeChannel.port2.start();
      queuedChannel.port2.start();
      closingRuntime.dispatchFetch({ id: "active", method: "GET", path: "/active", headers: [] }, activeChannel.port1);
      closingRuntime.dispatchFetch({ id: "queued", method: "GET", path: "/queued", headers: [] }, queuedChannel.port1);
      await eventLoopTurn();
      closingRuntime.dispose();
      await eventLoopTurn();
      const totalAdded = add.mock.calls.filter(([type]) => type === "abort").length;
      const totalRemoved = remove.mock.calls.filter(([type]) => type === "abort").length;
      expect(totalRemoved).toBe(totalAdded);
      active.respond(new Error("runtime closed"));
      runtime.dispose();
      activeChannel.port2.close();
      queuedChannel.port2.close();
    } finally {
      add.mockRestore();
      remove.mockRestore();
    }
  });
});

class ControlledReadStream extends FakeStream {
  private resolveRead: ((value: Uint8Array | null) => void) | undefined;
  private rejectRead: ((error: unknown) => void) | undefined;

  constructor() { super([]); }

  override async read(): Promise<Uint8Array | null> {
    this.readCalls++;
    return await new Promise<Uint8Array | null>((resolve, reject) => {
      this.resolveRead = resolve;
      this.rejectRead = reject;
    });
  }

  override async reset(): Promise<void> {
    await super.reset();
    this.rejectRead?.(new Error("stream reset"));
  }

  respond(value: Uint8Array | Error): void {
    if (value instanceof Error) this.rejectRead?.(value);
    else this.resolveRead?.(value);
  }
}

function firstWrittenJSON(stream: FakeStream): Record<string, unknown> {
  const bytes = concat(stream.writes);
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
  return JSON.parse(new TextDecoder().decode(bytes.subarray(4, 4 + length))) as Record<string, unknown>;
}

async function nextPortMessage(port: MessagePort): Promise<Record<string, unknown>> {
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("proxy message timed out")), 1_000);
    port.addEventListener("message", (event) => {
      clearTimeout(timer);
      resolve(event.data as Record<string, unknown>);
    }, { once: true });
  });
}

async function eventLoopTurn(): Promise<void> {
  await new Promise<void>((resolve) => { setImmediate(resolve); });
}

class FetchResponseStream extends FakeStream {
  private initialized = false;
  private ended = false;
  constructor(private readonly contentType: string, private readonly chunks: Uint8Array[]) { super([], 65536); }
  override async read(): Promise<Uint8Array | null> {
    this.readCalls++;
    if (!this.initialized) {
      this.initialized = true;
      return jsonFrame({ v: 1, request_id: firstWrittenJSON(this).request_id, ok: true, status: 200,
        headers: [{ name: "content-type", value: this.contentType }] });
    }
    const chunk = this.chunks.shift();
    if (this.ended) return null;
    this.ended = chunk === undefined;
    return chunk === undefined ? u32be(0) : concat([u32be(chunk.length), chunk]);
  }
}

describe("session fetch", () => {
  it("applies a finite deadline during upload preparation and admission", async () => {
    const stream = new FetchResponseStream("text/plain", []);
    const session = new FakeSession([stream]);
    const runtime = createProxyRuntime({ session, timeoutMs: 30, maxConcurrentHttpStreams: 1 });
    try {
      const source = new ReadableStream<Uint8Array>({});
      const upload = { method: "POST", body: source, duplex: "half" };
      await expect(runtime.fetch("/upload", upload)).rejects.toMatchObject({ code: "timeout" });
      const held = await runtime.fetch("/slow", { sessionBound: true });
      await expect(runtime.fetch("/queued")).rejects.toMatchObject({ code: "timeout" });
      expect(session.opens).toHaveLength(1);
      await held.body?.cancel();
    } finally { runtime.dispose(); }
  });
  it("returns a standard streaming Response and exempts confirmed events from the cumulative body limit", async () => {
    const stream = new FetchResponseStream("text/event-stream; charset=utf-8", [new Uint8Array(8), new Uint8Array(8)]);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]), maxBodyBytes: 8 });
    try {
      const response = await runtime.fetch("/events", { headers: { Accept: "text/event-stream" } });
      expect(response).toBeInstanceOf(Response);
      expect(stream.readCalls).toBe(1);
      expect((await response.arrayBuffer()).byteLength).toBe(16);
      expect(stream.closed).toBe(true);
    } finally { runtime.dispose(); }
  });

  it("keeps finite response limits when either event negotiation header is absent", async () => {
    for (const [accept, contentType] of [["text/event-stream", "text/plain"], ["text/plain", "text/event-stream"]]) {
      const stream = new FetchResponseStream(contentType!, [new Uint8Array(8), new Uint8Array(8)]);
      const runtime = createProxyRuntime({ session: new FakeSession([stream]), maxBodyBytes: 8 });
      try {
        const response = await runtime.fetch("/events", { headers: { accept: accept! } });
        await expect(response.arrayBuffer()).rejects.toThrow();
        expect(stream.resetCalled).toBe(true);
      } finally { runtime.dispose(); }
    }
  });

  it("reserves finite-request slots and releases unread streams on disposal", async () => {
    const streams = Array.from({ length: 17 }, () => new FetchResponseStream("text/event-stream", []));
    const session = new FakeSession([...streams]);
    const runtime = createProxyRuntime({ session });
    const responses: Response[] = [];
    try {
      for (let i = 0; i < 16; i++) responses.push(await runtime.fetch("/events", { headers: { Accept: "text/event-stream" } }));
      await expect(runtime.fetch("/events", { headers: { Accept: "text/event-stream" } })).rejects.toMatchObject({ code: "resource_exhausted" });
      const finite = await runtime.fetch("/api");
      await finite.text();
      expect(session.opens).toHaveLength(17);
      runtime.dispose();
      for (const response of responses) await expect(response.text()).rejects.toThrow();
      expect(streams.slice(0,16).every(stream => stream.resetCalled)).toBe(true);
    } finally { runtime.dispose(); }
  });
});

describe("event stream deadlines and cancellation", () => {
  it("outlives the finite deadline while consuming events and times out an idle reader", async () => {
    vi.useFakeTimers();
    const stream = new FetchResponseStream("text/event-stream", Array.from({ length: 8 }, () => Uint8Array.of(1)));
    const runtime = createProxyRuntime({ session: new FakeSession([stream]), timeoutMs: 10, eventStreamIdleTimeoutMs: 20 });
    try {
      const response = await runtime.fetch("/events", { headers: { Accept: "text/event-stream" } });
      const reader = response.body!.getReader();
      for (let i = 0; i < 8; i++) {
        await vi.advanceTimersByTimeAsync(9);
        expect(await reader.read()).toMatchObject({ done: false });
      }
      const closed = expect(reader.closed).rejects.toThrow();
      await vi.advanceTimersByTimeAsync(21);
      await closed;
      expect(stream.resetCalled).toBe(true);
    } finally { runtime.dispose(); vi.useRealTimers(); }
  });

  it("cancels before admission, during a read, and while a response is unread", async () => {
    const first = new ControlledReadStream();
    const unread = new FetchResponseStream("text/event-stream", []);
    const session = new FakeSession([first, unread]);
    const runtime = createProxyRuntime({ session });
    try {
      const aborted = new AbortController(); aborted.abort();
      await expect(runtime.fetch("/events", { signal: aborted.signal })).rejects.toThrow();
      expect(session.opens).toHaveLength(0);
      const controller = new AbortController();
      const pending = runtime.fetch("/events", { signal: controller.signal });
      await vi.waitFor(() => expect(first.readCalls).toBeGreaterThan(0));
      controller.abort();
      await expect(pending).rejects.toThrow();
      expect(first.resetCalled).toBe(true);
      const response = await runtime.fetch("/events", { headers: { Accept: "text/event-stream" } });
      await response.body!.cancel();
      expect(unread.resetCalled).toBe(true);
    } finally { runtime.dispose(); }
  });
});

it("consumes more than 64 MiB of events without accumulating a lifetime response budget", async () => {
  const chunk = new Uint8Array(64 * 1024);
  const stream = new FetchResponseStream("text/event-stream", Array.from({ length: 1025 }, () => chunk));
  const runtime = createProxyRuntime({ session: new FakeSession([stream]) });
  try {
    const response = await runtime.fetch("/events", { headers: { accept: "text/event-stream" } });
    const reader = response.body!.getReader();
    let received = 0;
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      received += next.value.byteLength;
    }
    expect(received).toBe(64 * 1024 * 1025);
    expect(stream.closed).toBe(true);
  } finally { runtime.dispose(); }
});

it.each(["runtime", "bridge"])("requires consumer credit for event dispatch and releases a stalled bridge on %s disposal", async (scope) => {
  const stream = new FetchResponseStream("text/event-stream", [Uint8Array.of(1)]);
  const runtime = createProxyRuntime({ session: new FakeSession([stream]) });
  const channel = new MessageChannel(); channel.port2.start();
  const owner = new AbortController();
  try {
    const metadata = nextPortMessage(channel.port2);
    runtime.dispatchFetch({ id: "events", method: "GET", path: "/events", headers: [{ name: "accept", value: "text/event-stream" }] }, channel.port1, owner.signal);
    await expect(metadata).resolves.toMatchObject({ type: "flowersec-proxy:response_meta" });
    await eventLoopTurn();
    expect(stream.readCalls).toBe(1);
    const error = nextPortMessage(channel.port2);
    if (scope === "bridge") owner.abort();
    else runtime.dispose();
    await expect(error).resolves.toMatchObject({ type: "flowersec-proxy:response_error" });
    expect(stream.resetCalled).toBe(true);
  } finally { runtime.dispose(); channel.port2.close(); }
});

it("supports HTTP direct pages where secure-context randomUUID is unavailable", async () => {
  const secureCrypto = globalThis.crypto;
  vi.stubGlobal("crypto", { getRandomValues: secureCrypto.getRandomValues.bind(secureCrypto) });
  const runtime = createProxyRuntime({ session: new FakeSession([new FetchResponseStream("text/plain", [])]) });
  try { expect(await (await runtime.fetch("/api")).text()).toBe(""); }
  finally { runtime.dispose(); vi.unstubAllGlobals(); }
});


describe("session-bound HTTP lifetime", () => {
  it.each(["drain timeout", "disconnect"])("releases a paused response on old session %s", async reason => {
    vi.useFakeTimers();
    const rotation = new DirectProxyRotation(4096, 100, 50, () => ({
      watch: () => new Promise<void>(() => undefined), available: () => true,
    }));
    const stream = new FetchResponseStream("text/event-stream", [Uint8Array.of(1)]);
    const old = new FakeSession([stream]);
    const next = new FakeSession([new FetchResponseStream("text/event-stream", [Uint8Array.of(2)])]);
    void rotation.publish(old);
    const runtime = createScopedProxyRuntime({ session: old, maxConcurrentHttpStreams: 1 }, undefined, rotation);
    const init = { sessionBound: true, headers: { Accept: "text/event-stream" } };
    try {
      const response = await runtime.fetch("/events", init);
      const reader = response.body!.getReader();
      const closed = reader.closed.catch(error => error);
      void rotation.publish(next);
      expect(await reader.read()).toMatchObject({ value: Uint8Array.of(1), done: false });
      expect(stream.resetCalled).toBe(false);
      if (reason === "disconnect") await old.close();
      await vi.advanceTimersByTimeAsync(reason === "disconnect" ? 0 : 50);
      expect(stream.resetCalled).toBe(true);
      expect(await closed).toMatchObject({ code: "closed" });
      const replacement = await runtime.fetch("/events", init);
      expect(new Uint8Array(await replacement.arrayBuffer())).toEqual(Uint8Array.of(2));
      expect(next.opens).toHaveLength(1);
    } finally { runtime.dispose(); await rotation.stop(); vi.useRealTimers(); }
  });

  it("survives slow establishment, delivery and consumer backpressure until session termination", async () => {
    vi.useFakeTimers();
    let open!: () => void;
    const stream = new FetchResponseStream("text/event-stream", [Uint8Array.of(1)]);
    const session = new FakeSession([stream]);
    const original = session.openStream.bind(session);
    session.openStream = async (kind, options) => { await new Promise<void>(resolve => { open = resolve; }); return original(kind, options); };
    const runtime = createProxyRuntime({ session, timeoutMs: 10, eventStreamIdleTimeoutMs: 20 });
    try {
      const pending = runtime.fetch("/events", { sessionBound: true, headers: { Accept: "text/event-stream" } });
      await vi.advanceTimersByTimeAsync(300_000);
      open();
      const response = await pending;
      await vi.advanceTimersByTimeAsync(300_000);
      expect(stream.resetCalled).toBe(false);
      const reader = response.body!.getReader();
      expect(await reader.read()).toMatchObject({ value: Uint8Array.of(1), done: false });
      const closed = expect(reader.closed).rejects.toMatchObject({ code: "closed" });
      await session.close(); await closed;
      expect(stream.resetCalled).toBe(true);
    } finally { runtime.dispose(); vi.useRealTimers(); }
  });
  it("retains explicit cancellation and finite body limits", async () => {
    const stream = new FetchResponseStream("application/json", [new Uint8Array(9)]);
    const runtime = createProxyRuntime({ session: new FakeSession([stream]), maxBodyBytes: 8 });
    try {
      const response = await runtime.fetch("/read", { sessionBound: true });
      await expect(response.arrayBuffer()).rejects.toMatchObject({ code: "resource_exhausted" });
    } finally { runtime.dispose(); }
    const stalled = new ControlledReadStream();
    const cancelRuntime = createProxyRuntime({ session: new FakeSession([stalled]) });
    const owner = new AbortController();
    const pending = cancelRuntime.fetch("/read", { signal: owner.signal, sessionBound: true });
    await vi.waitFor(() => expect(stalled.readCalls).toBeGreaterThan(0));
    owner.abort();
    await expect(pending).rejects.toMatchObject({ code: "canceled" });
    cancelRuntime.dispose();
  });
});
