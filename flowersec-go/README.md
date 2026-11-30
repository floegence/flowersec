# Flowersec for Go

The Go SDK lets services open end-to-end encrypted sessions and use RPC,
notifications, and reliable byte streams without managing connection details.

## Install

```bash
go get github.com/floegence/flowersec/flowersec-go/v8
```

The SDK, issuer and relay do not install or open a database. Supply your own
durable spend callback to `NewArtifactLease`. `Artifact.LookupKey()` returns the
same credential identifier as its authorization record. Return success only
after the spend is committed. An acceptor or relay requires both `Authorize`
and `Release`: verify the request, atomically consume the credential and commit
the lease before returning allow. Releasing a lease must never unspend it.
Publish each issuer record before distributing its invitation. To use SQLite
for these operations, import the [optional adapter](adapters/sqlite/README.md).

## Public API

### One-shot client

```go
artifact, err := flowersec.ParseArtifact(encoded)
lease, err := flowersec.NewArtifactLease(artifact, commitSpend)
rpcHandlers := flowersec.NewRPCHandlers()
err = rpcHandlers.HandleRequest(typeID, rpcHandler)
err = rpcHandlers.HandleNotification(notificationID, notificationHandler)
session, err := flowersec.Connect(ctx, lease, flowersec.ConnectorOptions{
    TrustRoots: trustRoots,
    Origin: "https://app.example",
    RPCHandlers: rpcHandlers,
})
metadata, err := flowersec.NewStreamMetadata(map[string]any{"request_id": "req-1"})
stream, err := session.OpenStream(ctx, "example", metadata)
```

### Long-lived client

```go
rpcHandlers := flowersec.NewRPCHandlers()
_ = rpcHandlers.HandleRequest(typeID, rpcHandler)
controller, err := flowersec.NewConnectionController(source, flowersec.ConnectionControllerOptions{
    Connector: flowersec.ConnectorOptions{
        TrustRoots: trustRoots,
        Origin: "https://app.example",
        RPCHandlers: rpcHandlers,
    },
})
controller.Start(ctx)
snapshot := controller.Snapshot()
```

The same frozen handler definition is installed in every new Session. Each
generation has a fresh router and old Session operations are never replayed.

For the complete durable `ArtifactLease` spend workflow, see the
[Go cookbook](example_client_test.go). The spend record must be committed
before the connector can send connection credentials.

### Accepted server Session

```go
handlers, err := flowersec.NewSessionHandlers(flowersec.SessionHandlerOptions{})
err = handlers.HandleRequest(typeID, rpcHandler)
err = handlers.HandleNotification(notificationID, notificationHandler)
err = handlers.HandleStream("files/read", streamHandler)
acceptor, err := flowersec.NewAcceptor(flowersec.AcceptorOptions{
    AllowedOrigins: []string{"https://app.example"},
    Authorize: authorizeRuntime,
    Release: releaseLease,
    ResolveHandlers: func(context.Context, controlplane.RuntimeAuthorizationRequest) (*flowersec.SessionHandlers, error) {
        return handlers, nil
    },
    OnSession: func(ctx context.Context, session flowersec.Session, channelID string) error {
        _, err := session.WaitTermination(ctx)
        return err
    },
})
httpServer, err := flowersec.NewWebSocketHTTPServer(flowersec.WebSocketHTTPServerOptions{
    Handler: acceptor.Handler(), TLSConfig: tlsConfig,
})
listener, err := net.Listen("tcp", ":8443")
go httpServer.Serve(listener)
```

Returning from `OnSession` ends the accepted session. Wait for termination when
the registry serves all application traffic. The Acceptor
creates a fresh RPC router and owns `SessionHandlers.Serve(...)` for each
accepted Session. `Handler()` is intentionally fail-closed when installed on a
caller-owned `http.Server`; `NewWebSocketHTTPServer(...)` owns the TLS boundary,
forces TLS 1.3 only, and disables session tickets before the first handshake.

An application that already owns an authenticated numeric-loopback HTTP
bridge may use `Issuer.IssuePrivateLoopbackDirect(...)` together with
`Acceptor.PrivateLoopbackHandler(...)`. This is the separate
`flowersec-private-loopback/1` profile: it requires `/flowersec/v5/direct`, exact
same-origin loopback requests, and an application authorization callback
before WebSocket upgrade. It does not add a TLS mode to `flowersec/5` or
weaken `Acceptor.Handler()`.

The complete boundary is documented in the
[private loopback profile](../docs/PRIVATE_LOOPBACK_V1.md).

For application streams on any established connector or accepted Session, use
`NewStreamHandlers(...)`, register handlers with `HandleStream(...)`, and run
`Serve(...)` under the Session owner's context. The same bounded dispatcher is
composed by `SessionHandlers`.

Additional server runtimes use the same server registry:

```go

tunnelListener := flowersec.NewWebSocketTunnelListener()
tunnel, err := flowersec.NewTunnelRuntime(flowersec.TunnelRuntimeOptions{
    AllowedOrigins: []string{"https://app.example"},
    Listeners: []flowersec.TunnelListener{tunnelListener},
    IngressEndpoints: map[flowersec.TunnelListener]string{tunnelListener: "wss://relay.example/flowersec/v5/tunnel"},
    Authorize: authorizeTunnelRuntime,
    Release: releaseLease,
})
httpServer, err := flowersec.NewWebSocketHTTPServer(flowersec.WebSocketHTTPServerOptions{
    Handler: tunnel.Handler(), TLSConfig: tlsConfig,
})
listener, err := net.Listen("tcp", ":8443")
go httpServer.Serve(listener)

proxy, err := flowersec.NewProxyServer(flowersec.ProxyServerOptions{
    Upstream: upstreamURL,
})
err = proxy.RegisterStreamHandlers(handlers)

streamHandlers, err := flowersec.NewStreamHandlers(flowersec.StreamHandlerOptions{})
err = proxy.RegisterStreamHandlers(streamHandlers)
```

RPC and notification registrations share one nonzero uint32 namespace. Consuming
a registry freezes it; later registrations return `ErrHandlerRegistryFrozen`.
Stream kinds contain 1 through 128 canonical UTF-8 bytes, reject leading or
trailing Unicode whitespace, controls, and unassigned scalars, and reserve the
Flowersec-reserved RPC names.
`NewStreamMetadata(...)` validates and
defensively copies metadata before a stream is opened. Handler and connection
state remain private, and public failures are bounded `ConnectError` and
`SessionError` values.

The executable `ExampleConnect` compiles the complete consumer lifecycle,
including an atomically created and synchronized durable spend record. Reusing
the record key fails closed; the record contains no artifact or key material.

An omitted `ConnectorOptions.ConnectTimeout` uses the shared ten-second default. `ConnectorOptions.Origin` may be empty when the artifact uses WSS or raw QUIC; a non-empty absolute HTTP(S) origin registers WebTransport eligibility, whose secure dial path still requires HTTPS. Go enforces CA and pin policies from each v5 candidate. A nil `ConnectorOptions.TrustRoots` uses platform roots for CA candidates, while deployment-provided roots support private CAs; pin candidates use the declared active leaf-certificate SHA-256 set as the sole identity decision. Invalid connector inputs and options are returned as `ConnectError` values. `RPCError.Message` is optional; `RPCError.MessagePresent` distinguishes an explicitly empty message from an omitted message. `Session.WaitTermination(...)` is the sole public termination waiting entrypoint and returns a redacted `SessionTermination` with the stable close reason; cancellation of the wait is returned separately. A long-lived connection uses `NewConnectionController(...)` with a refreshable `ArtifactSource`; every attempt acquires a fresh lease and establishes a new one-shot `Session`. Its structured decisions are `terminal`, `retryable`, or an absolute `retry_after` deadline. `RetryNow` only wakes the current wait, and streams, RPCs, and writes from a terminated session are never migrated or replayed.

## Supported Connections

The Go SDK supports WebSocket, raw QUIC, and WebTransport across H4: direct
endpoint dial, client and server endpoint tunnel dial, direct listen, and
tunnel listener pairing. `NewTunnelRuntime(...)` composes
`NewWebTransportTunnelListener(...)` for opaque paired stream and datagram
forwarding. These production-backed direct and tunnel paths make Go the H4
runtime that claims the complete `webtransport-server` profile. The SDK provides
the direct-only `NewAcceptor` for application-owned
server sessions, the separate `NewTunnelRuntime` for opaque tunnel pairing and
forwarding, and `NewProxyServer` for bounded browser HTTP/WebSocket proxy
handling. A tunnel runtime never owns a `Session`, application handler, or E2EE
PSK.

## Server Control Plane

Go service control planes use `github.com/floegence/flowersec/flowersec-go/v8/controlplane` to issue direct artifacts or complementary tunnel pairs and to validate `flowersec-runtime` authorization callbacks. Endpoint sets, issued artifacts, authorization records, runtime requests, and responses are opaque. Artifact and record bytes cross only explicit serialization methods; the caller owns permissions, placement, durable one-time lease state, and upstream selection.

See the executable `controlplane.ExampleIssuer_IssueTunnelPair` example for artifact delivery and authorization-record persistence. The package exposes opaque endpoint, issuance, authorization-record, and runtime callback types.

To forward an existing TCP application through an authenticated direct session without writing a Go host, see [Deploy a direct TCP client](../docs/RUNTIME_DEPLOYMENT.md).

## Connection Notes

Direct and relayed connections return the same `Session`. WebSocket, raw QUIC,
and WebTransport are selected internally for either artifact-bound direct or
tunnel path when the candidate and runtime capability match. The SDK keeps
credentials, routing, and transport state out of the application API.

## Verify

```bash
go test ./...
```

See the [API contract](../docs/API_CONTRACT.md), [Transport v5 architecture](../docs/TRANSPORT_V5_ARCHITECTURE.md), [threat model](../docs/THREAT_MODEL.md), and [error model](../docs/ERROR_MODEL.md).

## Explicit HTTPS egress

Set `ConnectorOptions.HTTPSProxy` to an `egress.NewHTTPSProxy` instance when all
connections must use one HTTPS CONNECT proxy. The proxy TLS configuration may
include a client certificate; destination TLS and signed artifact policy remain
unchanged. Unsupported carriers are excluded before attempting a connection, and
proxy failure never falls back to direct access. Use the same instance's
`HTTPTransport()` for application-owned HTTPS bootstrap requests. Applications
continue to own HTTP redirect policy and transport cleanup. See
[the public contract](../docs/API_CONTRACT.md#explicit-go-https-egress).

### Direct listener identity

`AcceptorOptions.IngressEndpoints` binds a registered Direct listener to its
public candidate URL. Set it when using port translation, virtual hosting,
wildcard certificates, or an advertised address different from the bound
socket. Otherwise admission uses the local port and IP, a loopback alias, or
the single DNS name on the presented certificate matching SNI. A request Host
header alone never selects the listener identity. HTTP Direct and private
loopback use their dedicated issuance and handler APIs; the authorization
record must match the receiving profile before the host consumes it.
