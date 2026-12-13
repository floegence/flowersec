# Flowersec 8 Public API Contract

## Application-authenticated tunnels

See the [tunnel wire profile](TUNNEL_AUTH_V1.md) for the artifact, handshake and record conventions.

`flowersec-tunnel-auth/1` lets an application pin its peer independently of the tunnel issuer. The application supplies the local identity and trusted peer key to the SDK. An admitted relay forwards the three handshake messages. The endpoints derive and confirm fresh session keys before exposing the ordinary `Session` interface. The application owns key distribution, any QR or link presentation, user sign-in, and RPC authorization. A responder-only connection authenticates the responder and leaves the initiator anonymous to the responder. Mutual mode authenticates both configured keys. Possession of an admission token alone proves neither identity.

| Endpoint | Application-selected inputs | Admission client carriers |
| --- | --- | --- |
| Go and Rust | Initiator or responder, responder-only or mutual, suite 1, 2 or 3 | WSS, raw QUIC, WebTransport |
| TypeScript on Node | Same inputs | WSS, native raw QUIC, opt-in native WebTransport |
| TypeScript in browsers | Same inputs | WSS, runtime-supported WebTransport |
| Swift on Apple | Same inputs, suite 3 requires macOS 26 or iOS 26 | WSS |

**Issuing a pair.** Call `controlplane.Issuer`'s `IssueAuthenticatedTunnelPair` with `controlplane.AuthenticatedTunnelIssueOptions` and `controlplane.AuthenticatedTunnelSessionOptions`. Select the `controlplane.TunnelAuthMode` with `controlplane.TunnelAuthResponder` or `controlplane.TunnelAuthMutual`. `controlplane.IssuedAuthenticatedTunnelPair` contains one `controlplane.IssuedAuthenticatedTunnelArtifact` per leg. Deliver its `ArtifactJSON` to that endpoint over a private channel and persist its `controlplane.AuthenticatedTunnelRecord` against its namespaced lookup key. The tokens are independent single-use bearer credentials. Store and consume them atomically. The relay uses `controlplane.ParseAuthenticatedTunnelRequest`, `controlplane.ParseAuthenticatedTunnelRecord` and `controlplane.AuthorizeAuthenticatedTunnelRuntime` for its authenticated authorization callback.

Use the parsed `controlplane.AuthenticatedTunnelRequest`'s `LookupKey()` to find the corresponding record before authorizing the leg.

**Selecting the relay.** Configure the WSS ingress at `flowersec.WebSocketTunnelAuthPath` with subprotocol `flowersec.tunnel-auth.v1`. `flowersec.NewAuthenticatedRawQUICTunnelListener` selects ALPN `flowersec-tunnel-auth/1`. `flowersec.NewAuthenticatedWebTransportTunnelListener` serves `/flowersec/webtransport/tunnel-auth/v1`. The two legs may select different carriers. Route by the selected profile throughout admission, pairing, handshake and records.

**Configuring endpoints.** Obtain a `flowersec.EndpointIdentity` with `flowersec.GenerateEndpointIdentity` or `flowersec.ImportEndpointPrivate`. Import a trusted `flowersec.EndpointPublicKey` with `flowersec.ImportEndpointPublic`. Construct `flowersec.TunnelAuth` using `flowersec.NewTunnelAuthInitiator`, `flowersec.NewTunnelAuthResponder`, `flowersec.NewTunnelAuthMutualInitiator` or `flowersec.NewTunnelAuthMutualResponder`. Load the peer key through the application's independent trust source. If the same service can substitute both the ticket and the trusted key, it can substitute an endpoint.

**Connecting.** `flowersec.ParseTunnelAuthArtifact` returns a `flowersec.TunnelAuthArtifact`. Wrap it in a `flowersec.TunnelAuthLease` using `flowersec.NewTunnelAuthLease` or `flowersec.NewTunnelAuthLeaseWithRetirement` and the application's durable spend callback. Pass the lease, auth, and `flowersec.TunnelAuthOptions` to `flowersec.ConnectAuthenticatedTunnel`. Pin the expected channel or audience when reusing an identity across environments. Select one suite for the entire attempt. For reconnects pass a `flowersec.TunnelAuthArtifactSource` and `flowersec.TunnelAuthControllerOptions` to `flowersec.NewAuthenticatedTunnelController`. Keep identity and policy fixed while refreshing the tickets. Authentication failure (`flowersec.ConnectEndpointAuthFailed`) and a missing required crypto capability (`flowersec.ConnectEndpointAuthUnsupported`) are terminal.

Relay TLS authenticates the ingress. The end-to-end guarantee relies on RFC 9180 Base or Auth with X25519 and a separate fresh X25519, P-256 or X-Wing exchange. The relay and issuer observe routing, timing and sizes. Either can interrupt a connection. Compromise of a static recipient key affects future impersonation resistance, including sender impersonation to that recipient in HPKE Auth. Historical confidentiality depends on the ephemeral exchange. Suite 3 gives hybrid key establishment with classical identity authentication.

## PSK-based v5 key exchange

The initiator chooses classic (default), hybrid required, or hybrid preferred
for each connection. Request a dedicated hybrid grant from the issuer for
either hybrid mode. In Go, set `controlplane.SessionOptions.HybridKeyExchange`
when issuing it and `ConnectorOptions.KeyExchange` when dialing. Its type is
`flowersec.KeyExchangeMode`. Select `flowersec.KeyExchangeClassic`,
`flowersec.KeyExchangeHybridRequired`, or `flowersec.KeyExchangeHybridPreferred`.
Implement `flowersec.KeyExchangeArtifactSource` to issue the requested grant.
The error code for a verified refusal is `flowersec.ConnectHybridUnavailable`. Enable
`EnableHybridKeyExchange` on a direct acceptor or on the connecting tunnel
responder. An upgraded responder with the option off authenticates its refusal
using the grant PSK. A one-shot connection returns `hybrid_unavailable` after
verifying that response. A static grant can be spent only once.

A preferred-mode controller can request a fresh classic grant from its source
after an authenticated refusal. Grant the same channel, endpoints, application
scope, candidates and TLS policy, a new PSK and fresh single-use credentials.
Issue a new paired rendezvous group for tunnel fallback. Each attempt counts
toward the existing acquisition budget. After a successful classic fallback,
the next connection starts in the configured hybrid mode again. Use the
session's actual hybrid status for display (`flowersec.SessionUsesHybridKeyExchange`
in Go). The handshake adds 2,272 raw key-share bytes compared with suite 1
and uses the existing three handshake messages and symmetric record layer.
Swift initiators require X-Wing support on Apple platforms (iOS 26 or macOS
26 and later). The client checks this requirement before claiming its grant.

`flowersec.NewRotatingConnectionController(...)` accepts a refreshable artifact source and `flowersec.SessionRotationOptions`. Start it and wait for the initial session. At the start of each operation call `flowersec.ConnectionController.AcquireSession(...)`. Hold the returned release function until the response body, upgrade or bidirectional stream finishes. The operation stays on its acquired session through a generation change. A single scheduler opens the successor using a fresh authorization for the same relationship. `Ready` can confirm application readiness before publishing the successor. `Drain` joins remote work after the last local release. A tunnel deployment must supply both callbacks and a freshly issued rendezvous group for both legs. Both callbacks must honor cancellation. `MinimumRemaining` defaults to 4,096, `SetupBudget` to ten seconds, and a zero `DrainTimeout` permits natural completion. A finite drain deadline closes the old session and delivers its real outcome to its owners.

Flowersec exposes opaque artifacts, carrier-neutral one-shot connection functions, sessions, RPC, byte streams, and an optional `ConnectionController` for long-lived connections. Applications cannot inspect candidates, selected carriers, Yamux, QUIC handles, wire frames, credentials, keys, endpoint identities, logical stream IDs, or spend ledgers.

The source tree defines the Flowersec 8 SDK contract over Transport v5. The
wire is strict and fail-closed: artifacts, candidates, TLS policy, FSB5/FSA5,
and the frame family are versioned. Production artifacts use WSS, QUIC, or
HTTPS carriers; there is no version negotiation, protocol fallback, or CA/pin downgrade. TLS policy
is part of candidate identity, canonicalization, candidate-set hashing, and
admission binding.

Across all four SDKs, an omitted public connection timeout uses the shared ten-second default from `stability/sdk_defaults.json`. The portable core is artifact/lease lifecycle, one-shot connection, authenticated sessions and reliable streams with construction-validated metadata, outbound RPC call/notify, redacted connection/session errors, and the optional single-owner `ConnectionController`. SDK profiles add runtime and carrier capabilities; language conveniences improve syntax and typing without changing wire semantics.

The browser proxy entry `connectRotatingProxyBrowser(source, options)` accepts a refreshable direct artifact source and returns `{ runtime, dispose }`. It checks the channel, listener audience and authenticated application scopes on each acquisition. HTTP requests and WebSocket streams select their session when opening. An existing upload or response keeps its generation through both directions of the stream. `minimumRemaining`, `setupBudgetMs` and `drainTimeoutMs` default to 4,096 IDs, 10 seconds and 60 seconds respectively. After the drain deadline a long-lived operation observes its actual termination. The source must grant the same upstream relationship and authorize the temporary overlap of two physical sessions. A static invite uses `connectProxyBrowser`.

Swift provides the `ConnectionController` initializer with `rotationMinimumRemaining` and `drainTimeout`. Run the entire business operation inside `withSession`, including consuming the response. For a tunnel, supply cancellation-aware `ready` and `drained` callbacks backed by the authenticated endpoint control channel. Rust direct clients can enable `ConnectionControllerOptions::with_direct_rotation` and use `ConnectionController::with_session` in the same way. Both SDKs use the configured remaining ID threshold. Allow enough IDs for peak allocations during credential delivery and setup. A threshold of 20,000 allows twenty seconds at 1,000 allocations per second. Existing sessions and streams retain their own identity across a handover.

The runtime registry lists portable capabilities and explicit reasons for
unsupported combinations. The [wire contract](TRANSPORT_V5_WIRE.md) binds
the artifact, TLS, admission, and handshake encodings. Shared vectors let
each implementation check these encodings; interoperability tests connect
real SDK endpoints.

### Writing portable handlers

Both Swift `withSession` and Rust `with_session` select the current session for one operation. When rotation is enabled, its drain owner keeps the old generation available to that operation until completion or the configured deadline. Rust `with_session_result` also preserves application-defined error types implementing `From<SessionError>`.

| Delivery intent | Go | TypeScript | Swift | Rust |
| --- | --- | --- | --- | --- |
| Requests only | `HandleRequest` | `handleRPC` | `register` with `acceptsNotifications: false` | Implement `RpcHandler::call` and use the default `notify` |
| Notifications only | `HandleNotification` | `handleNotification` | `registerNotification` | `handle_notification` |
| Both | `HandleRPC` | `handleRPC` with `{ acceptsNotifications: true }` | `register` | Implement both `RpcHandler::call` and `RpcHandler::notify` |

Use `flowersec.RPCHandlers.HandleRequest(...)` for a Go endpoint and `flowersec.SessionHandlers.HandleRequest(...)` for an accepted session. A notification never produces a response. Use a request for work whose outcome the sender must observe. When the encoded response exceeds the sender's frame limit, a server returns a 413 application error if the error fits. It executes the handler once.

For invitations with multiple ingresses, specify the intended ingress explicitly when an application requires identical routing across SDKs. Rust can select among signed candidates when an ingress is omitted. Register durable inbound handlers in connector options. Reinstall session-owned subscriptions for each new generation and let the application decide whether an interrupted operation can safely be retried.

| Capability layer | Contract | Go | TypeScript | Swift | Rust |
| --- | --- | :---: | :---: | :---: | :---: |
| `portable_core` | Artifact/lease, one-shot connect, session, reliable streams with validated metadata, RPC call/notify, redacted errors, optional connection controller | Yes | Yes | Yes | Yes |
| `sdk_profile` | Carrier/profile capabilities, unreliable messages, or runtime-owned acceptance | WSS, raw QUIC, WebTransport, direct Acceptor, opaque TunnelRuntime | Browser WSS/WebTransport; Node WSS, raw QUIC, opt-in WebTransport (`draft02`), direct Acceptor, opaque TunnelRuntime | Apple WSS endpoints, direct listener, opaque WSS relay | WSS, raw QUIC, opt-in WebTransport (`draft02`), direct Acceptor, opaque TunnelRuntime |
| `language_convenience` | Language-native additions | Inbound handlers | Generic RPC results and subscriptions | `Codable` RPC | `RpcPeerExt::call_typed` |

Portable core, accepted-session lifecycle, control-plane issuance/authorization, connection control, RPC/stream lifecycle, and published consumer workflows require same-semantic public entries in every applicable SDK. An unsupported tuple records a stable reason and no executable test ID; supported tuples name their production entrypoint and focused test ID. The protocol carrier set is not a promise that every SDK exposes every carrier; each listener and connector profile declares only exact production-backed tuples.

The named deployment profiles are `native-server-core` for Go, Rust, and
Node.js; `browser-client` for TypeScript browser clients; `apple-client` for
Swift clients on Apple platforms; and `webtransport-server`, claimed by Go.
Node and Rust use draft02 for direct connections and tunnel legs. Each listener
checks the CONNECT authority, path and Origin. TLS and CONNECT do not replace
Flowersec admission. Go clients use a different CONNECT protocol: issue an
explicit raw QUIC route when a Go endpoint dials a Rust or Node listener,
including a tunnel ingress. This is not WebTransport interoperability.

In Node, install `@floegence/flowersec-node-native` alongside
`@floegence/flowersec-core` for raw QUIC or WebTransport. The native wrapper
loads its matching optional platform package. Pass `webTransport: true`
and a canonical HTTP(S) `origin` to `connect` or
`createConnectionController`. A custom TCP `connectionPath` excludes native
carriers. A `createAcceptor` or `createTunnelRuntime` listener selects
`carrier: "webtransport"` and a nonempty `allowedOrigins` list. Installing the
addon or setting `origin` alone does not opt a Node client into WebTransport.
In Rust, use `ConnectorOptions::with_webtransport_origin(origin)` and configure
direct or tunnel listeners with `WebTransportListenerPolicy::new(host, origins)`.

The native server profile records WebSocket and raw
QUIC endpoint-client, direct-server, and opaque-tunnel runtime capabilities in
all three languages. Its 18 tuples are aggregate capabilities, six per native
runtime, rather than pairwise interoperability results. Go's H4 profile binds
its WebTransport direct server and tunnel runtime, including encrypted
DATAGRAM forwarding, to production-adapter tests. Profiles select carrier adapters; they never select a different
Flowersec application wire. The separate interoperability matrix declares 18
direct and 18 tunnel coordinates. Its release gate requires the 10 direct cells
and 14 pairwise tunnel cells that include Go. Four additional WSS client profiles
cover Swift and browser TypeScript against Go over direct and tunneled paths.

The separate `flowersec-private-loopback/1` product-private profile is not a
deployment capability registry entry and does not extend the closed
`flowersec/5` TLS policy. Its complete security and wire boundary is documented
in `docs/PRIVATE_LOOPBACK_V1.md`.

Trust-root sourcing is policy-specific. CA candidates use platform roots or
deployment-provided private roots. Pin candidates use only the complete leaf
DER SHA-256 pin set and never fall back to CA. Browser WebTransport passes only
active pins through the production `serverCertificateHashes` API; Browser
WebSocket is CA-only. Native adapters enforce the v5 TLS profile and declare
unsupported tuples when they cannot do so. None of these choices changes the
shared ten-second default connection timeout.

Browser JavaScript cannot inspect the peer leaf SPKI or independently prove
P-256-only. Browser WebTransport may accept another non-RSA algorithm according
to browser policy, so an endpoint requiring P-256-only has no cross-runtime
profile or interoperability guarantee through JavaScript. The SDK does not
claim that JavaScript verified P-256-only; deployments requiring that proof use
a native verifier or an explicitly browser-supported profile.

Every production CA-mode TLS connector validates both the certificate chain and the requested target identity; an untrusted root or hostname/IP mismatch fails closed. Pin mode instead uses only the complete leaf DER hashes authorized by the artifact, while still enforcing the certificate profile and the TLS private-key proof; it never adds or falls back to CA chain or hostname authorization. Test-only roots are supplied explicitly by acceptance fixtures or the browser test runner. No production connector has an insecure verification fallback.

The public contract is split into four layers. The portable core is the shared artifact, lease, one-shot connector, session, RPC, and stream model implemented by every SDK. An optional `ConnectionController` is the sole Flowersec long-lived connection owner above a refreshable artifact source. Each SDK profile records runtime-owned carrier support, listener support, and platform trust constraints. A language convenience is an ecosystem-specific API shape layered on top of the portable core, not a promise that every SDK exposes the same syntax. Retry decisions are structured as `terminal`, `retryable`, or an absolute `retry_after` deadline. The public connection, session, controller, and unreliable-message codes are frozen cross-language values; only application-defined RPC error-code taxonomies remain SDK-local. Unversioned artifact, lease, connector, error, and controller names are the only current public entrypoints.

## Authenticated invitation exchange

The Go-only enrollment API exposes `flowersec.InvitationCode`, `flowersec.NewInvitationCode`,
`flowersec.DeriveInvitationCode`, `flowersec.ParseInvitationCode`, `flowersec.ErrInvalidInvitationCode`,
`flowersec.InvitationExchangeOptions`, `flowersec.InvitationExchangeHandlerOptions`,
`flowersec.ExchangeInvitation`, `flowersec.NewInvitationExchangeHandler`,
`flowersec.InvitationExchangeError`, and `flowersec.RejectInvitationExchange`. This separate WSS
profile authenticates descriptor delivery with a high-entropy invitation. It
does not extend the portable Session or ordinary CA/pin connector contract.
See [INVITATION_EXCHANGE_V1.md](INVITATION_EXCHANGE_V1.md) for the complete
credential, TLS, transcript, application-ownership, and resource boundary.

## Product-private loopback adapter

`flowersec.PrivateLoopbackForward` binds the authenticated browser bridge authority to the receiving loopback listener for one private handler.

The Go server surface adds `flowersec.PrivateLoopbackHandlerOptions` and
`flowersec.Acceptor.PrivateLoopbackHandler()`. The Go control plane exposes
`controlplane.PrivateLoopbackProfile`,
`controlplane.PrivateLoopbackIssueOptions`,
`controlplane.Issuer.IssuePrivateLoopbackDirect(...)`, and the opaque
`controlplane.IssuedPrivateLoopbackArtifact`. Its only delivery and durable
authorization boundaries are
`controlplane.IssuedPrivateLoopbackArtifact.ArtifactJSON()`,
`controlplane.IssuedPrivateLoopbackArtifact.AuthorizationRecord()`, and
`controlplane.IssuedPrivateLoopbackArtifact.LookupKey()`; its
`controlplane.IssuedPrivateLoopbackArtifact.String()`,
`controlplane.IssuedPrivateLoopbackArtifact.GoString()`, and
`controlplane.IssuedPrivateLoopbackArtifact.MarshalJSON()` representations are
redacted.

The TypeScript browser entrypoint exposes the runtime values
`PRIVATE_LOOPBACK_PROFILE_V1`, `PrivateLoopbackArtifactErrorV1`,
`parsePrivateLoopbackArtifactV1(...)`,
`createPrivateLoopbackArtifactLeaseV1(...)`,
`connectPrivateLoopbackV1(...)`, and
`createPrivateLoopbackConnectionControllerV1(...)`. Its opaque types are
`PrivateLoopbackArtifactV1`, `PrivateLoopbackArtifactLeaseV1`,
`PrivateLoopbackArtifactSourceV1`,
`PrivateLoopbackArtifactSourceResultV1`,
`PrivateLoopbackSessionOptionsV1`, and
`PrivateLoopbackConnectionControllerOptionsV1`.

These APIs accept only the explicit private envelope and exact numeric-loopback
origin. Ordinary connectors continue to reject it, and the dedicated
controller preserves the existing attempt, cancellation, timeout, backoff,
lease, and replacement-session semantics.

## Explicit public HTTP direct adapter

The Go server surface adds `flowersec.HTTPDirectHandlerOptions` and
`flowersec.Acceptor.HTTPDirectHandler()`. The Go control plane exposes
`controlplane.HTTPDirectProfile`,
`controlplane.HTTPDirectIssueOptions`,
`controlplane.Issuer.IssueHTTPDirect(...)`, and the opaque
`controlplane.IssuedHTTPDirectArtifact`. Its only delivery and durable
authorization boundaries are
`controlplane.IssuedHTTPDirectArtifact.ArtifactJSON()`,
`controlplane.IssuedHTTPDirectArtifact.AuthorizationRecord()`, and
`controlplane.IssuedHTTPDirectArtifact.LookupKey()`; its
`controlplane.IssuedHTTPDirectArtifact.String()`,
`controlplane.IssuedHTTPDirectArtifact.GoString()`, and
`controlplane.IssuedHTTPDirectArtifact.MarshalJSON()` representations are
redacted.

The TypeScript browser entrypoint exposes the runtime values
`HTTP_DIRECT_PROFILE_V1`, `HTTPDirectArtifactErrorV1`,
`parseHTTPDirectArtifactV1(...)`,
`createHTTPDirectArtifactLeaseV1(...)`,
`connectHTTPDirectV1(...)`, and
`createHTTPDirectConnectionControllerV1(...)`. Its opaque types are
`HTTPDirectArtifactV1`, `HTTPDirectArtifactLeaseV1`,
`HTTPDirectArtifactSourceV1`,
`HTTPDirectArtifactSourceResultV1`,
`HTTPDirectSessionOptionsV1`, and
`HTTPDirectConnectionControllerOptionsV1`.

These APIs accept only `flowersec-http-direct/1` and an exact same-origin HTTP
endpoint on localhost or a canonical IP address. HTTP must be explicitly
selected; TLS failures never select this profile. The private-loopback
profile remains loopback-only and application-token admitted.

`flowersec.HTTPDirectServerOptions` and `flowersec.NewHTTPDirectServer(...)`
compose this explicit handler with an `ApplicationHandler` on one HTTP port.
The existing TLS server also accepts an `ApplicationHandler` on its TLS port.
Its optional `WebSocketHTTPServerOptions.AuthorizeWebSocketRequest` callback
adds application-owned request admission for the direct and tunnel paths before
upgrade or session authorization. A rejection returns HTTP 403; application
routes are unaffected. A nil callback preserves existing admission behavior.
The callback can only restrict admission: TLS policy, configured Origin policy,
and session authorization remain independently required. It does not change
the transport protocol or the carrier-neutral Acceptor interface.

For TLS pass-through with port translation, `WebSocketHTTPServerOptions.DirectIngressAliases`
can supply additional exact public WSS URLs from trusted configuration for that
server only. Other servers sharing the Acceptor retain their own ingress policy
and share its admission limit. Aliases cannot override a fixed Acceptor ingress;
they do not replace request authority, TLS certificate, or candidate validation.

For a TLS direct listener, `BindDirectRequest` can verify application identity
on the actual upgrade before Origin checking. It runs within the Acceptor's
admission capacity. Use the admission context for bounded verification and the
read-only request context as the parent of the returned session lifetime.
Origin checking, credential authorization, handler resolution and the accepted
session receive the bound values. Revocation and listener shutdown cancel the
session. The optional release runs on every exit after binding, including
rejected Origins. The original request authority, Origin, TLS identity, and
direct candidate checks still apply.

`AcceptorOptions.CheckOrigin` optionally evaluates the current application
Origin policy for each direct TLS WebSocket upgrade. It is mutually exclusive
with static `AllowedOrigins` and must be safe for concurrent calls. Rejected
Origins return HTTP 403. TLS, protocol, application admission, and artifact
session authorization remain independently required. Updating Origin policy
does not terminate sessions that are already established.

Both reserve the direct and tunnel protocol paths and preserve server-owned
connection shutdown. See `docs/HTTP_DIRECT_V1.md` for the admission and security
contract. Standard v5 connectors remain TLS-only.

## Go

Applications import `github.com/floegence/flowersec/flowersec-go/v8`, conventionally named `flowersec`. The Go SDK uses the `flowersec/5` session protocol.

`flowersec.Artifact.LookupKey()` identifies the credential in the host's spend history without exposing it. From an inbound RPC handler, `flowersec.RPCChannelID(...)` looks up the admitted channel ID in the request context. Each peer sets `flowersec.RPCFrameLimits` for its own reads and writes: a zero limit means 1 MiB, and each limit applies to the encoded envelope before its four-byte length prefix is added. `flowersec.SessionInventory(...)` reports whether a session is active and how many encrypted streams it owns, including RPC streams. Check the final `ok` result before interpreting the counts.

- Artifact lifecycle: `flowersec.Artifact`, `flowersec.ArtifactLease`, `flowersec.ParseArtifact(...)`, `flowersec.NewArtifactLease(...)`, `flowersec.NewArtifactLeaseWithRetirement(...)`, and `flowersec.ErrInvalidArtifact`. The retirement-aware constructor gives an artifact source an explicit cleanup boundary when cancellation wins before spend.
- Connection: `flowersec.ConnectorOptions`, `flowersec.Connect(...)`, `flowersec.ConnectError`, and `flowersec.ConnectErrorCode`. Optional `ConnectorOptions.RPCHandlers` freezes a reusable `flowersec.RPCHandlers` request/notification definition before session establishment; each one-shot connection and Controller generation creates a fresh RPC router from that definition. Invalid artifacts and options are returned as redacted `flowersec.ConnectError` values. `ConnectorOptions.Origin` may be omitted for artifacts that use non-WebTransport carriers; a non-empty value must be an absolute HTTP(S) origin.
- Session values: `flowersec.Session`, `flowersec.SessionTermination`, `flowersec.StreamMetadata`, `flowersec.NewStreamMetadata(...)`, `flowersec.EmptyStreamMetadata()`, `flowersec.StreamMetadata.Values()`, `flowersec.ErrInvalidMetadata`, `flowersec.ByteStream`, `flowersec.IncomingStream`, and `flowersec.RPCPeer`. `SessionTermination.Error` is a required `flowersec.SessionError` value; cancellation of the wait is returned separately.
- Streams: `flowersec.ByteStream.Read(...)`, `flowersec.ByteStream.Write(...)`, `flowersec.ByteStream.Close()`, `flowersec.ByteStream.Kind()`, `flowersec.ByteStream.TerminalError()`, `flowersec.ByteStream.CloseWrite()`, and `flowersec.ByteStream.Reset()`. `CloseWrite` is the only graceful stream FIN operation and preserves the receive direction. `CloseWrite` is idempotent after a successful FIN. `Reset` aborts both directions. `Close` releases a clean FIN exchange without resetting it; otherwise it resets both directions. A failed write makes that stream terminal because its wire commit boundary is no longer reusable; unrelated streams remain live.
- RPC: `flowersec.RPCPeer.Call(...)`, `flowersec.RPCPeer.Notify(...)`, `flowersec.RPCPeer.OnNotify(...)`, and sanitized application `flowersec.RPCError` values.
- Inbound serving: endpoint clients use `flowersec.RPCHandlers` from `flowersec.NewRPCHandlers()`, with `flowersec.RPCHandler` registrations through `flowersec.RPCHandlers.HandleRPC(...)` and `flowersec.RPCNotificationHandler` registrations through `flowersec.RPCHandlers.HandleNotification(...)`; it has no stream or serve API. Any established Session can use carrier-neutral `flowersec.StreamHandlers` from `flowersec.NewStreamHandlers(...)`, with bounded `flowersec.StreamHandlerOptions`, immutable `flowersec.StreamHandler` registrations through `flowersec.StreamHandlers.HandleStream(...)`, and lifecycle ownership through `flowersec.StreamHandlers.Serve(...)`. Accepted server Sessions use `flowersec.SessionHandlers` from `flowersec.NewSessionHandlers(...)` with `flowersec.SessionHandlerOptions`; that accepted-session configuration composes the same stream dispatcher with request and notification registration. Application stream kinds contain 1 through 128 canonical UTF-8 bytes, have no leading or trailing Unicode whitespace or control or unassigned scalars, and exclude Flowersec-reserved RPC names. RPC and notification registrations share one nonzero uint32 namespace. Consumption freezes a reusable definition; later registrations return `flowersec.ErrHandlerRegistryFrozen`, while repeated snapshot reads remain valid. A successful handler closes its write direction; a handler error or failed write close resets and closes only that stream, and unrelated dispatch continues. Notification failures remain isolated. Unhandled or excess streams are reset and closed. Invalid or duplicate registrations return `flowersec.ErrInvalidHandlerRegistration` or `flowersec.ErrHandlerAlreadyExists`. `flowersec.StreamHandlerRegistrar` is sealed to Flowersec registries. Registry string, debug, and JSON representations reveal no registration state.
- Accepted Session registries also provide `flowersec.SessionHandlers.HandleStream(...)`, `flowersec.SessionHandlers.HandleRPC(...)`, `flowersec.SessionHandlers.HandleNotification(...)`, and `flowersec.SessionHandlers.Serve(...)`; `flowersec.RPCHandlers.String()`, `flowersec.RPCHandlers.GoString()`, `flowersec.RPCHandlers.MarshalJSON()`, `flowersec.StreamHandlers.String()`, `flowersec.StreamHandlers.GoString()`, `flowersec.StreamHandlers.MarshalJSON()`, `flowersec.SessionHandlers.String()`, `flowersec.SessionHandlers.GoString()`, and `flowersec.SessionHandlers.MarshalJSON()` are redacted and reveal no registration state.
- Server acceptance: `flowersec.AcceptorOptions`, `flowersec.Acceptor`, `flowersec.NewAcceptor(...)`, `flowersec.Acceptor.Handler()`, and `flowersec.Acceptor.Serve(...)` own direct application Sessions. `flowersec.DirectListener`, `flowersec.RawQUICListenerOptions`, `flowersec.WebTransportListenerOptions`, `flowersec.NewWebSocketDirectListener()`, `flowersec.NewRawQUICDirectListener(...)`, and `flowersec.NewWebTransportDirectListener(...)` are the direct-only listener surface. `AcceptorOptions.ResolveHandlers` freezes one `flowersec.SessionHandlers` registry before Session establishment. `flowersec.TunnelListener`, `flowersec.TunnelRuntimeOptions`, `flowersec.TunnelRuntime`, `flowersec.NewTunnelRuntime(...)`, `flowersec.TunnelRuntime.Handler()`, `flowersec.TunnelRuntime.Serve(...)`, `flowersec.NewWebSocketTunnelListener()`, `flowersec.NewRawQUICTunnelListener(...)`, and `flowersec.NewWebTransportTunnelListener(...)` form the supported opaque relay boundary. `flowersec.WebSocketHTTPServerOptions`, `flowersec.WebSocketHTTPServer`, and `flowersec.NewWebSocketHTTPServer(...)` are required for standard TLS direct or tunnel WebSocket handlers; its `flowersec.WebSocketHTTPServer.Serve(...)`, `flowersec.WebSocketHTTPServer.ListenAndServe(...)`, `flowersec.WebSocketHTTPServer.Shutdown(...)`, and `flowersec.WebSocketHTTPServer.Close()` methods own lifecycle. The wrapper owns a private TLS clone, forces TLS 1.3 only, and disables session tickets before handshakes. Direct `Handler()` installation on a caller-owned `http.Server` fails closed. `flowersec.ErrInvalidAcceptor`, `flowersec.ErrInvalidTunnelRuntime`, and `flowersec.ErrInvalidWebSocketServer` are the construction failures. `flowersec.WebSocketDirectPath` and `flowersec.WebSocketTunnelPath` remain fixed wire paths.
- Server proxy application: `flowersec.ProxyServerOptions`, `flowersec.ProxyServer`, `flowersec.NewProxyServer(...)`, `flowersec.ProxyServer.RegisterStreamHandlers(...)`, `flowersec.ProxyServer.Close()`, and `flowersec.ErrInvalidProxyServer` provide the fixed-upstream HTTP and WebSocket counterpart to `@floegence/flowersec-core/proxy`. Registration is atomic on the sealed carrier-neutral `StreamHandlerRegistrar`; upstream selection, proxy wire framing, header filtering, body/frame limits, cancellation, and reset cleanup remain Flowersec-owned. `ProxyServer.Close()` cancels active upstream work, waits for handler cleanup, and makes previously registered handlers reject future dispatch.
- Optional unreliable messages: `flowersec.Session.UnreliableMessages()` returns the carrier-neutral `flowersec.UnreliableMessageChannel`; `flowersec.UnreliableMessageChannel.MaxMessageBytes()`, `flowersec.UnreliableMessageChannel.Send(...)`, and `flowersec.UnreliableMessageChannel.Receive(...)` use `flowersec.UnreliableSendOptions` and `flowersec.UnreliableSendStatus` without exposing DATAGRAM or carrier objects. Accepted sends and dropped sends are public outcomes. `flowersec.UnreliableMessageError` exposes only `unavailable`, `invalid_message`, `too_large`, `canceled`, `closed`, or `operation_failed` without mapping to session termination errors.
- Session lifecycle: `flowersec.Session.RPC()`, `flowersec.Session.OpenStream(...)`, `flowersec.Session.AcceptStream(...)`, `flowersec.Session.Rekey(...)`, `flowersec.Session.ProbeLiveness(...)`, `flowersec.Session.WaitTermination(...)`, and `flowersec.Session.Close()`.
- Long-lived connection: `flowersec.NewConnectionController(...)`, `flowersec.ConnectionController`, `flowersec.ConnectionControllerOptions`, `flowersec.ArtifactSource`, `flowersec.ArtifactSourceError`, `flowersec.RetryDisposition`, `flowersec.ConnectionState`, `flowersec.ConnectionFailure`, and `flowersec.ConnectionSnapshot`. `Start` is idempotent, `RetryNow` returns whether the current wait was woken, `Snapshot` exposes only the established one-shot session and core lifecycle fields, and `Close` cancels all controller-owned work. `flowersec.ConnectionController.WaitForSession(...)` is passive: it never starts the controller, returns an existing or newly established Session, and reports failed, closed, or canceled through `flowersec.ConnectionControllerError`. `flowersec.ConnectionSnapshot.Diagnostic()` and the error's `Diagnostic()` expose only state, attempt, failure phase/code, and retry disposition. `flowersec.ConnectionFailurePhase` is the closed `artifact`, `connect`, and `session` boundary, exposed by `flowersec.ConnectionFailure.Phase()` through `flowersec.ConnectionFailureArtifact`, `flowersec.ConnectionFailureConnect`, and `flowersec.ConnectionFailureSession` without changing the two-field `flowersec.ConnectionFailure` layout.
- Redacted failures: `flowersec.ConnectError.Error()`, `flowersec.ConnectError.Unwrap()`, `flowersec.ConnectError.Is(...)`, `flowersec.ConnectError.Code()`, `flowersec.ConnectErrorCode.String()`, `flowersec.SessionError`, `flowersec.SessionErrorCode`, `flowersec.SessionError.Error()`, `flowersec.SessionError.Unwrap()`, `flowersec.SessionError.Code()`, and `flowersec.RPCError.Error()`.
- Controller ownership: `flowersec.NewConnectionController(...)` accepts only a refreshable `ArtifactSource`, never a bare lease. `RetryNow` wakes the existing wait, `Close` cancels the single scheduler and current session, and a replacement session never inherits streams, RPCs, or writes.
- Opaque formatting and serialization: `flowersec.Artifact.String()`, `flowersec.Artifact.GoString()`, `flowersec.Artifact.MarshalJSON()`, `flowersec.ArtifactLease.String()`, `flowersec.ArtifactLease.GoString()`, and `flowersec.ArtifactLease.MarshalJSON()`.
- Connection outcomes: `flowersec.ConnectArtifactInvalid`, `flowersec.ConnectExpired`, `flowersec.ConnectTransportSecurityUnsupported`, `flowersec.ConnectTransportSecurityFailed`, `flowersec.ConnectConnectionFailed`, `flowersec.ErrInvalidConnectorOptions`, and `flowersec.ErrConnectionFailed`.
- Session outcomes: `flowersec.SessionCanceled`, `flowersec.SessionTimeout`, `flowersec.SessionClosed`, `flowersec.SessionGoingAway`, `flowersec.SessionResourceExhausted`, `flowersec.SessionStreamRejected`, `flowersec.SessionStreamReset`, `flowersec.SessionRekeyFailed`, `flowersec.SessionLivenessFailed`, and `flowersec.SessionOperationFailed`.
- Unreliable send outcomes: `flowersec.UnreliableAccepted`, `flowersec.UnreliableDroppedExpired`, `flowersec.UnreliableDroppedBudget`, and `flowersec.UnreliableDroppedCarrier`.

Opaque values have fixed redacted string and JSON behavior. Zero-value or deserialized handles cannot establish a session or spend a lease.

### Go server-side control plane

When a relay has several WebSocket listeners, use `flowersec.TunnelRuntime.HandlerFor(...)` to bind the HTTP server to its configured listener. A host authorization store uses `controlplane.AuthorizationResponse.Allowed()` or `controlplane.TunnelAuthorizationResponse.Allowed()` to identify a decision that requires atomic credential consumption before admission.

The Go-only server import `github.com/floegence/flowersec/flowersec-go/v8/controlplane`, conventionally named `controlplane`, issues v5 artifacts and answers the `flowersec-runtime` authorization callback without exposing carrier, candidate, FSB5, PSK, or session-contract objects.

- Endpoint policy: `controlplane.EndpointSet` is created by `controlplane.NewEndpointSet(...)` from structured `controlplane.EndpointConfig` values containing a URL plus `controlplane.TLSPolicy`; URL schemes and TLS policy are converted to internal candidate fields only during issuance. `controlplane.CAPolicy()` selects CA verification, while `controlplane.PinPolicy(...)` accepts normalized `controlplane.CertificatePin` values. `controlplane.CertificatePin.String()`, `controlplane.CertificatePin.GoString()`, `controlplane.TLSPolicy.String()`, and `controlplane.TLSPolicy.GoString()` are redacted and never reveal pin bytes.
- Endpoint validation: invalid structured endpoints return `controlplane.ControlPlaneError` with a stable `controlplane.ControlPlaneErrorCode`. `controlplane.ControlPlaneError.Error()`, `controlplane.ControlPlaneError.Code()`, `controlplane.ControlPlaneError.FieldPath()`, and `controlplane.ControlPlaneError.Unwrap()` expose only the bounded failure and field boundary. Callers use `errors.As` to recover `controlplane.ControlPlaneError`; its `Unwrap()` returns only `controlplane.ErrInvalidControlPlaneInput`, which is matched with `errors.Is`. `controlplane.ErrIssuanceFailed` is an independent non-input failure and is never a `controlplane.ControlPlaneError`. The closed codes are `controlplane.InvalidEndpointCount`, `controlplane.InvalidEndpointID`, `controlplane.InvalidEndpointURL`, `controlplane.DuplicateEndpoint`, `controlplane.InvalidTLSPolicy`, and `controlplane.InvalidPin`. The complete public symbol/error inventory is `stability/api_contract_manifest.json`.
- Issuance: `controlplane.Issuer` from `controlplane.NewIssuer()` accepts carrier-neutral `controlplane.SessionOptions`, bounded `controlplane.Scope` and `controlplane.ArtifactMetadata`, plus either `controlplane.DirectIssueOptions` or `controlplane.TunnelIssueOptions`. `controlplane.Issuer.IssueDirect(...)` returns one `controlplane.IssuedArtifact`; `controlplane.Issuer.IssueTunnelPair(...)` returns one opaque `controlplane.IssuedTunnelPair`.
- Explicit delivery: `controlplane.IssuedArtifact.ArtifactJSON()` is the only client artifact serialization boundary. `controlplane.IssuedArtifact.LookupKey()` is a non-secret credential hash, and `controlplane.IssuedArtifact.AuthorizationRecord()` returns the matching opaque `controlplane.AuthorizationRecord`.
- Durable authorization: `controlplane.AuthorizationRecord.Encode()` and `controlplane.ParseAuthorizationRecord(...)` are the explicit secret-storage boundary. The caller must atomically reserve the one-time record before allowing a request; `controlplane.AuthorizationRecord.LookupKey()` never returns the bearer credential.
- Runtime callback: `controlplane.ParseRuntimeAuthorizationRequest(...)` returns a redacted `controlplane.RuntimeAuthorizationRequest`. Its `controlplane.RuntimeAuthorizationRequest.LookupKey()` locates the record; `controlplane.AuthorizeRuntime(...)` verifies a direct FSB5 and returns `controlplane.AuthorizationResponse`. `controlplane.AuthorizeTunnelRuntime(...)` verifies a tunnel FSB5 and returns the secret-free `controlplane.TunnelAuthorizationResponse`; an application authorizer that performs equivalent admission validation may use `controlplane.AllowTunnelRuntime(...)` to construct the same bounded allow response. Neither path exposes a Session contract or E2EE key to the relay. `controlplane.RejectRuntime(...)` creates only validated reject or retry decisions. `controlplane.AuthorizationResponse.JSON()` and `controlplane.TunnelAuthorizationResponse.JSON()` are the only response serialization boundaries.

### Go application acceptor

Applications that own direct server sessions use `flowersec.NewAcceptor(...)`. Its listeners are direct-only and its handler resolver and `OnSession` callback are never invoked by a relay. `flowersec.NewTunnelRuntime(...)` is the separate untrusted relay boundary: it accepts only tunnel listeners, authorizes pairing claims, and forwards opaque carrier streams through the built-in bounded bridge. It exposes no `Session`, `AcceptedSession`, RPC router, or handler registration.

`flowersec.NewAcceptorWithCapacity(...)` takes `flowersec.DirectCapacityOptions`. `MaxSessions` is an optional host-sized quota covering reservations through session cleanup. `MaxHandshakes` bounds setup work until session establishment and defaults to 1,024. `flowersec.NewTunnelRuntimeWithCapacity(...)` takes `flowersec.TunnelCapacityOptions`. `MaxActivePairs` counts pairs, `MaxPendingLegs` counts waiting legs, and `MaxAdmissions` bounds admission work. Zero active quota allows the online population to grow with demand. Zero pending or admission budget selects 1,024. Set any overlapping quota on the capacity options alone. Legacy constructors retain their existing defaults.

The root Go proxy server is an application protocol owner. `flowersec.NewProxyServer(...)` validates a fixed upstream and
resource/header policy; `flowersec.ProxyServer.RegisterStreamHandlers(...)` installs the HTTP
and WebSocket handlers on a carrier-neutral `StreamHandlers`. The browser/Node
peer uses the published TypeScript `/proxy` entrypoint. Carrier objects, JSON
frames, proxy stream kinds, and WebSocket frames remain internal.
- Opaque formatting: `controlplane.EndpointSet.String()`, `controlplane.EndpointSet.GoString()`, `controlplane.IssuedArtifact.String()`, `controlplane.IssuedArtifact.GoString()`, `controlplane.IssuedArtifact.MarshalJSON()`, `controlplane.AuthorizationRecord.String()`, `controlplane.AuthorizationRecord.GoString()`, `controlplane.AuthorizationRecord.MarshalJSON()`, `controlplane.RuntimeAuthorizationRequest.String()`, `controlplane.RuntimeAuthorizationRequest.GoString()`, `controlplane.RuntimeAuthorizationRequest.MarshalJSON()`, `controlplane.AuthorizationResponse.String()`, `controlplane.AuthorizationResponse.GoString()`, `controlplane.AuthorizationResponse.MarshalJSON()`, `controlplane.TunnelAuthorizationResponse.String()`, `controlplane.TunnelAuthorizationResponse.GoString()`, and `controlplane.TunnelAuthorizationResponse.MarshalJSON()` reveal no credential-bearing content. `controlplane.AuthorizeTunnelRuntime(...)` and `controlplane.RejectTunnelRuntime(...)` return only the secret-free tunnel response.
- Invalid issuance, record, request, lease, expiry, or binding inputs return only `controlplane.ErrInvalidControlPlaneInput` at the public boundary. An unavailable cryptographic random source returns the stable redacted `controlplane.ErrIssuanceFailed` value.

This package owns transport-neutral issuance and authorization mechanics. Tenant selection, endpoint placement, permissions, billing, durable lease state, and upstream routing decisions remain application control-plane responsibilities.

Numeric and diagnostic formatting redact secrets through `flowersec.InvitationCode.Format()`, `controlplane.IssuedArtifact.Format()`, `controlplane.IssuedHTTPDirectArtifact.Format()`, `controlplane.IssuedPrivateLoopbackArtifact.Format()`, `controlplane.AuthorizationRecord.Format()`, and `controlplane.AuthorizationResponse.Format()`.

## TypeScript

The supported package entrypoints are `@floegence/flowersec-core`, `@floegence/flowersec-core/browser`, `@floegence/flowersec-core/node`, and `@floegence/flowersec-core/proxy`.

The root exposes v5 application names: `Artifact`, `ArtifactError`,
`ArtifactErrorCode`, `ArtifactLease`, `ArtifactLeaseError`, `Session`,
`SessionTermination`, `RpcPeer`, `JsonValue`, `ByteStream`, `StreamMetadata`,
`createStreamMetadata(...)`, `StreamMetadataError`, `StreamHandlers`,
`StreamHandler`, `StreamHandlerOptions`, `HandlerRegistrationError`,
`ConnectionController`, `ArtifactSource`, `ConnectionSnapshot`,
`ConnectionControllerError`, `ConnectionDiagnostic`, `RetryDisposition`, typed `RpcResult<Response>`,
`ConnectError`, and `SessionError`. These unversioned names are the complete
current public surface and bind only Transport v5.

`StreamHandlers.handleStream(...)` freezes on the first `serve(...)`,
dispatches application streams on any established browser or Node Session,
bounds concurrency, resets unknown and excess streams, isolates handler
rejection, and closes the Session before waiting for active handlers during
shutdown. Application stream kinds follow the exact OPEN contract: 1 through
128 canonical UTF-8 bytes, no leading or trailing Unicode whitespace, control,
or unassigned scalars, and no Flowersec-reserved RPC kind. Immutable
controller snapshots publish `ConnectionSnapshot.retryDisposition` while the
corresponding retry decision applies and omit it before a new attempt, after
connection, and on close.

`parseArtifact(...)` projects all parser implementation failures to the closed
`ArtifactError` codes `artifact_too_large` or `invalid_artifact`.
`RpcPeer.call(...)` requires a successful-response decoder;
`RpcResult<Response>` is a discriminated union whose success payload has passed
application validation, while bounded remote application failures remain in
the `ok: false` branch. RPC calls and notifications accept only `JsonValue`
payloads and reject unsupported or non-finite values before wire I/O.
`RpcPeer.call(...)` and `RpcPeer.notify(...)` use the local outbound reserved
RPC stream. `RpcPeer.onNotify(typeId, decodePayload, handler)` subscribes to
peer outbound notifications delivered through the local inbound reserved RPC
stream and requires an explicit decoder; invalid payloads never reach the
business handler, decoder and handler failures remain isolated, and
unsubscribe is idempotent. Subscribers are independent from inbound request
handlers. `Session.waitTermination()` is the sole public termination waiting
entrypoint. A negotiated session may expose `UnreliableMessageChannel`, which
sends and receives defensively copied `Uint8Array` values; invalid operations
return `UnreliableMessageError`.

Browser and Node subpaths each expose `connect(...)` and
`createConnectionController(...)`; the module path identifies the runtime. The
Node subpath additionally exposes reusable `RPCHandlers`, direct-only
`createAcceptor(...)`, `Acceptor`, `AcceptedSession`, and accepted-server-only
`SessionHandlers`, plus opaque `createTunnelRuntime(...)` and `TunnelRuntime`.
`RuntimeAuthorizationRequest` is an opaque, non-enumerable callback value whose
`lookupKey()` returns only a SHA-256 credential digest. An
`AcceptorOptions.authorize(...)` success returns the opaque `Artifact` created
by `parseArtifact(...)`; neither the authorization nor handler-resolution
callback receives raw FSB5, credentials, URLs, candidates, PSK, or pin state.
Node tunnel authorization uses `verifyTunnelAuthorizationGrant(...)` to verify
the complete observed FSB5 against the trusted opaque `Artifact`, then returns
only a request-bound, secret-free `TunnelAuthorizationGrant`. The relay
consumes that grant and never unwraps or retains the artifact, Session contract,
or E2EE key material. Direct admission
uses a configurable `admissionTimeoutMs` with a ten-second default across FSB5
receive, authorization, handler resolution, FSA5, and Session establishment.
`AcceptorOptions.resolveHandlers(...)` resolves and freezes the v5 registry
only after artifact binding and expiry validation and before successful
admission and session establishment. Every accepted Session receives a fresh
RPC router, and `AcceptedSession.serve(...)` owns stream-dispatch lifecycle.
Node one-shot `SessionOptions.rpcHandlers` and
`ConnectionControllerOptions.rpcHandlers` freeze the same reusable
RPC/notification definition, while each established Session receives a fresh
router. The tunnel runtime owns authorization, pairing, opaque forwarding, and
cleanup but no `Session`, application handler, or PSK. The `flowersec-ts-cli`
binary composes the same internal Node WebSocket connector and acceptor without
exporting native carrier handles. Both connectors use a shared ten-second
connection timeout by default and accept `connectTimeoutMs` without exposing
internal clock or candidate-cleanup controls. Invalid public connector options
are projected to `ConnectError`. Low-level carrier factories, capability
descriptors, candidate diagnostics, wire contracts, and cryptographic state
are not package exports.

The dedicated Node WSS listeners used by `createAcceptor` and `createTunnelRuntime`
do not serve ordinary HTTPS routes. When a request does not ask to upgrade,
the listener responds with an empty `404` and closes that connection promptly,
even if the client requested keep-alive. Cleanup does not wait for the client to
disconnect or the listener to shut down. The same listener continues to accept
valid WSS upgrades. This rule does not apply to servers that let the host route
ordinary HTTP requests.

`ConnectError.retryDisposition` is the retry property. For `retry_after`, `notBeforeUnixMilliseconds` is the absolute deadline. `ConnectionController.waitForSession(...)` is passive and returns structured failed, closed, or canceled errors; `connectionDiagnostic(...)` projects snapshots to state, attempt, failure phase/code, and retry disposition without retaining a Session. Unreliable-message failures use only `unavailable`, `invalid_message`, `too_large`, `canceled`, `closed`, and `operation_failed`; accepted and the three `dropped_*` states remain send outcomes.

Node `SessionOptions.origin` and `ConnectionControllerOptions.origin` are optional. WebSocket and WebTransport candidates require an HTTP(S) origin. With no origin, only raw QUIC candidates can be eligible.

The proxy entrypoint exposes `PROXY_RUNTIME_SCOPE`, `assertProxyRuntimeScope(...)`, `connectProxyBrowser(...)`, `connectProxyControllerBrowser(...)`, `createProxyRuntime(...)`, bounded Service Worker generation and registration, exact-origin controller/app-window bridges, `registerProxyAppWindowWithServiceWorkerRuntime(...)`, and `installWebSocketPatch(...)`. The high-level Service Worker runtime entrypoint composes the existing app-window bridge with Flowersec's private runtime listener and returns only the opaque `ProxyAppWindowHandle`; initialization rolls back partial listeners and disposal is idempotent. Its request envelope, decoder, message constants, ports, flow-control fields, and response protocol remain package-private and are not exported. Composition accepts only an opaque `ArtifactLease`; the runtime accepts only `Session`, returns standard streaming `Response` values for HTTP fetches and `ByteStream` values for WebSockets. Carrier, Yamux, candidate selection, raw artifact scopes, proxy wire frames, and `proxy.runtime@2` remain internal. Window bridges acknowledge bounded byte chunks and honor partial writes in both directions, so an application WebSocket frame may span several bridge messages without exceeding the chunk or outstanding-buffer limits. Window bridges fail closed on origin, source, capability, frame-size, queue, or response-contract mismatch; messages expose only closed proxy status/code values.

`ProxyRuntime.fetch(input, init)` runs HTTP over the current Session using the same execution core as Service Worker and window dispatch. Inputs are origin-relative paths or absolute URLs at the configured `externalOrigin`; arbitrary upstream origins, credentials, forbidden headers, and paths outside the policy are rejected or filtered. A response body is demand-driven with at most one chunk in flight. Abort, body cancellation, runtime disposal, and stream errors release admission and reset upstream work; no transport retry or native HTTP fallback occurs.

A Service Worker container dispatches to one proxy runtime at a time. Dispose the current runtime before binding another session in the same window. By default, each request targets its initiating window; separate windows can use independent sessions. A site with a dedicated shared controller window must explicitly select `windowTarget: "registered_runtime"`. The shared owner must dispose or disappear before another window can take over. App-window fetch rejects `sessionBound: true`; only the controller-owned runtime can select that lifetime. Concurrent upload preparation is bounded before requests enter the HTTP admission queue.

After the HTTP response terminator, the TypeScript runtime closes the request write direction and waits for response EOF before reporting completion. Disposing the runtime cancels pending WebSocket handshakes. Closing a patched WebSocket during establishment keeps it closed even if the handshake subsequently succeeds.

Disposing a controller-window bridge cancels its active HTTP requests, event subscriptions, and WebSockets. For finite runtime fetches, the request deadline starts before upload preparation and includes the wait for a stream slot. On browsers that expose uploads only as blobs, admitted uploads share the intake byte budget and can be canceled while waiting for space. Worker registration and controller takeover share the configured `controllerTimeoutMs` deadline.

App-window fetch shares a ten-second deadline between upload preparation and receipt of response metadata. A timed-out Blob read holds its reservation until it settles. Each patched browser WebSocket allows up to 1,024 outstanding data messages, including empty messages, in addition to its payload byte limit. Exceeding either limit closes that WebSocket.

When restricting worker registration with `runtimeRegistrationToken`, generate a high-entropy secret and provision it to the trusted controller window. The published worker verifies registration and recovery against a SHA-256 digest. Browser fetch bridges remove forbidden request headers, including `Authorization` and `Cookie`, before sending requests to another window. Proxy servers and the browser runtime forward `Content-Security-Policy`, `X-Content-Type-Options`, and `X-Frame-Options` by default. Sites using HTML injection must authorize the injected script under their document policy.

When `connectProxyBrowser` is asked to install a Service Worker, it checks control before connecting or spending the lease. The browser proxy applies `maxJsonFrameBytes` to outbound request and WebSocket metadata as well as inbound responses. HTML injection processes UTF-8 documents; other declared encodings and invalid UTF-8 are returned unchanged.

TypeScript application stream writes reserve session-wide snapshot capacity before copying input (4 MiB and 256 outstanding writes). A large write can return a partial count; continue with its remaining suffix. Insufficient capacity returns `resource_exhausted`. An asynchronous RPC notification subscriber may await closing its own session; shutdown no longer waits for application subscriber code after subscriptions have been removed.

The TypeScript runtime and Go/Node proxy servers recognize persistent SSE only when both the request Accept header and response Content-Type specify `text/event-stream`. Intake and response establishment retain the finite request deadline. Confirmed event responses use a 45-second activity timeout (including stalled consumer backpressure), retain chunk and session buffer limits, and do not accumulate a lifetime byte limit. Finite responses retain their total deadline and body limit. HTTP admission defaults to 24 concurrent requests with at most 16 event candidates, leaving eight slots for finite work. Excess event subscriptions fail with `resource_exhausted` without queueing; non-event responses release their event reservation. Server HTTP/event limits are subordinate to the existing overall proxy/session stream limits and do not increase transport capacity. Each feature owns subscription recovery.

Each proxy WebSocket message is encoded as one bounded header-and-payload buffer before writing to the Session stream. Writers do not delay a message to batch it with another, and partial writes must complete or fail rather than report a complete frame. Message boundaries, wire bytes, frame limits, and ordered delivery remain unchanged.

The validated proxy scope may declare bounded `http.additionalPathPrefixes` and `http.extraRequestHeaders`. Additional HTTP paths require an explicit `appBasePath`; composition permits that base plus the declared paths while retaining the base-only WebSocket policy. Header names use the same forbidden-header validation as the runtime, and absent HTTP additions grant no extra access. These declarations are immutable acquisition authority, not page-message overrides.

The browser composition helpers read this scope from the lease. A host path policy may narrow the grant but cannot widen it. The base covers the named path and its descendants, not sibling paths with a similar name. The controller bridge also requires its configured origins to be a subset of the scoped origins.


## Swift

Swift `ConnectorOptions.origin` is required and must be an absolute HTTP(S) origin for the Apple WebSocket admission policy; the API does not provide an implicit origin.

On macOS and iOS, use `DirectWebSocketListener` to accept an application session. To forward traffic between two tunnel endpoints, use `WebSocketRelay.listen(ingresses:maxConnections:maxPendingLegs:maxActivePairs:admissionTimeout:pairTimeout:authorize:)`. Each ingress has its own TLS identity and allowed origins. The issuer creates a `RelayAdmissionRecord` for each leg; the relay's host supplies its authoritative record and atomically consumes the credential before admitting that leg. The relay pairs matching legs and forwards encrypted WSS traffic without an application session or its keys. `close()` waits for connection cleanup; `waitClosedAndCheckReleases()` also reports lease release failures. See the [Swift SDK guide](../flowersec-swift/README.md) for setup.

Applications `import Flowersec` from the `Flowersec` product. The public lifecycle is `parseArtifact(...)`, opaque `Artifact` and `ArtifactLease` values, `ConnectorOptions`, one-shot `connect(lease:options:)`, and `ConnectionController(source:options:maximumAttempts:)`. `RetryDisposition` is the current structured retry contract. Artifact parsing reports `ArtifactError`; invalid stream metadata reports only `StreamMetadataError.invalidValue`, while metadata size limits remain implementation details. The returned `Session` exposes only `RPCPeer`, `ByteStream`, `IncomingStream`, and construction-validated `StreamMetadata`. Carrier-neutral `StreamHandlers`, `StreamHandlerOptions`, `StreamHandler`, and `HandlerRegistrationError` register and serve application streams on any established Session. The registry freezes on first serve, applies the exact 128-byte canonical OPEN kind contract, bounds concurrency, resets unknown, excess, and failed streams, closes successful write directions, and closes the Session before canceling and waiting for active handler tasks. Swift exposes no server `ProxyServer` or registrar and no unreliable-message API. Session, stream, RPC peer, and notification subscription wrappers have fixed opaque description and reflection behavior. `RPCError` description, debug description, and reflection expose only its type and code; applications must explicitly read `message`. `ByteStream.read(maxBytes:)` requires a positive value and rejects invalid input as `SessionError.operationFailed`. `RPCPeer.subscribeNotification(_:as:handler:)` completes only after registration, decodes each payload as the requested `Decodable & Sendable` type, and returns an `RPCNotificationSubscription` whose async `cancel()` is idempotent. Decode failures are delivered as `Result.failure(RPCNotificationError.invalidPayload)` without passing unvalidated data, throwing handlers are isolated, and Session close removes all subscriptions. `ConnectError`, `SessionError`, and structured `RetryDisposition` are the public failure boundary. `ArtifactSourceFailure` exposes the same redacted `ConnectErrorCode` plus its retry disposition, including `artifact_invalid / terminal` for an invalid source contract. Swift represents `retryAfter` as an exact absolute Unix-millisecond `UInt64` while the controller waits on an internal monotonic deadline; retry timing is not publicly configurable. `ConnectionController.waitForSession()` is passive and throws a structured failed, closed, or canceled `ConnectionControllerError`; `ConnectionSnapshot.diagnostic` contains only state, attempt, failure phase/code, and retry disposition. A controller requires a refreshable source and creates a fresh lease and session per attempt; a connected snapshot retains the successful session's 1-based attempt ordinal, while session termination starts a new cycle whose waiting or terminal snapshot has attempt 0 and whose first Acquire advances to 1. A `retryAfter` deadline cannot be bypassed by `retryNow()`, which returns a Boolean. When retries stop, the snapshot retains the last real `ConnectionAttemptFailure` without a policy wrapper. Session work is never replayed. Concrete carrier sessions and runtime capability descriptors are internal.

## Rust

The `flowersec` crate exposes strict-v5 `Artifact`, `ArtifactError`, `ArtifactLease`, `ArtifactSpendError`, `ConnectorOptions`, `RpcHandlers`, `StreamHandlers`, `StreamHandlerOptions`, `StreamHandler`, `StreamHandlerRegistrar`, `connect(...)`, `connect_with_cancellation(...)`, `ConnectionController`, `ConnectionControllerOptions`, `ArtifactSource`, `ArtifactSourceError`, `ConnectionState`, `ConnectionFailure`, `ConnectionSnapshot`, `ConnectionDiagnostic`, `RetryDisposition`, `ConnectError`, `ConnectErrorCode`, `Session`, `SessionTermination`, `SessionError`, `RpcPeer`, `RpcPeerExt`, `RpcError`, `RpcCallError`, `ByteStream`, `IncomingStream`, `JsonObject`, `StreamMetadata`, `StreamMetadataError`, and the carrier-neutral optional `UnreliableMessageChannel`. `ArtifactSourceError::code()` and `ConnectionFailure::code()` expose only the canonical redacted `ConnectErrorCode`; neither accessor reveals source, transport, credential, or peer diagnostics. `ConnectorOptions::with_rpc_handlers(...)` consumes a reusable request/notification definition, and every one-shot connection or Controller generation creates a fresh runtime router. `RpcHandlers` has no application-stream method. `StreamHandlers::handle_stream(...)` freezes on the first `StreamHandlers::serve(...)`, dispatches on any established Session, applies the exact 128-byte canonical OPEN kind contract, bounds concurrency, resets unknown, excess, failed, or panicked streams, and closes the Session before waiting for active handlers during shutdown. The default `connect(...)` entrypoint is one-shot; `ConnectError::retry_disposition()` exposes whether that one-shot failure is terminal or retryable with a fresh artifact, while `ConnectionController` alone refreshes artifacts, applies fixed shared backoff, and replaces sessions. `ConnectionController::wait_for_session()` is passive and returns a structured failed, closed, or canceled `ConnectionControllerError`; `ConnectionSnapshot::diagnostic()` contains only state, attempt, failure phase/code, and retry disposition. `ConnectionController::wait_for_snapshot_change(...)` returns immediately for an outdated snapshot, otherwise waits for the next controller transition; dropping the future cancels only that wait, and close wakes it with the closed snapshot. Rust `ByteStream::terminal_error()` and all session operations use the same portable `SessionError` states without an overlapping stream-only error enum. `UnreliableMessageErrorCode` contains only `Unavailable`, `InvalidMessage`, `TooLarge`, `Canceled`, `Closed`, and `OperationFailed`; current `UnreliableMessageError` values map into this closed set. `UnreliableSendOutcome` contains `Accepted`, `DroppedExpired`, `DroppedBudget`, and `DroppedCarrier`, matching the public send-result semantics of Go and TypeScript. `ConnectError::as_str()`, `ConnectErrorCode::as_str()`, `SessionError::as_str()`, and `AcceptErrorCode::as_str()` return canonical public code strings for redacted error text. `ArtifactLease` exposes neither its artifact nor connector-owned commit state. `RpcPeerExt::call_typed(...)` adds typed JSON encoding and decoding while preserving `RpcCallError::Application`. Native strict-v5 server runtimes additionally use direct-only `AcceptorOptions`, `Acceptor`, `AcceptError`, and `AcceptErrorCode`, plus opaque `TunnelRuntimeOptions`, `TunnelAdmissionOptions`, `TunnelRuntime`, `RuntimeAuthorizationRequest`, `TunnelAuthorizationResponse`, and `TunnelAuthorizer`. The v5 relay delegates each opaque deployment authorization request through `TunnelAuthorizer`; the callback receives a cancellation token and must release any application-owned pre-response reservation when cancellation wins. It does not expose an issuer or SDK-owned control-plane record type. `Acceptor::accept_with_handlers(...)` consumes the accepted-server-only `SessionHandlers` registry before establishment and returns `AcceptedSession`; `SessionHandlers` composes the portable stream dispatcher with accepted-session RPC handlers. The sealed registrar exposes only `ProxyServer::register_stream_handlers(...)` for carrier-neutral stream registries. `RpcHandler`, `NotificationHandler`, `SessionHandlerOptions`, and `HandlerRegistrationError` remain application-only. `AcceptedSession::serve(...)` uses the same dispatcher. `TunnelRuntime::bind_websocket(...)` and `TunnelRuntime::bind_raw_quic(...)` use a ten-second admission deadline and 1,024 concurrent admissions; the corresponding `bind_*_with_admission_options(...)` calls accept explicit `TunnelAdmissionOptions`. `TunnelRuntime::close(...)` is a completion barrier for listener release, pending legs, active pairs, and authorization leases; the relay owns no application `Session`, handler, or PSK. `ProxyServer::close().await` cancels active upstream work, waits for handler cleanup, and makes registered handlers reject future dispatch. Quinn connections, admission frames, capability descriptors, candidate plans, session ledgers, and implementation modules remain crate-private.

Rust `ConnectorOptions::new()` creates options without trust roots, and
`with_trust_roots_der(...)` adds validated explicit roots for TLS candidates.
Without configured roots, CA candidates use platform trust roots. Configured
roots replace that source for private-CA deployments. Pin candidates ignore CA
roots, verify only the active artifact-bound leaf-certificate hashes, and never
downgrade to CA. Production v5 has no plaintext carrier.

## Cross-language semantics

A peer admission rejection is `connection_failed / terminal` in a one-shot
connection and in a controller. An explicitly retryable rejection is
`connection_failed / retryable` and requires a fresh invitation. A controller
diagnostic for an established session retains its bounded session code; it is
not a reason to replay work from that session.

For portable tunnel routing, supply the local ingress explicitly. A local
route mismatch does not durably spend the invitation. Go and Swift expose
`artifact_invalid`, TypeScript `tunnel_ingress_mismatch`, and Rust
`tunnel_ingress_not_authorized`; none is a reason to retry an unchanged route.
Omit the ingress only when the invitation has one distinct ingress URL or the
application explicitly relies on Rust's authorized candidate selection.

Use a full-write helper before sending FIN when all bytes must arrive:
`flowersec::ByteStream::write_all` accepts the full buffer or returns an
error. A failed write is not a guarantee that no prefix reached the peer.
In TypeScript, aborting a pending read cancels only that wait. In Swift,
canceling a pending read resets its stream; in Rust, dropping a read that
already consumed part of a record resets the stream. Do not implement a
portable pause by racing a stream read against a timer and discarding it.

Go preserves RPC error message presence with `RPCError.MessagePresent`, so a missing message remains distinguishable from an explicitly empty message. Swift exposes the same distinction through optional `RPCError.message`.

A failed DATA, FIN, or stream-rekey write makes that stream terminal because its wire commit boundary is no longer reusable; unrelated streams remain live unless the failed record is required to complete a session rekey. Rekey-assisted receive processing never crosses unread DATA. Rust and TypeScript bound that auxiliary receive queue by the shared `e2ee.max_inbound_buffered_bytes` high-water mark and pause carrier reads until the application consumes buffered DATA.

Rust reports `resource_exhausted` during rekey preparation when an open write direction has already received the peer's FIN. The application can finish the response and retry rekey on the same Session.

Remote application RPC failures are semantically separate from session and transport failures across the SDKs. An application error requires a nonzero code, an exact `code`/optional `message` shape, and, when present, a valid UTF-8 message of at most 1024 bytes. Invalid inbound errors fail at the existing session or protocol boundary; invalid outbound handler errors are replaced by the SDK's existing internal application error before wire I/O. The expression is language-native rather than byte-for-byte identical: TypeScript uses typed `RpcResult<Response>` with an `ok: false` application `error`, Go returns `flowersec.RPCError`, Swift throws `RPCError`, and Rust returns `RpcCallError::Application`. Application RPC error-code taxonomies remain SDK-local, while public connection, session, and controller codes remain the shared cross-language values. The portable contract is the RPC application/session boundary plus structured controller dispositions. Session, stream, carrier, handshake, and credential-spend failures remain redacted public connection or session failures instead of application RPC failures.

Application stream metadata is a construction-validated value in every SDK. Invalid JSON shape, number, depth, or size fails before `openStream`/`open_stream`; incoming streams expose the same validated value model. Each language uses its native constructor and immutable/read-only access conventions.

Unreliable messages are an SDK-profile capability, not a mandatory method shape for every language. Go exposes `flowersec.UnreliableMessageChannel`, TypeScript exposes `UnreliableMessageChannel`, and Rust exposes `UnreliableMessageChannel` when the session negotiated support. Their public failures normalize to `unavailable`, `invalid_message`, `too_large`, `canceled`, `closed`, and `operation_failed`; send outcomes remain `accepted`, `dropped_expired`, `dropped_budget`, and `dropped_carrier`. Swift explicitly reports the capability as unsupported and exposes no placeholder channel.

## Error Boundary

Public connection and session failures contain only a stable code. They never retain raw artifacts, credential-bearing URLs, tokens, peer payloads, candidate diagnostics, path or stage selection, key material, carrier handles, or implementation objects. `ConnectionDiagnostic` is the only monitoring projection: it contains state, attempt, optional failure phase/code, and optional retry disposition, and never contains a URL, carrier, candidate, raw error, credential, peer identity, or Session. Snapshot, update, and subscription APIs may coalesce intermediate states but always expose their latest state. Sanitized remote application RPC errors may retain only their bounded semantic code and message.

The shared controller decision has only three dispositions: `terminal`, `retryable`, and an absolute `retry_after` deadline in the inclusive safe range `0..253402300799999` Unix milliseconds. `retry_after` is combined with deterministic monotonic backoff using the later deadline; the backoff floor is 250 ms, doubles per failure ordinal, saturates at 30 seconds, and has zero jitter. `retryNow()` cannot cross the absolute wall-clock deadline. `ConnectionController` obtains a fresh artifact for every attempt, uses deterministic exponential backoff, and never reuses a committed credential. It does not migrate streams or replay RPCs and writes. The exact cross-language lifecycle is `testdata/transport_v5/controller_vectors.json`.

### Durable spend integration

The host supplies the lease's spend callback for both Direct and Tunnel. The connector can establish and verify the carrier first. Before sending a credential that the peer could consume, it waits for the callback to confirm a durable commit. Ordinary RPC, streams and relay forwarding do not take a database handle.

Use an opaque identifier that stays the same for the same credential across processes and restarts. The host can choose any of these patterns:

- **Database uniqueness:** insert the spend identifier under a unique constraint and wait for a durable commit. SQLite is one host choice.
- **Atomic file:** publish a file with no-overwrite semantics and sync both the file and its containing directory.
- **Transactional state:** record the spend as part of the host's existing durable business transaction.

Issuance and admission have separate responsibilities. The issuer's host makes the authoritative record available before publishing the invitation. The acceptor or relay asks its host to check the record and atomically reserve it before returning an allow decision. Releasing an active connection lease does not delete the spend record or make the credential usable again.

The first invocation of the spend callback consumes the local lease even if the callback fails or is canceled. If the commit outcome is uncertain, treat the credential as spent and stop before sending it; a later connection needs a fresh invitation. Reopening the host store must preserve previous consumption. A per-process set cannot provide this guarantee. Detecting restoration of an older snapshot requires a separate trusted continuity mechanism.

## Version Scope

The maintained tree uses the Go v8 module path and the Transport v5 wire,
session, control-plane, and proxy contracts.

Public changes follow `docs/API_CHANGE_POLICY.md`; stable failures follow `docs/ERROR_MODEL.md`, and the reviewed symbol inventory is `stability/api_contract_manifest.json`.

## Native HTTP application streams

`flowersec.NewByteStreamConn(...)` transfers one authorized encrypted stream to
`flowersec.ByteStreamConn`, a `net.Conn` with logical addresses, serialized writes,
real read/write deadlines, and context cancellation. Its bounded reader keeps at
most one unread 64 KiB result plus the application's current chunk. Read deadlines
can be extended or cleared without discarding data. An expired write deadline
before a write starts is reversible; expiry during a write closes the stream,
since partial encrypted-record delivery cannot safely resume. `CloseWrite` sends
FIN and retains the read direction. `Close` interrupts local I/O, sends FIN after
accepted writes, and drains peer FIN with a five-second cleanup bound. It never
resets a clean exchange, which could truncate unread response records. An
unresponsive peer is reset at that bound. Context cancellation and closing after
a read timeout skip the graceful drain and interrupt application I/O
while the protocol completes its reset.

`flowersec.NewByteStreamListener(...)` creates a `flowersec.ByteStreamListener`
that accepts that connection exactly once. Listener close also closes the accepted
connection, including HTTP upgrades. `tls.NewListener` and `tls.Client` can wrap
these adapters without a TCP listener or any change to application Host/Origin.
The embedding application owns TLS identity and authorization.

`flowersec.RelayStreams(...)` owns two `flowersec.DuplexStream` endpoints and
copies both directions with fixed 32 KiB buffers. Each EOF propagates a half-close;
both directions must finish before success. Cancellation or a copy failure closes
both sides and joins the workers. The relay neither inspects nor replays bytes.

`flowersec.ServeHTTPStream(...)` serves a single already-authorized ByteStream with
`flowersec.HTTPStreamOptions` header and idle admission limits. It owns HTTP
keep-alive, upgrades, and cancellation of hijacked connections without a listening
TCP port. Read deadline interruption preserves subsequent reads; write deadline
expiry terminates the stream. Product authorization and stream-kind registration
remain with the embedding application. There is no response-body transformation.

The Node-only `createByteStreamDuplex(...)` export adapts one ByteStream to a
bounded Node Duplex with half-close, 64 KiB write chunks, partial-write progress,
read backpressure, and abort/reset propagation. It never decodes HTTP or WebSocket
frames, reconnects, or replays application bytes. These embedding helpers do not
change wire identifiers, artifacts, or carrier selection.

Node `SessionOptions` and `ConnectionControllerOptions` accept an explicit
`NodeConnectionPath`. Its `connect` callback receives the original hostname, port
and abort signal and returns an owned Duplex carrying raw target bytes. The SDK
performs target TLS, certificate checks, WebSocket admission and session setup
above that stream. Only WebSocket candidates are eligible when a path is supplied;
native transports are excluded before dialing or spending an artifact. A route
failure cannot fall back to direct TCP or local DNS. The caller's deadline bounds
the wait for a stuck route. The dial still owns the callback and destroys any
stream returned after cancellation, waiting for its `close` event before cleanup
finishes. A custom Duplex must report `close` when destruction completes.

`createConnectionPathAgent(...)`, configured with `ConnectionPathAgentOptions`,
provides the same mandatory path for Node HTTPS bootstrap and trusted host bridges.
It retains target Host, SNI and CA validation; per-request TLS bypasses cannot
override its trust configuration. Its timeout covers route establishment and TLS,
and stops after the handshake, without limiting the resulting application session.
Destroying the Agent cancels pending routes and closes established connections.

The Swift `TLSChannelProvider` binds application-owned byte streams to a canonical
HTTPS origin. `connect(lease:options:channelProvider:)` preserves artifact TLS
policy and uses only those streams, without direct-network fallback. The SDK
owns TLS, WebSocket upgrade, admission, and session protocol. Its
`openChannel(trustRootsPEM:initializer:)` boundary also provides CA-verified TLS
for same-origin application HTTP exchanges. It does not mint artifacts, bypass
certificate validation, or change the Transport v5 wire contract.

## Admission and stream lifecycle

For hosted direct admissions, Swift supplies `DirectAdmissionRequest.lookupKey` and Rust calls `DirectAuthorizer::lookup_credential`. The lookup key is the unpadded base64url SHA-256 digest of the routing token's UTF-8 bytes. Use it to select one invitation when a channel has several active credentials. Full admission binding and single-use consumption still precede acceptance. Rust authorizers indexed by unique channel can continue to implement `lookup`.

Store the opaque artifact's lookup key alongside its admission record at import time. TypeScript provides `artifact.lookupKey()` and Swift provides `artifact.lookupKey`. The digest selects a record for authorization. Keep it out of public diagnostics and consume the authorized invitation atomically.

Canceling a pending Swift public byte-stream read ends that stream and reports `SessionError.canceled`. A read canceled before it starts leaves the stream available. Other streams in the session remain usable.

Go and Swift stream handlers own the stream until they return. On success, the dispatcher closes the write direction and waits up to five seconds for peer EOF, discarding at most 64 KiB of unread input. A missing FIN, excess input or read failure resets only that stream. Consume any larger request body in the handler. Directly managed streams retain independent read and write lifetimes.

Go RPC accounts for pending and executing request and notification payloads separately. Each budget is the larger of one configured receive frame and 1 MiB times the corresponding queue capacity (128 by default). Requests beyond the budget receive the existing overload response; notification overflow closes the RPC stream.

Rust queues up to 128 RPC notifications. Pending and executing notifications share an encoded-byte budget of the larger of 128 MiB and one configured maximum frame. Exceeding the byte budget has the same outcome as overflowing the notification queue.

Go and Rust WebSocket proxies bound the wait for an upstream close acknowledgement to one second. Node HTTP proxies accept at most one forwarded `Origin` header and check it against the supplied external origin.

After exchanging WebSocket close frames, the Go proxy finishes its stream writes and waits up to five seconds for the peer's stream EOF. Unexpected trailing data, cancellation, or a missing FIN resets only that stream. TypeScript WebSocket transports bound messages awaiting decode and delivery together (1,024 messages and 4 MiB by default).

Go, Node and Rust HTTP proxies derive `X-Forwarded-Proto` from the validated external origin. They omit it when the origin is absent, including when the request header allowlist contains it. Resetting an incoming Rust proxy stream releases its HTTP or WebSocket operation and its concurrency slot.

Node WSS listeners bound concurrent TCP connections awaiting upgrade separately from queued carrier sessions. Each stage uses the listener's pending-session limit and timeout. Native WebTransport clients share the dial deadline across DNS and address attempts and stop on TLS authentication failures.

## Explicit Go HTTPS egress

`github.com/floegence/flowersec/flowersec-go/v8/egress` owns the Go-native
network route. `egress.NewHTTPSProxy(...)` constructs an opaque
`egress.HTTPSProxy` from `egress.HTTPSProxyOptions`: an HTTPS origin, a separate
proxy TLS configuration (including optional client certificates), and a bounded
connect timeout. Proxy TLS requires TLS 1.3 and hostname validation. Proxy
credentials in URLs, custom server-name overrides and insecure verification are
rejected with `egress.ErrInvalidProxy`.

`flowersec.ConnectorOptions.HTTPSProxy` applies that route to one-shot and
controller connections. It excludes non-WebSocket candidates before attempts
and durable spend. It never changes signed candidates, destination TLS policy,
origin, artifact authority or retry ownership. Proxy denial or unavailability
cannot fall back to direct access, environment proxies or unsupported carriers.
The capability is Go-native configuration and changes no application wire.

`egress.HTTPSProxy.DialContext(...)` obtains a TCP stream through authenticated
HTTPS CONNECT; only the proxy hostname is resolved locally. The caller still
owns inner destination TLS. `egress.HTTPSProxy.HTTPTransport()` creates an
independently owned HTTP transport using the same explicit route and normal
destination certificate verification. Failed setup closes its socket and
returns `egress.ErrProxyConnection`, preserving cancellation and deadline
matching without exposing proxy responses or addresses. Response headers are
bounded and bytes buffered after CONNECT are retained.

`egress.HTTPSProxy.String()`, `egress.HTTPSProxy.GoString()` and
`egress.HTTPSProxy.MarshalJSON()` expose no route or credentials. Deployments own
proxy trust, client identity provisioning, destination allowlists and revocation;
this package grants no authority to connect to a product environment.

`egress.HTTPSProxy.Valid()` reports successful construction; zero-value routes
are rejected before connection attempts.

The Go, Node, and Rust proxy servers apply forbidden cookie names and prefixes to both HTTP requests and WebSocket upgrades when the corresponding header allowlist includes `Cookie`. Node resolves both proxy destinations against the configured upstream and uses only URLs with that same origin. It reserves HTTP and event slots before buffering a request body. `maxBufferedRequestBodyBytes` limits the combined request-buffer capacity of one Node proxy server; it defaults to the larger of 64 MiB and `maxBodyBytes`. An unavailable slot or insufficient shared capacity returns `resource_exhausted` without forwarding the request.

Applications that require requests to survive arbitrary session stalls may explicitly select `sessionBound: true` in the TypeScript fetch init for an individual request and `ProxyServerOptions.SessionBoundRequests` in Go. This host policy removes HTTP establishment, elapsed-response and SSE-idle deadlines; caller cancellation, session termination, finite body/chunk limits and HTTP/event admission caps remain enforced. A peer's request metadata cannot enable the server policy. Requests are never replayed by the proxy. Both ends must opt in; the default finite policy remains unchanged. Node proxy servers retain the default finite policy.

After a successful HTTP response, Go sends FIN and keeps the stream available until the peer finishes its request direction or the request policy cancels it. A slow consumer can read buffered data within that lifetime. Failed exchanges retain a bounded cleanup window.

Go, Node and Rust accept at most one forwarded HTTP `Origin` header. When `external_origin` is supplied, the proxy validates it against its configured origins, requires any forwarded `Origin` to match, and derives `X-Forwarded-Proto` from the validated scheme. When `external_origin` is absent, an explicitly allowed `Origin` header passes through as caller input, and the proxy removes `X-Forwarded-Proto`. Upstreams must authenticate requests independently of a caller-supplied `Origin`.

Node proxy diagnostic callbacks receive categorized errors with private upstream details removed. The browser reports an upstream WebSocket disconnect without a close frame as an abnormal closure. An empty close frame reports status 1005.

Service Worker upload preparation and response establishment share the response metadata deadline. A browser that exposes only `Request.blob()` retains its upload reservation until the underlying read settles. Controller repair counts navigation attempts across reloads. A guard can unregister a conflicting active registration only when its configured registration scope matches the current page registration. The app-window control helper supplies the expected script URL and scope.

Swift bounds concurrent outbound notifications before encoding. Inbound RPC requests and notifications have independent retained-payload budgets, including work in progress. Each budget accommodates one configured receive frame or the standard frame size times the queue capacity, whichever is larger.

Go and Node proxy servers keep a half-closed request alive for its response, but cancel upstream work if the peer subsequently resets the stream. TypeScript `read` and `acceptStream` leave queued data and streams untouched when called with an already-aborted signal. A WebSocket carrier discards reset streams awaiting acceptance without discarding streams whose peer has only finished writing.
