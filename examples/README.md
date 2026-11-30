# Flowersec Cookbooks

These examples show the public application workflow: create or receive a
connection invitation, open an encrypted session, perform typed RPC, exchange
notifications, complete a bidirectional reliable stream through FIN, and close
the session. The same session API works for direct connections and relayed
connections.

| Language | Cookbook | What it demonstrates |
| --- | --- | --- |
| Go | [`ExampleConnect`](../flowersec-go/example_client_test.go) and [`controlplane.ExampleIssuer_IssueTunnelPair`](../flowersec-go/controlplane/example_test.go) | Typed RPC, notifications, reliable stream FIN, close, durable invitation use, and control-plane issuance |
| TypeScript | [examples/ts](ts/README.md) | A runnable Node.js client with typed RPC, notification send, reliable stream FIN, liveness, and close |
| Swift | [examples/swift](swift/README.md) | An Apple client with typed RPC, notification send, reliable stream FIN, liveness, and close |
| Rust | [examples/rust](rust/README.md) | A Tokio client with typed RPC, notifications, reliable stream FIN, and close |

## Run one SDK

Already have an invitation and an application peer? Follow the client command
in the language-specific cookbook above. Keep its spend receipt in a trusted,
persistent directory. The same credential and role must always use the same
receipt path, including after restart; do not generate a new name per attempt.
In production, derive that key from the SDK's credential lookup key.

For a fresh local demo peer and a complete round trip, run one SDK from the
checkout (for example `node scripts/test-sdk-examples-e2e.mjs --sdk go`).
Select `go`, `rust`, `typescript`, or `swift` (macOS). The runner uses Node and
builds the demo peer with Go; add `--peer /absolute/path/to/server-parity-peer`
to use a trusted prebuilt peer from this revision instead. Only the selected
client is built. For TypeScript, first run `make ts-ci ts-build` in the checkout
so the runnable package and its dependencies are available.

## Verify all examples

From the repository root:

```bash
make example-check
```

The examples intentionally use the public SDK surface. The complete application
traffic path uses the same maintained parity contract in every language: RPC
type `7001`, notification type `7002`, `{ "value": "..." }` JSON payloads,
and `parity.echo` stream bytes `hello`/`world`. The repository integration peers
implement this contract; production services register equivalent application
handlers. Application code does not need to know how a relay forwards encrypted
data.

For a Tunnel with distinct client and server ingress addresses, see
[static WebSocket ingress](tunnel-ingress/README.md).

In the capacity workload, each endpoint also calls application method `7004`
with `{"namespace":"flowersec.parity","type_ids":[7001,7002,7003,7005]}`.
The handler looks up each requested method in its active registrations, checks
the caller's access and returns `{"contracts":[...]}` in request order. Each
entry is the complete declaration encoded in standard padded Base64. An unknown
or unauthorized method fails the call. The caller checks the count and compares
each decoded entry with the corresponding bytes in [the parity declarations](parity-contracts.json).
This lookup belongs to the example application; connecting or calling a known
method does not require it.

See the [API contract](../docs/API_CONTRACT.md) for shared behavior and the
[transport wire contract](../docs/TRANSPORT_V5_WIRE.md) for connection
details.
