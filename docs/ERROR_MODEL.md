# Flowersec v5 Error Model

Public connection and session failures expose only stable, bounded codes. Error
values and text do not contain artifacts, credentials, candidate URLs, TLS
policies, certificate pins, selected carriers or paths, connection stages,
endpoint identities, logical stream IDs, peer payloads, key material, carrier
handles, lease identities, or native TLS diagnostics.

Cancellation and deadlines preserve their language-native semantics where the
SDK supports causal errors. Artifact, TLS, transport, admission, protocol, and
cryptographic failures are mapped to closed public outcomes before crossing an
SDK boundary. Applications do not classify error text or run a second
Flowersec retry scheduler.

## Connection Boundary

The cross-language v5 public connection codes are:

| Code | Meaning |
| --- | --- |
| `artifact_invalid` | The artifact, lease, source result, option, or adapter contract is invalid. |
| `expired_artifact` | The exclusive initiation deadline has been reached. |
| `transport_security_unsupported` | No declared candidate can be enforced by the runtime capability snapshot. |
| `transport_security_failed` | A native CA or pin security failure could not be resolved by the single policy refresh. |
| `connection_failed` | No candidate established a Session and no more specific public code is justified. |
| `hybrid_unavailable` | The responder authenticated its refusal of hybrid key exchange. |
| `endpoint_auth_failed` | The application-authenticated endpoint handshake failed. |
| `endpoint_auth_unsupported` | A required endpoint authentication capability is unavailable. |

An explicit admission `Reject` maps to `connection_failed / terminal`, not a
network retry. A `Retryable` response uses the same redacted code with a
retryable disposition. Neither permits reuse of the spent invitation.

These public codes are distinct from internal transport-security results and
from FSA5 admission reasons. TLS failures occur before durable spend and FSB5,
and therefore are never represented as FSA5 reasons. Browser pin failures may
remain opaque `connection_failed` results because browser APIs do not provide
evidence for a more specific TLS classification.

## Recovery Decisions

Every SDK implements one `ConnectionController` above its one-shot connector.
A controller failure carries exactly one validated disposition:

- `terminal` ends the current controller lifecycle.
- `retryable` permits a fresh artifact acquisition after deterministic
  monotonic backoff.
- `retry_after` additionally requires a valid absolute Unix-millisecond
  deadline before retry.

Invalid dispositions fail closed as `artifact_invalid / terminal`. Multiple
ordinary candidate failures aggregate independently of completion order:
the latest valid `retry_after` wins, then `retryable`, then `terminal`.
`retryNow` may skip only an existing backoff and cannot cross a future absolute
deadline.

`waitForSession` / `WaitForSession` / `wait_for_session` never starts a
controller. It returns immediately for an established Session and otherwise
waits for a state transition. Failed, closed, and caller-canceled outcomes use
a structured controller error. Its `ConnectionDiagnostic` contains only state,
attempt, failure phase/code, and retry disposition; it never retains a Session,
raw error, URL, carrier, candidate, credential, or peer identity.

One connection cycle may obtain at most one policy-sensitive replacement
lease. A pin trigger blocks the same endpoint and policy digest immediately.
A replacement must keep that endpoint in pin mode with a changed complete
declared policy; pin-to-CA replacement and retries of an old pin set are
terminal. Unsupported candidates may be skipped in favor of other explicitly
authorized endpoints, but no candidate changes security mode after failure.

## Lease and Session Failures

A claimed lease that fails before durable spend is retired. Once durable spend
begins, every success, failure, cancellation, or uncertain outcome consumes the
lease permanently. No disposition authorizes credential reuse.

Remote RPC application errors remain separate from connection and session
failures. They may contain only their bounded semantic code and sanitized
message. An invalid handler error (including an oversized message or a zero
code) or a handler panic returns `500` with the message `internal error`.
When a handler returns a valid result whose encoded response exceeds the
configured write limit, the server instead returns `413` with the message
`encoded RPC response exceeds write limit` and a null payload, provided the
error frame itself fits. It does not rerun the handler. Session replacement
never migrates streams or replays RPC calls, notifications, or writes.

Negotiated unreliable-message operations use one portable error set:
`unavailable`, `invalid_message`, `too_large`, `canceled`, `closed`, and
`operation_failed`. Accepted and dropped sends are outcomes, not errors. Swift
does not expose this optional capability.

The [wire contract](TRANSPORT_V5_WIRE.md) specifies admission and expiry.
The [controller vectors](../testdata/transport_v5/controller_vectors.json)
cover retry clocks, replacement and terminal outcomes across SDKs.
