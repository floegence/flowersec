# SQLite credential and lease store

## Coordinating tunnel handovers

An authenticated control plane can call `BeginTunnelRotation` with its current `RendezvousGroupID`, a stable authority scope, channel, audience and ordered endpoint identities. The authority owns the current grant and rechecks permission before each delivery. The transaction issues a fresh group, publishes both single-use authorization records and saves an invitation for each endpoint. Retrying the same authorized intent returns its group. Distribute the endpoint-specific bytes returned by `ClaimTunnelRotation` over an authenticated control channel. Derive the endpoint argument from the authenticated identity. A claim commits before delivery, including when the transport subsequently loses the response.

After installing the new session and handlers, each participant calls `AcknowledgeTunnelRotation` with `drained=false`. Both parties can poll the same acknowledgement until it returns true. Switch new work to the new session at that barrier. After the old work on each endpoint finishes, acknowledge again with `drained=true`. Both acknowledgements must complete before starting the following generation. `BeginTunnelRotation` can replace an expired incomplete preparation, fencing late callbacks by the new group and revoking its unused admission records. On a lost control channel, reconcile the barrier, close local abandoned sessions and release their leases. The host owns deadlines, active-session revocation, the endpoint routing decision, and the authoritative current generation when a relationship first enters this store. The adapter retains one latest intent per registered relationship. Use the shared authoritative database for all decisions about that relationship.

Import `github.com/floegence/flowersec/flowersec-go/adapters/sqlite/v7` only
in a host that chooses SQLite. `Create(ctx, path)` provisions a new private
database in a host-owned directory. `Open(ctx, path)` requires the existing
database. Never recreate a missing database to recover from an open error.
Use separate databases for distinct trust domains; a relay does not need the
authorizer's database or any session secrets.

| Role | Host operation |
| --- | --- |
| Client | Pass `store.Lease(artifact)` to the connector. Each copy of the same credential shares a persistent spend key. |
| Issuer | Call `store.Publish(ctx, issued.AuthorizationRecord())` before publishing `issued.ArtifactJSON()`. Publish the legs of a pair independently. |
| Direct authorizer | Set `AcceptorOptions.Authorize` to `store.AuthorizeDirect`. |
| Tunnel authorizer | Return `store.AuthorizeTunnel`'s response through the existing authorization callback or HTTP endpoint. |
| Lease owner | Call `store.ReleaseLease(ctx, id)` in `Release` or the HTTP release handler. Handle errors at this boundary; retries are idempotent. |
| Revocation | `store.Revoke(ctx, key)` invalidates an unconsumed record without touching another credential. |

Retain spent records across restarts and release. Concurrent redemption of
one credential updates at most one row; errors never form an allow response.
Use a filesystem with durable SQLite locking and synchronization. Protect the
database and its backups as secrets. This database alone cannot detect a
rollback to an earlier snapshot, fence a stale writer after restore, supply
trusted time, or revoke a running session. Deployments that require those
guarantees must enforce them through their own policy and storage before
allowing the corresponding operation.
