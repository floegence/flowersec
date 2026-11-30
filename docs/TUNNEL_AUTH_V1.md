# Application-authenticated tunnel wire profile

`flowersec-tunnel-auth/1` uses the tunnel routing, lease and session semantics in [Transport v5](TRANSPORT_V5_WIRE.md). The application supplies its identity and its trusted peer key through the endpoint API. The issuer supplies the channel, candidate ingresses, lifetime and single-use admission credential for each leg. Treat the issuer and relay as active network participants when deciding where to obtain the trusted key.

## Ingress and artifacts

| Carrier | Profile selection |
| --- | --- |
| WebSocket | `/flowersec/tunnel-auth/v1`, subprotocol `flowersec.tunnel-auth.v1` |
| Raw QUIC | ALPN `flowersec-tunnel-auth/1` |
| WebTransport | `/flowersec/webtransport/tunnel-auth/v1` |

The artifact uses integer version `1`, the profile string above and tunnel path kind `2`. Its session carries `auth_mode` (`responder` or `mutual`) and exactly one allowed suite, equal to the default. It omits `e2ee_psk_b64u`. The session contract digest binds the mode as well as the profile and existing tunnel contract fields. Each endpoint validates its local role, mode, suite, and any application-provided channel or audience constraints before dialing or spending its credential. The ordinary tunnel admission, expiration, atomic consumption and lease release rules apply within the selected profile. An ingress pairs complementary legs only within that profile.

In the v5 frame layouts, substitute `FTB1`, `FTA1`, `FTC1`, `FTH1`, `FTS1`, `FTR1` and `FTD1` for the admission request, admission response, control, handshake, stream setup, stream record and datagram identifiers respectively. The version byte is `1`. All transcript, key, epoch and associated-data labels use `flowersec-tunnel-auth-v1-` or `flowersec tunnel-auth v1 ` in place of the corresponding v5 prefix, retaining the remainder of each label verbatim.

## Key establishment

HPKE uses RFC 9180 DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM in exporter-only use. The initiator always supplies the trusted responder key. Mutual mode also authenticates the initiator using its independent static private key and the responder's configured initiator public key. Identity keys use the raw 32-byte X25519 representation. Public keys and encapsulations require canonical coordinates and contributory DH. See [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).

Let `context` be the JCS object with the keys `profile`, `auth_mode`, `suite`, `channel_id`, `rendezvous_group_id`, `listener_audience`, `client_endpoint_instance_id`, `server_endpoint_instance_id`, and `contract_hash_b64u`. Client and server refer to roles 1 and 2. `LP` prefixes the encoded bytes with a four-byte big-endian length. Strings in the following derivation are ASCII and `\0` is one zero byte.

```text
info          = "flowersec-tunnel-auth-v1-hpke\0" || LP(JCS(context))
auth_secret   = HPKE.Export("flowersec-tunnel-auth-v1-auth-secret", 32)
handshake_prk = HKDF-Extract-SHA256(auth_secret, ephemeral_shared_secret)
session_prk   = HKDF-Extract-SHA256(H3, handshake_prk)
```

1. The initiator creates a fresh HPKE encapsulation and a separate ephemeral exchange for the selected traffic suite. `ClientInit` carries the encapsulation as unpadded base64url in `hpke_enc_b64u`, the ephemeral share and its own admission digest.
2. The responder performs HPKE receiver setup with `info`, completes the ephemeral exchange, and sends `ServerFinished` containing its share, admission digest and transcript confirmation. Both sides use Base for responder authentication and Auth for mutual authentication.
3. The initiator verifies the server confirmation and writes `ClientFinished`. The responder verifies this final confirmation before exposing the session. The v5 H0–H3 order, Finished calculation, frame length bounds and traffic derivation rules apply with the profile-specific domains. A connection accepts only these three handshake message types. Authentication failure is terminal. A reconnect repeats key establishment with fresh tickets and the configured trust inputs.

Suite 3 provides hybrid ephemeral key establishment with classical static identity authentication. A compromised recipient static key permits impersonation to that recipient in HPKE Auth. Historical confidentiality depends on the independent ephemeral exchange. The relay can observe lengths, routing and timing and can deny service. The application owns enrollment, key rotation and business authorization. See the [shared byte vectors](../testdata/tunnel_auth_v1/transcript.json), [HPKE vectors](../testdata/tunnel_auth_v1/hpke.json) and [symbolic model](../testdata/security_v5/TunnelEndpoint.spthy).
