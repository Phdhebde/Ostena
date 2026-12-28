<!-- source: 9bdddb7f5624 -->
# ADR-0015: HTTPS transport of the core's API

- **Status**: Accepted (decision of the person in charge of the project, 2026-11-25). Implemented for the login API in milestone M1, PR 7.
- **Date**: 2026-11-25

## Context

`ostena login` (ADR-0010, step 1) authenticates to the core "in HTTPS". This is the first HTTP API of the product: until now, the core speaks only the QUIC tunnel of the agents and their enrolment (ADR-0008), and there is no HTTP stack in the dependency tree.

CLAUDE.md announces for the core an "API (axum REST + OpenAPI, internal tonic gRPC in mTLS)". It also requires a minimal footprint, where "each dependency and each allocation must be justified". The login API has only two routes.

The following figures were measured on 2026-11-25 on a minimal server: TLS through `ostena-crypto::tls`, one `POST` route in JSON, release binary.

| Variant | New crates | Binary | Difference |
|---|---|---|---|
| tokio-rustls and length-prefixed JSON (base) | 1 | 3.70 MiB | — |
| hyper 1 (`http1`, `server`, `client`), hyper-util (`tokio`), http-body-util | 11 | 3.93 MiB | +0.22 MiB |
| axum 0.8 (`http1`, `json`) on top of hyper | 20 | 4.07 MiB | +0.37 MiB |

All these crates are under MIT or Apache-2.0 (matchit under MIT and BSD-3-Clause). None brings a second version of an existing dependency, nor the `macros` feature of tokio. They are vendored like the others (ADR-0002).

## Decision

### hyper 1 now, axum with the REST API

- **The login API uses hyper 1 directly**, in HTTP/1.1 only (`http1`, `server`; `client` for `ostena login`), with hyper-util (tokio adapter, timer) and http-body-util (bounded body).
- **axum is staggered.** It will arrive with the administration REST API and the portal. Its router, its extractors and the OpenAPI will pay there for their 9 crates and 0.15 MiB. For two routes, a switch on the method and the path is enough. axum is a layer on hyper: it will plug onto the same hyper and tokio-rustls acceptor, without throwing anything away. The announcement of CLAUDE.md remains the target; only the schedule changes.
- **The client of `ostena login`** uses `hyper::client::conn::http1` on a single connection, without a pool, without proxy resolution, without the "legacy" client of hyper-util.
- **Alternatives rejected**:
  - a home-made JSON protocol on QUIC, like the enrolment: no additional dependency, but UDP is often filtered from administrators' machines, and this protocol would be of no use for the portal;
  - length-prefixed JSON on TLS/TCP: it costs only tokio-rustls, but it is one more protocol to maintain and to fuzz, to be thrown away when the portal arrives.

### TLS

- **tokio-rustls** carries the TLS streams on tokio. The configuration is still built by `ostena-crypto::tls` (ADR-0009): TLS 1.3 only, `TLS_AES_256_GCM_SHA384` only, `SecP256r1MLKEM768` only, ALPN `http/1.1` only, without session resumption or 0-RTT.
- **Core side**: the server certificate of the tunnel, signed directly by the offline root. No client certificate: the authentication is done by password and TOTP, then by the key of the session.
- **Client side**: the root is pinned, and only a certificate that it signed directly is accepted (`tls::client_config`, ADR-0008). Never the roots of the system.
- `deny.toml` admits `tokio-rustls` as the only additional crate allowed to depend on rustls. hyper and tokio-rustls are admitted only under `ostena-core` and `ostena-cli`.

### Bounds of the login listener

| Bound | Value |
|---|---|
| Simultaneous connections | `core.login.max_connections` (64), and 4 per source from `accept` on, before the TLS handshake; beyond that, the connection is closed at once |
| TLS handshake | 10 s |
| Reading of the headers | 10 s; 32 headers at most, 16 KiB buffer |
| Complete exchange | 30 s |
| Body | 16 KiB, `Content-Type: application/json` required |
| Persistent connection | no: one request per connection |
| Attempts per source | `core.login.attempts_per_minute` (10) over a sliding window of 60 s (one counter per second: never more than the limit in 60 consecutive seconds, including across two minutes of the clock; only the attempts admitted count), in memory, 10,000 sources followed at most |
| Source | an IPv4 address (also when it is seen in IPv6), or the /64 prefix of an IPv6 address, which a host or a site usually holds in full: changing address within one's /64 gets around neither the connection cap nor the limiter |
| Noisy logs | `login.connection_limited` and `login.tls_refused`: one line per minute at most, which counts the refusals not logged since the previous one (`unlogged`) |

## Consequences

- Eleven new crates in the Linux binary of the core and in `ostena login`, for +0.22 MiB measured. The Windows binary (the agent and `ostena login`) links them too, for the client.
- The messages of the login API are pure types of `ostena-common::api::login`, fuzzed on their own (`login_messages`); hyper parses the HTTP itself.
- When axum arrives, a short ADR or a revision of this one will justify its crates, measured again.

### Open question: hybrid TLS group and browsers

The widespread browsers offer the hybrid exchange `X25519MLKEM768`, but not `SecP256r1MLKEM768`, the only group chosen by ADR-0009 (X25519 is outside the compliant mechanisms cited by [PG-083] v3.00). The login listener, limited to this group, serves only `ostena login`, both ends of which are ours.

The web portal will require a ruling in ADR-0009 before its HTTPS listener. Leads:
- admitting `X25519MLKEM768` for the listener of the portal only, as a recorded deviation;
- waiting for the support of `SecP256r1MLKEM768` by the browsers;
- a classical ECDHE P-256 exchange for the portal, without post-quantum protection of the confidentiality, which would be a deviation from `RecoSécuLongTerme`.
