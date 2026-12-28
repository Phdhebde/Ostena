<!-- source: 0466b63d19dc -->
# ADR-0030: Web applications through an isolated proxy

- **Status**: Accepted for the choice of the proxy in M3 (mode 1) and of the isolated browser in v1 (mode 3), which amends ADR-0013 (decision of the maintainer of the project, 2026-12-07). The TLS profile of the web equipment (section 6), a deviation from ADR-0009, is accepted the same day on the model of the LDAPS directories: TLS 1.3 with a classical exchange and RSA certificates admitted, TLS 1.2 as an option per application (logged, implemented with PR 7), HTTP in clear refused in production.
- **Date**: 2026-12-07
- **Revision**: 2026-12-07, PR 3b: cookie store, relay of the WebSockets, journal `web-jsonl-v1` ("Implementation of PR 3a and 3b")
- **Revision**: 2026-12-07, PR 7a: configuration, inventory, PDP, launch and relay of the core, service on the agent ("Implementation of PR 7a")
- **Revision**: 2026-12-08, PR 7b1: journal through the recording stream, encrypted and sealed, read in the portal; button of the catalogue ("Implementation of PR 7b1")
- **Revision**: 2026-12-08, PR 7b3: end-to-end test against a console of the laboratory; launch towards the first authorised path ("Implementation of PR 7b3")
- **Revision**: 2026-12-08, PR 7b2: authentication of the agent to the application (Basic, header, form) with the secret of the account read on the agent ("Implementation of PR 7b2")
- **Amendment**: 2026-12-23, sign-in through a form with variable hidden fields: the sign-in page is read by the agent ("Amendment of 2026-12-23")
- **Revision**: 2026-12-23, maximum size per file of the uploads and of the downloads (`WPX-E018`)
- **Amends**: [ADR-0013](0013-applications-web-et-navigateur-isole.md)

## Context

Milestone M3 must show the console of a piece of network equipment opened from the portal (M3 plan, work package L9: "web applications through an isolated proxy, mode 1"). ADR-0013, left with the status "Proposed", had chosen the **isolated browser alone** (Chromium without a display in a sandbox of the agent, the user's machine receiving only images) and rejected the **reverse HTTP proxy**, with a fair objection: through a proxy, *the code of the target runs in the administrator's browser*. A vulnerable or booby-trapped console runs its JavaScript on the machine that holds the most sensitive accesses, and the rewriting of the URLs, of the cookies and of the `Origin` creates a surface of confusion with the portal.

The isolated browser remains the right answer for the untrusted consoles, but it does not fit in M3:

- **footprint**: a few hundred MiB per session, against a few MiB for the agent (ADR-0007);
- **latency**: capture and encoding of the screen, probably beyond the 10 ms added at p99 (ADR-0013 acknowledges it);
- **amount of work**: isolation service, namespaces and `unsafe` in `ostena-platform`, CDP client, hardening of a second unit, follow-up of the versions of Chromium outside `cargo deny`;
- **ergonomics**: copy and paste, text selection, downloads, zoom, everything goes through images.

A proxy, for its part, adds little memory (bounded buffers), a latency of the order of a millisecond, and serves the great majority of the equipment consoles (BMC, switches, firewalls, hypervisors, storage) which are ordinary HTTPS applications.

The other ADRs set the frame:

- **tunnel** (ADR-0008): only the agent reaches the targets; the core talks to it through multiplexed streams, with end-to-end back-pressure;
- **portal and browser gateway** (ADR-0020): the web listener of the core receives the browser, verifies the session and the grant, then relays to an agent of the group; the core is the first to read the hostile data of the browser; the agent validates everything again;
- **scope** (ADR-0005): any connection of a driver goes through `ostena-scope` (single resolution, pinned address, floor); "the web proxy will have to pass each HTTP redirection through `ostena-scope` again";
- **authentication played by the agent** (CLAUDE.md, ADR-0019): the injection of credentials to the application (form, Basic, header, NTLM, Kerberos; M3 plan, PR 7) must be done where the secrets and Kerberos are, on the agent, never in the browser.

## Decision

### 1. Three modes, two delivered in order

| Mode | Principle | Milestone |
|---|---|---|
| 1. Isolated proxy | the administrator's browser runs the console, served under a dedicated and disposable origin; the bastion keeps the cookies, imposes its headers and filters each connection | **M3** (this ADR) |
| 2. (reserved) | proxy with rewriting of the bodies (HTML, JavaScript) | not retained: rewriting JavaScript is a race lost in advance, and breaks the unbuffered stream |
| 3. Isolated browser | Chromium in a sandbox of the agent, the user's machine receives only images (ADR-0013) | **v1**, for the untrusted consoles |

Each application of the inventory will declare its mode (PR 7). Mode 3 is still described by ADR-0013, which becomes its reference; it is no longer "the only mode" but that of the applications that one does not want to let run on the user's machine. It opens since 2026-12-25 (milestone M5); an application that requires it never opens otherwise.

### 2. Where the proxy runs

```text
browser ──TLS──> web listener of the core ──mTLS tunnel──> agent ──pinned TLS──> application
  https://<token>.<applications domain>   (HTTP/1.1 relayed)   ostena-webproxy   (pinned address)
```

- **The core** terminates TLS for the applications domain (wildcard certificate `*.<applications domain>`), on the listener `core.web`: the name presented (SNI) and the header `Host` strictly separate the two worlds. A request whose host is under the applications domain never touches the table of the API routes; a request for the origin of the portal never touches the relay of the applications. The core verifies the session of the application (section 4) at each request, removes its own cookie, then relays the HTTP/1.1 request, parsed and bounded by hyper like the rest of the API, on a stream of the tunnel opened to the agent of the session. It sees neither the cookies of the target nor its secrets.
- **The agent** runs the engine `ostena-webproxy`: rewriting, cookie store, connection to the target through `ostena-scope`, pinned TLS or PKI, journal. It is the common path of the drivers (ADR-0018): grant verified and consumed by the agent then by the core, `session_params`, scope applied locally, the local configuration serving as a ceiling (ADR-0008).

Why not everything in the core: the core reaches no target, and making it hold the TLS of the targets through a TCP relay of the agent would oblige it to carry the pinnings, the cookies (hence session tokens of the consoles) and, with PR 7, secrets and Kerberos, which the architecture reserves for the agent. Why not a web listener on the agent: the agent is in the zone of the targets, without exposure to the administration machines (ADR-0007, ADR-0020), and the authentication path of the portal is on the core.

### 3. Dedicated origin per session

- Each application session receives a **random token** of at least 128 bits (26 characters in lower-case base32, drawn by `ostena-crypto`). The public origin of the application is `https://<token>.<applications domain>`. If the application has several authorised origins (section 5), the *n*-th receives `https://<token>-<n>.<applications domain>`: the structure of the origins of the target is kept, each becomes a distinct and disposable origin.
- The **applications domain** (`core.web.apps_domain`, PR 7) is specific to the applications and distinct from the portal: neither parent nor child of the host of `core.web.origin`, which the validation of the configuration will refuse. It is recommended to take it under another registrable domain than the portal (for example `bastion-apps.example` beside `bastion.example`): the browser then considers the two as different sites.
- Consequence: **no script of the target reaches the cookies, the local storage, IndexedDB, the service workers nor the window of the portal**. The cookie of the portal is `__Host-` on the origin of the portal and `SameSite=Strict` (ADR-0020); the origin policy of the browser does the rest. Two sessions, even of the same application, share nothing: different origins, hence different storages, and the token of a session is never given to another.
- The token is not an authentication secret (the cookie of section 4 is) but it makes the origin unpredictable: a third-party page cannot aim at a session that it does not know.

### 4. Access of the browser to the origin of the session

The detail of the launch is set by PR 7; its invariants:

- the portal obtains the grant (`POST /api/v1/access`, protocol 4 "Web" of ADR-0004) and a single-use **launch code** (60 s, 256 bits, bound to the sign-in session and to its source) for each public host;
- the navigation to `https://<token>.<domain>/.ostena/launch?code=…` exchanges the code for a cookie `__Host-ostena_app` (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, without `Domain`), then the page sends back to `/` (to the first authorised path of the application when it has some, PR 7b3) through a redirection internal to the origin (`<meta http-equiv="refresh">`, without a script), so that the `Strict` cookie is sent;
- this cookie holds only for this host, only for the duration of the application session, and falls with the sign-in session of the portal (revocation, sign-out, change of source);
- the prefix `/.ostena/` is reserved for the core on the application hosts and is never relayed.

### 5. The engine `ostena-webproxy`

Protocol crate, `#![forbid(unsafe_code)]`, without a database nor an API, testable and *fuzzable* alone. It receives a session description (`SessionSpec`) and serves the requests that the agent passes to it.

**List of authorised origins.** An application declares from 1 to 16 origins `https://host[:port]`. Only these origins are reached, and only through their pinned addresses. Any other destination, whether it comes from a `Location` header, from a redirection or from a request of the browser, is refused. The targets in clear `http` are not supported in this PR: admitting them would be a weakening, to be decided with the configuration of PR 7 (option refused in production).

**Anti-SSRF.** Each origin is pinned by `Scope::pin` of `ostena-scope` at its first use in the session: strict parsing, single resolution, floor (loopback, link-local, cloud metadata, addresses of the gateway itself, Ostena infrastructure), policy of the group. The result is kept for the whole duration of the session: **the engine never resolves the same name twice**, which closes the door to DNS rebinding. A refused resolution is not kept, a new attempt goes through the whole control again.

**Redirections.** The engine **never** follows a redirection. A `Location` that aims at an authorised origin is rewritten to the corresponding public origin; a relative URL is left as it is; everything else (other host, `127.0.0.1`, scheme other than `https`, user information, `%` encoding in the authority, control characters or spaces, `\` which would make a path an authority for the browser) is refused by a response `502` (`WPX-E004`): the redirection does not reach the browser. `Content-Location` and the URL of `Refresh` follow the same translation, and are removed when it fails.

**Requests of the browser.**

- `Host` must be one of the public hosts of the session, otherwise `WPX-E001`; it is replaced by the authority of the origin of the target. Absolute forms and `CONNECT`, as well as `TRACE`, are refused (`WPX-E011`).
- `Origin`: if present, it must be a public origin of the session (or `null`); it is then translated to the origin of the target. Another origin gives `WPX-E002`. `Referer` is translated in the same way, or removed.
- *Fetch metadata*: `Sec-Fetch-Site: cross-site` is refused (`WPX-E002`); `same-site` is admitted only for a `GET` navigation, or with an `Origin` of the session (two sessions are neighbouring sites under the applications domain).
- Headers removed: the connection ones (`Connection` and those that it names, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` outside WebSocket, `Expect`), `Cookie` (replaced by the store), and everything that is specific to the bastion or would describe it: `X-Ostena-*`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via`.
- **Read-only** (session option): only `GET`, `HEAD` and `OPTIONS` pass; any other method is refused (`403`, `WPX-E003`) and logged; a WebSocket is refused too, since it can send anything. It is a safeguard against a wrong move, not a guarantee: an application can modify its state through a `GET`.

**Responses of the target.**

- **Cookie store on the bastion side**: each `Set-Cookie` is removed from the response and captured in the store of the session (in the memory of the agent, bounded, destroyed with the session). **No cookie of the target reaches the browser**, and the cookies that the browser would send are removed: the session tokens of the consoles stay on the agent, out of reach of a script of the target as of a theft of the machine. Accepted limit: a console that reads in JavaScript a cookie set by the server ("XSRF-TOKEN" pattern) does not work in mode 1; a list of names exposed to the browser, per application, may be offered in PR 7 as a logged weakening.
- Headers removed: the connection ones, `Set-Cookie`, `Set-Cookie2`, `Strict-Transport-Security`, `Alt-Svc`, `Clear-Site-Data` (which would erase the session cookie of the core), `Public-Key-Pins`, `Expect-CT`, `Report-To`, `Reporting-Endpoints`, `NEL`, `Server`, `X-Powered-By`, and the security headers that the bastion imposes (replaced).
- `Access-Control-Allow-Origin` is translated to the public origin, or removed.
- The `Content-Security-Policy` of the target is kept: it can only restrict further.

**Security headers imposed** on each response, error ones included:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self' <other origins of the session> data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' <other origins, in https and wss>; frame-ancestors 'self' <other origins>; form-action 'self' <other origins>; base-uri 'self'; object-src 'none'` |
| `Strict-Transport-Security` | `max-age=63072000` (without `includeSubDomains`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `same-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-site` |
| `Origin-Agent-Cluster` | `?1` |
| `Permissions-Policy` | everything refused except `clipboard-write=(self)` and `fullscreen=(self)` |
| `Cache-Control` | `no-store`: nothing of the console stays in the cache of the user's machine |

The CSP does not try to prevent the console from running its own code (`'unsafe-inline'`, `'unsafe-eval'`: without them, most consoles break); it **encloses** this code: it loads and contacts only the origins of its session, cannot be framed by another page, nor post a form elsewhere.

**WebSocket**: the handshake is relayed with `Origin` translated, the response `101` of the target is given back to the browser, then the bytes are copied in both directions without being interpreted (no frame is parsed by the bastion).

**Streamed bodies.** The bodies of the requests and of the responses pass chunk by chunk, without a complete buffer nor a rewriting: the memory per request is bounded by the buffers of hyper and the back-pressure goes back up from the browser to the target (ADR-0020, ADR-0008). Consequence: a console that hard-codes the absolute URL of its own origin in its HTML or its JavaScript does not work in mode 1 (the browser cannot reach this origin, and the CSP prevents it); it belongs to mode 3.

**Connections to the target**: HTTP/1.1 only (ALPN `http/1.1`), pool per origin of four idle connections at most, bounded delay for the establishment and for the response headers. A `Host` header and an SNI with the name of the declared origin, never with the one that the browser asks for.

### 6. TLS to the equipment: pinning or PKI, proposed profile

Security by default, as for RDP: the certificate of an application is either **pinned**, or **validated by the customer's PKI**. Ignoring the certificate errors does not exist.

- **Pinning**: SHA-256 fingerprint of the `SubjectPublicKeyInfo` (DER) of the certificate presented, compared in constant time with that of the inventory. The chain, the dates and the name are not examined (self-signed certificate of a server controller, often expired); the signature of the handshake always is (proof of possession of the key). Pinning the key rather than the certificate lets the equipment renew its certificate on the same key.
- **PKI**: chain to the configured authorities only, never the public roots nor those of the system; name of the origin in the SAN; usage `serverAuth`; dates. No revocation check (known limit, as for RDP and the directories).

The web equipment does not offer ML-KEM and is almost always certified in RSA: the profile of the tunnel is inapplicable. **Proposed profile** (`ostena_crypto::tls::webapp`), frozen and not negotiable by the equipment: TLS 1.3 only, `TLS13_AES_256_GCM_SHA384` only, neither resumption nor 0-RTT; groups `SecP256r1MLKEM768` first, then P-256 and P-384; RSA certificates and signatures of 2,048 to 8,192 bits or ECDSA P-256 / SHA-256. It is **the profile of the LDAPS directories of ADR-0009, extended to a new use**: a deviation that the maintainer of the project must accept (amendment of ADR-0009). It is not extended further: many server controllers and older equipment speak only TLS 1.2, or even offer only AES-128; they are **refused** by this profile. Admitting TLS 1.2 (with *extended master secret*, ECDHE AES-256-GCM suites, as for RDP and the directories) per application would be one more deviation, to be decided, then an option logged at each start.

### 7. Journal `web-jsonl-v1`

The engine emits one event per request relayed or refused, **without any body nor header value**: one JSON line per event, format described in [docs/formats/web-jsonl-v1.md](../formats/web-jsonl-v1.md). Fields: version, timestamp, session, origin of the target, method, path without the query nor the fragment (they often carry tokens), status, bytes received and sent, duration, and for a refusal its code `WPX-E…` (with the code `SCP-E…` of the scope). The WebSockets have an opening event and a closing one with their volumes. The journal goes to the core through the recording stream of the session (ADR-0008, ADR-0016), with an end line (PR 7b1).

### 8. Codes

| Code | Refusal |
|---|---|
| `WPX-E001` | public host unknown to the session |
| `WPX-E002` | request from an origin outside the session (`Origin`, *fetch metadata*) |
| `WPX-E003` | method refused by the read-only mode |
| `WPX-E004` | redirection or response URL outside the authorised origins |
| `WPX-E005` | destination refused by the scope control (the code `SCP-E…` is attached) |
| `WPX-E006` | connection to the application impossible or out of time |
| `WPX-E007` | certificate of the application refused (pinning, PKI or TLS profile) |
| `WPX-E008` | response of the application invalid or out of time |
| `WPX-E009` | WebSocket refused (read-only, invalid handshake) |
| `WPX-E010` | invalid session description |
| `WPX-E011` | malformed request (absolute form, `CONNECT`, `TRACE`) |
| `WPX-E012` | path outside the authorised paths of the application (PR 7a) |
| `WPX-E013` | file upload refused: no function `upload` (PR 7a) |
| `WPX-E014` | download refused: no function `download` (PR 7a) |
| `WPX-E015` | sign-in to the application through a form refused: response neither `2xx` nor `3xx` to the `POST` (PR 7b2, `502`); with the reading of the page, also a response that asks for the password again |
| `WPX-E016` | unusable sign-in page (form absent, ambiguous, sent elsewhere, out of bounds): password not sent (amendment of 2026-12-23, `502`) |
| `WPX-E017` | automatic sign-in suspended after a recent refusal of the account: password not sent (amendment of 2026-12-23, `502`) |
| `WPX-E018` | file beyond the maximum size of the right, or whose size cannot be measured under a limit (`413`; the body says why) |
| `WPX-E019` | file of the isolated browser cut before its end (ADR-0013, line 13c) |
| `WPX-E020` | application that trusts Ostena: proof of identity refused or not carried ([ADR-0047](0047-ostena-fournisseur-d-identite.md), section 11, `502`) |

### 9. Splitting

1. **PR 3a**: this ADR, the TLS profile proposed in `ostena-crypto`, the crate `ostena-webproxy` (origins, rewriting of the headers and of the redirections, anti-SSRF, read-only, pinned connections), its tests and its fuzz targets.
2. **PR 3b**: cookie store, relay of the WebSockets, journal `web-jsonl-v1` and its format.
3. **PR 7**: inventory, PDP, configuration (`core.web.apps_domain`, applications, mode), launch from the portal, relay of the core and of the agent, authentication to the application, consoles of the laboratory.

### Implementation of PR 3a and 3b

- **Cookie store** (`ostena_webproxy::cookie`): parsing of `Set-Cookie` according to RFC 6265 (§ 5.2, dates of § 5.1.1), name and value of 4 KiB at most, prefixes `__Host-` and `__Secure-` respected; `Max-Age` prevails over `Expires`, a past deadline removes the cookie. Matching by domain and by path (§ 5.1.3 and 5.1.4); without a list of the public suffixes, a `Domain` attribute must contain a dot and cover the host, and a host given by its IP address takes only its own cookies. Bounds per session: 256 cookies and 128 KiB, the oldest giving up their place. `HttpOnly` and `SameSite` have no meaning on the bastion side; every application is in HTTPS, `Secure` is therefore always satisfied.
- **WebSocket**: only the upgrade `websocket` (`GET`, `Connection: Upgrade`, `Sec-WebSocket-Key`) is relayed; any other (`h2c`…) is refused (`WPX-E009`). The cookies of the response `101` go to the store. The bytes are copied by `copy_bidirectional` on the upgraded connections, and counted even if the copy is interrupted.
- **Journal**: trait `Journal` provided by the agent (PR 7); `MemoryJournal`, bounded to 10,000 lines, serves the tests. The refusals are also logged by `tracing` (`web.request_denied`, with the cause in French, without a header value).
- **Fuzz targets**: `webproxy_url` (URLs and origins, in both directions), `webproxy_headers` (rewriting of the headers), `webproxy_cookie` (`Set-Cookie`, dates, store); their corpora are replayed on the stable toolchain.

### Implementation of PR 7a

PR 7 is split: **7a** (configuration, inventory, PDP, launch and relay) and **7b** (journal `web-jsonl-v1` through the recording stream and its reading in the portal, launch from the catalogue of the portal, authentication to the application, Playwright end-to-end tests).

**Configuration.**

- `core.web.apps_domain`: applications domain, neither equal, nor parent, nor child of the host of `core.web.origin` (`CFG-V019`). Without it, no web application opens (`GTW-E007`). The public port of the applications is that of `core.web.origin` (443 by default). The certificate of the server must carry `*.<applications domain>`: `ostena ca server sign` now accepts a wildcard name, in the leftmost label only of a name of at least two labels.
- `[agent.web]`: enables the service of the applications on the agent; `ca_bundle` (absolute path, `CFG-V008`) gives the authorities of the customer's PKI for the applications without a fingerprint. An application without a fingerprint on an agent without `ca_bundle` is refused at the opening: the trust is never empty.
- **TLS 1.2 per application**: flag `tls12` of the application in the inventory, without a configuration code (like the per-source option of the directories); the agent logs it at each session (`web.tls12_admitted`, warning). Profile: TLS 1.3 as in section 6, or TLS 1.2 with ECDHE ECDSA or RSA, AES-256-GCM / SHA-384 and *extended master secret* required; the weaker suites remain refused.
- **HTTP in clear**: not supported, in production as in development; an `http://` origin is refused by the inventory.

**Inventory** (migration 21). A resource can carry web application settings: from 1 to 16 origins `https://host[:port]` (the first one is the entry point; the SSH or RDP target of the resource, if any, is not used), an SPKI fingerprint per origin or none (PKI), the mode (`proxy`, or `isolated`, without a replayed account; `INV-E008` if the agent does not know it, ADR-0013), `tls12`, and **authorised path prefixes** (32 at most; none: all the paths). A resource without web settings requested as web is refused (`INV-E007`). `ostena core resource add` takes `--web-origin` (repeated), `--web-spki-sha256`, `--web-path`, `--web-tls12` and `--web-mode`; the administration API of the portal takes the object `web` (`ResourceWeb`).

**Rights and PDP.** The functions of a web application are `upload`, `download` and `write` (new function, bit 10 of the rights of the grant, `WEB_WRITE`, ADR-0004); the clipboard has no meaning for an application served to the browser of the user's machine: granted by a rule, it is removed from the grant. It holds only in `isolated` mode ([ADR-0013](0013-applications-web-et-navigateur-isole.md), amendment of line 13c). Without `write`, the session is read-only (section 5); without `upload`, a body `multipart/form-data` or `application/octet-stream` is refused (`WPX-E013`); without `download`, a response `Content-Disposition: attachment` is refused (`WPX-E014`). These last two checks are safeguards on the form of the exchanges, not a guarantee: an application can transfer a file otherwise. The authorised paths are a property of the application (inventory), not of the right: they bound what the application exposes, for all its users; a path that contains a dot segment (including followed by segment parameters, `..;x`, which some servers read as `..`), `//`, `\` or their `%` encodings is refused (`WPX-E012`). A web request asks for all the web functions; the grant carries those that the rule grants.

**Opening** (`POST /api/v1/access`, protocol `web`). The core issues the grant, draws the label of the public origin (26 base32 characters, 130 bits, kept in the row of the grant), then **presents the grant itself** to the agent on a browser stream, the *lifeline* of the session: the agent opens the session through the common path (grant verified and consumed, `session_params` carrying the origins, the fingerprints, `tls12`, the paths, the label and the domain), and the session lives as long as this stream. The response carries `launch`, the launch URL of the entry host.

**Launch and relay on the core.** On the listener `core.web`, the SNI and `Host` decide: a host under the applications domain never touches the API, the origin of the portal never the relay, a mix of the two is refused (`421`, `APP-E005`). Launch codes: 256 bits, 60 s, single use, one per host, kept by their SHA-256 fingerprint; the launch of host *n* sets its cookie then goes on, through `<meta http-equiv="refresh">`, to the launch of host *n + 1* with a new code, the last one sending back to `/` of the entry host (to its first authorised path since PR 7b3). The cookie `__Host-ostena_app` (256 bits, fingerprint kept) holds only for its host; with `core.web.bind_source`, code and cookie hold only from the source of the sign-in session. Each request admitted is relayed, without any `Cookie` header, on a new `Transfer` stream of the tunnel carrying the identifier of the session: the agent serves HTTP/1.1 there with the engine. The responses of the core itself on an application host carry a CSP `default-src 'none'`, `no-store`, `no-referrer`.

**End.** The application session ends with its sign-in session (sign-out, revocation, inactivity), at its maximum duration, when the agent closes the lifeline (inactivity, quotas, stop) or at the stop of the core; its cookies then open nothing any more. On the agent, the session is in the common manager (quotas per user and per target, inactivity delay, maximum duration); each request marks the activity.

**Agent.** The engine pins each origin through the effective policy of the group (local ceiling and policy pushed by the core), like the other drivers: `ostena-webproxy` takes for that a trait `Pinning`, which `Scope` and the gateway of the agent implement. The service is in the feature `web` of the binary (with `ssh`), active in a release binary, absent from the footprint references.

**Audit.** `web_app.launched` (field `web_host`) at each host launched; the opening and the end follow `access.web_granted`, `gateway.opened` and `gateway.closed` (the lifeline is a gateway session); the addition of a resource carries `web_origins`, `web_mode`, `web_trust`, `web_paths`, `web_tls12`.

**Codes** added: `APP-E001` (no valid session for this host: cookie absent, unknown, session ended or other source, `401`), `APP-E002` (launch code absent, unknown, used or expired, `403`), `APP-E003` (reserved path of the core, `404`), `APP-E004` (agent of the session unreachable, `502`), `APP-E005` (host and presented name of two different worlds, `421`), `GTW-E007` (applications domain not configured), `INV-E007`, `INV-E008`, `WPX-E012` to `WPX-E014`.

`APP-E007` (`502`, added on 2026-12-27): the agent closed the session before having answered a single request (application refused, limit reached, vault closed). The launch URL is given back before the agent has accepted the session; the core therefore retains for 5 minutes the name of a session refused in this way, so as not to answer `APP-E002` wrongly. The cause stays in the audit and in the log of the agent. A refused navigation, whatever its code, receives a page with a link to the portal; a script receives the code as text.

**Left for PR 7b**: journal through the recording stream and list of the requests of a session in the portal, button of the catalogue (PR 7b1, below), authentication to the application (form, Basic, header; NTLM and Kerberos to be evaluated), Playwright tests with a local application.

### Implementation of PR 7b1

**Journal through the recording stream.** The agent opens the recording stream of the session (class `Recording`, ADR-0016) **before** serving the first request, then writes a `web-jsonl-v1` line there per event. `Journal::record` must not block (a line `request` is written when its body ends): the lines go through an unbounded queue whose bytes are counted. The journal fails closed, like the transcripts: stream refused or lost (without a grace: the streams of the browser go through the same connection of the tunnel), core that no longer acknowledges, or more than 1 MiB waiting (`recording::BUFFER`), and the session is cut (`web.journal_lost`, log of the agent).

**End line.** At the end of the session, the agent waits for its connections to close (two seconds at most: their last requests are logged when their bodies are dropped), then writes a line `{"kind":"end","reason":…}` and finishes the stream. The format gains this type (`docs/formats/web-jsonl-v1.md`): without it, a journal cut between two lines would pass for complete. A journal without an end line is sealed incomplete (`REC-E005`); nothing can follow the end.

**Core.** A recording stream of a `web` session of the agent is accepted (migration 27: format `web-jsonl` of `session_transcript`) and read by a strict reader, without a dependency (`ostena_recorder::web`): UTF-8 lines of 16 KiB at most, flat JSON objects (strings and unsigned integers), typed fields of the format, session of each line equal to that of the stream, refusal with its code, 256 MiB at most. The lines are written as received in `<session>.jsonl`, by the encrypting writer of ADR-0035 (content 3), and sealed over the encrypted file: `transcript.sealed` with `format = "web-jsonl"`, `events` = lines, `output_bytes` = bytes given back to the browser, `reason` = that of the end line. The purge (ADR-0033) and `ostena audit verify --transcripts` (`.jsonl` files; a web session without a sealed journal is an error `AUD-E019` once it should have ended) treat them like the other recordings. Fuzz target `recorder_web`.

**Portal.** The page of the sessions opens the journal of a sealed web session (button "Journal", existing replay route, `application/jsonl`, viewing traced by `recording.viewed`): one line per request (time, type, method, origin, path, status, bytes, duration, code), display bounded to 5,000 requests, end of session or mention of an incomplete journal. The catalogue gains a button "Web application": the grant carries the launch URL, opened in a new tab without `opener` nor `Referer`, with a fallback link if the browser blocked the tab.

**Left for PR 7b2 and the following ones**: authentication to the application (form, Basic, header; NTLM and Kerberos to be evaluated), Playwright tests against a console of the laboratory.

### Implementation of PR 7b2

**What the inventory decides.** A web application declares how the agent authenticates to it (`web.auth`, migration 28: columns `web_auth` and `web_auth_params`, constraint on the number of parameters per type): `none` (default), `basic`, `header` (name of the header, prefix) or `form` (path of the form, field of the account, field of the password). The core checks the names (a header that the proxy handles is refused: `Host`, `Cookie`, `Origin`, connection headers, `X-Forwarded-*`, `X-Ostena-*`, `Sec-*`, `Proxy-*`…) and transmits the setting to the agent in the parameters of the session, with the account of the access. Never the secret: the grant carries the authorisation, the agent reads the secret of the account in `[agent.web] accounts_dir`, protected like those of `[agent.rdp]` and `[agent.vnc]` (DPAPI, encrypted systemd credential; `secret_storage = "plain"` refused in production, `CFG-P028`). Without a secret, the session is refused at the opening.

**What the engine plays.** `Basic` (RFC 7617) and `header` are set on each request relayed, after the rewriting; the header of the same name sent by the browser is removed, the value built per request and marked sensitive (never logged by hyper). For `Basic`, `WWW-Authenticate` is removed from the responses: the browser must not ask the user for a secret that they do not have to know. The form is played once, at the opening of the session and before the first request of the browser: `GET` of the page (its cookies, often a pre-session cookie, go to the store of the agent), then `POST` in `application/x-www-form-urlencoded` on the entry origin; the cookies of the response stay in the store, the browser sees none of them. The two requests are `login` lines of the journal (without a body). A response neither `2xx` nor `3xx` to the `POST` is `WPX-E015`: the session stays open on the sign-in page of the application (`web.login_failed`). The body of the form is in a buffer erased at its release; the secret in a `SecretString`, erased at the end of the session.

**Limits.** A form that requires a token read in the page (hidden anti-CSRF field) was not supported by this PR (it is since the amendment of 2026-12-23); the secret goes in clear in the pinned or validated TLS of section 6, like a password typed by the user, without a new cryptographic primitive. NTLM and Kerberos to the applications are not done: they require the primitives of `ostena-rdp` (NTLM) or a Kerberos client on the Debian agent; to be decided.

**Left**: Playwright tests against a console of the laboratory; NTLM and Kerberos to the applications.

### Implementation of PR 7b3

**End to end.** `tests/portal/e2e.sh` launches, in the network namespace of the SSH target, a laboratory web console (`tests/portal/console.py`, test tool only: HTTPS TLS 1.3, key pinned in the inventory, HTTP Basic authentication), registered with `--web-auth basic`; the test agent reads the secret of the account in `[agent.web] accounts_dir`. `portal/e2e/tests/web.spec.ts` opens the application from the catalogue: new tab without `opener` nor `Referer`, disposable origin of the session, console displayed without the browser sending nor receiving an `Authorization` header, form refused in read-only (`WPX-E003`), path outside the list refused (`WPX-E012`), then sign-out from the portal, which closes the application session. The script then requires a sealed and encrypted `.jsonl` journal, the request received by the console, and the absence of the secret in the logs of the core, of the agent and in the recordings. The applications domain of the test, `apps-e2e.test`, is resolved to `127.0.0.1` by Chromium only (`--host-resolver-rules`): the test is skipped in Firefox, which has no equivalent rule for a name drawn at each session.

**Launch towards the first authorised path.** The test showed that an application bounded to paths (`--web-path /ui`) did not open: the launch led to `/`, refused (`WPX-E012`). It now leads to the first authorised path of the application, taken as it is if it contains only simple path characters (`[A-Za-z0-9/._~-]`), otherwise to `/`.

**Left**: NTLM and Kerberos to the applications.

### Amendment of 2026-12-23: form whose hidden fields change

**Context.** Many consoles add to their sign-in form a hidden anti-CSRF field. That of OPNsense has a name **and** a value drawn at random for each session, written in the page by the server (public sources: `csrf.inc`, `authgui.inc`); no script takes part in it, but a form posted without this field, or without the button `login=1`, is refused. The fixed form of PR 7b2 cannot fill it in: the user had to know the password of the equipment, which requirement NF-03 forbids.

**Decision.** An option of the type `form`, `hidden_fields` (`--web-form-hidden-fields`, **disabled by default**), makes the agent read the sign-in page. At the opening of the session, before any request of the browser:

1. `GET` of the configured path: status `200`, `text/html`, 256 KiB at most, without compression;
2. search for the only form that carries the two configured fields, and collection of its hidden fields and of its default submit button (the first one);
3. `POST` of these fields, of the account and of the password, to the **same path** of the pinned entry origin;
4. reading of the response, then of four internal redirections at most, in `GET` and without a secret: if a page asks for the password again, the sign-in is refused. Many applications, OPNsense included, answer `200` to a wrong password.

The cookies stay in the store of the agent; neither the page, nor the token, nor the password reaches the browser.

The browser arrives while the agent plays these requests. The session is therefore registered before, and its requests wait for the end of the sign-in, successful or not. Before this amendment, for the fixed form too, an application slow to answer left the browser in front of an error (`web.stream_refused`), a defect found by the laboratory with OPNsense.

**The page is hostile data**, since the equipment can be compromised. What protects the password is first the destination, which the page never chooses: pinned origin and path of the inventory. The reader then refuses rather than guesses (`WPX-E016`, password not sent): `action` to another origin, another path or another query, `base` that would move it, `formaction`, `formmethod` or `formenctype`, method other than `POST`, encoding other than `application/x-www-form-urlencoded`, two candidate forms, nested or unfinished forms, field attached by the attribute `form`, configured field duplicated, disabled or of another type, unknown character reference. A redirection to another origin after the sending is `WPX-E004`; `307` and `308`, which would send the password again, are refused.

**Reader** (`ostena_webproxy::form`): written by hand, without a new dependency. A complete HTML parser (tree, error corrections, entity tables) would bring nothing to the safety, which does not rest on a reading identical to that of a browser, and would weigh more than the rest of the crate. It reads the tags in one pass, without building a tree nor running a script, skips comments, `script`, `style`, `textarea`, `noscript` and `template`, and has bounds: 64 attributes per tag, 16 levels of `template`, 32 hidden fields, names of 256 bytes, values of 16 KiB, 64 KiB in all. `proptest` properties, fuzz target `webproxy_form`.

**Failure: a single attempt.** The password leaves at most once per session, and is never replayed. With this option, a failure closes the session to the browser: any request receives a page of the bastion, in French, which says the cause and the code, and nothing is relayed. Letting the sign-in page of the equipment be seen would invite the user to type there a password that they do not have to know. If the password had left, the agent does not replay this account on this origin for **five minutes** (`WPX-E017`, `web.login_suspended`): repeated openings must not lock a shared account. This restraint is in memory (256 accounts); a restart of the agent lifts it.

**Session expired on the application side.** Rule: never an automatic sign-in again in the middle of a session. The application then shows its sign-in page; the user closes the tab and opens the application again from the portal, which creates an access session, with its right checked again, its journal and its sign-in. Replaying the password at each sign-in page seen would give a hostile piece of equipment the means to ask for it again at will.

**Storage and compatibility.** No migration: the path stored in `web_auth_params` is preceded by `hidden-fields:` (a path starts with `/`, without a possible confusion). An older agent does not know the field `hidden_fields` and refuses the session. The option weakens nothing: no additional refusal in production; the secret remains subject to `CFG-P028`.

**Traces.** The audit chain says `web_auth = "form_hidden_fields"` at the addition of the resource. The sealed journal of the session has one `login` line per request played (page, form, following pages), with the code in case of a refusal, including from now on for the fixed form; never the content of the page nor of the form.

**Limits.** The page and the destination of the form have the same path: a form posted elsewhere is refused. The visible fields other than the account and the password (domain, language, "remember me") are not sent. A form built or transformed by a script, a second factor or a captcha are not supported. An application that refused an account without asking for the password again would be seen as signed in; the user would then see its page.

### Maximum size per file (2026-12-23)

When the grant carries a limit (ADR-0004), the engine holds it on the agent.

**Uploads.** Any request body counts, whatever its declared type, and counts **as a whole**: for a `multipart` form, the sum of the files and of their envelope. It is stricter than "per file": a file of exactly the limit, sent through a form, is refused. An announced size that is too large is refused before any byte; without `Content-Length`, the upload is cut before the byte that would exceed, and the application sees an unfinished request. A compressed body (`Content-Encoding`) and a chunk (`Content-Range`) of a larger file are refused.

**Downloads.** What counts is a response `Content-Disposition: attachment`, or without a type, or of a type that the browser saves rather than displays (`application/octet-stream`, archives, PDF…). The parts of a page (HTML, scripts, styles, JSON, images, fonts, sound, video) do not count. The agent asks the application not to compress (`Accept-Encoding: identity`) and refuses a compressed file, several parts (`multipart/byteranges`) and a chunk that exceeds the limit. Without an announced size, the response is cut: the browser reports a failed download, without a message.

**Readable response.** The body of an upload refused outright is still read, and thrown away, for 10 s and 64 MiB at most: closed at once, the stream would give the sender a broken connection instead of the reason of the refusal. Nothing of it goes to the application.

**Trace.** `web.request_denied` and a line `denied` with `WPX-E018` in the journal `web-jsonl-v1` of the session.

**What the limit does not see**: a file that the application splits itself into several ordinary requests, sends through a WebSocket, or displays as a page. Like `upload` and `download`, it is a safeguard, not a boundary. No fingerprint of the web files is computed.

## Consequences

- **What the proxy does not protect, and that mode 3 will protect**: the code of the console runs on the administration machine. A booby-trapped console can exploit a flaw of the browser itself, display a fake page, or navigate in the foreground to an external site carrying there what it displays (the CSP does not govern the navigation). The measures of section 5 bound the rest: it reads neither the cookies nor the storage of the portal nor of another session, does not see its own session cookies, neither loads nor contacts anything outside its session, reaches through the bastion only its declared origins, and leaves nothing in the cache.
- The operation recommendation is therefore to reserve mode 1 for the consoles of controlled equipment kept up to date, and to provide mode 3 for the others from v1.
- **Footprint**: per session, a bounded cookie store and at most four idle connections per origin; per request, the buffers of hyper. No memory proportional to the size of the bodies.
- **Latency**: one HTTP parsing on the core and one on the agent, plus the tunnel; the objective of 10 ms at p99 on the browser side applies, measured by the benches of PR 11.
- **Compatibility**: without a rewriting of the bodies, the consoles that write their absolute origin in their pages, or that read their cookies in JavaScript, do not work in mode 1. The equipment limited to TLS 1.2 can be reached through the option `tls12` of the application (PR 7a).
- **Wildcard certificate**: the core carries a certificate `*.<applications domain>`, of the Ostena root or of the customer's PKI; its key opens all the application origins, it is protected like that of the portal.
- **Verification**: unit tests and properties (`proptest`) on the translation of the URLs, of the origins and of the headers; integration tests with a local hyper server in TLS (cookies never given back to the browser, redirection to `127.0.0.1` refused, origin outside the list refused, name resolved to an address of the floor refused, single resolution, SPKI pinning, read-only, WebSocket relayed); fuzz targets on the home-made parsers (URLs and origins, `Set-Cookie`).
