<!-- source: e51505abf88f -->
# ADR-0020: Web portal and browser gateway

- **Status**: Accepted for sections 2 (web server of the core; the WebSocket `ostena-ws` with PR 8b), 3 (browser session) and 4 (browser gateway: journey, role of the core in the relay, backpressure on the core and tunnel side), delivered by PR 8a and 8b, for section 1 (build chain of the portal), delivered by PR 8c (1/4 and 2/4), and for the three arbitrations given by the project lead on 2026-11-26 (amendment of ADR-0009). In section 4, the WebAssembly is accepted with PR 8c (3/4); the web SSH and the sending loop on `bufferedAmount` are accepted with PR 12; the table of scancodes remains proposed (PR 13). In section 6, the Playwright E2E and axe are accepted with PR 8c (4/4) for the sign-in journey, and with PR 12 for the SSH terminal, as well as the contrast test; they are with PR 16a for the catalogue, the launch, the sessions, the expiry, the revocation, the second language and the keyboard alone, and with PR 16b for the administration of the inventory; RDP follows with PR 13. Section 5 (languages, themes, accessibility) is accepted with PR 16a, except the language preference recorded on the core, replaced by a local preference (deviation recorded in "Implementation of PR 16").
- **Date**: 2026-11-26
- **Revision**: 2026-11-26, PR 8a: arbitrations recorded, implementation details ("Implementation of PR 8a")
- **Revision**: 2026-11-26, PR 8b (1/3): crate `ostena-ws` and module `ostena-crypto::websocket` ("Implementation of PR 8b")
- **Revision**: 2026-11-26, PR 8b (2/3): `POST /api/v1/access`, browser stream of the tunnel on the agent side, code `GTW-E006`
- **Revision**: 2026-11-27, PR 8b (3/3): WebSocket `/api/v1/gateway`, relay of the core, events `gateway.*`, sweep of the inactive sessions, latency measured; section 4 accepted; the grant presented is verified by its ECDSA signature (arbitration of 2026-11-27)
- **Revision**: 2026-11-27, PR 8c (1/4): minimal `portal/`, `cargo xtask portal`, npm vendoring, checks of the lockfile and of the licences, budget, double offline build in CI ("Implementation of PR 8c")
- **Revision**: 2026-11-27, PR 8c (2/4): embedding by `build.rs`, `GET /` serves the portal, `ostena core portal-manifest`, `check-release`; section 1 accepted
- **Revision**: 2026-11-27, PR 8c (3/4): `ostena-web-client` and its binding tool `tools/wasm-bindgen` (deviation: the library of `wasm-bindgen-cli` rather than the published tool); the WebAssembly of section 4 accepted
- **Revision**: 2026-11-27, PR 8c (4/4): first Playwright E2E (sign-in, WebAssembly client, sign-out, refusal, themes; zero external request, zero CSP violation, axe), job `portal-e2e`; section 6 accepted for this journey
- **Revision**: 2026-11-30, PR 12: SSH terminal of the portal (v2 frames of `ostena-frame`, xterm.js and its CSP shim, JetBrains Mono, terminal of the agent, same transcript), E2E with an agent and a target, contrast test ("Implementation of PR 12")
- **Revision**: 2026-12-22, milestone M3 (PR 14a): sessions of all the users for the audit role (`GET /api/v1/audit/access-sessions`, page « Sessions (audit) »), replay of the SSH transcripts (ADR-0016, ADR-0023)
- **Revision**: 2026-11-30, PR 16a: catalogue (`GET /api/v1/catalog`, drawn from the PDP) and sessions of the user (`GET /api/v1/access-sessions`), launch in two clicks from the catalogue, French and English, choice of the theme, E2E of the catalogue, of the launch, of the second language, of the keyboard alone, of the expiry and of the revocation ("Implementation of PR 16"); section 5 accepted, except the language preference recorded on the core (deviation below)
- **Revision**: 2026-12-22, redesign of the journey ([ADR-0037](0037-parcours-du-portail-et-noms-affiches.md)): the pages, the labels and the views described below are those of the first version; ADR-0037 gives their correspondence. The terminal, the desktops and the replays are always dark (section 5, deviation from the "same rank" of the themes, which remains the rule everywhere else)
- **Revision**: 2026-11-30, PR 16b: minimal administration of the inventory (`/api/v1/admin/…`, role `admin`, changes audited with the channel `web`, recent authentication for what grants), view « Administration » of the portal and its E2E ("Implementation of PR 16")
- **Revision**: 2026-12-24, milestone M4, PR 14a to 14c ([ADR-0041](0041-haute-disponibilite.md#state-after-pr-14)): resumption of a portal session by a single-use ticket, codes `GTW-E008` to `GTW-E010` and `APP-E006`, closings 4001, 4004 and 4005, event `gateway.resumed` ("Implementation of PR 14 of milestone M4")
- **Revision**: 2026-12-25, Ostena as an identity provider (milestone M5, line 12a, [ADR-0047](0047-ostena-fournisseur-d-identite.md)): public routes `/.well-known/openid-configuration` and `/api/v1/federation/oidc/…`; routes of the portal `GET`, `POST` and `DELETE /api/v1/federation/requests/{id}`, authenticated by the session; page « Entrer dans une application » (enter an application); `start_url` in the catalogue; SAML (line 12b): `/api/v1/federation/saml/{sso,metadata,metadata-rsa}`, public, and `GET /api/v1/federation/requests/{id}/response`, a page that posts the response with its own content policy
- **Revision**: 2026-12-26: optional field `field` of the refusals (`WEB-E006`, `CORE-E012`), refusals of the agent returned after the `101` (closing 4004), code `GTW-E011`, « Administration » in the navigation of the role `admin`
- **Revision**: 2026-12-30 (version 1.1): total budget raised from 400 to 440 KB, for the administration pages of the alerts, of the discovery and of the approval requirements. They load only when they are opened: the threshold of the sign-in page stays at 150 KB, and it is the one that bounds what a user waits for

## Context

Milestone M2 delivers the portal: sign-in, catalogue of the authorised targets, launch of an SSH or RDP session in the browser in two clicks, replay, minimal administration of the inventory (M2 plan, PR 8, 12, 13, 14 and 16). It is the first web interface of the product and the first path where a browser carries a session to a target.

What already exists:
- the API of the core is served by hyper 1, in HTTP/1.1 alone, behind the TLS configuration of `ostena-crypto` (ADR-0015). It has only two routes, `POST /v1/login` and `POST /v1/logout`, for `ostena login`;
- the authentication by password and TOTP, the locking of the accounts, the limit per source and the revocable sign-in sessions (ADR-0009, amendment of 2026-11-25; ADR-0010);
- the framing between the gateway and the browser (`ostena-frame`, ADR-0006), `no_std`, already built in CI for `wasm32-unknown-unknown`. It also sets the contract of the WebSocket: grant never in the URL, `Origin` checked;
- the grant v2 (ADR-0004), issued by the core, recorded by its jti and consumed a single time at the `session_request` of the agent (ADR-0014).

Constraints:
- **offline** at build as at run time (ADR-0002); Node is excluded in production (CLAUDE.md);
- **budget**: compressed bundle of less than 400 KB excluding the WebAssembly client (implementation plan, L7);
- **latency**: 10 ms added at p99 on the browser side; an input never waits for an image (ADR-0006);
- **security**: strict CSP without `'unsafe-inline'`, no external call; the administration machine is the most exposed asset;
- **accessibility** RGAA 4.1 level AA (the French accessibility reference) on the main journeys; Ostena graphic charter (burgundy palette, light and dark themes of the same rank, Inter and JetBrains Mono embedded);
- **dependencies**: licences of the list of CLAUDE.md, cryptography only in `ostena-crypto`, strict `cargo deny` (`deny.toml` refuses `sha1` and `rand` outside their exceptions).

### Measurements (2026-11-26, spike not merged)

Representative Svelte application (sign-in, catalogue, i18n, themes, terminal loaded on demand), built by Vite, Node 22, Linux x86-64:

| Item | Raw | gzip -9 | brotli 11 |
|---|---|---|---|
| Application and Svelte 5.59 runtime | 53.5 KB | 20.6 KB | 18.6 KB |
| CSS of the application | 0.7 KB | 0.4 KB | 0.3 KB |
| xterm.js 6.0 and `addon-fit` (chunk loaded at the opening of a terminal) | 336.7 KB | 83.8 KB | 71.0 KB |
| Inter variable, Latin subset (woff2) | 48.3 KB | — | 48.3 KB |
| JetBrains Mono 400, Latin subset (woff2) | 21.2 KB | — | 21.2 KB |
| **Total** | | | **≈ 160 KB**, 40% of the budget |

- **Reproducibility**: two successive builds in clean folders give files identical byte for byte (SHA-256).
- **npm tree**: 40 packages installed on Linux x86-64, of which 2 platform binaries (72 entries in the lockfile, variants of the other platforms included), all with a SHA-512 integrity. No installation script is needed: everything builds with `--ignore-scripts`. Licences of the 72 entries: MIT (54), MPL-2.0 (12, `lightningcss` and its binaries), Apache-2.0 (3), ISC, BSD-3-Clause, 0BSD. Two tools are precompiled native binaries: `rolldown` (21 MB) and `lightningcss` (9.6 MB).
- **Strict CSP** (`style-src 'self'`, Trusted Types required) in headless Chrome:
  - Svelte 5 creates its own Trusted Types policy (`svelte-trusted-html`): `require-trusted-types-for 'script'` works without a change;
  - the DOM rendering of xterm.js 6 creates three `<style>` elements: the CSP blocks eight applications of them, the colours of the terminal are lost;
  - with a shim of about thirty lines (below), there is no violation any more, and the colours as well as the live change of theme work.
- **WebAssembly**: a crate that exposes `ostena-frame` through wasm-bindgen compiles under `#![forbid(unsafe_code)]`. A raw ABI (`#[unsafe(no_mangle)]`) is refused by this same attribute.

## Decision

### 1. Build chain of the portal

**Node at build only.** The portal (`portal/`) is a Svelte 5 + strict TypeScript SPA, built by Vite. Node, npm and the packages serve only for the build; the binary `ostena` embeds only static files.

**Frozen npm dependencies.**
- `package.json` declares exact versions (no `^` nor `~`). `package-lock.json` (format 3) is versioned, and only `npm ci` is used.
- Each entry of the lockfile carries a SHA-512 integrity and an address on `registry.npmjs.org`. The dependencies through git, a URL or a path are refused. A check of `xtask` verifies these rules on the lockfile.
- `--ignore-scripts` is always passed, and `.npmrc` sets it too (`ignore-scripts=true`): no code of a package runs at the installation.
- **Separation of what leaves in the bundle**: the packages that end in the browser (`svelte`, `@xterm/*`, the fonts) are `dependencies`, the tools `devDependencies`. `npm sbom --omit dev --sbom-format cyclonedx` thus gives exactly the components delivered, attached to the SBOM of the binary (ADR-0002).
- **Licences**: the list of CLAUDE.md, checked by `xtask` on the field `license` of the lockfile, with 0BSD (BSD family). For the fonts only: OFL-1.1, see "Points to arbitrate".
- **Version of Node** pinned (`.node-version`, checked by `xtask`), upgraded by a dedicated PR like the Rust toolchain.

**Vendoring.** `cargo xtask vendor` also produces `vendor/npm/`, an offline npm cache (`.tgz` archives addressed by their integrity), beside `vendor/` for Cargo, and for the build platforms alone (Linux x86-64 glibc). The isolated build is made by `npm ci --offline --ignore-scripts --cache vendor/npm`. npm refuses any archive whose digest differs from the lockfile. A local mirror of the registry remains possible at a client's site, but it is not the reference path: it adds a service to operate, without bringing anything more than the integrity of the lockfile.

**Alternatives rejected**:
- version `node_modules` or `portal/dist`: tens of MB of native binaries or of minified JavaScript in a public repository, unreadable in review;
- replace Vite with a bundler without a native binary (Rollup in WebAssembly): slower, less widespread with Svelte, for a limited gain since the native binaries are pinned by their integrity. It will be reconsidered if the analysis of the supply chain requires it;
- an interface in Rust compiled to WebAssembly: heavier bundle, poorer accessibility ecosystem; CLAUDE.md sets Svelte.

**Build and integration into the binary.**
1. `cargo xtask portal` runs `npm ci` then `vite build`, without a source map, compresses each file in brotli (quality 11, by the `zlib` module of Node: no additional dependency) and writes `portal/dist/manifest.json`: path, type, size, SHA-256 of each file, and SHA-256 of the manifest itself.
2. The `build.rs` of `ostena-core` reads `portal/dist/` if it exists and generates a static table (`include_bytes!` of the raw and brotli versions, type, ETag drawn from the manifest). It does no cryptography and has no dependency. Without `portal/dist/`, the table is empty: Rust development remains possible without Node, the API works, and the root of the portal answers `503` with the code `WEB-E008`.
3. `xtask check-release` refuses a binary without a portal. `ostena core portal-manifest` displays the fingerprint of the embedded manifest: an evaluator can rebuild the portal from the sources and compare.
4. **Reproducibility checked in CI**: the portal is built twice, in two clean folders, and the manifests must be identical. The signature of the deliverables (ADR-0017) covers the binary, hence the portal that it contains.

**Budget.** `xtask portal` fails if the sum of the compressed files (brotli, fonts included, excluding `.wasm`) exceeds 440 KB (400 KB until version 1.1), or if what the sign-in page loads exceeds 150 KB. The CI displays both values at each PR. The WebAssembly client has its own follow-up, without a blocking threshold at milestone M2.

### 2. Web server of the core

**Stay on hyper.** The REST API and the portal are served by hyper 1, like the sign-in API. axum is not adopted. CLAUDE.md announced it, and ADR-0015 had only staggered it; the reasons to give it up:
- **Enumeration of the routes.** The central security test (below) must walk all the routes. The router of axum does not expose them: they would have to be declared a second time, and nothing would guarantee that the two lists agree. A static table of routes is at once the router and the list that the test walks.
- **WebSocket.** The feature `ws` of axum pulls `tokio-tungstenite`, `sha1` and `rand`, which `deny.toml` refuses outside their exceptions. A WebSocket of our own would be needed anyway.
- **Footprint.** 9 crates and 0.15 MiB more measured (ADR-0015), for a router that the table replaces in about 150 lines, and extractors that functions of two lines replace (bounded body, strict JSON, session).
- The licences would not have been an obstacle: axum and its dependencies are under MIT.

**Router.** A table `ROUTES: &[Route]`: method, path pattern (fixed segments and typed parameters, without a wildcard), access (`Public`, `Session`, `Role(…)`), function. It is frozen at compilation. An unknown `/api/…` path receives `401` without a session, like an existing route, and `404` only with a session: an anonymous visitor cannot discover the routes.

**Listener.** A listener `core.web`, distinct from the sign-in listener. Their clients and their bounds differ:
- HTTP/1.1 alone, ALPN `http/1.1`;
- persistent connections, headers bounded as in ADR-0015, JSON body of 64 KiB at most;
- global ceiling of connections and ceiling per source: each WebSocket holds a connection;
- limit of the sign-in attempts and locking shared with the listener of `ostena login`: the same counter per source, the same counter per account;
- never any compression of the responses of the API (BREACH-type attacks). Only the static files are served precompressed.

The certificate is that of the core, signed by the Ostena root, which the administrator distributes to the machines (GPO). The client can also supply a certificate of its own PKI for the name of the portal (`core.web.certificate`). This second certificate will come after PR 8a, which serves the certificate of the core. The TLS groups are `SecP256r1MLKEM768` then `X25519MLKEM768`, the classical fallback only by an option refused in production (ADR-0009, amendment of 2026-11-26).

**OpenAPI written by hand.** `crates/ostena-core/api/openapi.json` (OpenAPI 3.1) is the contract of the API, read in review like a document. It is not generated by macros (utoipa): the generation adds procedural macros and their dependencies, and describes the code as it is rather than the contract wanted.
- So that the document stays faithful to the code, tests (PR 8) check that:
  - each route of the table is described, with the same method and the same authentication requirement (`security`), and that the document describes no route absent from the table;
  - each schema carries examples, and each example goes through the corresponding strict Rust type (`deny_unknown_fields`) then is encoded back identically.
- The document is embedded and served at `GET /api/v1/openapi.json`, to authenticated sessions only.
- The TypeScript types of the portal are generated from it at build (`openapi-typescript`, MIT, build tool only).

**Test of enumeration of the routes** (PR 8, then extended to each route added). For each route of the table:
- without a cookie, then with an unknown, expired or revoked cookie: `401` `WEB-E001`, and no effect in the database;
- route of a role, with the session of a user without this role: `403` `WEB-E004`;
- method that changes the state, with a valid session but an absent or foreign `Origin`, or `Sec-Fetch-Site: cross-site`: `403` `WEB-E002` or `WEB-E003`;
- each response, error ones included, carries the security headers below.

The test enumerates the table itself: a route added without a test is still covered. The `Public` routes are a closed list, checked by the test: the root of the portal and its files, `POST /api/v1/session` (sign-in), `POST /api/v1/session/negotiate` (Kerberos sign-in, ADR-0021, amendment of 2026-11-30), `GET /api/v1/health` (`204`, without a body) and `POST /api/v1/csp-report` (8 KiB at most, limited rate). The routes of the federated sources are added to it (ADR-0021, amendment of 2026-11-30): list of the providers, start and return of the OIDC and SAML sign-ins, propagated sign-outs.

**A WebSocket of our own.** A crate `ostena-ws` (RFC 6455, server side): handshake on the hyper request (`upgrade`), masked frames required from the client, extensions never negotiated (no `permessage-deflate`), text messages refused, message of 32 KiB at most. The crate is without a dependency, `#![forbid(unsafe_code)]`, with property tests and a fuzz target `ws_frame`. The RD Gateway (`ostena-tsgu`, WebSocket transport) will reuse it. The handshake computes `Sec-WebSocket-Accept` by SHA-1 (RFC 6455, § 4.2.2), through the module `ostena-crypto::websocket` alone (ADR-0009, amendment of 2026-11-26).

### 3. Browser session

**Sign-in.**
- `POST /api/v1/session` carries the name, the password and the TOTP code in a single request. There is no "half-authenticated" state. The same authenticator as for `ostena login` decides (ADR-0010): dummy derivation for an unknown name, locking, TOTP step never accepted twice.
- Success opens a **sign-in session** of the same register as those of `ostena login`, of type `web` and without a certificate. Its revocation (administrator, sign-out, deactivation of the account) also cuts the gateway sessions opened with it, as for SSH.
- The refusal never says why (`AUTH-E001`); the cause is in the audit.

**WebAuthn next** (PR 15):
- ES256 alone (COSE algorithm −7, verified by `ostena-crypto`);
- `userVerification: "required"`, attestation `none` by default, RP ID equal to the host of `core.web.origin`;
- signature counter that goes backwards: audited refusal;
- the sign-in is then made in two steps (password, then assertion), with a challenge bound to a pre-authentication cookie of 2 minutes;
- the TOTP remains a fallback, which a setting can forbid.

The parser of the authenticator data has its fuzz target.

**Session cookie.**
- `__Host-ostena_session`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, without `Domain`, without `Expires` nor `Max-Age`. The prefix `__Host-` imposes the first three attributes on the browser.
- The value is a random number of 256 bits drawn by `ostena-crypto`. The database keeps only its SHA-256: a leak of the database does not give a usable session.
- Absolute lifetime: that of the sign-in session, `core.web.session_max_hours`, 8 h by default and at most, as for `ostena login`.
- Inactivity: `core.web.idle_minutes`, 15 min by default, from 5 to 60 min. The background requests of the portal (refresh of a list) carry `X-Ostena-Background: 1` and do not push the deadline back. A gateway session where the user types counts as an activity.
- The real deadline is always on the server side. A browser that restores its cookies at restart extends nothing.
- **Rotation**: the session and its identifier are born only at the successful authentication (no session fixation possible), and a new value is issued at each new authentication (re-authentication for a sensitive action, addition of a WebAuthn key). There is no periodic rotation: it would be a race between concurrent requests for a small gain, since the cookie is `HttpOnly`, short and revocable.
- **Binding to the source**: the session is bound to the source that opened it, in the sense of ADR-0015 (IPv4 address, or /64 prefix in IPv6). A request from another source revokes the session (`web_session.source_changed`). Disabling it (`core.web.bind_source = false`) is a logged weakening, refused in production mode. The operating guide asks to publish the name of the portal in a single address family: a dual-stack browser can otherwise change family from one connection to another.
- **Re-authentication**: the sensitive actions (administration of the rights, of the inventory, of the users) require an authentication less than 5 minutes old, otherwise `401` `WEB-E007` and the portal asks for the factors again.
- **Sign-out**: `DELETE /api/v1/session` revokes the session, erases the cookie and answers `Clear-Site-Data: "cookies", "storage"`.

**CSRF.** No synchroniser token. The following four defences are enough and are checked by tests:
- `SameSite=Strict`;
- for any method other than `GET` and `HEAD`, `Origin` exactly equal to `core.web.origin`;
- `Sec-Fetch-Site` equal to `same-origin` when it is present;
- `Content-Type: application/json` required, which forces a CORS preflight request from another origin. The core never answers CORS requests.

The `GET` requests never have an effect. The sign-in itself checks `Origin`, against the forced sign-in (*login CSRF*).

The exemptions from these checks are a closed list, checked by the test of the table: `POST /api/v1/csp-report` (without an effect) and, for the federated sources (ADR-0021), the messages that the provider sends itself or has posted by its page, signed and for single use: `POST /api/v1/sso/oidc/backchannel-logout`, `POST /api/v1/sso/saml/acs` and `POST /api/v1/sso/saml/slo`. The OIDC return (`GET /api/v1/sso/oidc/callback`) is the only `GET` route that has an effect: the provider sends the browser back to it by a navigation. A forced sign-in through these routes is foiled by the flow bound to the browser (ADR-0021): a response that does not answer the request of this browser is refused.

**CSP**, identical on all the responses:

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self';
manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';
require-trusted-types-for 'script'; trusted-types svelte-trusted-html;
report-to csp
```

- **No `'unsafe-inline'` nor `'unsafe-eval'`**. `'wasm-unsafe-eval'` allows only the compilation of WebAssembly, not the evaluation of JavaScript: the WebAssembly client needs it.
- No inline script, including to apply the theme before the first display: a small external script, `theme.js`, is loaded in a blocking way in `<head>`.
- The violation reports go to `/api/v1/csp-report`, and are logged with a limited rate (not in the audit chain: anyone can send some).
- The replay of the recordings (PR 14) may ask for `media-src 'self' blob:`. Any addition to this policy goes through a revision of this ADR and through the E2E test of the CSP.

**xterm.js under the CSP.** The DOM rendering of xterm.js creates `<style>` elements and fills them through `textContent`. A shim of the portal (`withConstructableStyles`, about thirty lines) surrounds `term.open()`: during this call only, `document.createElement('style')` returns an inert `<template>` whose `textContent` feeds a constructed style sheet (`CSSStyleSheet`, added to `document.adoptedStyleSheets`), which the CSP allows. No inline `<style>` reaches the DOM. The spike checks it: zero violation, correct rendering and theme. An upstream contribution, so that xterm.js directly uses constructed sheets, will be proposed; the shim will disappear if it is accepted.

**Security headers**, on all the responses:

| Header | Value |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` (no `preload`: internal names) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | `require-corp` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Origin-Agent-Cluster` | `?1` |
| `X-Frame-Options` | `DENY` (old browsers; `frame-ancestors` is authoritative) |
| `Permissions-Policy` | everything refused (`camera=(), microphone=(), geolocation=(), usb=(), …`), except `clipboard-read=(self), clipboard-write=(self), fullscreen=(self), keyboard-map=(self), publickey-credentials-create=(self), publickey-credentials-get=(self)` (WebAuthn, ADR-0021) |
| `Cache-Control` | `no-store` for the API and `index.html`; `public, max-age=31536000, immutable` for the files named by their digest |

No `Server` header. The logs of the core never write `Cookie`, `Set-Cookie` nor `Sec-WebSocket-Protocol`.

### 4. Browser gateway

**Journey.**
1. The portal asks for the access: `POST /api/v1/access` (resource, account, protocol). The core decides as for SSH (ADR-0014) and issues a grant v2:
   - audience: the group of the agent;
   - TTL: 60 s;
   - binding: the web sign-in session and the account (ADR-0004).

   The grant is recorded by its jti and returned to the portal.
2. The portal opens `wss://<origin>/api/v1/gateway` with two subprotocols: `ostena-frame.v1` and `ostena-grant.<grant in base64url>` (246 characters, or 4,668 with a double signature, valid in a subprotocol token). **The grant never passes in the URL** (ADR-0006).
3. Before accepting the handshake, the core checks, in this order:
   - `Origin` exactly equal to `core.web.origin`;
   - the session cookie: valid, and from the same source;
   - the presence of the subprotocol `ostena-frame.v1`;
   - the grant: its ECDSA P-256 signature (ostena-grant, for the group that it designates), then its row in the register: issued for **this** sign-in session, not expired, never presented. The signature covers all the bytes of the grant: no byte comparison is made (arbitration of 2026-11-27, which replaces the constant-time comparison planned here).

   The grant is then marked "presented", atomically: a second WebSocket with the same grant is refused (`GTW-E001`). The response `101` selects only `ostena-frame.v1`, never the subprotocol of the grant.
4. The core opens a stream of the tunnel to a connected agent of the audience group and transmits the grant to it. The agent then follows the common path (ADR-0008, ADR-0014):
   - it verifies the grant and consumes its jti locally;
   - it sends `session_request`; the core consumes the jti for the whole group and reads the rights again;
   - it receives `session_params`, applies the scope control and opens the driver to the target.
5. The `ostena-frame` frames then circulate, one binary WebSocket message per frame (decoding in message mode), from the browser to the core then to the agent, and back.

A grant stolen in the browser is useless without the `HttpOnly` cookie of the same session and the same source. It serves only once, and for 60 s.

**Role of the core in the relay.** The core is the first to receive the hostile data of the browser:
- it decodes each frame (direction `ToGateway`, bounds, consecutive sequence) and closes the session at the first refusal;
- it relays the bytes **without modifying them**: the sequence numbers stay end to end between the browser and the agent, and the session resumption of ADR-0006 remains possible;
- in the other direction, it checks only the header;
- the agent validates everything again, with its own instance of `ostena-frame`.

**Backpressure.**
- **Browser → target**: the scheduler of `ostena-frame` (strict priority control > inputs > audit > bulk, merging of the mouse movements) runs in the browser. It hands a frame to `WebSocket.send` only if `bufferedAmount` is under a threshold (64 KiB): once handed to the browser, a frame can no longer be overtaken. The bulk sendings (clipboard, files) are fragmented at 4 KiB. An input therefore never waits for more than one fragment.
- **Target → browser**: each session has a bounded queue in the core (64 frames or 1 MiB). When it is full, the core stops reading the stream of the tunnel. The QUIC flow control goes back up to the agent, which slows its source: it delays the acknowledgement of the EGFX images for RDP, it no longer reads the SSH channel (whose window closes). No frame is thrown away silently, for the sequence would break. A browser that no longer reads anything for 30 s has its session closed (`GTW-E004`, WebSocket code 4003).
- **Tunnel**: the stream of an interactive session has a higher QUIC priority than the transcripts and the bulk transfers (ADR-0008): a file upload on one session does not delay the keystrokes of another.
- **Browser**: the inputs are captured on the main thread and sent without waiting. The decoding of the display (WebCodecs, PR 13) is never made on this path: it is made in a *worker*, on an `OffscreenCanvas`. The exact topology is set by the latency benchmark of PR 13.

**What is in WebAssembly** (`ostena-web-client`, Rust, `#![forbid(unsafe_code)]`, wasm-bindgen without `js-sys` nor `web-sys`):
- the encoding and decoding of the frames, the negotiation, the check of the sequences, the reassembly and the scheduler: the same code as at the gateway, without any possible divergence (ADR-0006);
- the correspondence table between `KeyboardEvent.code` and the scancodes;
- for RDP (PR 13), the parsing of the EGFX commands and the fallback decoding of the tiles.

wasm-bindgen compiles under `forbid(unsafe_code)`, unlike a raw ABI, which would require an exception to the rule (measured). Its tool `wasm-bindgen-cli` is pinned to the same exact version as the crate, built from the vendored sources (`cargo install --offline --locked`) and checked by `cargo deny` with its own lockfile. It is only a build tool.

**What stays in TypeScript**: the interface, the REST calls, the opening of the WebSocket and its events, xterm.js, WebCodecs and the canvases, the clipboard and file APIs, the i18n and the themes. Nothing that touches the authentication or the rights is decided in the browser: the core and the agent decide.

**Web SSH (PR 12).**
- xterm.js 6 (MIT), with `addon-fit`. Its packages enter the lockfile with their licence, and its chunk is loaded only at the opening of a terminal (71 KB brotli).
- The v1 frames of ADR-0006 do not carry a terminal: the keyboard frames are scancodes, whereas xterm.js produces text, pastes and IME input included. **Version 2** of `ostena-frame`, negotiated according to ADR-0006 without touching the header, adds:

  | Code | Type | Direction | Maximum payload | Class |
  |---|---|---|---|---|
  | `0x13` | Terminal input: UTF-8 bytes (fragmentable) | browser → gateway | 1 KiB per fragment | inputs |
  | `0x23` | Terminal output: bytes (fragmentable) | gateway → browser | 16 KiB | bulk |
  | `0x24` | Size of the terminal: columns, rows (merged like `0x22`) | browser → gateway | 4 B | inputs |

  ADR-0006 records them (revision of 2026-11-30), with their refusal codes and the closing reasons of a terminal session.
- On the agent side, the same SSH client driver as for native access writes **the same transcript** (ADR-0016). Only the front changes: frames received through the tunnel instead of the SSH server of the agent.

### 5. Internationalisation, themes, accessibility

**Internationalisation.**
- French and English from PR 16. The catalogues are typed TypeScript objects: French is the reference, and English must have exactly the same keys, otherwise the compilation fails.
- No i18n library: `Intl.PluralRules`, `Intl.DateTimeFormat` and `Intl.RelativeTimeFormat` are in the browser.
- The language comes from the preference of the user (recorded on the core), otherwise from the browser; `<html lang>` follows.
- The API returns stable codes (`WEB-E…`, `GTW-E…`, `AUTH-E…`), which the portal translates while also displaying the code. It never displays a free text of the server.

**Themes.**
- The colour tokens of the charter become CSS properties. The light theme and the dark theme are of the same rank: the system (`prefers-color-scheme`) decides by default, and the user can impose either (local preference, applied by `theme.js` before the display).
- `color-scheme` is declared for the native controls.
- The 16 ANSI colours of the terminal are declined for each theme, with a contrast of at least 4.5:1 on the background.
- The symbol and the logos are the SVGs of the charter, served as files.
- Inter and JetBrains Mono are embedded in woff2, Latin subset (which covers French); JetBrains Mono is loaded before the opening of a terminal so that xterm.js measures the right font.

**Accessibility (RGAA 4.1 AA)**, on the journeys sign-in, catalogue, launch, session, replay and minimal administration:
- native components first (`<button>`, `<form>`, `<table>`), landmarks (`<header>`, `<nav>`, `<main>`), skip link, focus always visible;
- errors announced (`role="alert"`) and linked to their field;
- a state is never carried by colour alone (charter, § 3); `prefers-reduced-motion` is respected;
- **keyboard trap** (criterion 12.9): an RDP session captures the keyboard. A documented shortcut (Ctrl+Alt+Shift+F12, configurable) gives the focus back to the portal, and it is announced at the opening of the session;
- terminal: the screen reader mode of xterm.js (`screenReaderMode`) is enabled by a preference of the user;
- the image of a remote desktop is not accessible by nature. The content of the target is outside the compliance scope of the portal, but everything that surrounds it must be;
- an accessibility statement is published with v1.

### 6. Tests

**Playwright E2E** (`@playwright/test`, Apache-2.0), on Chromium and Firefox in CI. They run against the **real binary** `ostena` (core role, PostgreSQL), an agent and a test SSH target, like the M1 demonstration.
- Journeys: sign-in (password and TOTP), catalogue, launch in two clicks, SSH terminal, sign-out, expiry, revocation that cuts the open session.
- **No external request, checked in three ways**:
  - each context intercepts all the requests (`context.route('**/*')`), refuses and records any request to an origin other than the portal, WebSocket included; the test fails if there is one;
  - Chromium is launched with `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE <host of the portal>"`, so that an unexpected name resolution fails too;
  - a static check of `portal/dist` refuses any absolute URL, except for a closed list: the XML namespaces, and the links to the documentation of the errors of Svelte, which are only text in the error messages.
- **CSP**: a `securitypolicyviolation` listener must count zero violation at the end of each test, and the core must have received no report. The console must have no error.
- The browsers of Playwright are downloaded by the CI (connected) and cached. The E2E tests are not part of the offline build.

**axe** (`@axe-core/playwright`, MPL-2.0) on each page of the journeys, in both themes and both languages: zero violation of the rules `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`. The same journeys are also replayed with the keyboard alone.

**Contrasts.** A unit test (`node --test`, without a dependency) computes the contrast of each text/background pair of the charter and of the ANSI colours of the terminal, in both themes, and requires 4.5:1.

**Manual review** RGAA at each version, on a grid kept in `docs/`: the automatic tests cover only a part of the criteria.

**On the Rust side**: the test of enumeration of the routes, the consistency tests of the OpenAPI, the property tests and the fuzz target of `ostena-ws`, the tests of the cookie (attributes, binding, inactivity, rotation, revocation) and of the CSRF.

**On the browser side**: the build of `ostena-web-client` for `wasm32-unknown-unknown` in CI, and its tests in native Rust. The code is the same; only the wasm-bindgen binding is specific to the browser.

### 7. Division

PR 8 is too big for a single review: it is split.

| PR | Content |
|---|---|
| **8a** `m2/web-gateway-a` | Listener `core.web`, table of routes, browser session (password and TOTP, cookie, binding, inactivity, re-authentication), CSRF, headers and CSP, `openapi.json` and its tests, test of enumeration of the routes, codes `WEB-E…`, events, settings and their refusals in production. |
| **8b** `m2/web-gateway-b` | Crate `ostena-ws` and its fuzz target, `POST /api/v1/access`, WebSocket `/api/v1/gateway` authenticated by the grant, relay core ↔ tunnel ↔ agent with backpressure, codes `GTW-E…`. Tested end to end by a WebSocket client in Rust. |
| **8c** `m2/web-gateway-c` | Minimal `portal/` (sign-in page), `cargo xtask portal`, npm vendoring, checks of the lockfile and of the licences, embedding by `build.rs`, `ostena core portal-manifest`, budget, double build in CI, `ostena-web-client` (wasm-bindgen around `ostena-frame`), first Playwright E2E: sign-in, zero external request, zero CSP violation, axe. |
| **12** `m2/web-ssh` | v2 frames of `ostena-frame` (revision of ADR-0006), xterm.js and its CSP shim, SSH driver of the agent fed by the tunnel, same transcript, E2E of the terminal. |
| **16** `m2/portal-v0` | Catalogue, launch in two clicks, sessions and replay, minimal administration of the inventory, complete i18n, themes, keyboard exit shortcut, axe and keyboard tests on all the journeys, contrast test. |

PR 13 (RDP display by WebCodecs) and 14 (player of the recordings) rely on 8b, 8c and 16 without changing these decisions, except the possible addition of `media-src` to the CSP.

### Codes and events

The codes are reserved here; their exact text is set by the PR that introduces them.

| Code | HTTP | Refusal |
|---|---|---|
| `WEB-E001` | 401 | session absent, unknown, expired or revoked |
| `WEB-E002` | 403 | `Origin` absent or foreign |
| `WEB-E003` | 403 | cross-site request (`Sec-Fetch-Site`, content type) |
| `WEB-E004` | 403 | insufficient role |
| `WEB-E005` | 404 | unknown route (with a session only) |
| `WEB-E006` | 400, 413 | invalid or too large body; `field` names the field at fault, if there is one, and the portal says how to correct it |
| `WEB-E007` | 401 | re-authentication required |
| `WEB-E008` | 503 | portal absent from the binary |
| `WEB-E009` | 401 | second factor required: session opened by a federated source, pending (ADR-0021) |
| `WEB-E010` | 401 | Kerberos ticket expected, with `WWW-Authenticate: Negotiate` (ADR-0021) |
| `WEB-E011` | 403 | recent authentication required from a session opened by an identity source: no local factor to ask for again: second factor (`POST /api/v1/session/second-factor`, TOTP or WebAuthn) or re-authentication with the source (`POST /api/v1/sso/reauthenticate`, ADR-0021) |
| `WEB-E012` | 422 | recording not served to the player: more than 4 MiB requested without `from` (the player reads by windows), or different from its seal (ADR-0023) |
| `WEB-E013` | 400 | replay of the session of another user without a reason (`reason`, ADR-0023, M3 plan, R8) |
| `WEB-E014` | 503 | too many readings of recordings in progress, to be retried (ADR-0023, § 7) |
| `GTW-E001` | 403 | grant absent, unknown, expired, already presented or issued for another session |
| `GTW-E002` | 400 | subprotocol `ostena-frame.v1` absent, or invalid WebSocket handshake |
| `GTW-E003` | 503 | no agent of the group reachable |
| `GTW-E004` | — | browser too slow (closing 4003) |
| `GTW-E005` | — | invalid WebSocket message: text (closing 1003), too large (1009), frame refused (1002), closing reason not in UTF-8 (1007) |
| `GTW-E006` | — | protocol not served in the browser by the agent (refusal of the agent on the browser stream; the grant is consumed; closing 4004) |
| `GTW-E008` | — | resumption refused: ticket unknown, already used, or of another sign-in session (closing 4004) |
| `GTW-E009` | — | resumption refused: the session is over (closing 4004) |
| `GTW-E010` | — | resumption impossible for now, the page tries again (closing 4005) |
| `GTW-E011` | — | the agent refused to open the session, for a cause that only the audit and its log give (closing 4004) |
| `APP-E006` | 503 | web application: the session is changing core, try again (`Retry-After: 2`) |
| `APP-E007` | 502 | web application: the agent closed the session before having served anything, for a cause that only the audit and its log give |

**Events**:
- sign-in: `login.succeeded`, `login.refused` and `login.locked`, with the field `channel` (`cli` or `web`);
- session: `web_session.expired`, `web_session.source_changed`, `web_session.reauthenticated`; `login_session.revoked` as today;
- refusals: `web.origin_refused` and `web.csrf_refused`, logged with a limited rate;
- access: `access.web_granted` (granting, jti, agent chosen), `access.web_refused` (best effort, code and cause);
- gateway: `gateway.opened` (granting, jti, agent), `gateway.refused`, `gateway.closed` (cause, bytes in each direction); `gateway.resumed` (granting, session resumed, agent).

### Implementation of PR 8a

**Routes.** The table counts ten routes:

| Method and path | Access | Particulars |
|---|---|---|
| `GET /` | public | `503` `WEB-E008` as long as the portal is not embedded (PR 8c) |
| `GET /api/v1/health` | public | `204`; `503` if the writes are waiting for the other node of a pair (ADR-0041); without a body |
| `POST /api/v1/csp-report` | public | 8 KiB at most, without a CSRF check (the browser sends it by itself, without the headers of a request of the portal; the route has no effect), logged with a limited rate |
| `POST /api/v1/session` | public | sign-in; `Origin` checked; shared limit of the attempts |
| `GET /api/v1/session` | session | the current session (user, roles, deadlines) |
| `DELETE /api/v1/session` | session | sign-out, `Clear-Site-Data` |
| `POST /api/v1/session/reauthenticate` | session | password and TOTP of the user of the session; new value of the cookie |
| `POST /api/v1/session/negotiate` | public | sign-in by Kerberos ticket (`Authorization: Negotiate`) and TOTP (ADR-0021); `Origin` checked; shared limit of the attempts |
| `GET /api/v1/openapi.json` | session | the embedded document |
| `GET /api/v1/login-sessions` | role `admin` | active sign-in sessions, of both channels |
| `DELETE /api/v1/login-sessions/{id}` | role `admin`, recent authentication | revocation, idempotent; `404` `WEB-E005` for an unknown session |
| `POST /api/v1/device/lookup` | session | the pending device authorisation of a user code (`ostena login --device`, ADR-0021): address of the machine, fingerprint of its key; `404` `WEB-E005` if unknown, expired or decided; 5 codes per user, then one every 30 s |
| `POST /api/v1/device/decision` | session, recent authentication | approves or refuses this authorisation (ADR-0021) |

**Roles.** The table `user_role` carries the roles of the portal; only `admin` exists. `ostena core user role-grant <name> admin` and `role-revoke` administer them, with `user.role_granted` (granting) and `user.role_revoked` (protective) in the audit chain.

**Storage.** Migration 0007, reversible, adds to `login_session` the column `channel` (`cli` or `web`); the certificate is mandatory only for `cli`. The table `web_session` keeps the SHA-256 of the cookie, the source, the time of the last authentication and that of the last activity. The role of the service (`ostena_app`) receives `SELECT`, `INSERT` and `UPDATE` on `web_session`, `SELECT`, `INSERT` and `DELETE` on `user_role` (ADR-0011). Going back to migration 6 deletes these two tables and the sign-in sessions of type `web`, which have no certificate and do not exist in schema 6; the sessions of `ostena login` remain.

**Decision on a session.** It is a pure function (`web::session::decide`), in this order: revoked or inactive account, absolute deadline, change of source, inactivity.
- The absolute deadline answers `401` without an event: the end of the sign-in session is already carried by its deadline.
- The inactivity and the change of source revoke the session and write `web_session.expired` or `web_session.source_changed`, actor `core`.
- The activity is recorded only from 10 s after the previous one: the inactivity deadline can be reached up to 10 s earlier than the real inactivity, never later. An inactive session is revoked at its next request, or by the periodic sweep delivered with the gateway (PR 8b), which also cuts its gateway sessions.

**Listener.** Global ceiling of connections (`core.web.max_connections`, 256) and per source (`core.web.connections_per_source`, 16), persistent connections bounded to 300 s. The origin (`core.web.origin`) is an `https://` URL without a path. The active TLS groups are logged at start (`web.tls_groups`). Configuration codes: `CFG-V019` (section `[core.web]` invalid), `CFG-P018` (`bind_source = false`) and `CFG-P019` (`tls_classic_fallback = true`), these last two refused in production.

**Headers.** Those of the table above, plus `Reporting-Endpoints: csp="/api/v1/csp-report"` for the directive `report-to csp`. `Permissions-Policy` opens `publickey-credentials-create` and `publickey-credentials-get` to `self` since PR 15 (WebAuthn, ADR-0021); any other context remains refused.

**Tests.** The enumeration test and the CSRF tests run on an in-process session memory, which implements the same trait as PostgreSQL (`WebBackend`): the decision on the session is that of the listener, whatever the memory. Tests against PostgreSQL cover the real path (sign-in, re-authentication, inactivity, change of source, revocation by an administrator, deactivation of the account).

**Cost measured** (`cargo bench -p ostena-core --bench web_request`, 2026-11-26, development machine, in-process memory): a round trip `GET /api/v1/session` on a persistent TLS connection costs 86 µs at p50 and 136 µs at p99, against 77 µs and 127 µs for the public route `GET /api/v1/health`. The authentication itself (cookie, search, decision, checks) therefore adds about 10 µs. The reading in PostgreSQL (one query indexed by the SHA-256 of the cookie) is not counted.

### Implementation of PR 8b

PR 8b is delivered in three parts: the crate `ostena-ws` and the module `ostena-crypto::websocket` (1/3); the access request and the browser streams of the tunnel on the agent side (2/3); the WebSocket `/api/v1/gateway` and the relay of the core (3/3).

**`ostena-ws`.** A parser without input/output (*sans-I/O*): the caller fills a buffer, `Parser::parse` returns the number of bytes read and the event completed (binary message, ping, pong, closing). No dependency, no runtime, `#![forbid(unsafe_code)]`.
- **Handshake** (`handshake::check`): `GET` in HTTP/1.1, `Upgrade: websocket`, token `upgrade` in `Connection`, `Sec-WebSocket-Version: 13` present a single time, `Sec-WebSocket-Key` present a single time and equal to 16 bytes in canonical base64, subprotocols as HTTP tokens (4 at most, 512 bytes each). `Sec-WebSocket-Extensions` is ignored: nothing is ever negotiated. The origin, the session and the grant stay with the caller.
- **Frames**: mask required, reserved bits null, reserved opcodes refused, length in its shortest encoding, control frames final and of 125 bytes at most, continuations only after a message started, no new message before the end of the previous one, nothing after a closing. The mask is removed during the copy into the buffer of the message: a single copy.
- **Bound**: 32 KiB per message, checked on the length field **before** the reading of the payload: a client cannot make the core buffer more.
- **Closing codes**: 1003 for a text message (the RFC provides for it for a refused data type, rather than 1002 announced above), 1009 for a message too large, 1007 for a closing reason not in UTF-8, 1002 for the rest. The table of the codes is updated.
- **On the client side**: a feature `client` (masked frames, any opcodes and bits to forge what the server must refuse) serves the tests of the gateway and the fuzz target. It never enters the binary.
- **Tests**: vectors of RFC 6455 (§ 5.7), each refusal with its code, property tests (fragmented messages and pings mixed, any mask, readings cut at random: same messages), fuzz target `ws_frame` (same events whatever the cutting of the readings, no message beyond the bound, handshake on the same bytes), corpus replayed by the stable tests.

**`ostena-crypto::websocket`.** `accept_key` returns `base64(SHA-1(key ‖ GUID))` through `SHA1_FOR_LEGACY_USE_ONLY` of aws-lc-rs, and nothing else (ADR-0009, amendment of 2026-11-26). The crate `sha1` remains refused by `deny.toml`.

**Access request (2/3).** `POST /api/v1/access` (session required, CSRF checks of all the routes with an effect) takes `{resource, account, protocol, desktop}`, protocol `ssh` or `rdp`; `desktop` (`{width, height}`, 200 to 8,192 pixels) is required for RDP and is `null` for SSH (PR 13c, ADR-0019 section 12).
- The decision is that of ADR-0014, in one transaction: active user, valid sign-in session, resource, account, valid right, locked; shortest session duration among the right, its end and the sign-in session.
- The core chooses the connected agent of the group that has the fewest open streams; without an agent, `503` `GTW-E003`. The grant (audience the group, 60 s, bound to the sign-in session and to the account) is recorded by its jti in `access_grant`, with `channel = 'web'` and the agent chosen, and the granting record `access.web_granted` is written in the same transaction.
- A refusal returns the code and its generic label (`ACC-E…`, `INV-E…` in `403`); the cause goes into `access.web_refused` (best effort). The requests of a session are limited (10 at once, then one every 6 s; `429` `ACC-E009`, without a chain event).
- Migration 0010, reversible, adds to `access_grant` the columns `channel` (`cli` or `web`) and `presented_at` (time of presentation by the WebSocket, only for `web`). Going back to the previous migration deletes the `web` grants, their sessions and their transcripts.

**Browser streams of the tunnel (2/3).** The core opens one channel of the tunnel per browser session, interactive class: the inputs of the browser go before the transcripts and the transfers (ADR-0008). On this channel (`ostena_tunnel::browser`):
- the core sends `[version 1][length u16][grant]`;
- the agent verifies the grant and consumes its jti in its journal, refuses a protocol that it does not serve in the browser (`GTW-E006`, before any request to the core: a grant presented once is burnt), then follows the common path (`session_request`, `session_params`, scope control);
- it answers `[0][session identifier]` or `[1][code of the refusal]`, then moves its half-stream to the display class;
- the `ostena-frame` frames then follow one another, self-delimited, in both directions. The backpressure is the flow control of the channel: a reader that no longer reads stops the writer at the other end.

The agent hands each session to a browser driver (trait `BrowserDriver`) then reports its end to the core (`session_closed`, bytes in each direction). The binary of PR 8b has no browser driver (`NoDriver`): each stream is refused by `GTW-E006` after consumption of the grant. The SSH terminal arrives with PR 12, the RDP display with PR 13. The tunnel now accepts the channels opened by the core (queue of 16, then the stream limit of the tunnel); only the channels of the interactive class are served.

Events of the agent (structured log): `agent.browser_opened`, `agent.browser_refused` (code), `agent.browser_closed` (cause, bytes in each direction), `agent.channel_refused` (invalid channel header or class not served).

**WebSocket and relay (3/3).** `GET /api/v1/gateway` (session required) is checked in the order of the journey: `Origin` (`WEB-E002`), cookie (`WEB-E001`), handshake and `ostena-frame.v1` (`GTW-E002`), then the grant, present exactly once in `ostena-grant.<grant>` (`GTW-E001`).
- **Grant**: ECDSA signature verified by `ostena-grant` for the group that it designates, then, in one transaction, `UPDATE access_grant SET presented_at` on the `web` row of this sign-in session, not expired, never presented nor consumed. The **granting** record `gateway.opened` (jti, group, agent) is written in the same transaction: a second WebSocket with the same grant is refused (`GTW-E001`). On the agent side, `session_request` refuses a `web` grant never presented (`ACC-E008`): a grant of the portal opens a session only through its WebSocket.
- **Agent**: the one chosen at the issuing, otherwise another connected agent of the group; without an agent, `503` `GTW-E003`. The core opens the browser stream and waits for the response of the agent **before** the `101`. A refusal once the grant is presented is returned after the `101`, by the closing 4004 and its code: a script reads nothing from a WebSocket refused in HTTP, and the page announced a lost gateway. The codes transmitted are `GTW-E003`, `GTW-E006` and those of the scope (`SCP-E…`, ADR-0005), without the address nor the rule; any other refusal of the agent becomes `GTW-E011`, its code going into `gateway.refused`. The refusal of the grant itself stays in HTTP (`GTW-E001`).
- **Relay**: each binary message of the browser must be an `ostena-frame` frame to the gateway, decoded and accepted by a `Receiver` (version, consecutive sequence, fragmentation), then written as it is in the stream. The negotiated version is learnt from the `HelloAck` of the agent. To the browser, the frames are cut by their header, checked (direction, type, length), and put in a queue of 64 frames: when it is full, the core stops reading the stream, and the flow control of the tunnel slows the agent. A write to the browser blocked for 30 s closes the session (4003, `GTW-E004`).
- **Closings**: 1000 (end by the agent or the browser), 1002 (frame refused, `GTW-E005`), 1003, 1007, 1009 (WebSocket message refused, `GTW-E005`), 1008 (sign-in session revoked), 1011 (frame of the agent refused), 4003 (browser too slow). After its closing, the core waits for that of the browser, 2 s at most, and throws away what it still sends: a connection cut with unread data is reset, and the page would take the end of its session for a network loss.
- **Revocation**: the revocation of a sign-in session (sign-out, administrator, inactivity, change of source) instantly cuts its gateway sessions, at the reception of the revocation notification by the core.
- **Inactivity**: the frames of the browser keep the session active (recorded at most every 10 s). Every 30 s, the core revokes the inactive portal sessions (`web_session.expired`), which cuts their gateway sessions without waiting for a request.
- **Connections**: a WebSocket keeps its place in the global ceiling and in that of its source until its end.
- **Events**: `gateway.opened` (granting), `gateway.refused` (best effort: code, cause, including the code of the agent), `gateway.closed` (best effort: session, jti, cause, bytes received from the browser and sent to it). Structured log: `gateway.cut`, `web.sessions_swept`.

**Latency measured** (2026-11-27, development machine, loopback, non-optimised test build):
- complete round trip browser → core → agent → core → browser, WebSocket over hybrid TLS 1.3, `Ping`/`Pong` frames of `ostena-frame`, 500 measurements (`tests/web_gateway.rs`): p50 0.66 to 0.87 ms, p99 1.3 to 2.0 ms;
- the browser stream of the tunnel alone, core → agent → core (`ostena-tunnel`, `tests/gateway.rs`): p50 0.36 ms, p99 0.98 ms.

The part of the WebSocket relay (TLS, decoding, check of the frames, queue) is therefore about 0.3 to 0.5 ms at p50 and 1 ms at p99, for a round trip: well under the objective of 10 ms at p99 for the browser.

### Implementation of PR 8c

PR 8c is delivered in four parts: the build chain of the portal (1/4); its embedding in the binary and `ostena core portal-manifest` (2/4); `ostena-web-client` (3/4); the first Playwright E2E (4/4).

**Build chain (1/4).**
- **Packages** (`portal/package.json`, exact versions, all published for more than two weeks):
  - delivered to the browser (`dependencies`): `svelte` 5.57.3 (MIT) and `@fontsource-variable/inter` 5.3.0 (OFL-1.1, font);
  - tools (`devDependencies`): `vite` 8.3.8 (MIT, which pulls `rolldown` 1.2.19 and `lightningcss` 1.33.0, MPL-2.0), `@sveltejs/vite-plugin-svelte` 7.3.1, `typescript` 6.0.3 (Apache-2.0) and `svelte-check` 4.7.8 (strict type checking, Svelte components included).
  - The lockfile counts 79 entries (variants of the other platforms included): MIT (59), MPL-2.0 (12), Apache-2.0 (4), ISC, BSD-3-Clause, 0BSD and OFL-1.1 (the font).
- **Postponed**: JetBrains Mono arrives with the terminal (PR 12); `openapi-typescript` with the complete portal (PR 16). The three calls of the sign-in page are typed by hand in `src/api.ts`.
- **Checks of `xtask`** (`cargo xtask portal`, without a dependency: a small strict JSON reader):
  - Node: the version that runs is exactly that of `portal/.node-version` (22.23.5);
  - `package.json`: exact versions, neither `optionalDependencies`, nor `peerDependencies`, nor `bundleDependencies`; `.npmrc` sets `ignore-scripts=true`;
  - lockfile: format 3; each entry comes from `registry.npmjs.org` (`.tgz` archive), carries a single SHA-512 integrity, an exact version and an admitted licence (SPDX expression: an alternative all of whose terms are admitted). OFL-1.1 is admitted only for the fonts of a closed list, and only among the `dependencies`;
  - a package that declares an installation script must appear in a closed list, read in review (`fsevents`, macOS only, never installed on the build platforms). No script runs anyway.
- **Build**: `npm ci --ignore-scripts` (with `--offline --cache vendor/npm` as soon as `vendor/npm/` exists; `cargo xtask portal --offline` requires it), `svelte-check`, `vite build`, then `scripts/pack.mjs` (Node modules only):
  - refuses any absolute URL in what the browser interprets (HTML, JS, CSS, SVG, JSON), outside the closed list (XML namespaces, documentation of the errors of Svelte);
  - writes `licenses.txt`, the licences of the packages delivered (including the OFL of the font), served with the portal;
  - compresses each text file in brotli (quality 11), kept only if it is smaller; the `woff2` files are not compressed again;
  - writes `SHA256SUMS`, in the format of `sha256sum`, sorted by path: each file served, brotli variants included. **The fingerprint of the manifest** is the SHA-256 of this file. An evaluator computes it again without a tool of Ostena: `sha256sum --check SHA256SUMS && sha256sum SHA256SUMS`;
  - writes `manifest.json`: path, type, size and SHA-256 of each file and of its brotli variant, the fingerprint, the list of the files of the sign-in page and the three measurements of the budget.
- **Budget**: in bytes (1 KB = 1,000 B), 440,000 for the total and 150,000 for the sign-in page, measured on what leaves compressed. The sign-in page is `index.html`, `theme.js`, the icon, and the entry chunk of Vite with its static imports, its style sheets and their files (manifest of Vite, removed afterwards). `xtask portal` fails beyond and writes the measurements in the summary of the job.
- **Vendoring**: `cargo xtask vendor` also fills `vendor/npm/` (npm cache, archives addressed by their integrity); `cargo xtask vendor npm` does only this part.
- **SBOM**: `cargo xtask sbom` writes `ostena-portal.cdx.json` (CycloneDX 1.5) from the lockfile: the packages delivered, with licence, URL and SHA-512. It does not use `npm sbom`, whose `--omit dev` removes a delivered package as soon as a tool depends on it too (`svelte`, a dependency of `@sveltejs/vite-plugin-svelte`).
- **CI** (job `portal`): `cargo xtask vendor npm` (connected), then two `--offline` builds in two clean copies of the sources, with an unreachable registry; `manifest.json` must be identical byte for byte, and the two trees too. The portal built is an artefact, so that the Linux and Windows binaries embed the same one.
- **Measurements** (2026-11-27): sign-in page 62.9 KB, total 68.2 KB (brotli, font included), that is 17% of the budget. Two builds, online and offline, in two different folders: same fingerprint.

**Embedding (2/4).**
- **`build.rs` of `ostena-core`** reads `portal/dist/SHA256SUMS` (or `$OSTENA_PORTAL_DIST/SHA256SUMS`) and generates the table `web::portal::EMBEDDED`: for each file, its path, its type (closed list, the same as `pack.mjs`), its SHA-256, its bytes and those of its brotli variant (`include_bytes!`), and their ETags drawn from the digests. It refuses a path that is not made of segments `[A-Za-z0-9._-]`, a malformed digest, a duplicate, a brotli variant without its file, an extension not served, and a manifest without `index.html`. Neither cryptography nor a dependency.
- **Without `portal/dist/`**: the table is empty, the build displays a warning of Cargo, the API works and any request of the portal answers `503` `WEB-E008`. The script then watches the folder `portal/` (an absent path would trigger the build again each time): the binary is rebuilt as soon as `cargo xtask portal` writes `dist/`.
- **Service** (`GET` only, outside the table of routes, public): `/` serves `index.html`, any other path the file of this name or `404` `WEB-E005`, never a fallback nor a listing. The brotli variant leaves if `Accept-Encoding` accepts `br` (non-zero weight), with `Content-Encoding: br` and `Vary: Accept-Encoding`. The ETag is the SHA-256 of the variant sent (`"br-…"` for brotli); `If-None-Match` gives `304`. `Cache-Control`: `no-store` for `index.html`, `public, max-age=31536000, immutable` for `assets/` (names drawn from the content by Vite), `no-cache` for the rest (`theme.js`, the icon, `licenses.txt`), revalidated by the ETag. The security headers and the CSP are those of all the responses.
- **`ostena core portal-manifest`** (without a configuration) computes again through `ostena-crypto` the SHA-256 of each embedded file and of each variant, checks that `SHA256SUMS` describes exactly this set, then displays the fingerprint of the manifest and the manifest. A discrepancy or the absence of a portal: exit code 1. A unit test makes the same check at each `cargo test`.
- **`cargo xtask check-release BINARY`** refuses a Linux binary without a portal (it looks for the line `index.html` of `SHA256SUMS` after a digest). The Windows binary does not embed the core, hence not the portal.
- **CI**: `release-linux` receives the artefact of the job `portal`, builds the musl binary with it, and checks that `ostena core portal-manifest` gives the fingerprint of the `SHA256SUMS` built; the size of the binary and the fingerprint go into the summary of the job. The signed binary of `release-sign`, and hence the M1 demonstration, thus embed the portal.
- **Footprint measured** (2026-11-27, Linux x86-64 glibc release binary, with and without `portal/dist/`): 13,852,272 → 14,022,512 bytes, that is +170,240 bytes (+166 KiB, +1.2%), under both thresholds of the footprint rule (+10% and 1 MiB). The resident memory at start does not change (8,432 KiB in both cases): the bytes of the portal are pages of the file, read only when a file is served.

**WebAssembly client (3/4).**
- **`ostena-web-client`** (`crates/`, `#![forbid(unsafe_code)]`, `cdylib` and `rlib`): a `Session` in ordinary Rust, tested natively, and its binding `Client` by wasm-bindgen. The session holds the scheduler, the sender and the receiver of `ostena-frame`: `hello()`, `ping(token)` (refused before the negotiation, `FRM-E013`), `nextFrame()` (the next frame by priority, numbered), `receive(message)` (one whole frame to the browser, in order, of the negotiated version; the `HelloAck` sets the version), `version()`. The errors are the stable codes `FRM-E0xx`. Tests: negotiation then `Ping`/`Pong` against the sender and the receiver of the gateway, refusals (frame before the negotiation, wrong direction, truncated, duplicate), and a property test: arbitrary messages never make the session panic.
- **wasm-bindgen** 0.2.130, exact version, without its default feature `msrv` (`rustversion`), nor `js-sys` nor `web-sys`. It is an ordinary dependency (not specific to the target): `cargo deny` checks it with the native targets, and `deny.toml` does not add `wasm32-unknown-unknown`, which would make the WebAssembly dependencies of the native crates appear. No crate enters the lockfile: `wasm-bindgen` and its crates (`wasm-bindgen-macro`, `-macro-support`, `-shared`, `bumpalo`, `rustversion`, `cfg-if`, MIT or Apache-2.0) were already there, through WebAssembly dependencies of other crates.
- **Binding tool: deviation from the decision.** The published `wasm-bindgen-cli` embeds its test runner, whose HTTP client and server pull `ring`, `webpki-roots` (CDLA-Permissive-2.0) and the tables `icu_*` (Unicode-3.0), which `deny.toml` refuses. `tools/wasm-bindgen` (its own workspace and lockfile, excluded from that of the repository) is therefore a small binary around the library of the official tool, `wasm-bindgen-cli-support`, at the same exact version: 43 crates, checked by `cargo deny` with `tools/wasm-bindgen/deny.toml` (same licences and prohibitions, duplicates reported without being refused for a build tool). It writes the JavaScript glue for an ES module (`--target web`), with its TypeScript declarations (for `svelte-check`, never delivered), without name nor producer sections. `cargo xtask vendor` vendors its sources with those of the repository (`cargo vendor --sync`).
- **Build**: `cargo xtask portal` builds the module (`--release`, `wasm32-unknown-unknown`, in `target/portal`), then the tool (in `target/tools`), and writes the module and its glue in `portal/src/wasm/` (not versioned) before `vite build`. The paths of the machine are rewritten (`--remap-path-prefix` to `/ostena`, `/cargo` and `/rust-src`; a crate of `vendor/` receives the path that it has in the registry) and the module keeps its custom sections for the tool (`strip` disabled for this module alone): two builds in two different folders give the same module, checked by the double build of the CI, which fetches the crates once (`cargo fetch`) then builds with `--offline`.
- **Loading**: the portal imports the module on demand, once the session is open (`import()` then `WebAssembly.instantiateStreaming`, allowed by `'wasm-unsafe-eval'`); the sign-in page never downloads it. It checks that the module encodes a `Hello` and displays the version of `ostena-frame` (« Client de session prêt », session client ready), or `PORTAL-E002`.
- **Measurements** (2026-11-27): module of 41.8 KB, 15.2 KB in brotli (followed, without a threshold); glue of 3.6 KB. Sign-in page 63.8 KB, total excluding WebAssembly 70.5 KB.

**First E2E (4/4).**
- **Separate package**: `portal/e2e/` has its own `package.json` and lockfile: `@playwright/test` 1.63.0 (Apache-2.0, with `playwright` and `playwright-core`) and `@axe-core/playwright` 4.14.0 (MPL-2.0, with `axe-core`), 5 entries. The build of the portal never installs them, offline or not; `cargo xtask portal` nevertheless checks this lockfile with the same rules (exact versions, registry, SHA-512, licences, installation scripts).
- **Harness** (`tests/portal/e2e.sh`): the real binary in the core role, in `development` mode (with `core.audit.worm = "disabled"`: the runners do not have `CAP_LINUX_IMMUTABLE`), with `[core.web]` on `https://localhost:<port>`, a PKI drawn by `ostena ca` (certificate of the core for `localhost`, which the browsers do not know: `ignoreHTTPSErrors`, the hybrid TLS handshake remains that of the product), a new PostgreSQL database (`core db init`, `core migrate`), then six users, one per test and per browser, each with a password and a confirmed TOTP (a TOTP step is accepted only once per user). The script launches Playwright, then fails if the core received a CSP report (`web.csp_report`). The TOTP generator of the tests (`portal/e2e/tests/totp.mjs`, `node:crypto`) is not part of the portal.
- **Journeys** (Chromium and Firefox, light and dark themes): sign-in by password and TOTP, loading of the WebAssembly client, sign-out; refusal (`AUTH-E001` announced by `role="alert"`, password field emptied); theme imposed by the user before the first display (`theme.js`). The background colours of the charter are checked in both themes. As the portal is isolated (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`), Firefox opens it in a new browsing context, which does not take up the colour scheme emulated on the empty page: the test emulates the scheme on the context of the portal, checks `matchMedia`, then reloads the page.
- **Checks at each test**: interception of all the requests and WebSockets, refusal and failure for any other origin; Chromium launched with `--host-resolver-rules`; a `securitypolicyviolation` listener set before any script of the page must count zero violation; no error in the console, apart from the `401` of the expected refusal; axe on each screen (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`): zero violation.
- **Correction found by the E2E**: the sign-out (`DELETE /api/v1/session`, without a body) did not send `Content-Type: application/json` and the core refused it (`WEB-E003`). The portal now declares JSON for any method other than `GET`. For the same reason of cleanliness of the console, the portal no longer asks for `GET /api/v1/session` at the first visit: it does so only if the tab opened a session (`sessionStorage`), which avoids a `401` at each display of the sign-in page.
- **CI** (job `portal-e2e`, after `release-linux`): the musl binary published by this job, which embeds the portal of the job `portal`, PostgreSQL 16 like `core-db`, `npm ci` in `portal/e2e/`, then `npx playwright install --with-deps chromium firefox`: the browsers are downloaded (connected runner) and cached by the digest of the lockfile. The traces of the failed tests are an artefact. The job enters `ci-ok`.
- **Not yet**: the agent and the test SSH target entered the E2E with the terminal (PR 12); catalogue, launch, expiry, revocation, tests with the keyboard alone and second language with the complete portal (PR 16).

**Sign-in page.** A native form (user name, password, one-time code) sends `POST /api/v1/session`; the error is announced (`role="alert"`), linked to the fields, and always displays the stable code. Skip link, landmarks `header` and `main`, visible focus, `prefers-reduced-motion` respected. The colour tokens of the charter are CSS properties; the light theme and the dark theme are of the same rank, the system decides, and `theme.js` applies before the display a theme imposed by the user. An open session displays the user and a sign-out button (`DELETE /api/v1/session`). French alone while waiting for the i18n of PR 16.

### Implementation of PR 12

PR 12 is delivered in two parts: the Rust (1/2: v2 frames, WebAssembly client, terminal of the agent) and the portal with its E2E (2/2).

**v2 frames** ([ADR-0006](0006-framing-passerelle-navigateur.md), revision of 2026-11-30). `TerminalInput` (`0x13`), `TerminalOutput` (`0x23`) and `TerminalSize` (`0x24`) exist only in v2: a v1 frame that carries one is refused (`FRM-E003`). The v1 remains negotiable; the terminal requires the v2 on both sides (a v1 browser receives `Error` then `Close` "refused"). The WebSocket subprotocol remains `ostena-frame.v1`: it names the format of the header, not the negotiated version. The relay of the core already checks each frame according to the version of the `HelloAck`: it has not changed.

**WebAssembly client.** `input(bytes)` (fragments of 1 KiB, 64 KiB at most per call, `FRM-E006` beyond), `resize(columns, rows)` (1 to 10,000, `FRM-E008` out of bounds), `close(reason)`, and at the reception `lastCode()` (reason of a `Close`, code of an `Error`) and `takeData()` (the output of the terminal, handed over a single time). Before the negotiation or in v1, the input is refused (`FRM-E013`, `FRM-E003`).

**Terminal of the agent** (`ostena-ssh::web`, called by the browser driver of the agent, `ostena-cli::web_ssh`).
- The grant carries the pinned target, the account and the host key of the target (parameters already returned by the core): the SSH client driver of native access connects there, strict host key and scope control included.
- The session takes its place in the **session manager shared with the native SSH server**: same quotas (the user of the grant is the subject), same inactivity delay (the inputs of the terminal are the activity), maximum duration of the grant, stop of the agent.
- The pty (`xterm-256color`) is opened at the size announced by the browser (awaited for 2 s after the `HelloAck`, 80×24 otherwise), then the shell. A following size becomes a `window-change` and a resizing event of the transcript.
- **Same transcript** as native access (asciicast v2, [ADR-0016](0016-transcripts-des-sessions.md)): recording stream opened by the agent to the core, output recorded before being relayed, session cut if the transcript is lost. The core seals it (`transcript.sealed`).
- **Functions**: no file transfer nor forwarding in the browser. A frame of a type that the session does not serve (file, clipboard, display) receives `Error` (code 4, with the type) then `Close` "refused". The grant of a web session carries empty rights. **A paste is an input of the terminal**, as in a native client: the clipboard functions of the authorisation model ([ADR-0022](0022-pdp-et-roles-d-administration.md)) target the graphical display, and for a terminal a paste is only keystrokes, which no check would distinguish from typing. It is therefore not filtered, and it is recorded in the transcript by its echo, as in native SSH.
- **End**: closing reasons of ADR-0006 (closed, expired, idle, revoked, shutdown, error, refused, unreachable), the same as those of the native sessions, and events `ssh.web_opened`, `ssh.web_refused` (`SSH-E017`, `SSH-E019`), `ssh.web_closed`, as well as `ssh.session_expired`, `ssh.session_idle`, `ssh.session_revoked` and `ssh.transcript_lost` with `channel="web"`. The session report leaves for the core as for any browser session (`session_closed`).
- **Without changing the core ↔ agent control protocol** (so as not to cross PR 13): the quota per target of a web session is counted on the identifier of the resource (the name for a native session); the revocation of a portal session is applied by the core, which closes the WebSocket and the stream of the tunnel (the manager of the agent does not see it). To be unified if the control evolves.
- The `authorized_keys` line of the agent must carry `pty` (`ostena agent ssh-key --pty`) for a terminal to open on the target.

**Portal.**
- **Packages** (exact versions, published for more than two weeks, delivered to the browser): `@xterm/xterm` 6.0.0 and `@xterm/addon-fit` 0.11.0 (MIT), `@fontsource/jetbrains-mono` 5.3.0 (OFL-1.1, font: added to the closed list of the fonts of `xtask`, its licence is in `licenses.txt` and the SBOM).
- **Loading**: the session card offers « Terminal SSH » (resource, account). The portal asks for the access (`POST /api/v1/access`), then loads the terminal module (`import()`: xterm.js, `addon-fit`, their styles and JetBrains Mono), waits for the font (`document.fonts.load`) and opens the WebSocket. The sign-in page loads neither xterm.js nor the font.
- **CSP shim** (`src/constructable.ts`): as planned in § 5, only during `term.open()`; the three `<style>` of xterm.js 6 become constructed sheets, updated at the changes of theme or size, removed with the terminal. Zero violation in the E2E.
- **Sending**: each frame leaves as long as `bufferedAmount` stays under 64 KiB; beyond, the sending resumes when the WebSocket has emptied. A paste larger than 64 KiB is cut before the client. What xterm.js displays is never interpreted otherwise than as terminal bytes (no links, no OSC 52, `allowProposedApi` disabled).
- **Themes and accessibility**: 16 ANSI colours per theme (`src/terminal-theme.json`), following `prefers-color-scheme` or the theme imposed. A `node --test` test (`portal/tests/contrast.test.mjs`, without a dependency, launched by `cargo xtask portal`) requires 4.5:1 for each text colour of the terminal on its background, for the cursor and for the selection, and for the text/background pairs of the charter in `app.css`. The screen reader mode of xterm.js is a local preference (check box). The terminal takes Tab: **Ctrl+Alt+Shift+F12** gives the focus back to the portal (criterion 12.9), announced at the opening. The state of the session (opening, open and recorded, end and its reason) is announced by `role="status"`, the end gives the focus back to the button « Retour » (back).
- **Codes**: the access refusals of the core (`ACC-E…`, `INV-E…`, `POL-E…`, `GTW-E…`) are translated; `PORTAL-E003` when the terminal module does not load, `PORTAL-E006` when that of the RDP desktop does not load (PR 13c). A WebSocket refused before the `101` (grant refused, no agent) closes without a reason: the portal announces it as a lost connection.

**E2E** (`portal/e2e/tests/terminal.spec.ts`).
- The harness enrols an agent with `[agent.ssh]` (`development` mode, like the core), launches an sshd target in a network namespace (like `lab/demo-m1.sh`: the scope control refuses the loopback and the addresses of the agent), deposits the key of the agent with `pty`, and gives a right to two users per browser. The certificate of the core also names `127.0.0.1`, which the agent dials. `OSTENA_E2E_SSH=0` skips it (without `ip` nor `sshd`).
- Journeys: access refused (`INV-E001` announced); opening; command and its output; resizing followed by the pty (`stty size` changes); end by the target (`exit`); return to the focus by the shortcut; closing by the user. Zero external request (the WebSockets are recorded by the page, not relayed by Playwright, which would distort the measurement), zero CSP violation, axe on the portal around the terminal (the screen of the terminal excluded: its content is that of the target).
- After Playwright, the harness requires a `transcript.sealed` and a transcript containing the output of the command typed in the browser.
- **Keystroke → echo latency**, measured in the page (from the sending of the input frame to the reception of the first output frame), 200 keystrokes at the shell prompt, published in the summary of the job.

**Measurements** (2026-11-30).
- Agent alone (test `ostena-ssh/tests/web.rs`, local target): p50 186 µs, p99 435 µs.
- Local E2E (debug binaries, headless Chromium, loaded machine): in the page, p50 11 ms, p99 28 ms. A packet capture on the same trial splits the median: about 2.3 ms between the writing of the keystroke on the socket of the browser and the reception of the echo on this socket (core, QUIC tunnel, agent, target and its shell included), the rest in the browser (transmission from the WebSocket to the JavaScript engine, between two renderings). The objective of 10 ms at p99 targets the latency added by the bastion: it is measured on the sockets, not in the page. In CI (release binary, GitHub runner), in the page: Firefox p50 0.76 ms, p99 1.66 ms; Chromium p50 6.0 ms, p99 17.4 ms. The same path gives less than 2 ms at p99 in Firefox: the difference of Chromium comes from the delivery of the messages of the WebSocket to the JavaScript engine, not from the bastion, whose part stays under the objective of 10 ms.
- Budget: sign-in page 68.0 KB, total 168.7 KB (with the second factor page merged in the meantime) (brotli, fonts included); the terminal chunk (xterm.js, `addon-fit`, the module) is 336 KB raw, its styles 4.9 KB, JetBrains Mono 21.2 KB.

**Postponed.** The catalogue (the terminal is launched today by typing resource and account) and the i18n with PR 16; the expiry of the grant (60 s, single use) is checked by the tests of the core and of the gateway, not by the E2E; the maximum duration and the inactivity by the tests of the agent.

### Implementation of PR 16

PR 16 is delivered in two parts: the API and the portal of the user, languages and E2E included (16a); the minimal administration of the inventory (16b). RDP in the browser is added to the catalogue with PR 13, the replay with PR 14.

**Catalogue (`GET /api/v1/catalog`, session).**
- The core asks the PDP for the **catalogue of the user** (`CompiledPolicy::catalog`, [ADR-0022](0022-pdp-et-roles-d-administration.md)): the accounts named by the valid authorisation rules of the user and of their groups, each decided for each protocol like an access request without a requested function, so that a prohibition removes the entry. A property test checks that the catalogue is exactly the set of the account × protocol pairs that a decision authorises.
- The core names these accounts from the inventory (one query, disabled accounts and resources excluded), sorts by resource then account, and stops at **500 entries** (`truncated`); the filter `q` (64 characters at most, searched without case in `account@resource`) is applied by the database. Each protocol carries `browser` (the portal can open it: the SSH terminal, a target with a pinned host key), the maximum duration of a session and the end of the authorisation, and the response the version of the policy that decided.
- Listing opens nothing: **no audit record** (ADR-0022); the opening that follows goes through `POST /api/v1/access`, decided and audited as before. Without a loaded policy: `503` `POL-E003`.
- **Measurements** (benchmark `ostena-policy`, 10,000 rules, 100,000 accounts): a catalogue of 35,000 entries in 9.8 ms at p50 and 17 ms at p99; the decision stays at 0.87 µs at p99. The accounts of the PDP are now a sorted array (the index of an account is its position, read by the catalogue) instead of a hash table: the compiled policy goes from 6.5 to 4.4 MiB, the peak during the compilation from 8.0 to 9.7 MiB (transient).

**Sessions of the user (`GET /api/v1/access-sessions`, session).** The last 100 sessions of the user (native access and portal), the most recent first: account, protocol, channel, opening, end and its reason, reduced to a closed list (`closed`, `expired`, `idle`, `revoked`, `shutdown`, `error`, otherwise `other`: the portal displays no free text of the agent), state of the recording (ADR-0016). The column « Rejeu » (replay) opens the player of a sealed RDP recording (`GET /api/v1/access-sessions/{id}/recording`, ADR-0023, § 7); the replay of the SSH transcripts will come later.

**Types.** The messages are in `ostena_common::api::portal`, strict like those of `api::web`, fuzzed by `web_messages`, and their examples of the OpenAPI go through them. The TypeScript types stay written by hand in `src/api.ts`: `openapi-typescript` would pull about forty build packages (OpenAPI parser and its dependencies) for about ten types; the contract checked remains that of the Rust types. To be reviewed if the API of the portal grows.

**Portal.**
- After the sign-in, the **catalogue** is the home page: a table (resource, account, access, end of the authorisation); the button « Terminal SSH » of the row opens the session, hence the **launch in two clicks** (sign-in, then the button). The free typing of the resource and of the account disappears. The protocols that the portal does not serve yet are marked « client natif » (native client). A refusal is announced under the row (`role="alert"`, linked to the button).
- **Navigation**: `<nav>` (« Catalogue », « Mes sessions » (my sessions), « Autoriser un poste » (authorise a machine) for `ostena login --device`, ADR-0021), addresses `#catalog`, `#sessions` and `#device`, current page marked by `aria-current`, by the weight and a line (not by colour alone); the focus goes to the title of the page opened, and to the title of the catalogue on return from a terminal.
- **End of the portal session**: any `WEB-E001` response (expired, revoked) brings back to the sign-in page, which announces it and places the focus on the user name. The portal also checks the session every 30 s and at the return of the tab, in the background (`X-Ostena-Background`, it is not an activity), except during a terminal, which the core cuts itself.
- **Languages**: French by default, English. The catalogues are TypeScript objects (`src/locales/fr.ts`, the reference; `en.ts` is typed `Record<Key, string>`, so that a missing or extra key makes `svelte-check` fail). No library: replacement of `{name}`, `Intl.DateTimeFormat` for the dates. The error codes are translated and always displayed. The language names of the menu carry their own `lang`.
- **Deviation** (§ 5): the language preference is **local to the browser** (`ostena.lang`, applied before the display by `theme.js`, which sets `<html lang>`), then the language of the browser, then French; it is not recorded on the core. The sign-in page must choose before any session, and a preference on the core side would require one more migration and one more route for a small gain. To be taken up again if the shared machines ask for it.
- **Theme**: the menu « Thème » (theme: system, light, dark) writes the preference that `theme.js` already applies; the open terminal follows the change.
- **Budget** (2026-11-30): sign-in page 73.8 KB, total 174.5 KB (brotli, fonts included).

**E2E** (`portal/e2e/tests/catalog.spec.ts`, and the existing journeys adapted to the catalogue).
- Catalogue: the entry of the right, the filter applied by the core, the dark theme chosen in the portal, the launch in two clicks, the command, the end, then « Mes sessions » with the portal session, closed, its recording sealed.
- Access refused: a resource of a group without an agent is listed, its opening refused (`GTW-E003`, announced under the row).
- Second language: English chosen, kept at the reload, `<html lang="en">`, a refusal translated with its code, sign-in, catalogue and sessions, axe in both themes.
- Keyboard alone: skip link, sign-in, button of the catalogue, terminal, shortcut Ctrl+Alt+Shift+F12, closing, return, navigation and sign-out, without a mouse.
- Expiry: the harness ages the activity of the session by one hour in the database (`OSTENA_E2E_PSQL`); the next action brings back to the sign-in with `WEB-E001`, focus on the user name (`web_session.expired` in the audit).
- Revocation: an administrator, in another browser, revokes the sign-in session (`DELETE /api/v1/login-sessions/{id}`); the open terminal is cut, then the portal comes back to the sign-in.
- Everywhere: zero external request, zero CSP violation, axe (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) on each screen. Twelve users per browser.

**Minimal administration of the inventory (PR 16b, role `admin`).**
- **Routes**: `GET /api/v1/admin/inventory` (gateway groups, resources and their accounts, account groups and their members, 500 items at most per list, `truncated` beyond); `POST /api/v1/admin/resources` (name, host, port, gateway group, OpenSSH ECDSA P-256 host key line of the target, pinned as by `ostena core resource add --host-key`, or `null`; RDP settings `rdp`, or `null`; at least one of the two, PR 13c), `POST /api/v1/admin/accounts`, `POST /api/v1/admin/account-groups`, `POST` and `DELETE /api/v1/admin/account-group-members`. The creations answer `201` with the identifier, the addition and the removal of a member `204`.
- **Same functions as the commands.** Each route calls the function of the inventory that the corresponding `ostena` command calls, with the user as the actor: the audit record (`resource.created`, `target_account.created`, `account_group.created`, `account_group.member_added`, `account_group.member_removed`) carries the actor `user:<id>` and the field `channel` = `web`, and stays written in the transaction of the change for the granting events (without a write, nothing changes: `503` `CORE-E010`). The refusals of the inventory keep their code: `409` `CORE-E012` (name taken, member already present…), `404` `CORE-E009` (unknown group, resource or account); the invalid host and host key are refused in `400` `WEB-E006` on their field. The portal translates the code, never the message.
- **Recent authentication**: what grants (resource, account, group, addition of a member) requires an authentication less than 5 minutes old, like the revocation of a session (`WEB-E007`); the removal of a member only takes back and does not require it. On `WEB-E007`, the view asks again for the password and the code (`POST /api/v1/session/reauthenticate`), then replays the change once. A session opened by an identity source has no local factor that the portal can ask for again: the core then answers `403` `WEB-E011` to the sensitive route as to `POST /api/v1/session/reauthenticate` (without trying a password nor counting an attempt), and the portal then offers a WebAuthn key or the TOTP code (`POST /api/v1/session/second-factor`), or the re-authentication with the source (`POST /api/v1/sso/reauthenticate`: OIDC `prompt=login` and `max_age=0`, SAML `ForceAuthn`, ADR-0021); either makes the authentication recent, and the change is replayed once.
- **Outside the portal**: the access rules, the rights, the users and the roles stay with the commands (`ostena core rule`, `ostena core right`, `ostena core user`): the minimal administration of the M2 plan covers the inventory. No deletion: the inventory deletes nothing (ADR-0014), it disables, through the commands.
- **Portal**: the entry « Administration » of the navigation (`#admin`) appears only for the role `admin` (the core refuses anyway, `WEB-E004`); two tables (resources, account groups with a button « Retirer » (remove) named by account and group) and four labelled forms. The result is announced in a `role="status"` area, which takes the focus after a confirmation or a removal; a refusal in `role="alert"`.
- **E2E** (`portal/e2e/tests/admin.spec.ts`, user 12, role `admin`): creation of an account group; the harness ages the authentication by 10 minutes in the database, the next creation asks for both factors, then applies; addition and removal of a member; name already taken announced with `CORE-E012`; axe in both themes. The journey of the catalogue checks that a user without a role does not have the entry.
- **Budget** (2026-11-30, after 16b): sign-in page 77.8 KB, total 178.5 KB (brotli, fonts included).

### Implementation of PR 14 of milestone M4

Resumption of a portal session after the loss of its WebSocket. The mechanism, its measurements and its limits are in [ADR-0041](0041-haute-disponibilite.md#state-after-pr-14). On the gateway side:

- **Opening**: a third subprotocol, `ostena-ticket.<ticket>`, announces the resumption ticket (256 bits in base64url, drawn by the page). Without it, the session opens and cannot be resumed.
- **Resumption**: `ostena-frame.v1`, `ostena-resume.<ticket>` and `ostena-ticket.<next>`, without a grant. `Origin` refused: `403` `WEB-E002`; malformed headers: `400` `GTW-E002`. Any other refusal arrives **after** the `101`, in the closing, because a browser does not show the page the status of a refused handshake. The reason is the code.
- **Closings** added: 4004 (final refusal), 4005 (try again), and 4001, sent by the page that leaves a link without leaving the session. The closing of the page (1001) ends the session.
- **The page** sends a `Ping` after 5 s without receiving anything and holds the link for lost 7 s later. It tries again after 100 ms, then more and more slowly up to 2 s, for 310 s at most. The state is announced to the screen readers.
- **Nothing is written** in the storage of the browser: the ticket lives in the memory of the page.

## Amendment of 2026-12-25: embedded guides

- The guides of `docs/` are delivered in the portal ("?" in the header), read without a network. `portal/scripts/docs.mjs` translates them at build into data, never into HTML: the page displays them as text, and the CSP does not change.
- The translation refuses an unknown Markdown construction or a dead link: the CI checks it at each PR.
- The guides are public and served without a sign-in, like the rest of the files of the portal. Their size has its own ceiling, separate from that of the code.

## Consequences

- **Node** enters the build chain, never the product. The offline build requires `vendor/npm/` and the pinned version of Node, to be transferred like the Rust toolchain.
- **Precompiled binaries**: two build tools are precompiled native binaries (`rolldown`, `lightningcss`), pinned by their integrity but not rebuilt from the sources. It is a supply chain risk accepted and recorded, to be reviewed for the CSPN (bundler in WebAssembly, or rebuild).
- **Size of the binary**: the core embeds the portal in raw and brotli versions: 0.17 MiB for the sign-in page (PR 8c), about 0.6 MiB planned with the complete portal. The job `release-linux` displays the size of the binary at each PR. This deliberate addition is recorded, and is not a regression.
- **Deviation from CLAUDE.md**: axum is not adopted. The line "axum REST + OpenAPI" of CLAUDE.md became "hyper, static-table router + OpenAPI" (PR 8a).
- **New crate**: `ostena-ws` (protocol, without a dependency, fuzzed).
- **Framing**: `ostena-frame` moves to version 2 for the terminal. The header does not change; the v1 remains negotiable.
- **CSP shim**: xterm.js depends on a CSP shim as long as upstream does not use constructed style sheets. A version upgrade of xterm.js must pass the E2E test of the CSP again.
- **Binding to the source**: it can cut the session of a dual-stack or mobile machine. It is intended; the operating guide explains it.

## Arbitrations (2026-11-26)

The project lead retained the three proposals; they are recorded in the amendment of 2026-11-26 of ADR-0009.

1. **TLS groups of the browsers.** On the listener `core.web` only: `SecP256r1MLKEM768`, then `X25519MLKEM768`, admitted as a deviation. The classical fallback `secp256r1` exists only through `core.web.tls_classic_fallback`, logged and refused in production (`CFG-P019`). rustls follows the order of the client: the guarantee is that any accepted exchange is hybrid, not that `SecP256r1MLKEM768` is chosen. The listener of `ostena login` and the tunnel stay unchanged.
2. **SHA-1 in the WebSocket handshake.** Admitted for `Sec-WebSocket-Accept` only, in the module `ostena-crypto::websocket` (`SHA1_FOR_LEGACY_USE_ONLY` of aws-lc-rs), which will arrive with PR 8b. The crate `sha1` remains refused.
3. **Licence of the fonts.** OFL-1.1 is admitted for the embedded fonts alone, with their licence delivered in the package and in the SBOM (CLAUDE.md).
