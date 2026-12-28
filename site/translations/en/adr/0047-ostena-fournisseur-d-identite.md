<!-- source: 653cdd590a53 -->
# ADR-0047: Ostena as an identity provider for web applications

- **Status**: Accepted: OpenID Connect (line 12a) and SAML 2.0 (line 12b), code and tests. The two deviations from [ADR-0009](0009-choix-cryptographiques.md) of section 7 are accepted (decision of the person in charge of the project, 2026-12-25)
- **Date**: 2026-12-25
- **Revision**: 2026-12-25, line 12a: what the implementation specified or changed (section 9); line 12b: SAML, without single logout (section 10)
- **Scope**: milestone M5, lines 8 (this ADR), 12a (OIDC) and 12b (SAML) of [plan-m5.md](../plan-m5.md)
- **Complements**: [ADR-0030](0030-applications-web-par-proxy-isole.md) (web applications), [ADR-0004](0004-format-des-grants.md) (grants), [ADR-0021](0021-identites-multi-sources.md) (Ostena as the client of a provider), [ADR-0045](0045-supervision-des-sessions-en-direct.md) (cut)

## Context

The isolated proxy (mode 1) suits the console of a piece of equipment. It does not suit a large modern application well, which writes its address in its pages and already knows how to delegate its sign-in through OpenID Connect or SAML 2.0. For such an application, the simplest and safest is that it know **only one** identity provider: Ostena.

The requirement is that a federated application be accessible **only through Ostena**, with the same rights, time windows, approvals and traces as an SSH session. An ordinary identity provider answers "here is who this person is". Ostena must answer "this person has, now, the right to enter here, under this account".

## Decision

### 1. An assertion comes only from a grant

- A federated application is a resource of the inventory, with its accounts. The access rules, windows, approvals and tickets apply to it without anything new.
- When the application asks for a sign-in, the core queries the decision point, issues a grant (protocol "Web", same format, same signature), **consumes it itself** through the persistent anti-replay, then builds the assertion. The three writes are in a same transaction. No right, no grant; no grant, no assertion.
- The identity given is the **application account** of the rule (`admin-reseau`), not the name of the person. The application receives neither an e-mail nor a name, unless an attribute is declared in the inventory. The audit chain links the account to the person.
- If several accounts are open to the person for this application, a page of the portal asks which one.

### 2. Two ways to arrive

- **From the portal**: the tile opens the starting address of the application, which asks Ostena for a sign-in.
- **From the application**: same sequence. A person without a session first goes through the sign-in page of the portal.

An unsolicited SAML response ("IdP-initiated") is **not** issued: it carries no `InResponseTo` and makes it possible to bring someone in under another account. An application that can do only that comes under mode 1.

The cookie of the portal is `SameSite=Strict` and does not leave with a navigation that comes from the application. The entry point therefore stores the request and redirects to the page of the portal, `/#federation=<identifier>`, whose calls leave from its own origin. The request is kept by the core under a single-use identifier; its parameters are not read again from the browser.

### 3. OpenID Connect (line 12a)

| Subject | Choice |
|---|---|
| Flow | authorisation code only; neither implicit, nor hybrid, nor password, nor client alone |
| PKCE | `S256` required; `plain` refused; exception per application for a confidential client that cannot do it, logged |
| Return address | strict equality with a declared address; no wildcard |
| Code | 256 bits, 60 s, a single use, bound to the client, to the return address, to the PKCE challenge and to the login session; a second use revokes the access token issued |
| Client | `client_secret_basic`, `client_secret_post` or `private_key_jwt` (ES256). Secret drawn by the core, shown once, kept hashed. No public client, no dynamic registration |
| Identity token | `iss`, `sub`, `aud`, `exp` (5 min), `iat`, `auth_time`, `nonce`, `amr`, `sid`, and the declared attributes |
| Access token | opaque, 5 min, valid for `/userinfo` only |
| Refresh token | none: extending means asking the decision point again |
| Response | parameter `iss` present (RFC 9207), against the confusion between providers |
| Logout | back channel (*Back-Channel Logout*) at the end of the Ostena session |

These choices follow RFC 9700 (security best practices of OAuth 2.0).

### 4. SAML 2.0 (line 12b)

| Subject | Choice |
|---|---|
| Profile | Web Browser SSO requested by the application; request in Redirect or POST; response in POST |
| Return address | that of the inventory. That of the request must be equal to it, otherwise refusal |
| Signed request | verified if the application has a registered certificate; then required |
| Signature | on the assertion **and** on the response, exclusive canonicalisation |
| Assertion | a single one, `Audience` of the application, `InResponseTo`, `Recipient`, validity of 2 min, `OneTimeUse`, `SessionNotOnOrAfter` at the end of the grant |
| Name | persistent `NameID`, equal to the application account |
| Logout | none at first (section 10) |
| Encryption of the assertion | not offered at first: the response goes over TLS through the browser of the very person whom it describes |

The parsing of the documents received reuses the strict XML parser of `ostena-authn` (neither DTD nor external entity), already *fuzzed*. The writing is done with templates, with escaping, never from a document received.

### 5. What Ostena sees, and what it does not see

Once the person has entered, the browser speaks to the application **without going through Ostena**. Therefore:

- the session appears in the history, with its start, its account and its planned end, but **without a recording**. The portal and the inventory write it;
- the cut (ADR-0045) sends the logout to the application. An application that does not handle it keeps its session until its own expiry: `ostena core federation list` writes « non prévenue de la fin des sessions » (not told of the end of the sessions) for the one that has no address, and nothing claims the contrary;
- the watch is refused (`SUP-E002`).

**For a sensitive application, the federation is combined with mode 1 or mode 3.** The agent, which sees the redirection to the address of Ostena, carries the request to the core itself through the tunnel and returns the response to the application: the assertion never reaches the browser, the requests are logged, and the cut closes the path. The application then accepts only connections that come from the agent, which is set in its firewall. This is the **recommended configuration**, and the only one that entirely holds "accessible only through Ostena": in direct access, the sign-in page of the application remains reachable, even if nobody enters without Ostena.

The inventory reminds the administrator to close the local accounts of the application, except a break-glass account kept in the vault. Ostena cannot check it.

### 6. Keys

- A signing key **specific to this use** (`core.federation.signing_key`, credential like the other keys of the core), ECDSA P-256. It signs neither a grant, nor an audit head, nor a certificate.
- Rotation: the next key is published before being used; the old one stays published until the end of the tokens that it signed. In SAML, where the application keeps a certificate permanently, both certificates appear in the metadata and the administrator chooses the date.
- A pair of nodes shares the key through the envelope of the common keys (ADR-0041).
- **No post-quantum signature here.** ML-DSA is standardised for JOSE (RFC 9964), but an application does not verify it yet. An assertion lives from two to five minutes: forging it later is useless. To be reviewed when the applications follow.

### 7. Two deviations, accepted on 2026-12-25

The person in charge of the project accepted both, **application by application** for the first. They are recorded in [ADR-0009](0009-choix-cryptographiques.md).

**a. Signing in RSA for the applications that can verify only that.** ECDSA P-256 (`ES256`, `ecdsa-sha256`) remains the default. But `RS256` is the default algorithm of OpenID Connect, the only one that some applications know, and many SAML products verify only `rsa-sha256`. Without RSA, a share of the applications cannot be federated.

**Retained**: a second key, RSA-3072, PKCS#1 v1.5 with SHA-256, by `aws-lc-rs`, admitted **application by application**, logged at each start and written in the audit. SHA-1 remains refused.

**b. A classical TLS exchange for the servers of the applications.** In OIDC, it is the **server** of the application that comes to fetch the tokens. The listener of the portal accepts only hybrid exchanges, which few server libraries offer today. SAML does not have this need.

**Retained**: a separate listener (`core.federation.listen`), disabled by default, which serves only the four routes called by servers (discovery, keys, tokens, `/userinfo`): TLS 1.3 only, hybrid first, P-256 and P-384 as a fallback, as for the LDAPS directories. The listener of the portal does not change.

Without them, the federation would be limited to the applications that verify `ES256` and whose server offers a hybrid group.

### 8. Audit and codes

| Event | Class | Content |
|---|---|---|
| `federation.asserted` | granting | person, application, account, protocol, `jti` of the grant, fingerprint of the client |
| `federation.refused` | best effort | application, cause (`FED-E…`) |
| `federation.token_issued` | best effort | application, `jti` |
| `federation.code_replayed` | protective | application, `jti` |
| `federation.logout_sent` | best effort | application, result |
| `federation.client_changed` | granting | application, setting modified, never the secret |

The codes are in section 9. The application receives the standardised error of its protocol, without the cause; the person sees the code.

### 9. Implementation of OpenID Connect (line 12a)

- **Direct access and reduced rights.** A read-only rule, or one that limits the size of the files, cannot be respected by an application that Ostena does not see. The entry is refused (`ACC-E010`) rather than the limit ignored. To limit someone, the rule targets an account that has fewer rights in the application.
- **Inactivity of the portal.** It does not close a federated session: the person works in the application. The logout, the revocation, the withdrawal of the right, the disabling and the end of the grant close it, at the latest 5 s afterwards.
- **End of session.** No agent reports it: the core notes it every 5 s, closes it, then tells the application, eight times in about ten minutes if it does not answer.
- **Authentication.** `prompt=login` and `max_age` are followed: the portal asks the person to authenticate again. `prompt=none` always receives `login_required`: the choice of the account goes through the portal. `acr` is not issued, for lack of a common scale; `amr` is `["mfa"]`, because the portal always requires two factors.
- **Without PKCE** (exception per application), a `nonce` is required: it binds the code to its request.
- **Bounds**: a request waits 10 minutes, 4,096 wait at most; 600 requests per minute and per address for the routes of the servers.
- **Separate listener**: when `listen` is set, the routes of the servers disappear from the listener of the portal (404).

| Code | Meaning |
|---|---|
| `FED-E001` | unknown application, or return address not declared |
| `FED-E002` | request outside the profile |
| `FED-E003` | request unknown, expired or already used |
| `FED-E004` | the application has not proved who it is |
| `FED-E005` | code unknown, expired, already used or of another request |
| `FED-E006` | access token unknown or expired |
| `FED-E007` | application admitted in RSA, without an RSA key configured |
| `FED-E008` | too many requests waiting |
| `FED-E009` | application opened by the agent: direct entry refused (section 11) |

### 10. Implementation of SAML 2.0 (line 12b)

- **No single logout.** The proposal provided for a signed request carried by the browser. But a cut is decided by the core, without a browser at hand: it would have to wait for the person to come back to the portal, hence miss precisely the case that counts. Offering it would suggest a guarantee. The inventory writes « non prévenue de la fin des sessions » (not told of the end of the sessions), the guide advises OpenID Connect when the application has the choice, and `SessionNotOnOrAfter` bounds the session.
- **Two signatures**, on the assertion then on the response. A refusal response is signed too.
- **The response is posted by a page of Ostena** (`GET /api/v1/federation/requests/{id}/response`), which the session that answered reads only once, within the minute. Its script, known by its fingerprint, sends the form; without a script, a button does it. Its content policy admits as a destination only the origin of the declared address and that of the starting address.
- **The request**: Redirect (DEFLATE, bounded at decompression) or POST, without HTTP-Artifact. `ForceAuthn` asks for a new authentication; `IsPassive` receives `NoPassive`, like `prompt=none`. The name format is persistent or unspecified; any other receives `InvalidNameIDPolicy`. An application without a request certificate remains admitted: a forged request leads only to the declared address.
- **The signature of a POST request** is that of the document, that of a Redirect request bears on the query received, byte for byte.
- **Certificates**: SAML carries the keys in X.509 certificates. Ostena makes one per signing key, self-signed, at its first use, and keeps it in the database (`federation_certificate`) so that the application finds the same one after a restart and on both nodes. Ten years of validity: the application pins the key, and many refuse an expired certificate.
- **Metadata**: one address for ECDSA, one for RSA. A single document with both keys would let an application take the wrong one. The `entityID` of Ostena is the same in both.
- **One more direct dependency** for `ostena-authn`: `miniz_oxide`, already in the tree through `ostena-rfb`.

### 11. The assertion carried by the agent (line 12c)

- **One application, one path.** A web application of the inventory, without a replayed account, is declared with `--through-agent`. It then opens only through the agent: a request that arrived through a browser is refused (`FED-E009`), otherwise direct access would bypass the recording.
- **No second grant.** The session is already open through a grant, with its account. The core checks that it is open, on this agent, neither cut nor past its term, and that the request comes from the application of this session and from no other. It writes `federation.asserted` with the `jti` of this grant.
- **Tunnel**: `assertion_request` carries the parameters received, `assertion_answer` the return address and, in SAML, the form. Version 9 of the messages ([ADR-0008](0008-tunnel-agent-core-et-enrolement.md)), 32 KiB at most, a bounded rate per agent. The agent parses nothing of the protocol.
- **The agent carries the response only to an origin of the session**: the scope control applies as to any request.
- **Mode 1**: the agent follows the HTTP redirection to Ostena, presents the response and returns to the browser what the application answers next. The code or the assertion never reaches the user's machine. A request posted by a page or made by a script is not followed: it would go from the person's browser to the portal, which refuses it.
- **Mode 3**: the request is stopped in the isolated browser, whatever its form. The assertion goes through it, but does not leave the bastion.
- **New authentication required**: refused. The agent does not have the person in front of it, and answering with the old authentication would lie to the application.
- **End**: the session follows the fate of any web application session. The OpenID Connect application that has a logout address is told too.
- **Failure**: `WPX-E020`, with the reason given by the core. The session stays open.
- **Limit**: withdrawing the declaration does not close the sessions already opened by the agent.

## Solutions rejected

- **An identity provider from the market beside Ostena**: a Java virtual machine or a second service, a second database of users, and an assertion that no longer depends on a grant.
- **Making the assertion richer** (name, e-mail, directory groups) so that the application decides by itself: the rights would end up in two places.
- **A refresh token** bounded to the grant: same duration as a new silent request, but one more secret at the application.

## Consequences

- The core gains public routes. Their parsers (authorisation request, tokens, `private_key_jwt`, `AuthnRequest`) have their properties and their fuzz targets.
- No new dependency in the tree: JOSE, XML and canonicalisation exist in `ostena-authn`, whose issuance today serves only the tests.
- Tests: in-house test applications in OIDC and in SAML, then at least one free-software application from the market in the laboratory. A compatibility that has not been played is written "not played".
- **Known limits**: no trial with an application from the market; neither a recording nor a guaranteed cut in direct access; in SAML, no single logout, no encrypted assertion, no unsolicited response.

## References

- OpenID Connect Core 1.0; OpenID Connect Back-Channel Logout 1.0
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)
- SAML 2.0: Core, Bindings, Profiles (OASIS)
