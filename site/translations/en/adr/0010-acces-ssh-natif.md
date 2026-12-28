<!-- source: 847c2f919c4d -->
# ADR-0010: Native SSH access

- **Status**: Accepted in part. The path, the keys of the agent on the targets, the list of algorithms and the precheck are decided. The latter is implemented with the configuration of the library (milestone M1, PR 1). The certificates, the SSH server of the agent and the driver to the targets are implemented as a library, with their tunnel messages (milestone M1, PR 4). The grant signs the account and the sign-in session, and the agent verifies the signature of its host certificate (milestone M1, PR 5a). The authorisation by the core (sign-in session, right, issue of the grant and of the host certificate) is implemented in PR 5b (ADR-0014). The server is linked in the agent, with its keys created at the first start and `ostena agent ssh-key` (milestone M1, PR 6). `ostena login` and `ostena logout`, with the issue of the user certificates, are implemented in PR 7 (ADR-0015). The transcript of each session is transmitted to the core, and the session is cut if it can no longer be (milestone M1, PR 8, ADR-0016). The file transfers (`scp`, `sftp`, `rsync`) and the local forwarding (`-L`, `-W`, `ProxyJump`) are relayed under the functions of the right, the other requests refused and logged, and the algorithms actually offered are checked in CI (milestone M2, PR 4a). `ostena config ssh` writes the `Host` aliases of the accesses of the user (milestone M2, PR 4b). The remote forwarding (`-R`), the agent forwarding and X11 are relayed under their function, the channels opened by the target being accepted only for what the user has requested (milestone M2, PR 4c).
- **Date**: 2026-11-13
- **Revision**: 2026-11-15, certificates, server, driver, codes `SSH-E010` to `SSH-E019`, events (milestone M1, PR 4)
- **Revision**: 2026-11-25, account and sign-in session signed by the grant (format v2), host authorities pushed and signature of the host certificate verified (milestone M1, PR 5a)
- **Revision**: 2026-11-25, linking in the agent, keys created by the agent, `ostena agent ssh-key`, code `SSH-E020`, events `agent.ssh_*` (milestone M1, PR 6)
- **Revision**: 2026-11-25, security review of PR 6: trust closed by default (identity withdrawn on an inapplicable push), identity evaluated again at the dates of the host certificate, stop within a single grace delay with the reports sent before the closing of the link, keys and host certificate written atomically, folder of the keys checked before their creation
- **Revision**: 2026-11-25, `ostena login` and `ostena logout`: files, API, codes `AUTH-E001` to `AUTH-E006` and `LOGIN-E001` to `LOGIN-E006`, events (milestone M1, PR 7)
- **Revision**: 2026-11-25, transcripts (ADR-0016): `ssh.exec` now carries only the length, the keyed fingerprint is recorded by the core (`access.ssh_exec`); session cut when the transcript is lost, including at the cut of the tunnel and at the restart of the core (`SSH-E021`, `ssh.transcript_lost`); hook `SessionObserver` removed (milestone M1, PR 8)
- **Revision**: 2026-11-26, sessions held by the session manager of the agent (ADR-0018): quotas per user and per resource, unique session identifier, inactivity delay, `ssh.session_idle` (milestone M2, PR 1)
- **Revision**: 2026-11-30, `ostena login --device` (RFC 8628): `POST /v1/device/authorize` and `POST /v1/device/token`, codes `AUTH-E007` to `AUTH-E010` (ADR-0021, amendment of 2026-11-30)
- **Revision**: 2026-11-26, `ostena config ssh`: `Host` aliases of the accesses of the user, list signed by the key of the session (`POST /v1/ssh-hosts`) (milestone M2, PR 4b)
- **Revision**: 2026-11-26, functions of the right (transfer, port, agent and X11 forwarding) carried by the grant; transfers and `direct-tcpip` relayed under their function, file names in the transcript; refusals logged (`SSH-E022`, `ssh.request_refused`); unreadable SFTP stream (`SSH-E023`); check of the algorithms offered (milestone M2, PR 4a)
- **Revision**: 2026-11-26, relay of the remote forwarding, of the agent and of X11: request transmitted to the target (`ssh.forward_requested`), channels opened by the target accepted only for what it has granted, noted before being relayed (milestone M2, PR 4c)
- **Revision**: 2026-12-23, size and SHA-256 of each file transferred in SFTP and in legacy `scp`, in the transcript and the log of the agent (`ssh.transfer_file`); names of the files of legacy `scp` (milestone M3, F-09, section "Fingerprint of the transferred files")
- **Revision**: 2026-12-23, maximum size per file, carried by the grant and held by the agent in SFTP and in legacy `scp`; `rsync` refused under a limit (`SSH-E024`, `ssh.transfer_refused`)

## Context

The administrator must reach a target with their usual SSH client, without a plugin: `ssh root@srv-lab01@bastion`. The bastion must authenticate them strongly, check their right and trace the session, without the gateway agent holding a database nor a shared secret.

The format of the grants (ADR-0004) provides for a grant to travel in a password field of a native client; this is indispensable for RDP. For SSH, pasting 246 characters at each connection is unusable, and the workarounds (`SSH_ASKPASS`) are fragile.

## Decision

### Path

1. **`ostena login`**, on the administrator's machine, authenticates to the core in HTTPS (password and TOTP; certificate of the core verified against the pinned root). It generates locally an ECDSA P-256 pair; the private key does not leave the machine. The core sends back an **OpenSSH user certificate** signed by its SSH CA:
   - principal: the identifier of the user;
   - key identifier: that of the sign-in session;
   - validity: that of the session, 8 h at most;
   - no forwarding extension.

   `ostena login` writes in `~/.ostena/`, with private permissions: the key, the certificate, an `ssh_config` fragment and a `@cert-authority` line for the host of the bastion.
2. **`ssh root@srv-lab01@bastion`** reaches the **native SSH server of the agent** (port 2222 by default). The agent presents a host certificate signed by the host CA of the core: the client verifies it strictly, without trust on first use. The user authenticates by public key with their certificate; the agent verifies the signature of the CA (key pushed by the core), the validity and the principal.
3. **The agent reads the user name** and cuts it at the **last `@`**: `root@srv-lab01` gives the account `root` and the resource `srv-lab01`. An account containing an `@` (UPN: `admin@corp.local@srv-lab01`) stays whole. It sends the core, through the tunnel, a grant request: subject, sign-in session, fingerprint of the certificate, account, resource, protocol, address of the client.
4. **The core** checks that the sign-in session is active, then the right, and **issues a grant** whose audience is the group of the agent. For SSH, the grant is therefore handed to the agent and not to the user; it keeps its role: a signed authorisation, of single use, audited and verified by the same code as for the other protocols.
5. **The agent opens the session** through the common path (ADR-0008): grant verified and jti consumed locally, `session_request`, jti consumed by the core, `session_params` (host, port, account, fingerprint of the host key of the target), scope control.
6. **The client driver** reaches the target with the key of the agent and strictly verifies its host key, pinned in the inventory. It relays the terminal, writes the transcript and transmits it to the core.

**Revocation.** An `ostena login` session lasts 8 h and can be revoked on the core. The revocation also cuts the SSH sessions in progress that depend on it, and it is audited.

### `ostena login` and `ostena logout` (milestone M1, PR 7)

The transport is described by ADR-0015, the passwords and the TOTP by ADR-0009 (amendment of 2026-11-25).

**Exchange.** `POST /v1/login` carries the name, the password, the TOTP code, the P-256 public key (uncompressed point, base64url) and an optional duration. The response carries the sign-in session, the identifier of the user, the certificate, its dates, the line of the host CA, the host patterns of the bastion and their port. The messages are strict types (`ostena_common::api::login`): unknown fields refused, 16 KiB at most, `cargo-fuzz` target `login_messages`. No proof of possession of the key is requested: the certificate serves only the one who holds the private key.

**Checks of the client before writing.** The certificate received must certify the key sent, carry a valid signature of its authority, pass `check_user`, and name the user, the session and the dates of the response. Otherwise nothing is written (`LOGIN-E003`).

**Files of `~/.ostena/`.** The folder is created in 0700; each file is private from its creation (0600 under Unix; under Windows, protected descriptor: SYSTEM, the administrators and the current account) and replaced atomically:

| File | Content |
|---|---|
| `config.toml` | address of the core and user name, taken up at the following sign-ins |
| `root.pem` | pinned root; another root is refused without `--replace-root` (`LOGIN-E005`) |
| `id_ecdsa`, `id_ecdsa.pub` | key of the session, new at each sign-in, generated by `ostena-crypto` |
| `id_ecdsa-cert.pub` | certificate of the session |
| `known_hosts` | `@cert-authority [host]:port,… <key of the host CA> ostena-host-ca` |
| `ssh_config` | fragment: `IdentityFile` (OpenSSH associates `id_ecdsa-cert.pub` with it; an explicit `CertificateFile` would be offered without its key, which `PubkeyAcceptedAlgorithms` rules out), `IdentitiesOnly yes`, `IdentityAgent none`, `UserKnownHostsFile`, `StrictHostKeyChecking yes`, algorithms of the list, no forwarding |

`ostena login` displays the `Include` line to place once at the head of `~/.ssh/config`; `--install-include` adds it there, only once, and refuses a `~/.ssh/config` that is a symbolic link (it would replace it with a file). The paths written between quotation marks in `ssh_config` refuse a quotation mark, a control character, a non-UTF-8 path and a backslash that OpenSSH would read as an escape (before `\`, `'`, `"`, or last); the single backslash of the Windows paths remains valid. A pattern of `ssh_hosts` made only of wildcards and dots (`*`, `*.*`) is refused, in the configuration (`CFG-V017`) as in the response of the core. OpenSSH reads the files as written (test `openssh_reads_the_files`: `ssh-keygen -L`, `ssh-keygen -y`, `ssh -G`).

**Sign-out.** `ostena logout` sends `POST /v1/logout` with the session, the certificate, the time and an ECDSA signature by the key of the session over `"ostena-logout-v1\0" ‖ session ‖ time`. The time is accepted within ±60 s of that of the core (`LOGOUT_SKEW_SECS`). The core revokes the session, then the client deletes the key and the certificate (and the aliases of `ostena config ssh`). The response is `204`.

**Aliases (`ostena config ssh`, milestone M2, PR 4b).** To type `ssh srv-lab01` instead of `ssh root@srv-lab01@bastion`, `ostena config ssh` asks the core for the accesses that the user holds now: `POST /v1/ssh-hosts`, with the same fields as a logout, signed by the key of the session under another domain (`"ostena-ssh-hosts-v1\0" ‖ session ‖ time`, ±60 s); a logout signature does not hold for a list, nor the reverse. The core verifies the certificate against the user authority, the session (not revoked, not expired, of this certificate) and the user (active), then reads without writing anything the valid, unrevoked SSH rights on an active account and resource. The response (`SshHostsResponse`, 256 KiB and 512 accesses at most, sorted, each pair of resource and account once, with the end of the longest right) gives, for each access, the resource, the account and the **host name of the bastion**: the first SSH host name of the group of the resource, without a wildcard, covered by a pattern of `[core.login] ssh_hosts`, since the `@cert-authority` line of `ostena login` trusts only these patterns. A resource whose group has no such name is omitted (`login.ssh_hosts_listed`, field `omitted`). The client writes `~/.ostena/ssh_hosts` (0600), which the `ssh_config` fragment includes at the head: a block `Host <account>.<resource>` per access, and `<resource>` too when it is the only account of the resource, with `HostName`, `User account@resource` and the same options as the fragment (key, `known_hosts`, frozen algorithms, no forwarding by default): OpenSSH applies a block according to the name typed, not according to the `HostName` reached. An account that contains anything other than `[A-Za-z0-9._-]` is not written: `ssh_config` would read it as a separator, a comment or a `%` token; the command reports it. The aliases follow the rights at the moment of the call: a right granted or revoked afterwards requires launching the command again, and an alias left in place gives no access (the core decides at each session). Refusals: `AUTH-E001`, like a refused logout (`login.ssh_hosts_refused` in the log).

**Input.** The password is read without an echo on the terminal (`ostena_platform::tty`); the terminal is restored even on an error or Ctrl-C (Ctrl-C cancels the input), immediately (`TCSANOW`). Under Unix, a `SIGHUP`, `SIGTERM`, `SIGINT` or `SIGQUIT` received during the input is intercepted: the input stops, the terminal is restored, then the signal is raised again with the previous action, which ends the process as it would have done.

**Codes of the core** (body `{"protocol":1,"code":…,"message":…}`):

| Code | HTTP | Meaning |
|---|---|---|
| `AUTH-E001` | 401 | invalid credentials or unavailable account: unknown name, wrong password or code, replayed code, account locked, disabled or not enrolled. A single message, whatever the cause, and a single delay: the response does not leave before 1 s after the arrival of the request (fixed floor, above the cost of PBKDF2, of the transaction and of the audit write), which evens out the times better than a dummy COMMIT; also holds for a refused logout |
| `AUTH-E002` | 429 | too many attempts from this address |
| `AUTH-E003` | 400, 404, 405, 413, 415 | malformed request (route, method, type, size, JSON, field) |
| `AUTH-E004` | 400 | public key refused |
| `AUTH-E005` | 400 | protocol version not supported |
| `AUTH-E006` | 503 | the core cannot decide (database unavailable); device authorisation without a configured portal |
| `AUTH-E007` | 400 | device authorisation waiting for a decision (`authorization_pending`, RFC 8628) |
| `AUTH-E008` | 400 | polling before the interval (`slow_down`): wait 5 s more |
| `AUTH-E009` | 400 | device code unknown, expired or already used (`expired_token`) |
| `AUTH-E010` | 403 | authorisation refused in the portal, or account disabled since the approval (`access_denied`) |
| `AUTH-E011` | 413 | (`POST /v1/audit/user-export`, role `audit`) document of the export of a person beyond 32 MiB: request it by ranges (`since`) |
| `AUTH-E012` | 404 | (`POST /v1/audit/user-export`, role `audit`) no account of this name; answered only to a valid session of the role `audit`, the others receive `AUTH-E001` |

**Codes of the client**:

| Code | Meaning |
|---|---|
| `LOGIN-E001` | core unreachable, or TLS handshake refused (certificate of the core not signed by the pinned root for this name) |
| `LOGIN-E002` | invalid response of the core |
| `LOGIN-E003` | certificate received invalid or different from the request |
| `LOGIN-E004` | file of `~/.ostena` unreadable or impossible to write |
| `LOGIN-E005` | root different from the pinned one |
| `LOGIN-E006` | missing setting, input interrupted |

**Events of the listener**: `login.listener_started`, `login.connection_limited`, `login.tls_refused`, `login.exchange_timeout`, `login.rate_limited`, `login.accept_failed`.

**Events of the authentication** (with the PostgreSQL authenticator): `login.succeeded` (user, session, fingerprint of the certificate, end of validity, address), `login.refused` (internal cause, address; for a known account, the user and the name as entered, sanitised and bounded, protective, in the transaction; for an unknown name, best effort, its length and its keyed fingerprint only, never the name: ADR-0016, amendment of 2026-12-07), `login.locked` (end of the lock); `ostena config ssh` writes nothing in the chain (read only; `login.ssh_hosts_listed` and `login.ssh_hosts_refused` in the log); `ostena logout` writes `login_session.revoked` with the user as actor, and the agents concerned are warned as for a revocation by the administrator. On the administration side: `user.password_set`, `user.totp_enrolled`, `user.totp_reset`, `user.unlocked`. The precise cause of a refusal is only in the audit, never in the response.

**Decision of the core** (`ostena_core::authn`), in two steps, so as to hold neither a row lock nor a computing place while another attempt waits:
1. the password hash is read without a lock, then PBKDF2 runs outside the threads of the runtime and outside any transaction; the computing place (four at a time) is held only during the derivation. An unknown name or an account without a hash receives a dummy derivation of the same cost;
2. a transaction then locks, in the canonical order of ADR-0014, the row `app_user` (`FOR SHARE`: a concurrent deactivation waits for the opening of the session and revokes it, or else it is seen) then the credentials row (`FOR UPDATE`). It checks again that the account is active, not locked, enrolled (password, confirmed TOTP) and that its hash is the one that was derived; otherwise refusal, without counting a failure. The TOTP code is verified in the transaction (one step of tolerance, a step never accepted twice). A TOTP secret that the key cannot open (other key, altered row) is a refusal `AUTH-E001` counted as a failure, with the error log `login.credential_invalid`, never a 503 response that would single out this account;
3. a failure counts; at `max_failures` consecutive failures, the account is locked `lockout_minutes`. The failures decay: a failure adds to the previous ones only if it occurs less than `lockout_minutes` after the last one (`last_failure_at`), otherwise the account starts again at one;
4. success: counters reset, step retained, hash computed again if its parameters are no longer those of the binary, certificate issued and session opened in the same transaction as `login.succeeded`.

The certificate starts 60 s before the time of the core (clocks) and ends with the session: its validity therefore exceeds the session by one minute, within the limit of 8 h 5 min of `check_user`.

**Administration**: `ostena core user set-password`, `totp-enroll` then `totp-enroll --confirm`, `totp-reset`, `unlock`; `user list` shows the state of the credentials ([operation](../exploitation/core-installation.md)).

### Keys of the agent on the targets (milestone M1, before the vault)

Each agent generates its own ECDSA P-256 key; the private key never leaves the agent. Its public key is deposited on the targets, restricted:

```text
restrict,from="10.20.0.11,10.20.0.12" ecdsa-sha2-nistp256 AAAA… ostena-agent-gw01
```

- `from=`: the addresses of the agents of the group, as the target sees them.
- `restrict`: cuts port, agent and X11 forwarding, and the terminal.
- If an interactive session is authorised on the target, add `pty` after `restrict` (`restrict,pty,from=…`). Only in this case.

**Deposit**:
1. display the public key of the agent on the agent: `ostena agent ssh-key --from 10.20.0.11,10.20.0.12` gives the complete line to deposit (`--pty` adds `pty`, `--line` prints only the line; without `--from`, the line carries a marker `ADRESSES_DES_AGENTS` ("addresses of the agents") to replace);
2. deposit it in `authorized_keys` of the target account with the options above, through the customer's configuration management tool;
3. check from the bastion that a session succeeds, and that the same key is refused from another address.

**Rotation**:
1. generate the new key on the agent: the old one stays active;
2. deposit the new public key **beside** the old one, with the same options;
3. switch the agent to the new key and check a session;
4. remove the old line from all the targets, then delete the old key of the agent.

Rotation at least yearly, and immediate if the agent is compromised or reinstalled. The vault will replace this mechanism with managed secrets.

### Algorithms and precheck

**Frozen list**, not negotiable by the client nor by the target (deviation and confinement: ADR-0009):

| Mechanism | Algorithm |
|---|---|
| Key exchange | `ecdh-sha2-nistp256` only |
| Encryption | `aes256-gcm@openssh.com` only, hence no separate MAC |
| Host and user keys, certificates | `ecdsa-sha2-nistp256` (and its certificate variant) only |
| Compression | none |
| Strict KEX | mandatory (CVE-2023-48795) |

A target must therefore have an ECDSA P-256 host key. It is the default case of OpenSSH under Debian.

**Precheck** (`ostena_ssh::precheck`), before the SSH library reads the slightest byte of the peer:

- **Reading**: it reads in clear the identification line and the first packet, which must be a `KEXINIT`. Bounds: line of 255 bytes CR LF included, 16 lines at most before the identification (and only from a server), packet of 16 KiB at most, delay of 10 s.
- **Refusal**:
  - if the peer does not announce the strict KEX marker of its role: `kex-strict-c-v00@openssh.com` from a client, `kex-strict-s-v00@openssh.com` from a server;
  - if the intersection with the frozen list is empty for the key exchange, the host key, the encryption (each direction) or the compression.
- **Replay**: the valid identification passes to the library at once. The packet is held until the decision, then replayed **as it is**. Holding the identification too would block two prechecked ends on each other: each sends its `KEXINIT` only after having read the identification of the other.
- **Audit**: each refusal emits `ssh.precheck_refused`, with the code, the role and the peer.

| Code | Meaning |
|---|---|
| `SSH-E001` | invalid identification line (length, CR LF, version other than 2.0, non-printable character) |
| `SSH-E002` | invalid first packet (size, padding, not a `KEXINIT`, invalid name list) |
| `SSH-E003` | identification and `KEXINIT` not received within the delay |
| `SSH-E004` | no strict KEX |
| `SSH-E005` | no common algorithm with the frozen list (the type of algorithm is specified) |
| `SSH-E006` | connection interrupted before the negotiation |
| `SSH-E007` | P-256 key whose scalar is encoded on less than 32 bytes (upstream defect, see below) |
| `SSH-E008` | invalid SSH private key (format, algorithm outside the list) |
| `SSH-E009` | key generation impossible |

The parser is tested by properties and by a `cargo-fuzz` target (`ssh_precheck`), whose corpus starts from real offers captured from OpenSSH 9.5 (client) and 9.2 (Debian 12 server).

Both ends announce themselves as `SSH-2.0-Ostena`, without a version: the default value of the library gave its name and its version to any peer.

### Certificates (`ostena_ssh::cert`)

**A single type**: `ecdsa-sha2-nistp256-cert-v01@openssh.com` (PROTOCOL.certkeys), signed by an ECDSA P-256 authority in `ecdsa-sha2-nistp256`. The codec is pure, bounded and tested by a `cargo-fuzz` target (`ssh_certificate`).

**Strict and canonical**: `encode(parse(b)) == b`. Refused are:
- another type of key or of curve, an authority or a signature of another algorithm;
- a non-minimal or negative `mpint`, a null signature integer;
- extra bytes, a non-empty reserved field;
- critical options or extensions that are unsorted or repeated;
- a certificate of more than 4096 bytes, more than 16 principals, a nonce outside 16 to 64 bytes, a text with a control character.

**Signature and verification by `ostena-crypto`** (aws-lc): issue in low-S form with a nonce of 32 bytes drawn from the system (`issue`); strict verification against the authorities pushed (`verify`, which gives back the kid of the authority). `ssh-keygen` can produce high-S signatures, which the strict verification refuses: its certificates serve only the parsing tests. The certificates issued by `issue` are read by `ssh-keygen -L`.

**Policy of a user certificate** (`check_user`):

| Rule | Value |
|---|---|
| Type | user |
| Principals | a single one, the UUID of the subject |
| Key identifier | the UUID of the sign-in session |
| Critical options | none |
| Extensions | `permit-pty` only; any forwarding or `permit-user-rc` refuses |
| Dates | start at most 60 s in the future (defence in depth: the library refuses before), end excluded, duration of at most 8 h 5 min |

Out of it comes the identity: subject, sign-in session, terminal allowed, SHA-256 of the certificate.

**Host certificate of the agent** (`check_host`): host type, for the host key of the agent, at least one name, no option nor extension, valid now. Before that, `SshIdentity::new` verifies its signature against the host authorities pushed by the core (`host_ca_p256_public` of `ssh_trust`, ADR-0008): a certificate of another authority, or a trust without a host authority, gives `SSH-E018`.

### SSH server of the agent (`ostena_ssh::server`)

**By certificate only.** Each connection goes through the precheck. The configuration of the library is built again at each connection from the last identity pushed (host key and certificate, user authorities; `SSH-E018` if it is missing or cannot be verified), with bounds: window of 256 KiB, packets of 32 KiB, 8 waiting messages per channel, 3 authentication attempts.

**Authentication**, in this order; the library accepts only at the end:
1. a bare key is refused (`SSH-E012`);
2. the library verifies the dates and the signature of the certificate with its own cryptography, **but neither the authority, nor the type, nor the principals, nor the options, nor the extensions**. The certificate is therefore encoded again, parsed by the strict codec, verified against the authorities pushed by `ostena-crypto`, then submitted to the policy (`SSH-E011`);
3. the user name is cut at the last `@` (`SSH-E010`): account of 1 to 256 bytes, without a control character nor a space at the edges; resource `[a-z0-9][a-z0-9.-]{0,62}`. The agent never resolves the resource: the core translates it;
4. the authorisation (`Authorizer`; in production, the path of the tunnel of ADR-0008) decides (`SSH-E013`, with the underlying code: `GRT-E…`, `SCP-E…`, `TUN-E…` or a code of the core);
5. the driver connects to the target at once, while the client opens its channel.

A certificate refused by the library itself (expired, not valid yet, invalid signature) does not reach these checks; it is audited all the same at the end of the connection (`ssh.auth_refused`, `SSH-E011`).

The session reserves its place in the session manager of the agent (ADR-0018) **before** the authorisation decides: a revocation of the sign-in session that arrives during the decision cuts it as soon as it opens. The session identifier given by the core must be unique on the agent (`SSH-E013`, cause `SES-E004`). Any access granted is closed **once and only once** (`Authorizer::closed` and `ssh.session_closed`), whatever ends the connection, since the grant is consumed.

**Bounds** (`SSH-E019`, `ssh.connection_limited`): unauthenticated connections (16 by default, and 4 per source address), authorisations in progress (32), and the quotas of the session manager (ADR-0018): sessions of the agent (64), of a user and to a resource (without a bound of their own by default); the event then carries the cause (`SES-E001` to `SES-E003`). A connection must authenticate within the delay `login_grace` (30 s).

**A single session channel per connection** (a second one: `SSH-E017`). Are relayed to the target, with its response:
- the terminal, only if the certificate carries `permit-pty`, bounded (type of 64 characters, 10,000 columns or rows);
- the shell, the command (32 KiB at most), the size changes, the signals;
- the environment variables `LANG` and `LC_*`, alone.

The file transfers and the forwardings depend on the **functions of the right** (next section); without them, they are refused. The other subsystems and `streamlocal-forward` are refused in all cases (`ssh.channel_refused`, `SSH-E017`).

**A command is logged by the agent only by its length** (`ssh.exec`), never in clear: a command line can contain a secret. Its text goes in the transcript, and the core records a keyed fingerprint of it (HMAC-SHA-256, `access.ssh_exec`, ADR-0016).

**Transcript, failure closed** (ADR-0016): at the opening of the shell or of the command, the server starts the transcript on the `Recording` stream opened with the session (ADR-0008). Each output of the target is handed to the recorder **before** being relayed to the user; the size changes of the window too. If the transcript can no longer be transmitted (stream refused or stopped by the core, tunnel cut, core restarted), the session is cut: `SSH-E021`, `ssh.transcript_lost`. The end reason (closing, revocation, expiry, stop, loss) is written in the end frame.

**Relay**: one task per direction; end of data, exit code and signal are given back to the client; the bytes relayed are counted and handed to `Authorizer::closed`. A session ends at its maximum duration (`ssh.session_expired`), at its inactivity delay if it is configured (`ssh.session_idle`, reason `inactive`, end frame `expired`: the format of the transcript has no reason of its own; only the data of the user count as activity), at the revocation of its sign-in session (`revoke_login`, `ssh.session_revoked`) or at the stop. The session manager decides these ends; the server disconnects.


### File transfers and forwardings (milestone M2, PR 4a)

**Functions of the right.** An SSH right opens the terminal and the commands. The rest is granted **explicitly**, function by function, by `ostena core right grant --allow <function>` (ADR-0014): `transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding`. None by default. The core signs the functions in the rights of the grant (ADR-0004: `transfer` = deposit and retrieval, bits 2 and 3; port forwarding, bit 7; agent, bit 8; X11, bit 9). The agent reads the functions only in the verified grant: neither the certificate nor the client can extend them. A certificate that carries `permit-port-forwarding`, `permit-agent-forwarding` or `permit-X11-forwarding` remains refused (`SSH-E011`): the authorisation comes from the right, not from the certificate.

**Refusals.** Each request outside the functions of the right is refused and logged (`ssh.request_refused`, `SSH-E022`, fields `function` and `detail`), then noted in the transcript (note "refusal", ADR-0016), from which the core draws `access.ssh_request_refused` in the audit chain. A request made before the start of the transcript (forwarding or agent requested before the shell) is kept and noted at the start. The session continues: only the request is refused.

**Transfers** (function `transfer`, both directions: the agent does not distinguish the deposit from the retrieval):
- the subsystem `sftp` (client `sftp`, and `scp` in SFTP mode, by default since OpenSSH 9.0);
- the commands `scp -t` and `scp -f` (legacy protocol, `scp -O`), `rsync --server`, `sftp-server` launched as a command;
- any other command that **names** a transfer tool (`scp`, `rsync`, `sftp-server`, as an isolated word) is refused without the function: it could make a transfer that the agent would not know how to read. It is relayed normally with the function.

With the function, the transcript starts as for a command (text of the command for `scp` and `rsync`, paths included), then carries a note "transfer" (protocol); the agent logs `ssh.transfer_started` and the core `access.ssh_transfer`. **The content of the files is not recorded**: the standard outputs of the target no longer go to the transcript (the errors do). For SFTP, the agent reads the stream from the client to the target with a bounded incremental parser (`ostena_ssh::transfer`, messages of 256 KiB at most, `cargo-fuzz` target `ssh_sftp`) and notes each operation on a file **before** relaying it: opening for reading or for writing, deletion, renaming (both paths), creation and deletion of a folder, change of attributes, link. An unreadable SFTP stream cuts the session (`SSH-E023`, `ssh.transfer_unreadable`): a transfer that can no longer be traced is not relayed.

#### Fingerprint of the transferred files (milestone M3, 2026-12-23)

The agent now follows **both directions** of the SFTP stream and of legacy `scp`. Each file gives, at its closing, a note `file-digest` in the sealed transcript (ADR-0016) and an event `ssh.transfer_file` in the log of the agent (session, direction, path bounded to 260 characters and sanitised, bytes, state, reason, SHA-256). It is the model of the RDP drives (`rdp.drive_file`, ADR-0028), which does not write in the audit chain either: here, the chain covers the fingerprints through the seal of the transcript. No new chain event.

**Bytes.** A deposit counts only the writes confirmed by the target (`SSH_FXP_STATUS` at 0); a retrieval counts what is relayed to the user.

**Complete or partial.** A fingerprint is `complete` only if it bears on the whole content:
- SFTP deposit: file empty at the start (`TRUNC`, or `CREAT` and `EXCL`) or size set at the end on the open file (what `scp` does), written from start to end without a gap nor a rewriting, all the writes and the closing confirmed;
- SFTP retrieval: read from the start to the offset where the target answered "end of file";
- legacy `scp`: all the bytes announced, favourable status of the sender and agreement of the receiver.

Otherwise it is `partial`, with its reason: `resumed` (resumption), `out-of-order`, `rewritten`, `gap`, `append`, `not-truncated` (existing file not emptied: an old end can remain), `resized`, `target-copy` (extension `copy-data`), `several-opens` (same path opened several times for writing), `write-refused`, `read-refused`, `unconfirmed`, `end-not-read`, `error`, `interrupted`, `too-many-files`. A partial fingerprint says how many bytes from the start of the file it covers (`hashed`), and is not given when a write was refused or was not confirmed.

**Disorder and memory.** The data ahead of their turn wait in a buffer of 512 KiB per file and 1 MiB per session, allocated only in case of disorder; beyond that, the fingerprint becomes partial, the transfer continues. At most 256 files followed at a time, 4,096 unanswered requests, 256 waiting openings. Beyond the last two bounds, for a request identifier reused before its response, or for an `scp` sender that does not wait for the agreement of the receiver, the stream is unreadable and the session is cut (`SSH-E023`).

**`rsync`: no fingerprint.** Its protocol is not read. The transcript says so with a note `file-digest unavailable reason=protocol-not-read`: the absence of a fingerprint does not pass for an oversight. Likewise, an ordinary command that names a transfer tool remains recorded as a command, without a fingerprint.

**What the fingerprint does not say**: it bears on what crossed the agent. Another access to the target can modify the file during or after the transfer, and two names of a same file (link) are not matched.

**Cost** (`sftp_throughput`, 512 MiB, client, agent and target on the same shared development machine with 4 cores, alternated measurements with and without follow-up): no visible difference on the deposit (16 to 18 MiB/s in both cases). On the retrieval, the follow-up **slows down**: 173 to 294 MiB/s with, 297 to 367 MiB/s without, that is of the order of 15 to 30%, the price of the SHA-256 of each byte; the shared machine does not allow a finer figure. A link of 1 Gbit/s (119 MiB/s) stays below these throughputs. The absolute throughput is that of this test setup, not an announced performance. The terminal is not touched: nothing is followed outside a transfer.

**Local forwarding** (function `port-forwarding`): a `direct-tcpip` channel (`-L`, `-W`, `ProxyJump` to another machine) is opened **by the target**, to the address requested as the target reaches it, and relayed in both directions. The target decides too: the key of the agent deposited with `restrict` forbids it, unless `port-forwarding` is added on the target. Eight channels at most per connection (`SSH-E019`). Each channel is logged (`ssh.forward_opened`, destination) and noted in the transcript if there is one (note "redirection", `access.ssh_forward` on the core side). Its bytes are counted with the session.

**Remote, agent and X11 forwarding** (functions `port-forwarding`, `agent-forwarding`, `x11-forwarding`): the request of the user is transmitted to the target as it is (`tcpip-forward` with the address and the port requested, 255 bytes and 65,535 at most, four listened ports at most per connection; `auth-agent-req@openssh.com`; `x11-req` with the protocol and the cookie of the client, 128 characters at most, the cookie in hexadecimal). The X11 cookie is only a substitute: the OpenSSH client checks it and replaces it on each X11 channel, the agent never sees the real one. If the target accepts, the request is logged (`ssh.forward_requested`, function, detail) and noted in the transcript; a port chosen by the target (port 0 requested) is given back to the client. The target then opens channels to the agent: `forwarded-tcpip` for a port that it listens on for the user, `auth-agent@openssh.com`, `x11`. The driver offers them to the session, which accepts them only for what the target has granted (the exact port and address of an active forwarding, the agent, X11), within the limit of the eight channels per connection; each is noted in the transcript **before** being relayed (refused if the note cannot be written), opened to the client with the same parameters, then relayed in both directions and logged (`ssh.forward_opened`, function, destination). Any other channel remains refused (`ssh.target_channel_refused`). `cancel-tcpip-forward` removes the forwarding on the agent side before being transmitted. As for the local forwarding, the target decides too: the key of the agent with `restrict` cuts these three forwardings, which the administrator of the target opens again (`port-forwarding`, `agent-forwarding`, `X11-forwarding`) only where the right grants them.

The agent forwarding gives the target the use of the keys of the user as long as the session lasts: it remains a function to be granted rarely, and each use is noted (one channel per request of the target).

**Algorithms offered**: `tests/algorithms.rs` reads on a socket the KEXINIT of the server of the agent (with a host certificate, as in production) and that of the driver, parses it with the parser of the precheck and requires that each name be in the frozen list: `ecdh-sha2-nistp256` and only the markers `kex-strict-*` and `ext-info-*`, ECDSA P-256 keys and certificates, AES-256-GCM only, no MAC, no compression. It replaces an external audit tool: same check, without a dependency nor a network, in the job `ssh-interop` and with the other tests.

#### Maximum size per file (milestone M3, 2026-12-23)

When the grant carries a limit (ADR-0004), the agent holds it, never the client. Without a limit, nothing changes.

**SFTP.** The check does not keep a counter per opening: it bears on the **position** in the file. No write whose end exceeds the limit is relayed to the target, no data read beyond it is relayed to the user. The agent itself answers `SSH_FX_FAILURE` with a readable message; the other files and the session continue. Opening the same file several times, renaming it or going through a link therefore gives nothing more. Also refused are:
- a size set beyond the limit (`SETSTAT`, `FSETSTAT`, attributes of `OPEN`);
- the opening in append mode (`APPEND`): the target writes at the end, wherever it is;
- the copy by the target (`copy-data`) and any extension or request that the agent does not know (`SSH_FX_OP_UNSUPPORTED`);
- the resumption of a deposit by `sftp` (`put -a`), which opens in append mode, even under the limit. The resumption of a retrieval (`get -a`) passes up to the limit.

**Legacy `scp`.** The line that announces a file that is too large is not relayed: the sender receives an error instead of the agreement, goes on to the next file and exits with an error. The size announced then bounds the data. A receiver that answers before being asked cuts the stream (`SSH-E023`): its response would be taken for that of the refused file.

**`rsync` and commands that name a tool**: refused under a limit, with a message on the error output and the code 1. The agent does not read this protocol and cannot measure a file in it.

**Trace.** Each refusal gives `ssh.transfer_refused` (or `ssh.request_refused` for a whole command) in the log of the agent, a note "refusal" `max-file-size` in the transcript and, through it, `access.ssh_request_refused` in the audit chain. At most 32 file refusals per session go in the transcript and the chain; the log of the agent has them all.

**What the limit does not prevent**: splitting a content into several files under the limit; displaying or typing a content in the shell (`cat`, `base64`); going through a port forwarding if the right grants it. A larger file leaves at most, on the receiver side, its beginning up to the limit.

### Driver to the targets (`ostena_ssh::driver`)

- **Only a `PinnedTarget` can be reached**: its addresses have passed the scope control, no name resolution here (anti-SSRF by type). They are tried in order.
- Precheck as a client; the host key of the target must be **exactly** the SEC1 point pinned in the inventory (`SSH-E014`, `ssh.target_host_key_mismatch`); a host certificate of a target is not accepted.
- Authentication by public key with the key of the agent (`SSH-E015`, `ssh.target_auth_failed`).
- Everything within the delay `target_connect_timeout` (5 s); target unreachable or negotiation impossible: `SSH-E016`, `ssh.target_unreachable`.
- The library accepts by default the channels that a server opens to its client: a target must never open any to the agent. Sessions, `direct-tcpip` and `streamlocal` opened by the target are refused, like the forwardings, the agent and X11 that the user has not requested or that the target has not granted (`SSH-E017`, `ssh.target_channel_refused`).

### Configuration (`[agent.ssh]`)

| Key | Default | Bounds |
|---|---|---|
| `listen` | required | list of addresses `host:port` |
| `host_key`, `target_key`, `host_certificate` | `ssh_host_key`, `ssh_target_key`, `ssh_host_certificate` in the state folder (that of the anti-replay journal) | absolute paths (`CFG-V008`); `host_key` and `target_key` distinct |
| `max_sessions` | obsolete: bound of the agent if `[agent.sessions] max_sessions` is absent | 1 to 256 |
| `max_unauthenticated` | 16 | 1 to 256 |
| `max_unauthenticated_per_source` | 4 | 1 to 256 |
| `login_grace_secs` | 30 | 5 to 120 |
| `target_connect_timeout_secs` | 5 | 1 to 30 |
| `reconnect_grace_secs` | 60 | 0 to 300; lifetime of a session without a link with the core (ADR-0016, milestone M2) |

The quotas and the inactivity delay, common to all the protocols, are in `[agent.sessions]` (ADR-0018). A value out of bounds, an invalid address or the same key for the host and the targets give `CFG-V015`. An SSH key readable by another account, or the folder of a key not created yet modifiable by another account, gives `CFG-P008`.

### Linking in the agent (milestone M1, PR 6)

When `[agent.ssh]` is present, `ostena agent run` starts the SSH server beside the link to the core:

- **Keys**: at the first start, the agent creates `host_key` and `target_key` through `ostena_ssh::keys` (scalar of 32 bytes drawn by `ostena-crypto`), with private permissions (0600 to the account of the service, protected ACL under Windows), and logs `agent.ssh_key_created`. The write is atomic: temporary file `<key>.new` created exclusively with the final permissions (a remainder of an interrupted write is deleted first, a link as a link), written, synchronised, then renamed; a stop during the creation never leaves a truncated key. An existing key is read again and validated; a key that is unreadable or inconsistent (`SSH-E008`), or hit by the upstream defect (`SSH-E007`), stops the start, with a message that says what to do: delete the file and restart, then deposit the new key on the targets (key of the targets) or let the core certify the new host key. `CFG-P008` then checks them like the other secret files; before their creation, it checks their folder with the same rule as for the folder of an existing key (modifiable only by the account of the service or the administrators), so that in production the agent refuses to start, and therefore to create a key, in a folder that others can modify.
- **Host key**: at each connection to the core, the agent sends its public host key, bound to the fingerprint of its mTLS certificate (`AgentLink::subscribe_connected`, `agent.ssh_host_key_sent`). The host certificate received in `ssh_trust` is verified against the host authorities pushed with it (PR 5a), then written in `host_certificate` (atomic replacement, like the keys: temporary file created exclusively, never through a link), and the SSH identity is ready only with it (`agent.ssh_identity_ready`, or `agent.ssh_identity_refused` with `SSH-E018`). As long as it is not ready, the server refuses the connections before the banner. The trust is applied as a whole or not at all (closed by default): each push builds the identity again with its user authorities, and a push that the agent cannot apply (without a host certificate, certificate refused, no user authority) **withdraws** the previous identity with its authorities (`agent.ssh_identity_refused`, `SSH-E018`, field `withdrawn`). The connections already authenticated continue until their end or their revocation. The identity is also evaluated again without waiting for the next push, by a timer on the clock: at the end of validity of the host certificate (the identity is then withdrawn, `agent.ssh_identity_refused`), and, for a certificate refused only because it is not valid yet, at the first instant when it is accepted (its start, minus the clock tolerance of 60 s).
- **Authorisation**: each access goes through the gateway of the tunnel (grant, anti-replay journal shared with the other sessions, `session_params`, scope control, driver with `target_key` and the pinned host key). Without an established link, the access is refused (`TUN-E026`). The end of the session is reported to the core (`SessionClosed`).
- **Revocations**: each `login_revoked` cuts the sessions of the sign-in session (`agent.login_revocation_applied`); the processing is idempotent, a revocation received twice cuts nothing more. If the channel has overflowed (`Lagged`), **all** the SSH sessions are cut (`ssh.revocations_lost`, `SSH-E020`, warning level).
- **Stop**: the SSH server and the other sessions stop together, within a single grace delay (`agent.shutdown_grace_secs`) for all. The server stops listening, disconnects its sessions and waits, within this delay, for the end of the sessions, including those whose authorisation is in progress, and for the sending of their reports `SessionClosed` to the core; the link to the core is closed only afterwards (`agent.ssh_stopped`, with `remaining` and `reports_unsent` if the delay is exceeded). An unusable listening address stops the start (`AGT-E010`).
- **State**: `ostena agent status` displays the listening addresses, the number of SSH sessions, the state of the identity, the end of validity of the host certificate, the trust version applied and the last one received, and the reason of a refusal.
- **Feature `ssh`** of `ostena-cli`, active by default. A binary built without it refuses to start with `[agent.ssh]`; it serves as a reference for the footprint measurement, and `cargo xtask check-release` refuses a release binary that does not have it.

### Codes and events of the session

| Code | Meaning |
|---|---|
| `SSH-E010` | invalid user name (no `@`, invalid account or resource) |
| `SSH-E011` | user certificate refused (format, authority, signature, policy) |
| `SSH-E012` | bare public key refused |
| `SSH-E013` | access refused; the event carries the underlying code (`cause`) |
| `SSH-E014` | host key of the target different from the pinned one |
| `SSH-E015` | the target refuses the key of the agent |
| `SSH-E016` | target unreachable or delay exceeded |
| `SSH-E017` | channel or request refused |
| `SSH-E018` | host certificate or SSH identity of the agent invalid |
| `SSH-E019` | limit of the server reached |
| `SSH-E020` | revocations lost (channel overflowed): all the SSH sessions cut |
| `SSH-E021` | transcript lost (stream refused or stopped by the core, tunnel cut): session cut |
| `SSH-E022` | request refused: function absent from the right (transfer, port, agent or X11 forwarding) |
| `SSH-E023` | unreadable transfer stream: session cut |
| `SSH-E024` | file beyond the maximum size of the right, or transfer whose size cannot be checked: request refused, the session continues |
| `SSH-E025` | certificate of the vault impossible to obtain (the code of the vault follows): the target is not called, the key of the agent is not used ([ADR-0038](0038-coffre-fort.md), section 11) |

Events (structured log, messages in French, texts of the peer bounded and sanitised: control characters and Unicode format characters, including the bidirectional controls, replaced; no field name masked by the rule of the logs): `ssh.connection_limited`, `ssh.connection_refused`, `ssh.auth_refused`, `ssh.access_refused`, `ssh.session_opened`, `ssh.exec`, `ssh.session_expired`, `ssh.session_idle`, `ssh.session_revoked`, `ssh.session_closed` (reason, bytes in each direction, duration), `ssh.channel_refused`, `ssh.transcript_lost`, `ssh.request_refused`, `ssh.transfer_started`, `ssh.transfer_file` (direction, path, bytes, state, reason, SHA-256), `ssh.transfer_refused` (direction, path), `ssh.transfer_unreadable`, `ssh.forward_requested`, `ssh.forward_opened`; on the driver side `ssh.target_host_key_mismatch`, `ssh.target_auth_failed`, `ssh.target_unreachable`, `ssh.target_channel_refused`; on the tunnel side `agent.ssh_trust_applied`, `agent.ssh_trust_refused`, `agent.login_revoked`, `agent.notice_applied` (ADR-0008); on the agent side `agent.ssh_started`, `agent.ssh_stopped`, `agent.ssh_unavailable`, `agent.ssh_key_created`, `agent.ssh_host_key_sent`, `agent.ssh_host_key_unsent`, `agent.ssh_identity_ready`, `agent.ssh_identity_refused`, `agent.login_revocation_applied`, `agent.session_report_lost`, `agent.transcript_lost`, `ssh.revocations_lost`; on the side of the report queue (ADR-0012, PR 11d) `agent.report_queue_full`, `agent.report_queue_unreadable`, `agent.report_queue_write_failed`, `agent.report_unsent`. The events of the server carry the address of the client (`peer`) and the listening one (`listener`).

**Banner** (milestone M3, R1, GDPR work package): before the authentication, the server sends the information notice of the recorded people (`[core.notice]`, received from the core through the message `notice` of the tunnel, ADR-0008) in `SSH_MSG_USERAUTH_BANNER` (RFC 4252, § 5.4), CRLF ends of line, last line included (without it, what the client displays next sticks to the text). OpenSSH displays it before presenting the certificate (except `ssh -q`, or a `LogLevel` under `INFO` on the client side). Without a notice received, no banner is sent; the core always pushes one (the template text by default).

### Upstream defect: P-256 keys with a short scalar

`ssh-key 0.7.0-rc.11`, imposed by russh, refuses a P-256 private key whose scalar OpenSSH encodes on **31 bytes or less**: `Encoding(Length)`. OpenSSH writes the scalar as a minimal `mpint`. It falls to 31 bytes when its first byte is null and the second is lower than 0x80, that is about **one key out of 512** produced by `ssh-keygen`. Observed on 600 generated keys (one refused), confirmed by decoding the faulty key and by a test that manufactures such a key. OpenSSH accepts it; only `ssh-key` refuses it. The keys with 32 or 33 bytes pass.

- **The keys of the agent and those of `ostena login`** are generated by `ostena-crypto` (aws-lc-rs), never by `ssh-key` nor by `rand` (`ostena_ssh::keys`). The scalar occupies 32 bytes: a scalar whose first byte is null is drawn again, which costs less than 0.006 bit out of 256. Imposing an `mpint` of 32 bytes with a superfluous leading zero is not possible: it would not be canonical, and OpenSSH refuses it.
- **A key imported by an administrator and hit by the defect** is refused with an explicit message (`SSH-E007`: "P-256 key refused: its private scalar is encoded on 31 bytes… generate a new one, or let Ostena generate the key") rather than a format error.
- **Tests**: a property test checks that any generated key is read again by `ssh-key` and accepted by OpenSSH (`ssh-keygen -y`). A test documents the defect (31-byte key refused by `ssh-key`, accepted by OpenSSH); it will fail when `ssh-key` is corrected, a signal to remove the workaround.
- The tests and the scripts that go through `ssh-keygen` generate again a key that russh cannot read.
- To be reported upstream, and to be checked again with `ssh-key` 0.7 stable: it is one of the re-examination criteria of ADR-0009.

### Known limits and gaps (milestone M1, PR 4)

- ~~**The grant signs neither the account nor the sign-in session.**~~ **Lifted in PR 5a**: the grant v2 (ADR-0004) carries a binding of 128 bits to the sign-in session and to the account, which the agent computes again and requires after having consumed the jti (`TUN-E010`, grant burnt). The check of the account in `session_params` remains.
- ~~**`ssh.exec` logs a simple SHA-256** of the command~~: **lifted in PR 8**. The agent logs only the length; the core records an HMAC-SHA-256 under its fingerprint key of the commands (`access.ssh_exec`, ADR-0016).
- **Requests relayed one by one**: the library keeps only one "response expected" indicator per channel, so that each request (terminal, shell, command, environment) is transmitted to the target and its response awaited in the callback, up to 10 s, blocking the loop of the connection. A single queue of responses per channel.
- **Addresses of the target tried one after the other** by the driver, within the overall delay of 5 s: a silent first address can consume the whole delay.
- **Coupled streams**: the library processes a connection in a single loop; an upstream and a downstream both massive and coupled (a target that no longer reads as long as it cannot write) can block each other beyond the buffers. The terminal and the usual commands are not concerned; to be reviewed with the file transfers.
- **No clock tolerance on the start of validity**: the library refuses a certificate whose start is still to come before our checks; the margin of 60 s of `check_user` is only a defence in depth.
- ~~**Key of the host CA**~~: **lifted in PR 5a**. `ssh_trust` carries the host authorities (`host_ca_p256_public`, 1 to 4) and the agent verifies the signature of its host certificate (`SSH-E018`).
- **Real core**: since PR 5b, the core decides the access from its inventory, certifies the host key and broadcasts the revocations (ADR-0014). A revoked right does not cut the open sessions there; the revocation of the sign-in session does.
- **Default paths of the SSH keys**: confirmed in PR 6, in the state folder (that of the anti-replay journal).
- **Revocations lost by the consumer**: lifted in PR 6 (`SSH-E020`, all the sessions cut).

### Known limits and gaps (milestone M1, PR 6)

- **Revocations lost during a cut of the tunnel**: a `login_revoked` emitted by the core while the link is cut does not reach the agent at that moment. No automatic cut at milestone M1 (decision of the maintainer of the project). Since PR 5b, the core pushes again at each reconnection the unexpired revocations of the sign-in sessions for which the agent has received or consumed a grant, which the agent processes in an idempotent way (ADR-0014). ~~The SSH sessions in progress therefore continue at most until the return of the link.~~ **Lifted in PR 8** (decision of the maintainer of the project, ADR-0016): the stream of the transcript belongs to the connection of the tunnel, and its loss cuts the SSH sessions in progress (`SSH-E021`). There is therefore no longer an SSH session open during a cut.
- **Local addresses collected at start**: the scope control of the agent takes a snapshot of its own addresses at start, without refreshing it. An address added afterwards is not recognised as local before a restart.
- **End-to-end test outside the host**: the floor of the scope refuses the loopback and the addresses of the agent, and a pushed policy cannot lift it. The complete path of the test `agent_ssh` (session, revocation, unexpected host key of the target) therefore requires a target on another machine: a Debian 12 container in CI (`tests/ssh/native-e2e.sh`), or a target given by the variables `OSTENA_E2E_*`. Without them, the test checks the setting up and the refusals (expired certificate, unknown resource, target on the loopback).

### Known limits and gaps (milestone M2, PR 4a)

- **The shell can always move data**: a terminal or an ordinary command can display a file (`cat`, `base64`) or receive one. What is displayed is in the transcript; what is typed is not (no keystrokes at milestone M1). The functions frame the transfer protocols, not every way out of data.
- **No direction imposed**: the function `transfer` allows the deposit and the retrieval. The bits of the grant already distinguish them (2 and 3); the agent does not yet read enough of the protocol of `scp` or of `rsync` to let only one of them pass.
- **File names of `rsync`**: its protocol is not parsed. The transcript carries its command (paths on the target side) and the transfer note, not the list of the files. ~~Likewise for legacy `scp`, of which only the paths of the command are known.~~ Lifted at milestone M3: legacy `scp` is read, its files are named relative to the path of the command.
- **Forwarding without a session**: an `ssh -W` or a `ProxyJump` opens no session channel, hence no transcript; the channel is traced only by the log of the agent (`ssh.forward_opened`) and the report of the session (bytes).
- **Command naming a tool**: the detection is lexical (isolated word); a renamed tool or an interpreter that rebuilds its name is not recognised. It is a help, not a boundary: the boundary remains the right on the account and what the target allows.

## Consequences

- **Interoperability checked**:
  - OpenSSH 9.x client to the server of the agent: the session succeeds, and a client limited to algorithms outside the list is refused;
  - client of the agent to an OpenSSH 9.2 sshd of Debian 12 (`tests/ssh/debian12-target.sh`), with a key deposited with `restrict,from=`: the session succeeds, and an unexpected host key is refused;
  - OpenSSH client (9.5 under Windows, 9.2 under Debian 12) with a certificate, `@cert-authority` and `StrictHostKeyChecking=yes`, through the server of the agent up to a target (`tests/interop.rs`): the session succeeds; refused are an unrecognised host authority, a bare key, another user authority, an expired certificate, `permit-port-forwarding`, a name without a resource, a refusal of the authorisation; without the functions of the right, `-W` (`direct-tcpip`, like `-L`), `-R`, `-s sftp` and the agent forwarding (`SSH-E022`); the maximum duration and the revocation cut the session;
  - transfers with the real OpenSSH tools (`tests/transfers.rs`, Unix) to a target that launches the real `sftp-server`, `scp` and `rsync`: `scp` in both protocols and both directions, `sftp` (creation, deposit, renaming, retrieval, deletion, in order in the transcript), `rsync`; without the function, all refused and nothing reaches the target; the content of the files is never in the transcript; `ssh -W` relayed with the forwarding function, refused without;
  - the complete path through the tunnel and the test core (`tests/gateway.rs`): jti consumed on both sides, replay refused, different subject or account (`TUN-E010`), host key absent, metadata or loopback targets refused by the scope, nothing without a pushed trust (`TUN-E026`);
  - end to end (`tests/ssh/native-e2e.sh`, test `agent_ssh` of `ostena-cli`): OpenSSH client, real binary `ostena agent run` with `[agent.ssh]`, tunnel, test core, driver, Debian 12 sshd with the key of the agent with `restrict,from=`; the revocation cuts the session and an unexpected target host key is refused (`SSH-E014`).
- **Added latency** measured by `cargo bench -p ostena-ssh --bench relay` (round trip of 64 bytes in a shell, through the server and the driver, compared with the same direct round trip to the target, on the loopback): **120 µs at p99 under Windows 11** and **52 µs at p99 under Linux** (Docker container, WSL2), for an objective of 3 ms. Establishment of a complete session (checks of the certificate, authorisation, connection to the target, channel, shell): 5.6 ms at p50 under Windows, 5.1 ms under Linux, for an objective of 5 s. The sockets of the server and of the driver are in `TCP_NODELAY`: without that, Nagle and the delayed acknowledgements added about 100 ms to the establishment under Linux. Displayed in CI without a blocking threshold (ADR-0005).
- **Clients excluded**: a client too old for the strict KEX or for AES-GCM is refused. It is intended.
- **The grant does not appear** in the SSH path of the user. For RDP, it is still handed to the user (ADR-0004).
