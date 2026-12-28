<!-- source: 0dfef16ce0ab -->
# ADR-0007: Service of the gateway agent and local control plane

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revision**: 2026-11-11, Linux support from Debian 12 (systemd 252), Debian 11 abandoned
- **Revision**: 2026-11-25, native SSH server in the service (`AGT-E010`, shutdown, status), footprint measured with and without SSH, blocking threshold (milestone M1, PR 6)
- **Revision**: 2026-11-26, Windows service in delayed automatic start, and `ostena agent setup` for the packages (ADR-0024, milestone M2, PR 18)

## Context

The gateway agent runs as a service on Windows Server (2016 to 2025) and on Debian (12 and later). It holds an mTLS private key and an anti-replay journal, it opens sessions to sensitive targets, and an administrator must be able to query it locally. It must install without interaction, run with the minimum of rights, not restart in a loop, shut down cleanly and stay light. Only `ostena-platform` may contain `unsafe` code (CLAUDE.md).

## Decision

### One binary, subcommands

`ostena agent install | uninstall | run | status`:
- **`install`** is non-interactive and can be run again (idempotent): it registers the service, sets the permissions of the files and starts the service, except with `--no-start`. `--quiet` removes any output on success;
- **`uninstall`** stops and unregisters the service, but keeps the configuration, the data and the account;
- **`status`** exits with code 0 if the service runs, 3 if it is stopped, 4 if it is not installed.

A common trait, `ServiceManager`, hides the difference between the SCM and systemd.

### Windows: virtual account `NT SERVICE\OstenaAgent`

- **Account**: the service runs under its **virtual account**. It is a dedicated account, managed by Windows, without a password, with its own SID that serves to target the ACLs. `LocalService` is rejected because it is shared with other services.
- **Why not SYSTEM**: it is not necessary. The agent binds no privileged port (there are none under Windows), does not modify the configuration of the system, and authenticates to the targets with the credentials provided by the vault, never with its own identity.
- **Network identity, and what it implies for Kerberos**: a virtual account **authenticates on the network as the machine account of the domain** (`DOMAIN\HOST$`).
  - Any network access that the agent makes in its own name (DNS, LDAP, shares, resolution, future tunnel to the core) appears as that of the gateway computer. Its Kerberos tickets are those of the machine account.
  - **Never grant rights on the targets to the machine account of the gateways**, and **never configure Kerberos delegation on this account**. An unconstrained delegation on a gateway would let whoever compromises it impersonate the users who authenticate there.
  - The sessions to the targets use the credentials delegated by the vault (CredSSP, Kerberos with the credentials of the user or of the target service account) and the SPNs of the targets. The machine account plays no part in them.
  - If a customer imposes a dedicated domain account, an option `--account` will allow a gMSA, which obeys the same rules: no delegation, no right on the targets.
- **Restricted service SID** (`SERVICE_SID_TYPE_RESTRICTED`): the token of the service passes an access check only if the resource also authorises its service SID. Everything that the service touches therefore receives an explicit ACL.
- **Required privileges**: only `SeChangeNotifyPrivilege`. `windows-service` does not handle this setting; it goes through `ChangeServiceConfig2W`, in `unsafe`, in `ostena-platform`. All the other privileges are removed from the token.
- **ACLs set by `install`**:
  - configuration: SYSTEM and Administrators in full control, the service read-only;
  - configuration folder: protected in the same way if it is dedicated (`…\Ostena`); another folder is not modified;
  - private key: read for the service only (`CFG-P008`);
  - state folder: modify for the service (`CFG-P009`).

  The owner of these objects is the Administrators group.
- **Start**: delayed automatic (`AUTO_START (DELAYED)`, ADR-0024): the agent starts once the boot services are in place.
- **Bounded restart**: failure actions of the SCM, 3 restarts after 5 s, counter reset to zero after 600 s, then no action. The service then stays stopped, and the SCM logs the events 7031 and 7034. The failures that are not crashes also trigger these actions.
- **Stop**: the service announces `STOP_PENDING` with an indicative delay of 330 s (maximum grace delay of 300 s, plus a margin).

### Linux: user `ostena`, hardened unit

- **Account**: system user `ostena`, without a shell or a home directory, created by `install`.
- **Permissions set by `install`**:
  - configuration: `root:ostena 0640`;
  - private key: `ostena:ostena 0600`;
  - unit: `/etc/systemd/system/ostena-agent.service`.
- **Directives of the unit**:
  - `Type=notify` (`READY=1` and `STOPPING=1` written on the systemd socket by the standard library, without `unsafe`);
  - `User=ostena`, `UMask=0077`;
  - `StateDirectory=ostena` in `0700` for the anti-replay journal, `RuntimeDirectory=ostena` in `0700` for the socket;
  - `NoNewPrivileges`, `CapabilityBoundingSet=` and `AmbientCapabilities=` empty (nothing listens on a privileged port yet; `CAP_NET_BIND_SERVICE` alone will be added the day it is the case);
  - `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`;
  - `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `RemoveIPC`, `KeyringMode=private`;
  - `SystemCallArchitectures=native`, `SystemCallFilter=@system-service ~@privileged @resources`;
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (netlink serves to list the interfaces, for the floor of the scope).
- **Bounded restart**: `Restart=on-failure`, `RestartSec=5`, `StartLimitIntervalSec=600`, `StartLimitBurst=3`. Beyond that, the unit goes to `failed` and systemd logs "Start request repeated too quickly".
- **Additional isolation**: `PrivateIPC` (systemd 248) and `PrivateMounts`. `PrivateUsers` is rejected: a capability held in a private user namespace is not valid for the network of the host, which would prevent the future `CAP_NET_BIND_SERVICE`.
- **Compatibility: Debian 12 (systemd 252) at the minimum.** Debian 11 is no longer supported: it is at its end of life, and its packages are now only on `archive.debian.org`. The unit generated passes `systemd-analyze verify` under systemd 252 without any message, and obtains a `systemd-analyze security` score of **1.3 "OK"** under systemd 252 (complete life cycle checked under this version).
- **Directives rejected for the moment**:
  - `RestrictFileSystems` requires the BPF LSM, absent by default from the Debian kernel;
  - `SocketBindDeny` would hinder the UDP socket of the future QUIC tunnel.

  Both are to be reviewed with the tunnel.

### Local control plane

- **Access points**:
  - Linux: `/run/ostena/agent.sock`;
  - Windows: `\\.\pipe\ostena-agent`;
  - configurable through `agent.control_endpoint`, checked by `CFG-V011`.
- **Linux**:
  - socket in mode 0600, in a folder in mode 0700, belonging to the account of the service;
  - the server checks the uid of the caller (`SO_PEERCRED`): root or the account of the service, the others are refused and logged (`agent.control_denied`);
  - the client checks, before speaking, that the socket and its folder belong to root or to the account of the service (`AGT-E007`);
  - a socket already active refuses the start of a second agent (`AGT-E006`); an abandoned socket is replaced.
- **Windows, against the squatting of the name**:
  - the first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: if the name already exists (other agent or squatting), the agent **refuses to start** (`AGT-E006`, event `agent.control_unavailable`);
  - `PIPE_REJECT_REMOTE_CLIENTS` is enabled;
  - protected DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)` plus the SID of the service: a standard user is refused (`AGT-E009`);
  - on the client side, `ostena agent status` checks with `GetNamedPipeServerProcessId` that **the server process is indeed the service `OstenaAgent`** (pid reported by the SCM) before reading the answer (`AGT-E007`).
- **Protocol**: one JSON request and one JSON answer, each preceded by its length on 4 bytes, 4 KiB at most, delay of 1 s.
- **Read-only commands**: `status` (state, version, uptime, group, connection to the core, sessions, resident memory, SHA-256 fingerprint of the configuration file loaded), `version` and `config_fingerprint`. Any other command is refused. **A command that would modify the state will require a local authentication** (to be defined in a later ADR).

### Clean shutdown

On `SIGTERM` or `SIGINT`, Ctrl-C, or the stop by the SCM, the agent follows this sequence:
1. it goes into shutdown (`STOPPING=1` for systemd) and refuses the new sessions;
2. it asks the live sessions to end and leaves them `agent.shutdown_grace_secs` (1 to 300 s), then interrupts the others. The native SSH server (ADR-0010) stops listening and disconnects its sessions within the same delay, which covers all the sessions (not one delay per type); their end, including that of the sessions being authorised, is reported to the core before the closing of the link, within this delay (`agent.ssh_stopped`);
3. it closes the control plane (the socket is deleted);
4. it does an `fsync` of the anti-replay journal and releases its lock.

Events emitted: `agent.stopping`, `agent.sessions_closed` (ended and interrupted), `agent.stopped`.

### Memory footprint

`agent.idle_footprint` is logged 5 s after the start, with the resident memory (`VmRSS` under Linux, *working set* under Windows). `cargo xtask footprint` launches the optimised agent in three states and displays it: without a link to the core, link configured but core unreachable, and connected to a test core (the example `test_core` of `ostena-tunnel`, in its own process, never in the `ostena` binary). Under Linux, it details the anonymous memory, the memory backed by files and the number of threads.

Measurements at rest, for an indicative objective of 20 MiB:

| State | Linux (Debian, container) | Windows 11 |
|---|---|---|
| without a link | 3.9 MiB (anonymous 0.4; files 3.6; 5 threads) | 6.7 MiB |
| not connected | 5.4 MiB (anonymous 0.5; files 5.0; 5 threads) | 9.5 MiB |
| connected | 5.3 MiB (anonymous 0.5; files 4.9; 5 threads) | 10.2 MiB |

The link costs about 1.5 MiB under Linux and 3.4 MiB under Windows. **Almost all of it is code**: the pages of the QUIC/TLS stack and of aws-lc in the executable, shared and read-only, and, under Windows, `mswsock.dll`, loaded by the first UDP socket. Under Windows, the list of the addresses of the agent (`GetAdaptersAddresses`, necessary to the floor of the scope control) also loads `NSI.dll`, `dhcpcsvc.dll`, `dhcpcsvc6.dll` and `DNSAPI.dll`: about 0.9 MiB of shared pages. The anonymous memory grows only by about 100 KiB (QUIC buffers, TLS configuration); the Windows private memory goes from 1.3 to 2.0 MiB; the number of threads does not change. No avoidable part was found. A measurement taken during another build on the same machine is distorted (11.5 MiB read in this way under Windows): measure on a machine at rest.

**Regression threshold** (decided on 2026-11-14): a regression of the footprint is blocking only if it exceeds both **+10% and 1 MiB** in absolute value. On a base of a few MiB, 10% alone would trigger for a few hundred KiB of image pages.

**With and without SSH** (milestone M1, PR 6): `cargo xtask footprint` measures each state twice. The reference is an agent built without the SSH server (feature `ssh` of `ostena-cli` turned off, for this measurement only: `check-release` refuses a release binary without it). The other measurement is the release agent with `[agent.ssh]` listening. The command **fails**, hence the CI too, if the agent with SSH exceeds the reference by +10% and by 1 MiB at the same time, if it loads a library or a DLL that the reference does not load, or a graphical interface or COM DLL (ADR-0009). The other benches remain displayed without a threshold (ADR-0005).

### Codes and events

| Code | Error |
|---|---|
| `AGT-E001` | administrator or root rights necessary |
| `AGT-E002` | installation impossible |
| `AGT-E003` | uninstallation impossible |
| `AGT-E004` | state of the service unavailable |
| `AGT-E005` | failure of the execution under the service manager |
| `AGT-E006` | name of the control plane already taken (other agent or squatting) |
| `AGT-E007` | server of the control plane not authentic |
| `AGT-E008` | input-output error, delay or size on the control plane |
| `AGT-E009` | access to the control plane refused |
| `AGT-E010` | listening address of the native SSH server unusable (`agent.ssh.listen`): the agent refuses to start |
| `AGT-E013` | Remote Desktop sessions of a target impossible to list or to close (WTS API, Windows agent only; ADR-0026) |
| `AGT-E014` | Kerberos ticket impossible for the session management service of a target (`cifs/<name>`, SSPI; ADR-0026) |
| `AGT-E015` | secret of an RDP resource account unreadable, undecipherable or invalid, or impossible to write (`ostena agent rdp-secret set`, DPAPI or `systemd-creds`; ADR-0019) |
| `AGT-E016` | RDP not supported on this agent: only the Windows agent links the RDP driver (ADR-0019, decision of 2026-11-30); `[agent.rdp]` on a Debian agent, or binary built without RDP: the agent refuses to start, and `ostena agent rdp-secret set` refuses |
| `AGT-E017` | RDP driver impossible to build at startup (validation `disabled`, PKI anchors unreadable, RDP identity key impossible to create): the agent refuses to start |

Events: `agent.started`, `agent.stopping`, `agent.sessions_closed`, `agent.stopped`, `agent.idle_footprint`, `agent.config_refused`, `agent.replay_store_refused`, `agent.control_unavailable`, `agent.control_denied`, `agent.control_error`; for the native SSH server (ADR-0010): `agent.ssh_started`, `agent.ssh_unavailable`, `agent.ssh_key_created`, `agent.ssh_stopped`; for RDP through the browser (ADR-0019): `agent.rdp_started`, `agent.rdp_unavailable`, `agent.rdp_secret_written`, `rdp.web_refused`, `rdp.web_ended`, `rdp.kdc_refused`.

### `unsafe` in `ostena-platform`

The lint `clippy::undocumented_unsafe_blocks` is active there. Each block has a `SAFETY:` comment and a test:

| Call | Test |
|---|---|
| `GetNamedSecurityInfoW`, `GetAce`, `ConvertSidToStringSidW`, `LocalFree` (reading of the ACLs) | `acl::tests::windows` (ACLs set by `icacls`) |
| `LookupAccountNameW` | `well_known_accounts` |
| `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateNamedPipeW` with security attributes, `GetNamedPipeServerProcessId` | `control::tests` (squatting, identity of the server, DACL) |
| `GetProcessMemoryInfo` | `memory::tests` |
| `ChangeServiceConfig2W` (required privileges) | CI job `agent-windows` (`sc qprivs`) |
| `CryptProtectData`, `CryptUnprotectData` (machine scope), `LocalFree` (secrets of the RDP accounts, ADR-0019) | `account_secrets::tests::dpapi_round_trip_is_bound_to_the_name` |

## Consequences

- **Integration tests in CI**:
  - `agent-linux` runs the complete cycle under a real systemd: production installation, permissions, `status` (refused to a non-root user), hardening score, clean shutdown, bounded restarts, uninstallation, then strict verification of the unit under Debian 12 and footprint;
  - `agent-windows`, on Windows Server 2025 and 2022, checks the account, the restricted SID, the privileges, the failure actions, the ACLs, `status`, the **refusal of the pipe to a non-administrator user**, the clean shutdown and the uninstallation.
- **Windows Server 2016** is not available in CI. It is checked by hand (trial S5, `docs/exploitation/agent-installation.md`). If the restricted SID blocks something there, we will discuss it before relaxing.
- **Debian 11 is abandoned** (revision of 2026-11-11): CLAUDE.md now requires Debian 12 and later. A gateway under Debian 11 must be migrated before installing the agent.
- **The built-in accounts are identified by SID** and never by name, these names being translated according to the language of Windows.
- **Active Directory administration constraint**: as the machine account of the gateways carries the network identity of the agent, the AD administration must refrain from any delegation and any right on this account. The operations sheet recalls it.
