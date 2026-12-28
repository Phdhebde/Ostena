<!-- source: 7f3909082a0d -->
# ADR-0026: Closing the Windows sessions of the RDP targets

- **Status**: Proposed
- **Date**: 2026-11-27; revision of 2026-11-27: points to be settled decided (Debian agent, management channel by DNS name and Kerberos, SMB signing), section 7; revision of 2026-12-25: closing left to the target where the agent cannot do it (decision of the person in charge of the project), section 8
- **Complements**: ADR-0019 (RDP driver)

## Context

At the end of a session, the RDP driver sends the MCS disconnection (*Disconnect Provider Ultimatum*) and closes the transport. For Windows, this is a **disconnection**: the session stays open on the target, programs and credentials included. The next connection on the same target account **attaches** to it (default behaviour, one session per user).

Consequence noted in CI: a Restricted Admin session, which passes no secret to the target, took over the session opened just before with password delegation. It therefore had the delegated password in memory (network credentials of the session) and the windows of the previous administrator. This is a security defect: the isolation between two sessions, two administrators and two authentication modes no longer exists. The CI was worked around by one account per mode (#75). The settings of the target `fResetBroken` and `MaxDisconnectionTime` (1 s) changed nothing.

What the protocol allows ([MS-RDPBCGR]):

- the client has **no PDU to close a session** (*logoff*);
- the *Shutdown Request PDU* (2.2.2.1) closes nothing: the server answers with the *Shutdown Request Denied PDU* as soon as a user is logged on to the session (3.3.5.4.1), and the end of the connection only disconnects;
- on the other hand, the server announces the identifier of the session opened in its logon notification (*Save Session Info PDU*, 2.2.10.1, `TS_LOGON_INFO` and `TS_LOGON_INFO_VERSION_2`), which the client asks for (`INFO_LOGONNOTIFY`, already set by the connector).

Acting on the session through simulated keystrokes (closing menu) or a replacement shell would be fragile and could be bypassed. The closing therefore goes **outside RDP**, through the interface to manage the Remote Desktop sessions of the target (WTS API of Windows, RPC over the named pipes of the target). No agent is installed on the target.

## Decision

### 1. At the end of a session, the agent closes the Windows session

After the end of the session loop, whatever its cause (requested stop, end by the target, error), the agent:

1. takes the session identifier read in the *Save Session Info PDU*;
2. opens a view on the sessions of the target (verified DNS name, credentials of the account, sections 4 and 7);
3. waits at most 3 s for the target to see this session disconnected, then closes it (`WTSLogoffSession`, waiting for the end of the closing); if it has already disappeared (the user logged off themselves), there is nothing to do;
4. without an identifier (notification absent), closes all the **disconnected** sessions of the account.

A session that remains held by a connection after the delay (another connection took it over) is **not** closed: the failure is logged (`RDP-E019`) and the next session will be refused (section 2). The closing is bounded to 20 s; `close()` of the driver waits for it.

### 2. Before a session, the agent closes the sessions left behind, or refuses

Before the TCP connection, the agent lists the sessions of the target and retains those of the account (same user name, and same domain if the account names one, ignoring the case):

- a session of the account **held by a client** (states *Active*, *Connected*, *ConnectQuery*, *Shadow*): the new connection would take it over. **Refusal** (`RDP-E018`), without closing anything;
- any other session of the account (disconnected, being reset…) is **closed**, then the agent checks that no disconnected session of the account remains;
- any impossibility (no mechanism on the agent, credentials refused, target unreachable by RPC, closing refused): **refusal** (`RDP-E019`).

This is the default behaviour, the safest. The time spent is measured in the phase `sessions` of the connection report (`ConnectReport`), apart from the RDP establishment; when there is nothing to close, it is a list by RPC (a few round trips).

### 3. A single weakening option, refused in production

```toml
[rdp]
disconnected_sessions = "logoff"   # default; "keep": CFG-P022, refused in production
```

`keep` disables sections 1 and 2: the sessions stay disconnected and a following connection can attach to them. It is refused at the validation of the configuration in production (`CFG-P022`), refused by the driver too (`RDP-E019`), and logged at each session in development (`rdp.session_cleanup_skipped`). It serves trials on a machine without remote management of the sessions.

### 4. Mechanism: WTS API of the Windows agent

- `ostena-platform::wts` (the only crate where `unsafe` lives, each block commented `SAFETY` and tested under Windows): `WTSOpenServerW`, `WTSEnumerateSessionsExW` (level 1: identifier, state, user, domain), `WTSLogoffSession`, `WTSCloseServer`. No new crate: `windows-sys`, already present, with the feature `Win32_System_RemoteDesktop`.
- **Credentials**: the thread that works impersonates a `LOGON32_LOGON_NEW_CREDENTIALS` token of the target account (`LogonUserW`); these credentials serve only the outgoing authentication, never a local logon on the agent. The password is read again in the source of the secrets at each use, converted in a buffer erased after the call. The account is that of the session: an administrator of the target (required by Restricted Admin) can list and close their sessions; a non-administrator account must have received the right to do so on the RDP listener, otherwise the session is refused.
- **Dedicated thread**: the impersonation is bound to the thread. Each operation runs on a thread created for it, which ends with it: a failure of `RevertToSelf` cannot give this identity to another task.
- **Scope and authentication**: see section 7 (view opened by the DNS name of the target, checked against the pinned address; Kerberos; SMB signing).
- **Domain**: `DOMAIN\account` as it is; `account@realm` as a principal name, without a domain; a local account of the target authenticates in the domain of the machine (first label of its DNS name in the inventory).
- **Debian agent**: the WTS API does not exist. Reimplementing the RPC interface to manage the sessions ([MS-TSTS]) over SMB 2 and DCE/RPC is out of reach of this fix. The closing is therefore **impossible** there: the session is refused (`RDP-E019`). **Decision of 2026-11-27: in M2, a Debian agent opens no RDP session** (behaviour above, without an option). An [MS-TSTS] client over SMB 2 is recorded as a follow-up **after M2**; it will have to follow the rules of section 7 (verified name, Kerberos, SMB signing).
- **On the driver side** (`ostena-rdp::target_sessions`): the rule (which sessions to close, when to refuse) is independent of the mechanism (trait `SessionControl`), tested under Linux with a simulated target.

### 5. Defence in depth: policy of the targets

The closing by the agent covers neither an agent stopped abruptly nor a network cut between the end of the session and the closing. The targets must therefore also close the disconnected sessions themselves. **Documented prerequisite** (group policy, *Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host*):

| Setting (policy) | Value | Registry (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`) |
|---|---|---|
| *Session Time Limits*: set a time limit for disconnected sessions | 1 minute | `MaxDisconnectionTime` = 60000 |
| *Session Time Limits*: end the session when the time limits are reached | enabled | `fResetBroken` = 1 |
| *Connections*: restrict each user to a single session | enabled | `fSingleSessionPerUser` = 1 |
| *Connections*: configure the keep-alive connection interval | 1 minute | `KeepAliveEnable` = 1, `KeepAliveInterval` = 1 (indispensable with section 8) |
| *Connections*: allow the remote management of the sessions (RPC) | enabled | `AllowRemoteRPC` = 1 (`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`) |

| *Security Settings > Security Options*: Microsoft network server, digitally sign communications (always) | enabled | `RequireSecuritySignature` = 1 (`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`) |

The smallest duration offered by the policy is 1 minute: it is an attachment window that only the closing by the agent removes. `AllowRemoteRPC` and the access of the agent to port 445 of the target (named pipes to manage the sessions) are necessary to the mechanism of section 4. The **required SMB signing** is a prerequisite, checked by the agent (section 7).

### 6. Codes and events

| Code | Case | Event |
|---|---|---|
| `ACC-E014` (core) | the target closes its sessions itself, and can still hold that of another person (section 8) | `access.web_refused` or `access.session_refused` |
| `RDP-E018` | a session of the same account is held by another connection: refusal | `rdp.session_in_use` |
| `RDP-E019` | sessions of the account impossible to list or to close, no mechanism on the agent, or `keep` in production | `rdp.session_cleanup_failed` |
| `AGT-E013` | failure of the WTS API (`ostena-platform`), repeated in the message of `RDP-E019` | — |
| `CFG-P022` | `rdp.disconnected_sessions = "keep"` in production | `config.weakening` in development |
| `RDP-E021` | management channel refused: target without a DNS name, name refused by the scope control, or name that does not resolve to the pinned address (section 7) | `rdp.session_channel_refused` |
| `RDP-E022` | no Kerberos ticket for `cifs/<name>` and NTLM not admitted on the channel (production, or `ntlm_fallback = false`) | `rdp.session_channel_ntlm_refused` |
| `RDP-E023` | the target does not require SMB signing, in production | `rdp.smb_signing_refused` |
| `AGT-E014` | Kerberos ticket of the channel impossible (`ostena-platform`), repeated in the message of `RDP-E022` | — |

Events of success and of warning:

- `rdp.session_logged_off` (info): `target`, `session` (identifier on the target), `state` (state before closing), `moment` (`before` or `end`);
- `rdp.session_cleanup_skipped` (warn, `code = CFG-P022`): sessions left disconnected in development;
- `rdp.session_channel_ntlm` (warn): `target`, `server`, `moment`; channel opened without a Kerberos ticket, NTLM admitted (development with `ntlm_fallback`);
- `rdp.smb_signing_not_required` (warn): `target`, `server`; the target does not require SMB signing (development);
- `rdp.session_closed` (debug): `reason`; reason of a closing of the connection seen by the transport.

### 7. Session management channel: verified DNS name, Kerberos, SMB signing

Decision of 2026-11-27. The management channel (RPC over the named pipes of the target, hence SMB on port 445) follows the same rules as the RDP connection:

1. **DNS name mandatory**: the view is opened by the DNS name of the target (that of the inventory, otherwise that of the pinning). Without a name, refusal (`RDP-E021`): an address has no service principal name, hence no Kerberos.
2. **Name verified by the scope control**: before the first opening, the agent resolves this name through the scope of the group of gateways (`ostena-scope`, single resolution, rules and floor applied **for port 445**) and requires that the pinned address of the session be among the addresses obtained. Otherwise, refusal (`RDP-E021`). The authorisation rules of the RDP targets must therefore open port 445 in addition to the RDP port.
3. **Kerberos required**: on the thread that impersonates the account, the agent first asks through SSPI (Kerberos package only) for a service ticket for `cifs/<name>`; the ticket stays in the cache of this logon session, where the SMB client of Windows takes it to authenticate the channel. Without a ticket, the view is not opened (`AGT-E014`, `RDP-E022`): NTLM is never left to the negotiation of Windows. NTLM is admitted on this channel only in development with `rdp.ntlm_fallback = true` (event `rdp.session_channel_ntlm`): the rule follows `ntlm_fallback = false` and the refusal in production, without a new option.
4. **SMB signing checked**: before the first opening, the agent sends to the pinned address, port 445, a single SMB 2 NEGOTIATE request ([MS-SMB2] 2.2.3, dialects 2.0.2 to 3.0.2, without a session or an authentication) and reads in the response the flag `SMB2_NEGOTIATE_SIGNING_REQUIRED` (2.2.4). A target that does not require signing is refused in production (`RDP-E023`), reported in development (`rdp.smb_signing_not_required`). The parser of the response has its fuzz target (`rdp_smb_negotiate`).

**Why the name and the address**: Windows resolves the name a second time to open the channel; the agent cannot impose the address on it. The verification by the scope control guarantees that the name designates, at the time of the session, the pinned target and an admitted address; the Kerberos mutual authentication then binds the channel to the machine account that holds the key of `cifs/<name>`: a DNS falsified between the two resolutions leads to a server that cannot answer the ticket.

**Consequence**: in production, an RDP target must be a member of a domain reachable by the agent (KDC), registered by its DNS name, and require SMB signing. A target outside a domain (local account only) can no longer be opened in production, except through section 8.

**CI**: the Windows runner belongs to no domain. The target is known there by a name of the laboratory, `target.ostena.test`, which the CI script associates with `127.0.0.1` in the hosts file: the pinning, the verification of the name by the scope and the opening of the view by this name go through the production code, without a waiver. `localhost` does not suit: the scope control always refuses it (reserved name). The name of the machine does not suit either: it resolves to the addresses of the interfaces, not to the pinned address of the loopback. As Kerberos is impossible there, the CI proves the refusal in production (`RDP-E022`, with `AGT-E014`) and opens the sessions in development, NTLM admitted; the script declares the name of the laboratory as a name of the machine for NTLM (`BackConnectionHostNames`) and requires SMB signing, which the agent reads on the real target. The complete Kerberos path (ticket obtained, channel authenticated) belongs to the laboratory (ADR-0025), on a target that is a member of a domain.

### 8. Where the agent cannot, the target closes by itself (2026-12-25)

**The case.** Three kinds of targets offer the agent neither Kerberos nor port 445: those opened through a local account managed by LAPS, those that are behind the customer's RD Gateway, and the machines joined to Entra ID only ([ADR-0049](0049-acces-aux-parcs-windows-existants.md)). Section 7 refuses them in production.

**The decision.** The administrator can declare, **resource by resource**, that the target closes its sessions itself through the policy of section 5:

```console
$ ostena core resource session-end pc-compta windows     # back: … ostena
```

The agent then no longer opens a management channel for this resource, neither before nor after the session (`rdp.session_end_by_target` at each session). The rest does not change: pinned certificate, NLA, Restricted Admin.

**What the core does instead.** Between the cut and the closing by Windows, the session still exists, and the next connection on this account would take it over. The core therefore refuses the access to any **other** person (`ACC-E014`):

| Previous session, of another person | Wait |
|---|---|
| open | until its end |
| ended normally | 2 minutes after the core learns of it |
| ended by an error | 5 minutes: the target must first notice the cut |
| without a report from the agent (agent disappeared) | until the maximum duration of the session, then 5 minutes |

- The same person finds only their own windows again: they do not wait.
- The account is compared without its domain, and the machine by its address **and** its DNS name: two resources of a same machine wait for each other. A machine registered under an address here and under another name there, without a common DNS name, is not recognised.
- The check is made at the request then again at the opening, under a lock per account: two people do not get through together.
- A farm keeps the closing by the agent: its machines are members of a domain.

**What this does not guarantee.** Ostena cannot check that the policy is in place. Without it, the session stays open and the next person could take it over after the wait. This is the accepted risk, limited to the declared resources and written in the audit (`resource.session_end_set`, granting). Likewise, a session opened outside Ostena on this account would be taken over: reserve the account for the bastion.

**Rejected**: admitting NTLM on port 445 for the LAPS accounts. It would serve only one of the three cases, and would reopen the relay that section 7 closes.

## Consequences

- Two successive sessions on the same target account no longer have anything in common: a Restricted Admin session can no longer inherit a delegated password nor the windows of another administrator. The CI test checks it on a real Windows target with **a single account** for both modes (delegation then Restricted Admin), and checks that a session left disconnected is closed before the next connection; the workaround "one account per mode" is removed.
- A session opened on the same account outside Ostena (console, other machine) blocks the access through the bastion (`RDP-E018`) instead of being taken over. This is intended: the takeover would disconnect that user and give their session to another.
- What the user leaves open in their session is lost at the end: there is no longer any resumption of an interrupted session. A reconnection after a cut of the browser opens a new session.
- The connection adds a list of the sessions by RPC (a few round trips to the target); the closing of a session left behind, which is rare, takes one to a few seconds.
- **Debian agent: no RDP in M2** (section 4, decided); the [MS-TSTS] client over SMB 2 comes after M2.
- The Windows agent needs a flow to port 445 of the targets, in addition to 3389, admitted by the rules of the scope control.
- **In production, the RDP targets are members of a domain**, registered by their DNS name, and require SMB signing (section 7).
- The test on a single account revealed a defect of the transport, fixed with this decision: the clear bytes of TLS were emptied only after a whole TCP read; beyond 16 KiB retained, the next read failed and the loop took the error for an end of the session by the target. The graphical burst that follows the logon thus closed sessions of the CI intermittently. They are now emptied after each batch of records (unit test of the transport).

### Known limits

- **Kerberos of the channel**: the agent proves that a ticket for `cifs/<name>` is obtained, in the logon session that serves the channel, before opening it; it does not observe the package that the SMB client of Windows then negotiates. With a ticket in cache, Windows chooses Kerberos; the SMB signing required by the target closes the remaining relay. The policy "restrict NTLM: outgoing traffic" on the Windows agent is recommended in addition.
- In CI, the target is the machine of the agent (loopback), outside a domain: the Kerberos path is proved there only by its refusal. The laboratory (ADR-0025) must cover a remote target that is a member of a domain (ticket obtained, channel opened, signing required).
- The correspondence between a session and the account is made on the names: without a domain in the account, a homonym of another domain is treated as the account (one closing too many of a disconnected session, or one refusal too many), never the reverse.
- The sessions opened by an agent stopped abruptly stay disconnected until the limit of the policy of the target (section 5), or until the next connection on the account, which closes them.

### Points settled (2026-11-27)

1. **Debian agent**: RDP refused in M2; [MS-TSTS] client over SMB 2 after M2 (section 4).
2. **Management channel**: DNS name verified by the scope control, Kerberos required (NTLM refused in production), SMB signing required and checked (section 7).
