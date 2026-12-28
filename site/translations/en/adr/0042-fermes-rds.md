<!-- source: dc74bbe68867 -->
# ADR-0042: RDS farms and redirection by the Connection Broker

- **Status**: Proposed
  - PR 6 (milestone M4, work package L13a): decoding of the redirection and following to a declared member of the farm, in `ostena-rdp`.
  - PR 6b (milestone M4): declaration of the members in the inventory of the core, sending to the agent and final host in the audit chain (section 7).
  - PR 18 (milestone M4): access licences per farm (section 8). The farm of the laboratory remains to be done.
- **Date**: 2026-12-23
- **Amends**: ADR-0019, section 4: the RDS licence is kept by the agent, not by the core (section 8)
- **Complements**: ADR-0019 (RDP driver), ADR-0005 (scope), ADR-0026 (Windows sessions of the targets)

## Context

In an RDS farm, the client connects to an entry point (the Connection Broker, a session host, a load balancer) that answers with a *Server Redirection PDU* ([MS-RDPBCGR] 2.2.13): "reconnect to such a host, to such a session". The agent refused it (`RDP-E013`): no session succeeded on a farm.

Following it means letting a **piece of data received from the target** choose where the secret of the account goes. A compromised entry point could designate a host of its own, an internal address or the metadata service of a cloud. The PDU also carries an account name, a password and a certificate, which do not come from the inventory.

Constraints: the scope control applies to every address contacted; the certificate is validated before any credential; the NTLM and Restricted Admin rules (ADR-0009, ADR-0019) are not lightened at the second hop; a target without a farm keeps the current behaviour; the establishment delay remains single.

## Decision

### 1. A farm is declared, it is not discovered

The session parameters (`RdpSessionParams`) receive an optional field `farm`:

```json
"farm": {
  "members": [
    { "name": "rdsh1.corp.example", "certificate_sha256": "…" },
    { "name": "rdsh2.corp.example", "certificate_sha256": "…" }
  ],
  "load_balance_info": "tsv://MS Terminal Services Plugin.1.Admins"
}
```

- `members`: from 1 to 64 DNS names, without a duplicate. Their port is that of the target. In `pinned` mode, **each** member has its fingerprint, otherwise the session is refused before any contact (`RDP-E017`); in `pki` mode, the name is enough.
- `load_balance_info`: optional, presented as a routing token at the **first** connection. A Broker that serves several collections needs it to know which one is requested; it is the `loadbalanceinfo` line of an `.rdp` file.
- **Without `farm`, nothing changes**: the agent does not announce the redirection (*Client Cluster Data* absent) and refuses it (`RDP-E013`).

The list arrives through the same channel as the fingerprint of the target (mTLS tunnel, `session_params`), with the same trust. The entry point is not a member automatically: if it is also a session host, it is declared.

### 2. Decoding

`ostena_rdp::redirect` decodes both forms: *Enhanced Security* (2.2.13.3.1), the only one expected since the agent requires NLA, and unencrypted *Standard Security* (2.2.13.2.1). A form encrypted by the standard RDP security is refused.

`ironrdp-pdu` 0.11 has a decoder of this PDU, but it is not used: it copies the password into an ordinary `Vec`, and the connector, which calls it, logs the other fields in `debug`. Ours reads the bytes in place, without ever copying the password, and takes the PDU **before** the connector. It is stricter: I/O channel only, bounded strings with a single, final null character, 32 addresses at most, declared length equal to the fields apart from the padding. The encoder of `ironrdp-pdu` serves as an independent reference in the property tests.

**The password of the PDU (`LB_PASSWORD`) is never read nor used.** The specification asks to pass it on to the designated host. It is an assumed deviation: it serves a client that no longer has credentials to present, whereas the agent plays CredSSP again with the secret of the account of the grant. Passing it on would make a secret chosen by the target go through the agent. The PDU is erased from memory once read; the internal buffers of TLS are not covered. Likewise:

- **account and domain** (`LB_USERNAME`, `LB_DOMAIN`): ignored, the account is that of the grant;
- **certificate** (`LB_TARGET_CERTIFICATE`): ignored, the expected certificate is that of the inventory;
- **GUID and encrypted password**: ignored, they serve RDSTLS, which the agent does not offer (NLA only);
- **`TsvUrl`**: ignored, specific to Windows Server 2008 R2.

### 3. Where a redirection leads

1. **The member** is designated by `TargetFQDN`; failing that by `TargetNetBiosName`, compared with the first label of the members; failing that by an address that only one member has. A name that is present decides alone: a foreign name accompanied by the address of a member is refused. No member, several, or no host designated: `RDP-E036`.
2. **The address** comes from the name of the member, resolved once by the scope control and pinned (ADR-0005), never from the PDU alone. If the PDU gives addresses, the agent takes that of the member that appears in it; if there is none, it refuses. Address outside the scope, floor (loopback, metadata), unknown name, disagreement: `RDP-E037`.
3. **The routing token** (`LoadBalanceInfo`) is presented as it is in the X.224 request, in place of the cookie. It must fit in 238 printable ASCII characters. Without an address in the PDU, the connection goes back to the same server, which routes by the token (1.3.8): the member must then be named, because it is **its** certificate that is required behind the balancer.

### 4. The second connection is a connection like any other

The agent closes the connection, then plans everything again for the member, through the same code as for a target: TCP, TLS, validation of the certificate (fingerprint of the member, or PKI with its name), then CredSSP with the SPN `TERMSRV/<member>`. The choice between Kerberos, NTLM and Restricted Admin goes through the same rule again; a member that does not announce Restricted Admin is refused (`RDP-E008`). **No credential leaves for a host whose certificate is not validated** (`RDP-E001`).

- **Session requested**: `RedirectedSessionID` carries the identifier of the PDU. The identifier 0 is not announced as valid: it would designate the console session, not a new session.
- **ADR-0026**: the sessions of the account are closed on each host before connecting to it, and the Windows session is closed at the end of the session on the host where it lives. A Broker readily leads back to a session left disconnected: the agent closes it and asks for a new one, it does not attach to it.
- **Licences**: the agent keeps over the whole farm the client identity derived from the target, and presents to each host the last licence received. It is kept from one session to the next (section 8).

### 5. Bounds

- At most **3 redirections** per session, and never twice the same (host, session and token): `RDP-E038`. An entry point that designates itself is followed once if it is a member, and cut if it does it again.
- A single establishment delay for the whole (`RDP-E015`).
- A redirection received **after** the opening of the session remains refused (`RDP-E013`), even with a farm: the browser or the native client is already linked to the channels of the first connection.

### 6. Codes and events

| Code | Case | Event |
|---|---|---|
| `RDP-E013` | redirection without a declared farm, or session already open | `rdp.target_refused` |
| `RDP-E036` | designated host not a member of the farm, ambiguous or absent | `rdp.redirection_refused` |
| `RDP-E037` | address of the member refused by the scope, or other than the one designated | `rdp.redirection_refused` |
| `RDP-E038` | redirection repeated, or more than 3 | `rdp.redirection_refused` |

`RDP-E035` belongs to the core. A malformed PDU is an invalid sequence (`RDP-E012`). Each redirection followed emits `rdp.redirected` in the journal of the agent (member, address, session, presence of an ignored password). The connection report (`ConnectReport`) carries `redirected_to`, and a phase `redirection` measures the time spent before the last connection.

### 7. Connection to the core (PR 6b)

1. **Inventory** (migration 36): table `rdp_farm_member` (`resource_id`, `name`, `certificate_sha256`), primary key `(resource_id, name)`, and column `resource.rdp_load_balance_info`. The name is stored normalised, in lower case and without a final dot: a constraint checks it, and the key does not need `lower(name)`. The service can add and remove a member, and modify only its fingerprint.
2. **Declaration**: `ostena core resource farm add`, `remove`, `list` and `load-balance-info`. Each change locks the row of the resource: the bound of 64 members and the rules below hold against two simultaneous commands, and an access decision reads a whole farm.
   - The name goes through the parser of the scope control: DNS name mandatory, never an address, `localhost` or a numeric form. A short name is refused if the policy pushed to the group does not admit it. The core resolves no name: the agent keeps the last word (`RDP-E037`).
   - **A resource with a pinned certificate requires the fingerprint of each member.** The core does not know the validation mode of the agents: it judges by the fingerprint of the resource. An agent in `pinned` mode that received a member without a fingerprint still refuses the session (`RDP-E017`).
   - Replacing a fingerprint (renewed certificate) requires `--replace`; without it, a member already declared is refused.
   - The load balance information requires at least one member, and goes with the last one.
3. **Audit of the changes**: `rdp_farm.member_set` and `rdp_farm.load_balance_info_set` are granting (they open one more host to the secret of the account), `rdp_farm.member_removed` is protective (ADR-0012). The members decide no access: the history of the rights (ADR-0040) does not keep them, the audit chain does.
4. **Access decision and tunnel**: the members are read with the resource and leave in `RdpTargetParams.farm`, in the form of section 1, for both doors (portal and native client). The field is omitted without a member. A change holds for the following sessions; removing a member does not cut those that are open on it.
5. **Final host**: the agent returns in its report (`session_closed`, field `redirected_to`) the last member reached, in the spelling of the inventory. The core records it in `access.session_closed`, written in the transaction that closes the session, with `redirected_to_declared`: true if the host is a member of the farm at that instant. **False** means that the member was removed during the session, or that the agent is not trustworthy; the core also reports it in its journal (`access.session_redirected_undeclared`). It does not keep the host silent: an auditor must see it. Without a redirection, both fields are absent.
   - The name is bounded and checked (form of a DNS name, 253 bytes) at the sending and at the reception. The agent sets aside an invalid name and sends the report without it (`agent.report_host_invalid`): a refused report would cut the tunnel at each resending.
   - If the opening fails **after** a redirection, the report carries only the reason; the host is in the journal of the agent (`rdp.redirected`).

**Mixed versions.** The order remains: the core, then the agents, then the first farm.

| Case | Effect |
|---|---|
| Earlier agent, resource without a farm | nothing changes |
| Earlier agent, resource with a farm | session refused (`RDP-E017`): the driver refuses an unknown field |
| Earlier agent, report without `redirected_to` | accepted |
| Queue of reports written by an earlier agent | read again by the new one |
| Agent brought back to an earlier version | queue read again, unless it contains a report with a redirection: it is then set aside and the loss declared (`agent.reports_lost`) |
| Core brought back to an earlier version, report with a redirection waiting | the old core refuses the message and cuts the tunnel at each resending: let the agents empty their queue before going back |

**Limits.** The API and the portal do not show the farms: they are managed through the CLI of the core, like the other RDP settings of a resource. The instructions, flows and DNS included, are in [core-installation.md](../exploitation/core-installation.md) ("RDS farms").

### 8. Access licences (PR 18)

A session host asks for a client access licence ([MS-RDPELE]). In "per device" mode, a client that does not present its own asks for another one at each session.

1. **The agent keeps it, not the core.** ADR-0019 planned for the core; nothing had been built there. The licence is bound to the hardware identity that the agent derives from its own key: it is of no use to any other agent. Keeping it on the spot avoids a message of the tunnel, a migration and one more secret in the database. An agent reinstalled with a new key is a new device, and asks for another one.
2. **One licence per farm**, that is per entry point: the client identity (name and hardware identifier) is that of the entry point, the same on all the members. A target without a farm follows the same rule. The licence is presented only to a server that asks for the same issuer (*scope*), the same company and the same product; the version is not compared, the server upgrades an older licence itself.
3. **File**: `rdp_licenses/<HMAC of the name>.lic` in the state folder, created with its final permissions (`ostena-platform`), replaced in one go. It is sealed by an HMAC-SHA-256 under the identity key, which covers the name of the farm. Bounds: 16 KiB per licence, 1 KiB per field, 256 files; beyond that, the oldest goes. The licence is not encrypted: it is of use only with the identity of the agent, whose key is in the same folder.
4. **An unusable file counts as absent**: missing, truncated, altered, of another farm, of another agent or unreadable, it is ignored and the session asks for one. An impossible write costs only the keeping; it is done apart, without holding back the session.
5. **Refusal.** If the server refuses the licence presented, closes the connection or stays silent for more than 4 s, the agent starts again **once**, without a licence, to the same host and with the same checks (scope, certificate, CredSSP, ADR-0026). It presents none for the rest of the session. A licence refused by an answer is deleted at once. Without an answer, it is deleted only if the connection without it succeeds: the failure can come from the network. A refusal without a licence presented is final (`RDP-E010`), as before.
6. **Never logged.** `ironrdp-connector` writes the licence PDUs, and the keys that protect them, at the levels `debug` and `trace`: the agent cuts these traces during its licence steps. The errors remain logged.

A licence opens no access: its events go to the journal of the agent, not to the audit chain.

| Event | Case |
|---|---|
| `rdp.license_kept` | licence issued or renewed, kept |
| `rdp.license_refused` | licence presented refused, new connection without it (`answered`: the server answered) |
| `rdp.license_dropped`, `rdp.license_drop_failed` | refused licence deleted, or not |
| `rdp.license_file_ignored` | unusable file |
| `rdp.license_not_kept` | impossible write, or licence empty or out of bounds |

The connection report carries `license_presented` and `license_issued`, and a phase `license_retry` measures the refused connection.

## Consequences

- An RDS farm becomes accessible through both doors, portal and native client, which share `RdpDriver::connect`, without the target being able to choose a host outside the inventory.
- Adding a host to the farm requires declaring it in Ostena. This is intended; in `pki` mode, only the name has to be typed. In `pinned` mode, renewing the certificate of a host also requires a command.
- The host where a session lived can be read in the audit chain, without the journal of the agent.
- A session on a farm opens two connections and plays CredSSP twice. A closing of sessions (ADR-0026) is added per host.
- A refused licence costs one more connection, only once.
- No new dependency. `ostena-rdp` now depends on `ostena-platform` on all the systems, for its private files.

### What the tests prove, and what only a real farm will prove

The test server plays the entry point and two hosts on three addresses of the loopback, through a real scope control. Covered are: following to a member through both doors, host that is not a member, address outside the scope or of metadata, wrong certificate (pinned and PKI) without any byte of CredSSP, loops, redirection to oneself, tokens, sessions of ADR-0026, global delay. CredSSP goes through NTLM there. The decoder has its fuzz target (`rdp_redirection`).

The licences go through a simulated server: issuance, presentation to another member, renewal, refusal, silence, cut, altered files, log. **No trial has taken place with a real licence server.** The fields received and the file have their fuzz target (`rdp_license_file`).

The farm of the laboratory is not built: the current laboratory has neither the RDS role, nor machines for a Broker, two hosts and a licence server. Remaining to be checked there:

- that the Broker sends its redirection during the opening, before the *Demand Active PDU*, and not after the opening;
- the fields actually filled in by Windows Server 2016 to 2025, and the form of the token of a balancer;
- that the host accepts the connection without the password of the PDU, and with the session identifier 0 not announced;
- Kerberos to the entry point (SPN of the name of the farm) then to the member;
- **Restricted Admin on a farm**: these sessions are administrative and the Broker might not redirect them; the delegation with Kerberos would then be the only useful mode;
- the closing of the sessions (ADR-0026) on the entry point: behind a farm name spread over several machines, the management channel can fail and have the session refused. Nor does the agent check, after a redirection, that no session remains on the entry point;
- the access licences, issued by a real licence server, in the per-device and per-user modes. Two defects of `ironrdp-pdu` 0.11.0, to be reported upstream, are to be watched:
  - the answer to the platform challenge begins with 8 null bytes too many, and its own decoder refuses it: a strict server could issue **no** licence (`RDP-E010`). The simulated server does not check this answer;
  - an issued licence, cut after its issuer, makes it panic. Only a target with a validated certificate can send it; the panic costs only the session (`RDP-E099`).
