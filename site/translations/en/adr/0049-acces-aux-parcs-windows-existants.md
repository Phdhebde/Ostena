<!-- source: 941a093500dc -->
# ADR-0049: Access to existing Windows estates (LAPS, upstream RD Gateway, Entra ID)

- **Status**: Proposed; sections 1 (LAPS, line 15a), 2 (upstream RD Gateway, line 15b) and 3 (Entra ID, line 15c) implemented
- **Date**: 2026-12-25
- **Scope**: milestone M5, line 15 of [plan-m5.md](../plan-m5.md)
- **Complements**: [ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md) (RDP driver), [ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md) (closing of the Windows sessions), [ADR-0038](0038-coffre-fort.md) section 10 (source of the secret)

## Context

Many Windows estates already entrust the password of the local administrator to **Windows LAPS**: each machine draws its own, changes it on its own and writes it in the directory. Copying this password into a file of the agent or into the vault does not work: it is out of date at the next change.

The bastion adapts to what exists: it reads the password where LAPS keeps it, at the moment when it needs it.

## Decision

### 1. Reading the password of Windows LAPS

**A third source.** The secret of a resource account comes from the agent (`local`), from the vault (`vault`) or from LAPS (`laps`):

```bash
ostena core account source administrateur laps --resource srv-01
```

**The agent reads, the core sees nothing.** The core only says "LAPS" in the parameters of the session. The agent reads the directory at **each** session, over LDAPS, and keeps no copy of it afterwards. The core chooses neither the directory nor the reading account: both are in `[agent.rdp.laps]`. A compromised core therefore cannot send the reading account elsewhere.

**No fallback.** An account declared in LAPS never uses the file of the agent, even if the directory does not answer. An automatic fallback would revive an old password forgotten on the disk.

**For whom.** LAPS keeps the password of **a local account of a machine**. The source is therefore reserved for:

| Condition | Why |
|---|---|
| RDP | the only protocol where the agent plays a Windows password |
| Restricted Admin mode | the password does not leave the agent |
| DNS name of the target in the inventory | it is what finds the computer in the directory |
| outside a farm | the redirection would lead to another machine, hence to another password |
| account without a domain (neither `\` nor `@`) | a domain account is not managed by LAPS |

`ostena core account source` refuses an account that does not meet these conditions. The core checks them again at each session (`INV-E011`), because the settings of the resource can change, and the agent a third time (`RDP-E017`).

**Which computer.** The agent searches for the computer whose `dNSHostName` is the DNS name of the target. Zero or several answers: the session is refused. LAPS also says which account it manages: if it is not that of the session, it is refused.

**Which attribute.** `msLAPS-EncryptedPassword` if it is present, otherwise `msLAPS-Password` ([MS-ADA2]). If the encrypted attribute is there but does not decrypt, the session is refused: the attribute in clear is not tried.

**Decryption.** It is Windows that decrypts (DPAPI-NG, `NCryptUnprotectSecret`), under the identity of the service of the agent. This identity must be in the group that the LAPS policy authorises to decrypt. No cryptography is added to the product. To obtain the key, Windows itself reaches a domain controller, as for any service of the domain: this exchange does not go through the scope control of Ostena.

**The reading account.** Its password is placed like that of a resource account (`ostena agent rdp-secret set`). It needs only to read these attributes. The agent refuses to use it to open a session.

**The network.** The domain controllers are named in the configuration, never discovered. Each one is resolved and pinned by the scope control at each reading, then proves its name by its certificate. The TLS profile is that of the directories ([ADR-0009](0009-choix-cryptographiques.md)): TLS 1.3, TLS 1.2 as an option (`CFG-P021`).

**Audit.** `target_account.custody_set` and `access.session_opened` carry `custody` = `laps`.

**Rejected**:

- the old LAPS (`ms-Mcs-AdmPwd`), which Microsoft no longer develops;
- the history of the passwords and the DSRM password of the domain controllers, which serve disaster recovery;
- forcing a change after the session: it requires a right to write in the directory. The LAPS policy can already do it itself after use (*post-authentication actions*).

**Limit in production.** A local account has no Kerberos: it authenticates in NTLM, admitted in Restricted Admin (`[rdp] ntlm_fallback`). But the agent also closes the Windows session through a management channel where NTLM is refused in production ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 7). **A session through a LAPS account is therefore refused there by default (`RDP-E022`)**, as for any local account. It opens when the resource is declared as closed by Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8).

### 2. Going through the customer's RD Gateway

Some servers can be reached only through the **RD Gateway** that the customer already has. The agent can use it: it becomes a client of it, instead of opening a direct connection.

**Everything is in the configuration of the agent.** Each gateway is a table `[[agent.rdp.gateways]]`: name and port, account of the agent, authorities, and the **networks** that it serves. It is a routing table: the address of the target, once pinned by the scope control, designates the first gateway that covers it. A target that none covers is reached directly. The core knows nothing of the gateways: no migration, no new message, and a compromised core cannot designate one.

**No fallback.** A covered target is never tried directly if the gateway does not answer or refuses: `RDP-E039`, with the cause.

**What the gateway sees.** Encrypted bytes. TLS and CredSSP are played end to end between the agent and the target, as without a gateway: same pinning of the certificate, same Restricted Admin. The gateway sees neither the password nor the screen.

| Subject | Choice |
|---|---|
| Transport | HTTPS then **WebSocket** only ([MS-TSGU] section 3.3.5). Neither the two HTTP connections, nor RPC over HTTP, nor UDP |
| Authentication | HTTP *Negotiate* with **Kerberos only**, service `HTTP/<name>`, KDCs configured and pinned from `[[agent.rdp.kerberos]]`. NTLM is never sent |
| Channel binding | the ticket is bound to the certificate of the gateway (`tls-server-end-point`, RFC 5929): it is of no use elsewhere |
| TLS | the profile of the directories, which the agent already uses (LAPS): TLS 1.3, RSA certificates admitted, TLS 1.2 as an option per gateway (`CFG-P021`, logged). Windows Server 2016 and 2019 do not offer TLS 1.3 |
| Scope | the gateway is resolved and pinned at each session, like a KDC; so is the target, before choosing the route |
| Name of the target | its **pinned address** (by default), so that the gateway reaches exactly what the scope admitted. `target_by = "name"` sends the DNS name, for the RAP policies that designate computers of the directory: the gateway then resolves by itself, and it is the certificate of the target that proves it |
| Redirections of a farm | each host designated follows the same table |
| Clipboard, drives | what the policy of the gateway forbids is also forbidden in the session |

**The account.** It is specific to the agent, placed by `ostena agent rdp-secret set`, and opens no session. The log of the gateway therefore shows this account, not the person: it is the audit of Ostena that names them.

**Defect found in `sspi`.** The copy in `third_party/sspi` wrote the channel binding option on two bytes instead of four ([MS-KILE] section 3.2.5.8), and an MIT acceptor refused the ticket. It is fixed ([ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md), section 13).

**Rejected**:

- the message to accept (*consent message*): nobody is there to accept it on behalf of the agent. A gateway that requires it refuses, and the error says so;
- reauthentication during a session: the agent does not announce it, and a gateway that asks for it anyway cuts the session;
- Windows Server 2012 R2, without a WebSocket transport and out of support.

**Limit in production.** The agent closes the Windows sessions through port 445 of the target ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md)), which the RD Gateway does not carry. A target behind a gateway is therefore admitted in production only if its port 445 is open from the agent. Otherwise it is refused, unless the resource is declared as closed by Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8).

**Audit and logs.** The agent writes `rdp.upstream_gateway_joined` (gateway, account, target, what is forbidden), `rdp.upstream_gateway_lost` and `rdp.upstream_gateway_failed`. The audit of the core does not carry the gateway, which it does not know.

### 3. Opening a machine joined to Entra ID (RDS AAD Auth)

A Windows machine joined to Entra ID, without a domain, knows neither Kerberos nor a domain account. Windows then accepts a token of Entra ID in place of a password ([MS-RDPBCGR], section 5.4.5.4). Requirements of Microsoft: Windows 10 20H2, Windows 11 or Windows Server 2022, with the updates of October 2022.

**The person authenticates themselves with Microsoft.** At the opening, the portal offers them a button "Open the Microsoft page", in a separate window. The second factor and the conditional access of the customer therefore apply to each session, and no password is entrusted to Ostena. Keeping a refresh token or an Entra ID password in the agent was rejected: it would be a lasting secret that bypasses the second factor.

```text
agent      creates the RSA-2048 key of the connection, the PKCE verifier and the state
agent   -> page       SignIn frame: the address of the Microsoft sign-in page
page    -> Microsoft  the person signs in (separate window)
Microsoft -> page     /signin.html#code=…&state=…  (in the fragment: the core does not see it)
page    -> agent      SignInAnswer frame: the code and the state
agent   -> Microsoft  exchanges the code (PKCE) for a token bound to the key
agent   -> Microsoft  asks for a nonce, at each connection to the machine
agent   -> machine    pinned TLS, then the signed assertion (token, nonces, public key)
```

| Subject | Choice |
|---|---|
| Activation | disabled by default. It takes `[agent.rdp.entra]` on the agent **and** `--rdp-mode entra` on the resource |
| Application | the one that the customer registers in their tenant, public client with PKCE (S256). No application secret |
| What goes through the page | a single-use code, unusable without the PKCE verifier, which does not leave the agent. Neither the page nor the core sees the token |
| Account | the inventory names it (`prenom.nom@client.example`). The agent compares the name, the tenant and the application of the identity token received with the token, directly from Microsoft: another person is refused |
| Key | RSA-2048, `RS256`, one per session, in memory, erased afterwards (accepted deviation of [ADR-0009](0009-choix-cryptographiques.md)) |
| Machine | certificate pinned or verified by the PKI, as elsewhere, **before** the assertion is sent. No fallback to NLA nor to TLS alone |
| Name | the DNS name of the resource, which must be that of the machine in Entra ID. An IP address is refused |
| Closing of the sessions | the agent cannot close them without a password: the resource must be declared as closed by Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8), otherwise it is refused |
| Network | the agent reaches `login.microsoftonline.com` (or the national cloud configured) over HTTPS: TLS 1.3, authorities given by `ca_bundle`, TLS 1.2 as an option (`CFG-P021`). No redirection followed |
| Native clients | refused (`ACC-E015`): the sign-in with Microsoft is played in the portal |
| Delay | three minutes to sign in with Microsoft, then the usual delay |

**Errors.** `RDP-E041` covers the sign-in with Microsoft, with its cause; `RDP-E003` a machine that does not offer RDS AAD Auth; `RDP-E005` a machine that refuses the assertion.

**Audit and logs.** The mode `entra` is written in the audit with the resource. The agent writes `rdp.entra_signed_in` (account, identifier of the object of the person, machine), and `rdp.entra_failed`. Neither the code, nor the token, nor the complete address appears in them.

**Rejected**: the account manager of Windows (WAM), which would use the identity of the machine of the agent; the device code, which conditional access policies often forbid because it lends itself to phishing.

## Consequences

- Migration `0052_laps_source`, reversible as long as no account is in LAPS.
- An earlier agent refuses the session of a LAPS account (`RDP-E017`): update the agents before declaring the first account.
- The availability of the domain controllers becomes necessary to these sessions. The reading is bounded (5 s by default), shared between the controllers declared.
- **Not played**: the reading on a real Active Directory with Windows LAPS. The trials use a test directory over LDAPS and the example of the Microsoft documentation; the DPAPI-NG decryption is tried on Windows with a secret encrypted for the account of the trial, without a domain.
- The upstream RD Gateway adds a TLS connection and a ticket request at the opening, and a relay per session: to be counted in the delay `connect_timeout_secs`.
- **Tried**: the protocol against the RD Gateway of Ostena and against forged answers; the ticket against a Samba domain controller and an MIT Kerberos acceptor (`tests/kerberos/gateway-ticket.sh`), accepted with the right channel binding, refused with another. **Not played**: a real RD Gateway of Windows Server.
- Migration `0056_rdp_entra`: the value `entra` of the RDP mode, reversible as long as no resource uses it. Version 5 of the frames of the portal (`SignIn`, `SignInAnswer`); an older page is refused with a clear message.
- An Entra ID session depends on Microsoft online: an outage or the absence of the Internet prevents it. A LAPS account (section 1) then remains possible on the same machine, declared as another resource.
- **Not played**: a real Entra ID tenant and a real joined machine. The trials use a token service and a test target, written from [MS-RDPBCGR].
