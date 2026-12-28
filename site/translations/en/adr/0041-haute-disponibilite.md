<!-- source: 0b373327383c -->
# ADR-0041: High availability, pair of core nodes

- **Status**: Proposed
  - PR 5 of the [M4 plan](../plan-m4.md) (work package L15, requirement NF-04): trial and decision.
  - PR 12a (`pair-relay`), 2026-12-23: relay, `[pair]`, pair certificates, transfer of the keys, preparation of PostgreSQL and "alone" mode delivered; see [State after PR 12a](#state-after-pr-12a). No failover.
  - PR 12b (`core-two-nodes`), 2026-12-24: active or passive core, activation barrier, term, `promote` and `rejoin`; see [State after PR 12b](#state-after-pr-12b), which specifies sections 3 and 4. **Failover by command only.**
  - PR 12c (`agent-addresses`), 2026-12-24: lists of addresses, term kept by the agent, versions of the messages, `GET /api/v1/health`; see [State after PR 12c](#state-after-pr-12c).
  - PR 12d (`pair-witness`), 2026-12-24: witness and automatic failover; see [State after PR 12d](#state-after-pr-12d), which specifies sections 3 to 5.
  - PR 13a (`recording-copies`), 2026-12-24: recordings copied before the acknowledgement, catch-up, purge on both sides; see [State after PR 13a](#state-after-pr-13a), which specifies section 8.
  - PR 13b (`recording-handover`), 2026-12-24: segments, recording continued by the other core; see [State after PR 13b](#state-after-pr-13b).
  - PR 13c (`desktop-grace`), 2026-12-24: grace of the native RDP and VNC desktops, session frozen instead of cut; see [State after PR 13c](#state-after-pr-13c).
  - PR 14a, 14b, 14c (`web-session-handover`), 2026-12-24: resumption of the portal sessions, terminal, desktops, web applications; see [State after PR 14](#state-after-pr-14), which specifies section 9.
  - Implementation: PR 12 (`core-two-nodes`), PR 13 (`recording-handover`), PR 14 (`web-session-handover`), PR 22 (`signed-updates`).
- **Date**: 2026-12-23
- **Complements**: ADR-0008 (tunnel, reconnection), ADR-0011 (database, local socket), ADR-0012 (audit chain), ADR-0016 and ADR-0023 (recordings), ADR-0020 (portal), ADR-0032 (all-in-one installation)
- **Revisable choice**: witness on a third machine and `pg_auto_failover`, retained on 2026-12-23 so as not to give up criterion 4. The maintainer of the project can still decide otherwise; section 3 says what that would change and how the failover remains replaceable

## Context

Criterion 4 of milestone M4: abrupt loss of a core node, without an interrupted session, without a lost acknowledged audit record, with a single chain without a fork. Today, a core is alone. Its loss cuts all the sessions in 60 s at most, and the loss of its disk takes away the database and the recordings.

Constraints:

- in production, the core reaches PostgreSQL only through the local socket, in `peer` (`CFG-P014`, `CORE-E003`);
- all the cryptography of the product goes through `ostena-crypto`, no OpenSSL;
- offline operation; neither Python (hence no Patroni), nor a consensus written by the project;
- a native session survives the absence of the core only during its grace: 60 s by default, 300 s at most (ADR-0016), and even then, for SSH only;
- an isolated all-in-one node must pay nothing.

### What a core keeps for itself alone

Surveyed in `ostena-core` on 2026-12-23.

| State | Where | At the failover |
|---|---|---|
| Copy of the register of the agents, compiled policy, JWKS keys, preferred directory server | memory | read or computed again at start |
| Counters of attempts and of rate, connections per source, log budget | memory | reset to zero: one more window of one minute of attempts. The locking of the accounts, for its part, is in the database |
| "Best effort" queue of the audit (256 events) and counter of the losses | memory | **lost without a count** |
| Last head and recent records of the signer | memory | read again from the database; the check of what it has written itself starts again from zero |
| Tunnels, relays of the portal (`Relays`), sessions of the web applications (`AppSessions`), open readings of recordings | memory | lost: the agent reconnects, the portal does not (PR 14) |
| Transcripts in progress: decoder, open file, data key in clear, table of the resumptions | memory | lost: a resumption is refused (`REC-E002`), hence the session is cut (PR 13) |
| Recordings | **local disk** | absent from the other node (PR 13) |
| Keys and credentials, encrypted for the machine (TPM) | local disk | to be installed on each node (section 6) |
| Grants and consumed jti, sign-in sessions, `web_session` (digest of the cookie), SSO flows, replays of assertions, TOTP steps, position of the SIEM export (in the chain) | database | replicated |

**Tasks that must run on one node only**: listeners (tunnel, enrolment, sign-in, portal), signature of the heads and heartbeat, writing of the audit queue, SIEM export, timestamping, closing of the epochs, purge and erasure of the accounts, synchronisation of the directories, re-evaluation of the sessions and deadlines, renewal of the host certificates, sweeping of the web sessions, sealing of the interrupted transcripts.

Two defects found during this survey:

- `access.session_closed` is put in the in-memory queue **then** the report is acknowledged to the agent, which forgets it. A core killed between the two loses this record, and a new sending would write nothing since the row is already closed. This exists on a lone node too.
- The RDP and VNC recordings have **no** grace, native doors included: the loss of the core cuts these sessions at once. The plan counted only the portal.

### Trial

Linux machine with 4 cores, shared, Ubuntu 24.04, PostgreSQL 16.16, `pg_auto_failover` 2.1-2ubuntu0.1. Real instances on separate ports and sockets, one network namespace per node for the partitions, cut by `iptables`. The writer imitates the audit chain: advisory lock, reading of the end, addition of the next seq; a seq is noted only once acknowledged.

**Bare synchronous replication**, through Unix sockets in `peer`, without a TCP listener:

| Trial | Result |
|---|---|
| Addition, one connection | 0.47 ms with a synchronous replica, 0.23 ms without |
| Loss of the replica | the addition waits without a limit, the advisory lock remains held: **the whole chain stops**, and resumes as soon as the replica comes back. `statement_timeout` does not unblock the wait |
| `kill -9` of the primary under load (4 writers, 6 trials) | 0 acknowledged lost out of 402 to 1,148 depending on the trial, no gap |
| Manual promotion | 115 to 127 ms up to the first acknowledged write, once the command is launched |
| Former primary restarted as it is | **two primaries**. As long as the replica is required, the former one acknowledges nothing. But the blocked write is already in its local journal |
| Synchronisation lifted by hand on the former one | **fork**: the seq 1149 and 1150 exist on both sides with different contents |
| Wait cancelled (`pg_cancel_backend`) | the write is committed and visible locally without being replicated |
| Return of the former one by `pg_rewind` | 0.4 to 0.6 s on a tiny database; the dead branch disappears |
| Setting `synchronous_standby_names` | specific to each instance: set after the base copy, it was missing on the promoted replica |

**`pg_auto_failover`**, one witness and two nodes:

| Trial | Default settings | Tightened settings (below) |
|---|---|---|
| Primary killed, writes interrupted | 52.4 s | 13.2, 18.4 and 18.5 s |
| Primary isolated from the witness and from the replica: former stopped / new one written | 51.0 s / 56.3 s | **11.0 s / 22.4 s** |
| Acknowledged lost; acknowledged seq in duplicate | 0; 0 | 0; 0 |
| Replica killed | not measured | writes suspended for 1 s, then primary alone |
| Witness killed | not measured | no effect on the writes |
| Witness killed, then replica killed | not measured | writes stopped until the return of the witness; the primary steps down |
| Primary restarted during its isolation | not measured | PostgreSQL is **never** launched again as long as the witness is unreachable |

Tightened settings: check every 1 s, delay 2 s, 2 retries at 1 s, node declared lost after 6 s, resignation left to the primary 12 s, partition noted after 8 s, `wal_sender_timeout` and `wal_receiver_timeout` at 4 s.

What the trial revealed and that its default values hide:

1. **`wal_sender_timeout` is part of the safety.** Tightened without it (60 s by default), the isolated primary still believes it has a replica and **does not stop before the promotion**: two primaries coexist. Only the synchronous replication then prevented an acknowledged fork.
2. **Link cut between the two nodes only**, witness reachable from both: version 2.1 does not react. Writes blocked during the 40 s of the trial, until the return of the link. The documentation of the main branch describes a setting that deals with this case (`replication_stall_timeout`), absent from 2.1.
3. **Double failure** (witness and replica, then primary killed before the state is reconciled): no promotion, although the replica was sound. An operator is needed.
4. Host names are required: a Unix socket path is refused. PostgreSQL must therefore listen on TCP.
5. In its own encryption: TLS 1.3, P-256 and `TLS_AES_256_GCM_SHA384` negotiated, but TLS 1.2 remains admitted by default, and OpenSSL 3.0 knows no post-quantum hybrid group.

**TLS relay** (throwaway program in Python, which stands in for a relay of the product):

- replication from Unix socket to Unix socket: PostgreSQL without any TCP listener, synchronous replica, 0.9 to 1.1 ms per addition instead of 0.4 to 0.5;
- the whole of `pg_auto_failover` behind the relay, PostgreSQL and witness listening only on `127.0.1.x`: failover after a partition in 22.7 s, former primary stopped at 14.6 s, no loss, `pg_rewind` successful.

**What the machine could not show**: real power cut and loss of disk cache, latency between two sites, voluminous database, endurance over several days, clock drift, activation time of a real core, behaviour of the browsers and of the agents during the failover. The times above are those of a few trials, not guarantees.

**`pg_auto_failover`, state of the project**: written in C, PostgreSQL licence (permissive), without network access other than its nodes; it links `libpq`, hence OpenSSL. Version 2.2 packaged on [3 April 2025](https://ftp.postgresql.org/pub/repos/apt/pool/main/p/pg-auto-failover/pg-auto-failover_2.2-4.pgdg%2B1.changelog), rebuilt since. The PostgreSQL wiki ranks it among the extensions [abandoned for PostgreSQL 18](https://wiki.postgresql.org/wiki/PostgreSQL_18_Extension_Bugs) ("maintainer absent"), which is confirmed by a [reply of 8 December 2026](https://www.postgresql.org/message-id/DD2FEFAC-8238-4EE7-82FC-37F948613A1D%40yesql.se) on the list of the project. Its [documentation](https://pg-auto-failover.readthedocs.io/en/main/faq.html) nevertheless still evolves. The upstream repository was not reachable from the trial machine: the activity of the last months was not checked at the source.

## Decision

### 1. Active/passive, each core with its database

Two identical nodes each carry a core and a PostgreSQL. **The active core is the one whose local PostgreSQL is primary.** The other replicates the database and the recordings, and opens no listener to the clients nor to the agents.

- `CFG-P014` and `CORE-E003` do not change: the core still reaches its database through the local socket in `peer`. Only the replication passes from one machine to the other.
- **Two active cores rejected**: it would take a database on the network, sharing between cores the tunnels, relays, quotas and notifications, and the database would remain a single point. The gain (spreading the load) answers no requirement.
- A single primary gives a single writer of the chain and a single execution of each unique task, without a distributed lock.

### 2. Synchronous replication, and declared fallback

`synchronous_commit = on`, a synchronous replica named on both sides, checksums and `wal_log_hints` enabled. Nothing is acknowledged (to an agent, a browser, a SIEM) before the return of the `COMMIT`: what is acknowledged is on two disks.

When the replica is missing, the primary can continue only **alone**, and this passage is always decided and visible:

- with a witness, `pg_auto_failover` decides it (1 s in the trial) and retains that the absent one can no longer be promoted;
- without a witness, the writes wait, and the operations team launches `ostena core pair solo`. An automatic fallback would be dangerous: the replica would not know that it has fallen behind, and its promotion would lose acknowledged records.

"Alone", the guarantee of criterion 4 is suspended until the return of the replica: it is displayed, alerted and written in the chain.

The core never cancels a query waiting for the replication. The replication slot is bounded (`max_slot_wal_keep_size`), so that an absent replica does not fill the disk.

### 3. Failover: automatic with a witness, or by a command

| | With a witness (**recommended**) | Without a witness |
|---|---|---|
| Machines to supply | **three** | two |
| Loss of the active node | failover on its own, 13 to 23 s in the trial, plus the activation of the core | `ostena core pair promote`, at the pace of the operations team |
| Loss of the passive node | the active one continues alone | new accesses and writes stopped until `ostena core pair solo` |
| Criterion 4 | held, after PRs 13 and 14 | **not held**: no on-call duty acts safely in less than a minute |

**What the customer must supply.** The witness is a third machine, small (a PostgreSQL instance of a few tens of MiB, without any data of the bastion), in a third failure domain: another physical host, another power supply, and its own network if possible. On one of the two nodes, it would be of no use. It cannot be the machine of the vault: the witness connects to the nodes to check them, and the vault opens no connection to the bastion (ADR-0038). Nor a gateway agent, less protected than the core.

Two machines alone cannot distinguish "the other one is dead" from "I am cut off". Any automatic failover with two ends one day in two primaries. The product does not offer any.

**`pg_auto_failover`, under conditions.** It is the only candidate tried that respects the rules of the project, and it neither lost nor duplicated any acknowledged record. Its uncertain maintenance is the main risk of this ADR:

- it is limited to PostgreSQL 16, the only version delivered for a pair;
- the tightened settings above are set by the product, checked at start and replayed in CI; the order `wal_sender_timeout` < partition noted < loss declared + resignation left is verified;
- the version delivered is chosen in PR 12, after having replayed these trials on 2.2 and looked at the upstream activity at the source;
- **the core does not speak to it**: it reads only the role of its local PostgreSQL. Changing the tool, or coming back to the command, does not touch the core;
- if it is no longer corrected, the pair keeps the mode without a witness, and a new ADR chooses what follows before leaving PostgreSQL 16.

**This choice can be reviewed**, by the maintainer of the project or if the upstream stops. For this to remain inexpensive:

- both modes are delivered, and PR 12b (active or passive role, term) is finished and tried **without a witness** before PR 12d adds the tool;
- everything that knows `pg_auto_failover` (settings, installation, reading of its state) fits in PR 12d and in a single module; the core, the relay and the four barriers of section 4 do not depend on it;
- a pair with a witness goes back to the manual mode by a documented command, without redoing the database.

Without a witness, criterion 4 is no longer held and must be rewritten. That is not decided in silence.

**`ostena core pair promote`** (without a witness; `rejoin` is delivered by complete copy only, see [State after PR 12b](#state-after-pr-12b)) refuses if the other node still answers, displays the time of the last known synchronous state, then requires the operator to confirm by typing that the other machine is **switched off or unplugged**, and that it had not gone "alone". `ostena core pair rejoin` reintegrates the former node (`pg_rewind`, otherwise complete copy). No node becomes active again by itself after a failure.

### 4. Isolation of the former active node and chain without a fork

Four successive barriers. The first is enough against an acknowledged fork as long as nobody lifts it by hand; the following ones cover this case and reduce the time when two primaries coexist:

1. **Synchronous replication**: an isolated primary acknowledges no write.
2. **Stop of the isolated primary** by `pg_auto_failover`, before the promotion, and refusal to launch it again without the witness.
3. **Activation barrier of the core.** Before any listener and any sending, the active core takes a session lock in its database (a single core per database), refuses to continue if the synchronous replication is neither required nor lifted by a declared "alone" mode, then writes `core.node_activated` (node, term, PostgreSQL timeline, reason). This `COMMIT` succeeds only if everything that precedes it is replicated: an orphan local write, visible after a restart, can therefore be neither signed nor exported.
4. **Term** (`term`): the timeline of PostgreSQL, then a number drawn from the sequence `push_version` in the same transaction (the sequence alone is not enough, see [State after PR 12b](#state-after-pr-12b)), sent in `hello_ack`. The agent keeps the highest on its disk, like the version of the key set, and refuses a core with a lower term. A former active node wrongly launched again takes back no agent.

As soon as the core loses its lock, or its PostgreSQL stops or goes back to a replica, it closes listeners and tunnels in less than a second, writes nothing more and restarts as passive. A write blocked for 10 s closes nothing (the link between nodes alone can be at fault): it alerts and causes the new accesses to be refused.

**Limit.** An administrator of the database who lifts the synchronisation on an isolated node can manufacture a second branch. It shows: two heads of the same number, hence `AUD-E013` against an external head or the SIEM (`AUD-E026`).

**"Best effort" events**: at most 256 unacknowledged events can disappear with the memory of the node, without a count. `core.node_activated` carries `clean = false` after a stop that was not noted, which dates the possible loss. In return, `access.session_closed` becomes granting, written in the transaction that closes the session, **before** the acknowledgement given to the agent.

### 5. The link between nodes: a relay of Ostena

PostgreSQL encrypts with OpenSSL. The rule of the project forbids OpenSSL in its own code, not in PostgreSQL, already admitted as external software. But what passes here is the whole database of the bastion, over the network:

| | TLS of PostgreSQL | Relay of Ostena |
|---|---|---|
| Cryptography | OpenSSL of the system; TLS 1.3 to be imposed; no hybrid group in 3.0, hence a traffic captured today would be readable by a future quantum computation | `ostena-crypto`, profile of the tunnel: TLS 1.3, `SecP256r1MLKEM768`, AES-256-GCM |
| Network surface of PostgreSQL | port 5432 open between machines | none |
| Cost | nothing to write | a component to write and to test; about 0.5 ms per write in the trial |

**The relay is retained.** `ostena pair run`, unit `ostena-pair.service`, account `ostena_pair`, distinct from the core: it must run when the core is passive or stopped. TCP 8447, TLS 1.3 with the profile of the tunnel, certificate required on both sides. Each machine has a pair certificate signed by the root at the ceremony, and accepts only the fingerprints named in `[pair]`. One header byte chooses a destination among a fixed list (replication, witness, copy of the recordings): it is not a generic port forwarding, and this decoder has its fuzz target.

- **Without a witness**: from Unix socket to Unix socket. PostgreSQL keeps `listen_addresses = ''`. The role `ostena_repl` has only `REPLICATION`, reserved in `peer` to the account `ostena_pair`.
- **With a witness**: `pg_auto_failover` requires TCP. PostgreSQL then listens on the **loopback only** (`127.0.1.x`), and the relay does the rest. The local authentication there is SCRAM-SHA-256, passwords drawn at the installation, readable by the account `postgres` alone (replaced by `peer` and addresses `127.0.84.x`, see [State after PR 12d](#state-after-pr-12d)). **Deviation from ADR-0011, to be accepted**: SCRAM and local TCP for the roles of `pg_auto_failover`; the roles of the core remain in `local … peer`, and `pg_hba.conf` refuses them TCP. The encryption of PostgreSQL is disabled on the loopback; OpenSSL protects nothing on the network.

### 6. Keys and certificates

**Specific to each machine**: TLS key and certificate of the server (`core.tls_private_key`), pair key and certificate. The server certificate carries the name of the node **and** the common name of the portal; `ostena ca server sign` already accepts several names.

**Identical on both nodes**:

| Key | If it differed |
|---|---|
| Issuing CA | agents enrolled by one unknown to the other |
| Grants (`grant_signing_key`, `grant_hybrid_key`) | each failover would activate another key and would change the set pushed |
| Audit heads | the auditor would have two keys to follow; the chain allows it, without gaining anything from it |
| SSH CAs (users, hosts), CA of the RDP listeners | certificates refused after the failover |
| Master key of the recordings and previous ones | unreadable recordings |
| TOTP, HMAC of the commands, SIEM pseudonyms | second factors refused, fingerprints and pseudonyms not comparable |
| SAML, `.rdp` publisher, OIDC, LDAP and RADIUS secrets, keytab of the portal | federation failing |

**Transport.** A credential is encrypted for its machine: the `.cred` file cannot be copied. Node B creates an ephemeral hybrid envelope key (`ostena core pair keys request`). On A, `keys export` wraps all the keys for it (`ostena_crypto::hybrid`, P-256 + ML-KEM-768), after comparison of the fingerprint displayed on both sides. On B, `keys import` encrypts them again as credentials bound to its TPM and destroys the ephemeral key. The file can travel by any medium, the export is written in the chain, and no key goes through the relay nor through the database. A rotation follows the same path: B first, then A.

**Check.** The passive node compares its keys with those of the active one by their public identifiers (`kid`, keyed fingerprints of a constant), and its configuration field by field. A discrepancy alerts (`pair.mismatch`) before the failover, not during.

**Accepted security cost**: the secrets of the core are on two machines. Compromising the passive one amounts to compromising the active one; it is hardened and monitored likewise.

**Versions pushed to the agents.** Key set, policy and SSH trust come from the sequence `push_version`, replicated. A version is pushed only after its `COMMIT`: the new active node never has a lower one. At worst, the sequence jumps ahead, which the agents accept. A test checks it, killed between the activation of a key and the push.

### 7. Addresses

- **Agents**: `core_addresses`, a list of 1 to 4; `core_address` remains admitted alone. Same pinned root, name verified for each address. The agent first tries the last one that answered, then the others in parallel after 1 s. The passive node does not listen: the refusal is immediate; a dead machine costs the delay. The enrolment follows the same list.
- **`ostena login`**: same list in its `config.toml`, tried in order. An authentication refusal is never replayed on the other node.
- **Portal**: **a single name** for the two nodes, required by the cookie, WebAuthn, OIDC, SAML and Kerberos. Three ways to bring it to the active one, at the choice of the customer: a virtual address or a level 4 load balancer that queries `/api/v1/health` (recommended), or two addresses in the DNS. The load balancer does not terminate TLS. With the DNS alone, a dead node without a connection refusal makes the browser wait; this delay is to be measured in PR 14. The product does not supply a virtual address.
- **Native doors** (SSH, RDP, VNC, RD Gateway): on the agents, unchanged.

### 8. Recordings: two copies, then segments (PR 13)

**Two copies before the acknowledgement.** The active node writes the encrypted chunk, sends it to the passive one through the relay, and acknowledges to the agent only what both have written. The acknowledgement delays no display: it only frees the buffer of the agent. "Alone", the acknowledgement becomes local again. The passive node then catches up on the missing sealed files, checked by their SHA-256. It applies itself the purges that it reads in its replica, and both removals are noted before `removed_at`.

**Segments.** A sealed file is never opened again, and a data key serves only one file (ADR-0035). The new active node therefore seals segment 1 as it has it (reason "continued", next free `REC` code), then opens `<session>.2` with its own key.

- The agent requests a resumption; the core answers with the offset that the copy carries, always at least equal to what was acknowledged. The unacknowledged outputs are sent again: neither a gap, nor a duplicate.
- The copy carries, with each chunk, the bounded resumption state of the writer (offset, last time, counters, end of UTF-8 sequence), encrypted like it.
- The **clear text** of the segments put end to end is the canonical recording: a single reader, no new content format.
- `transcript.sealed` gains `segment` and `final`. The verifier accepts several seals for a session if the numbers follow one another and the last one is final (`AUD-E020` and `AUD-E019` are specified).
- At the activation, the core **no longer seals at once** the transcripts left open: it waits for their resumption during the grace plus 30 s.

**Grace.** Failover of the database (13 to 23 s measured), activation of the core (objective 5 s), reconnection of the agent (4 s at most): about 32 s, within the 60 s by default. A pair advises 120 s. Three changes are necessary for it to serve:

- **native RDP and VNC receive the grace**, which they do not have today;
- during the cut, a full buffer **freezes** the session (back-pressure) instead of cutting it. At 10 Mbit/s, 1 MiB is full in less than a second. The image stops, then resumes; beyond the grace, the cut remains the rule. Nothing is shown without being kept;
- the buffer of the graphical sessions is raised, bounded per agent, value set by measurement.

### 9. Portal sessions (PR 14)

The sign-in session already survives: cookie and `web_session` are in the database. It is the access session that dies with its WebSocket. The agent now keeps it **detached**, link to the target open, during the same grace.

1. At the opening, the browser receives a **resumption ticket** of 256 bits, of which the database keeps the SHA-256. Single use, replaced at each resumption. It follows the rules of the grant: never in the URL, `Origin` verified.
2. When the WebSocket is lost, the page stays in place, displays "reconnexion" ("reconnection") and tries again. The new active node verifies cookie, source, ticket and open session, decides again through the PDP, writes `gateway.resumed` (granting) and asks the agent to attach the session again. No new grant.
3. Browser and agent exchange `Resume` (ADR-0006) and send again what the other has not received. The graphical decoder of the browser has not been destroyed: an exact continuation is enough, without refreshing the screen. The agent keeps at most one window of unacknowledged frames, and the target waits beyond. The unacknowledged keystrokes are sent again once, in order, never in duplicate.
4. Reloading the page loses the ticket and the session: accepted limit.

**Web applications**: the digest of the application cookie goes into the database; cookies and connections to the target are already at the agent. A request in progress fails and is launched again.

Order: SSH terminal, then RDP and VNC, then web applications, one PR each. The trial starts as soon as PR 12 ends, as the plan provides. If it fails, criterion 4 holds for the native accesses, and the discrepancy is written in the file.

### 10. Update of a pair (PR 22)

Physical replication: same major version of PostgreSQL and **same version of the system** (a different sort order in glibc corrupts the text indexes). Order:

1. bundle verified and installed on the **passive** node, PostgreSQL included;
2. voluntary switchover: the active node empties its queues, writes `core.stopped`, signs a head, then hands over;
3. on the new active node, `ostena core migrate`, then activation. A switchover to a schema that lags behind refuses to activate (`CORE-E005`);
4. same update on the other node, which comes back as passive.

The automatic failover is suspended during the operation. The migration counts in the grace: a long migration is announced in the release notes. Rollback by `--revert-to`, as long as the second node is not updated. A more recent core sends an older agent only the messages of its version: today, an unknown type closes the tunnel (`TUN-E010`), which would cut everything at the first update.

### 11. Monitoring

- `GET /api/v1/health`: 200 on the ready active node, 503 if it is blocked, connection refused on the passive one. No detail without authentication.
- `ostena core pair status [--json]` on each node: role, term, synchronous state, lag of the replica and of the recordings, witness, discrepancies of keys and of configuration, expiry of the certificates. Non-zero exit code if one more failure would not be covered.
- Chain and SIEM: `core.node_activated`, `core.pair_solo`, `core.pair_restored`, `core.pair_keys_exported`. Log: `pair.link_lost`, `pair.replication_stalled` (10 s), `pair.mismatch`, `pair.witness_lost`.
- The loss of the **witness** interrupts nothing, hence goes unnoticed: it alerts like a failure.

### 12. Lone node

Without a `[pair]` section, nothing changes: neither relay, nor second account, nor listener, nor port. There remain the activation (lock and `core.node_activated`, without a replica required) and the correction of `access.session_closed`. A lone node becomes a pair without a reinstallation: second node, ceremony of the certificates, transfer of the keys, online base copy.

## Work by PR

| PR | Content |
|---|---|
| **12a** | crate of the relay, `[pair]`, pair certificates, `ostena core pair init, status, solo`, transfer of the keys |
| **12b** | `ostena core pair promote` and `rejoin`, active or passive role of the core, activation barrier, term, stop at the loss of the role, `access.session_closed` granting |
| **12c** | lists of addresses of the agent and of `ostena login`, term kept by the agent, versions of the messages |
| **12d** | witness: version chosen, package, settings checked; laboratory with three nodes; partition trials in CI |
| **13a** | copy of the recordings before the acknowledgement, catch-up, purge on both nodes |
| **13b** | segments, resumption by the other core, verifier, replay; amendment of ADR-0016 |
| **13c** | grace and back-pressure for native RDP and VNC |
| **14a, b, c** | resumption of the terminal, of the desktops, of the web applications |
| **22** | ordered update of a pair, rollback, in addition to the signed manifest |

Without PR 13, a failover still cuts all the sessions: PR 12 alone holds only "no acknowledged record lost" and "a single chain".

### State after PR 12a

**Delivered.**

- Crate `ostena-pair`, without SQL: the relay (`ostena pair run`) and the envelope of the keys. The SQL is in `ostena_core::pair`.
- Protocol: ALPN `ostena-pair/1`, one destination byte (`0x01` replication; `0x02` witness and `0x03` recordings reserved, refused), one response byte (accepted, refused, unavailable, busy), then the bytes of PostgreSQL. At most 32 handshakes at a time, 8 per source, 10 s each; 2 to 16 relayed connections per direction; fixed buffers of 32 KiB, with back-pressure; 300 s without any byte close a connection.
- Certificates: `ostena ca pair sign`, signed directly by the root, with the reserved name `<node>.pair.ostena.invalid`. A pair certificate can therefore not pass for the core with an agent. The root **and** the fingerprint are required, in both directions.
- Local sockets: that of the replication accepts only the account of PostgreSQL, and the relay verifies that it is indeed this account that serves the socket of the database. PostgreSQL verifies the relay by `requirepeer`. A second socket gives the state of the link: the pair key is readable only by the relay.
- `ostena core pair init` sets PostgreSQL but never touches `pg_hba.conf` nor `pg_ident.conf`: it checks them and says which lines are missing.
- `ostena core pair solo` refuses if the replica follows or if its PostgreSQL still answers, then asks to type the name of the other node. `solo --end` requires the replica again, once it follows. **A pair is born "alone"**: the same command activates it after the first copy.
- Events `core.pair_solo`, `core.pair_restored`, `core.pair_keys_exported`. The last one is written before the envelope. The first two follow the change: `core.pair_solo` cannot be acknowledged before it, and `core.pair_restored` is the first write confirmed by both nodes.
- Codes: `CFG-V029`, `CFG-P039`, `PAIR-E001` (start), `PAIR-E002` (listening), `PAIR-E003` (local relay unreachable), `PAIR-E004` (transfer of the keys refused).

**Was waiting for PR 12b, and why.**

- `promote` and `rejoin`: the commands do not exist. Without an activation lock nor a term, a former active node launched again would take back the agents, and `promote` would give the illusion of a safeguard that it does not have. The guide describes the manual promotion, with its conditions.
- The core does not know its role yet: `ostena-core.service` remains **disabled** on the replica, by hand.
- `core pair status` shows neither the term, nor the discrepancies of keys and of configuration (`pair.mismatch`), nor the lag of the recordings. `pair.replication_stalled` and `GET /api/v1/health` are not delivered either.
- Nothing yet prevents promoting a replica left behind by a passage "alone": the command announces it, the chain of the primary keeps it, the operator must know it.

**Checked** by `crates/ostena-cli/tests/pair.rs`, with two PostgreSQL 16 and the real binary: copy then synchronous replication through the two relays, relay killed then launched again, certificate of the same root but not named refused, no marker in clear on the network, `kill -9` of the primary and of its relay under load then manual promotion. The two nodes are on the same machine: neither a power cut, nor network latency, nor the partitions of the trials below.

### State after PR 12b

**Delivered**, without a witness, and without anything in the core that knows a failover tool.

- **Role** (`ostena_core::node`). With `[pair]`, `ostena core run` always starts passive. It becomes active only if its local PostgreSQL is primary **and** `fsync` and `synchronous_commit` are active **and** the other node is required, or a passage "alone" is declared in the database (`pair_mode`). A synchronisation lifted by hand is not declared: the core refuses to activate, and an active core stops after 5 s.
- **Passive**: no listener, none of the unique tasks of the list above. It looks at its PostgreSQL every second. The service is `READY` as of this state: passive is not a failure.
- **Activation**: session lock on a separate connection, conditions read again with the lock held, 2 s of waiting if the previous activation did not finish in order, then a transaction that draws the term and writes `core.node_activated`. Nothing is read, signed nor opened before its `COMMIT`, hence before the replica has everything that precedes it. The wait is never cancelled.
- **Stop**: at the loss of the lock or of the role, the pool is closed first (no more writes), then the listeners and the tunnels. The process **then launches itself again** (`exec`): the kernel closes everything that remains, and the restart counter of systemd is not consumed.
- **`promote`**: the other machine must be totally silent. A refused connection, a relay that answers, a PostgreSQL stopped over there are enough to refuse: that machine is running. The command also refuses a replica that is still receiving, never required, or left behind, then requests two inputs: the name of the other node (switched off), and "never alone".
- **`rejoin`**: on the former active node, under the account of PostgreSQL. The other node must be primary of the same database, and its timeline must stem from ours. The copy is made beside, PostgreSQL running; the folders are then swapped, and the former one is kept. Refused if this node has written alone: it may have acknowledged what the other does not have.
- Term in `hello` and `hello_ack` (ADR-0008). `CORE-E016` (activation refused), `TUN-E031` (outdated term), `PAIR-E005` (other node not warned).

**Why the former one is stopped before the new one is active.**

| Side lost | Delay | Side promoted | Delay |
|---|---|---|---|
| PostgreSQL gone: connection closed by the kernel, seen at the next look | 250 ms | `promote`: other machine silent twice, at least 3 s apart | ≥ 3 s |
| stop of the core | 100 ms | promotion, then wait before activation | 2 s |
| **bound retained** | **1 s** | **at the earliest** | **5 s** |

A frozen PostgreSQL is abandoned after 3 s without a response; it acknowledges nothing during this time. No clock covers a machine that is suspended or cut off from the network, whose PostgreSQL is still primary: it is the synchronous replication that covers it. It acknowledges no write, hence grants nothing. Its already open sessions and its listeners remain, hence the input required: "switched off or unplugged".

**Deviations from the decision.**

- **Term = timeline × 2⁴⁰ + `push_version`**, instead of the sequence alone. PostgreSQL reserves the values of a sequence in advance and an unreplicated transaction consumes some: an isolated former active node could draw a higher number than the new one. A promotion changes the timeline, hence the new one is always above.
- **Mark "left behind"**. Before lifting the synchronisation, `solo` deposits it through the relay (destination `0x04`) on the disk of the other node (`pair.state_dir`), if its machine answers. `promote` reads it. A mark older than the copy no longer counts. If PostgreSQL alone is stopped over there and the mark fails, `solo` refuses. If the machine is switched off, nothing can warn it: `solo` says so, and the second input of `promote` covers this case.
- **No `pg_rewind`**. It would need a superuser or a role that reads any file of the server, reachable through the relay, whereas `ostena_repl` has only `REPLICATION`. It also depends on the journal still present since the divergence. The complete copy has only one defect, its duration, and does not block the active node.

**Known limits.**

- An administrator of the database who cancels a wait (`pg_cancel_backend`), or who declares "alone" by hand in `pair_mode`, gets around the barrier: the limit of section 4 remains.
- A voluntary switchover requires switching off the other machine. An ordered switchover will come with PR 22.
- The agent used to send `term = 0`: it retains the term since PR 12c.
- Not delivered: `pair.mismatch`, lag of the recordings in `status`.

**Checked** by `crates/ostena-cli/tests/pair/active.rs`, with two PostgreSQL 16, two relays and two real `ostena core run`: `kill -9` of the active node under load (817 reports and 308 records acknowledged in one trial, all present on the other node), then `promote`; service given 7.9 s after the command, of which 5 s of intended waits; former active node launched again alone, which neither listens nor signs; `rejoin`, then failover in the other direction; two concurrent activations; core killed between the write and the acknowledgement of `core.node_activated`, `audit.signing_started`, `grant.key_activated`, `core.started` and `agent.reports_lost`; replica left behind refused. PostgreSQL stopped or lock lost: listeners closed in 0.2 s; PostgreSQL frozen: 3.2 s. The final chain is exported and verified offline with the public key alone. These are the times of a few trials, not guarantees. The two nodes are on the same machine; the switched-off machine is imitated by a port that no longer answers.

### State after PR 12c

**Delivered.**

- **Agent**: `core_addresses`, from 1 to 4, or `core_address` alone, never both (`CFG-V007`). The last address that answered first, then all the others in parallel, after 1 s or as soon as it fails. The first tunnel established stays, the other attempts are abandoned. The renewal goes through the tunnel, hence through the same list.
- **Enrolment**: same order, with `enrollment_addresses` (one per address of the core) or, failing that, port 8444 of each host. A core that refuses the token has the last word: the token is not shown to the next one.
- **Scope**: with a list, each host is protected as a component of the core, without declaring it again in `[[agent.infrastructure]]`. A name that cannot be found therefore refuses the start in production (`CFG-P010`), even that of the passive node.
- **`ostena login`**: `--core a,b`, kept in `cores = [...]` in `config.toml`. The next address is tried only if the connection or TLS failed, hence before the sending of the slightest byte of the request. After that, the response is final, a lost response included. Also holds for `logout`, `config ssh`, `audit user-export`, `access-at` and `hmac`.
- **Term**: the agent keeps the highest in `core.term` (state folder, private, atomic write), **before** using the connection. It sends it in `hello` and also refuses on its side a `hello_ack` whose term is lower or absent (`TUN-E031`). Unreadable file: refusal to start (`TUN-E015`).
- **Term that goes backwards**: a database restored in a new instance starts again from timeline 1. The agent cannot distinguish this case from a former active node: it refuses, and the operator settles, agent by agent, with `ostena agent core-term reset` (agent stopped, input required, former file kept, `core_term.reset` logged). A restoration to a given instant (PITR) changes the timeline: nothing to do.
- **Versions of the messages**: `messages` in `hello` and `hello_ack`, 1 for this PR. Each message knows its version, and is not sent to an older peer (`TUN-E032`), which would close the tunnel. The unknown fields of these first two messages are now tolerated; all the others remain strict. A test freezes the fields of each message: adding one without raising the version fails.
- **`GET /api/v1/health`**: 503 when a write has been waiting for the replica for 10 s.

**Deviations from the decision.**

- `health` answers **204** and not 200 on the active node: the route existed, without a body, and a load balancer accepts any 2xx code.
- With several addresses, the wait between two attempts is bounded to **10 s** instead of 60, and a handshake to **4 s** instead of 10. Without that, an agent could wait a minute for a core already promoted. The "reconnection in 4 s at most" of section 8 holds only during the grace of a session.

**Known limits.**

- **The core is updated first**: a core of PR 12b or older refuses the `hello` of a more recent agent, unknown field. The following versions will no longer have this constraint for `hello`.
- A former active node cut off from the other node, but still reachable from the agents, keeps those that are connected to it: they have not seen the new term. It no longer grants anything (synchronous replication), but their sessions remain. Hence "switched off or unplugged" before `promote`.
- The last address that answered is kept only in memory: an agent launched again takes up the order of the configuration, at the cost of one second.

**Checked**: order of the attempts in simulated time and by properties; real agent and test core for the refused name, the next address and the lower term after a restart; in `crates/ostena-cli/tests/pair/active.rs`, a real `ostena agent run` on two real cores. With the active node lost (silent machine), the second node promoted by hand 15 s later, the agent connects to it on its own **0.4 to 4.0 s after it is put into service** (four trials), that is 23.5 to 27 s after the loss, including these 15 s and the intended waits of `promote`. At worst, one must count the bounded wait (10 s), plus an attempt that had just started (4 s). The two nodes are on the same machine.

### State after PR 12d

**Delivered.** `ostena witness`, the only module that knows `pg_auto_failover`, and two units, `ostena-witness` (launches the tool, which launches PostgreSQL) and `ostena-witness-follow` (writes its decisions in the chain); package `ostena-witness` for the third machine; laboratory `tests/pair/witness-lab.sh`, played in CI (job `pair-lab`). The core has learnt nothing of the tool.

**Version**: 2.1 and 2.2 admitted, both tried; any other is refused. `replication_stall_timeout` exists in no published version.

**Who decides, who declares.** The tool stops, promotes and copies again. When it lets a primary write without a replica, `follow` checks that it is indeed its decision, then declares it as `solo` would (`core.pair_solo`, reason `witness`). Without this declaration, the core does not serve: a synchronisation lifted by hand remains refused.

**Why the former one is stopped before the new one writes.**

| Isolated former active node | Delay | New active node | Delay |
|---|---|---|---|
| no longer sees the replica (`wal_sender_timeout`) | 4 s | node declared lost | 6 s |
| partition noted | 6 s | time left to the former one to stop | 12 s |
| round of the tool, at worst | 5 s | | |
| **at the latest** | **15 s** | **at the earliest** | **18 s** |

This order is verified at compilation, and the settings in place at each start. If the delay were exceeded (suspended machine), the synchronous replication remains the barrier: the former one acknowledges nothing.

**Deviations from the decision.**

- **Partition noted at 6 s** instead of 8: with 8, the margin was zero in the worst case.
- **First isolation.** The tool stops an isolated primary only if it has already noted a contact with its replica, which happens only after a first incident. `run` therefore writes this date in its state file before launching it, then has it read again by the tool. The format is checked; unknown, the start is refused.
- **Frozen PostgreSQL.** The tool only looks at whether the process exists: a PostgreSQL that was present but silent blocked the pair endlessly. `follow` kills all its processes after 10 s without a response, which is equivalent to a crash, then the tool launches it again or fails over.
- **Stop that waits for the sessions.** At the return of a former active node, the tool launches PostgreSQL again for its recovery, then stops it in the mode that waits for the end of the sessions: a single open session, including one of ours, and the node never came back. The laboratory showed it. `follow` cuts these sessions after 2 s.
- **Safeguard in the database of the witness** (added on 2026-12-24). The tool reads the state of a node, waits for its lock, then decides on what it had read (versions 2.1 and 2.2). When the former active node comes back at the instant when the other node is chosen, it orders both to write: the former active node writes alone for some ten seconds, and these acknowledged records are lost. The laboratory showed it once, on "PostgreSQL frozen on the active node": 1,226 lost. `ostena witness run` therefore sets, before launching the tool, a trigger on its table of nodes (`ostena.one_writer`). It refuses two decisions: letting a node write while the other is promoted or primary, and promoting a node when the other has written alone or when its copy is not complete. The refused transaction is replayed one second later by the node, on the true state. Without this safeguard, the witness does not start.
- **`pg_rewind` admitted** with a witness, against the opinion of PR 12b: the replication role receives the execution of four reading functions, limited to the data folder, which it can already copy as a whole. Neither superuser nor `pg_read_server_files`. If the journal is missing, complete copy.
- **No password.** PostgreSQL listens on `127.0.84.1` (first node by order of name), `.2` or `.3` (witness). The replication role goes through the socket in `peer`, and the relay serves only the expected accounts. Only the check role `pgautofailover_monitor`, without any right, is admitted in local TCP, in `trust`; any other role is refused there. The deviation from ADR-0011 comes down to that.
- **`ostena witness switch`**: intended switchover, core stopped first. It no longer waits for PR 22.

**A compromised witness** reads no data and does not have the keys of the chain. But it commands: it can stop the service, or order two separated nodes to write each alone, hence create a fork. A single case is stopped: promoting a node that the other has warned that it was continuing alone. The core does not serve there (`witness.wrong_promotion`). The rest shows afterwards (`AUD-E013`, `AUD-E026`). The witness is protected like a node.

**Measured** by the laboratory, on a shared machine, one trial per version. A writer notes each acknowledged record; at each step, zero lost, zero number in duplicate, strictly increasing term.

| Failure | 2.1 | 2.2 |
|---|---|---|
| active node isolated: former PostgreSQL stopped / new one written / core active | 10.7 / 21.7 / 23.9 s | 10.5 / 21.6 / 24.8 s |
| active node lost: written / core active | 22.4 / 24.5 s | 21.6 / 25.0 s |
| former active node launched again isolated | nothing runs | nothing runs |
| passive node lost: writes waiting | 9.1 s | 9.1 s |
| witness lost: writes waiting | 0 s | 0 s |
| witness then passive node: after the return of the witness | 10.5 s | 10.5 s |
| witness then active node: written / core active after the return of the witness | 22.8 / 25.2 s | 22.8 / 25.4 s |
| link between nodes cut for 25 s | nothing acknowledged, resumption in 0.1 s | nothing acknowledged, resumption in 0.1 s |
| then passive node stopped by the operator | 6.4 s | 6.2 s |
| PostgreSQL frozen, on the active / on the passive node | 16.5 / 12.1 s | 15.8 / 10.6 s |
| intended switchover: core active | 1.8 s | 2.6 s |
| return of a node, pair covered again | 1.6 to 2.5 s | 1.5 to 3.9 s |
| node replaced, empty disk | 1.7 s | 2.9 s |
| return to the manual mode, without a copy | 2.5 s | 2.4 s |
| records acknowledged / lost / in duplicate | 13,704 / 0 / 0 | 14,872 / 0 / 0 |

The database of the laboratory is tiny: the return and copy times hold only for it.

**Known limits.**

- **Link cut between the two nodes only**, the witness seeing them both: no published version of the tool reacts. The writes, hence the accesses, stop until the return of the link; nothing is lost nor duplicated. The operator who cannot restore the link stops `ostena-witness` on the passive node: the active one then continues alone.
- Witness lost, then a node: the writing stops until the return of the witness. It is intended.
- Active node lost while it was writing alone, or before the pair is covered again: no promotion, it must come back. The other node does not have everything that was acknowledged.
- If PostgreSQL does not start at all during this recovery (socket or shared memory still held), the tool waits endlessly: `systemctl restart ostena-witness` on this node. The active one, for its part, serves.
- A blocked disk whose PostgreSQL still answers the first question is not seen; nor is a process that the kernel can no longer kill. The writes then wait, and `health` answers 503.
- The PostgreSQL settings of the active node replace those of the other at its return: they must be identical.
- The packages of `pg_auto_failover` are not in the offline bundle: they must be added to its lock file.
- Not tried: three real machines, voluminous database, latency between sites, several days, update of the pair (PR 22).

### State after PR 13a

**Delivered.** With `[pair]` and `[core.ssh]`, what the active node writes of a recording is also in the file of the other node before the agent receives its acknowledgement.

- **Path.** Destination `0x03` of the relay, and a local socket `recordings.sock` reserved to `pair.core_account` (`ostena_core` by default). Both cores connect to it: neither opens a listener. The passive core leaves a waiting connection there, which the relay joins to that of the active one. Messages in `ostena_pair::recordings`: strict decoders, 256 KiB at most per chunk.
- **What passes**: the file as it is stored, encrypted (ADR-0035), and its key wrapped by the master key. The relays see sizes and session identifiers. `[pair]` with `[core.ssh]` without `recording_key` is therefore refused at start.
- **Integrity on arrival.** The passive core has the master key: it authenticates each chunk before writing it. A chunk of a given rank is encrypted only once under a given key: a file whose chunks all authenticate is therefore an exact beginning of that of the active node. At the return of the passive node, its file is read again, cut after the last authentic chunk, then continued. A chunk received out of its place is refused: nothing is written twice. At the end, size and SHA-256 of the seal, `fsync`, then immutable file. A file announced as sealed is accepted only if the **replica of the passive node** carries this seal: a compromised relay cannot replace a sealed copy.
- **The file is the queue.** The active node reads its own file again: a cut costs no memory. At most 32 chunks of 256 KiB in progress on a link, that is 8 MiB per node.
- **"Alone"** (`solo` or witness): the acknowledgement becomes local again at once, sessions in progress included.
- **Catch-up.** At each return of the link, any sealed recording whose row does not name the storage of the other node (`session_transcript.copied_to`, migration 0042) is copied, one at a time. The storage has a randomly drawn identifier (`store.id`): a replaced disk fills again on its own. In the other direction, a sealed file absent from the active node is taken back from the passive one.
- **Purge.** The active node removes its file then requests the removal from the other node, which first verifies the purge **in its own replica**. `removed_at` is written only after both; otherwise, new request at the next pass (one hour). The key is destroyed as soon as the purge: the remaining copy is already unreadable.
- `ostena core pair status` counts the recordings without a copy: the pair is not "covered" as long as there are any left.

**Deviation from section 8**: the passive node does not purge by itself, it verifies and answers the active one. The noting of the two removals and the purge are thus a single exchange.

**Choice to know: no automatic fallback.** If the passive core is stopped and `a` is not declared alone, nothing is acknowledged: the agent cuts the recorded sessions at the end of their buffer or of their grace. `pair.recordings_stalled` says so after 10 s. Acknowledging without a copy would suggest a guarantee that no longer exists. The witness monitors only PostgreSQL: it does not lift this blocking if the passive core alone has failed.

**Checked** by `crates/ostena-cli/tests/pair/recordings.rs` (two cores, two relays, two real PostgreSQL) and `crates/ostena-core/tests/copies.rs`: file of `b` read again and decrypted after each of the first 50 acknowledgements; passive core killed 4 times and link cut 12 times during a session, each message a single time and in order; `solo`, then catch-up; active node killed with 11 sessions at different stages (open, in progress, writing, finished, sealed): the 5,890 acknowledged messages are all on `b`. Purge with `b` absent, then back; copies cut, altered or foreign made good again.

**Measured**, two nodes on the same shared machine, development binary, a single trial:

| | copied on `b` | declared alone |
|---|---|---|
| acknowledgement, median / p99 / maximum | 1.5 / 4.1 / 8.2 ms | 0.7 / 1.3 / 4.4 ms |
| throughput of one recording | 37 MiB/s | 47 MiB/s |

The acknowledgement does not delay the display. Between two machines, add a round trip.

**Limits.**

- At the loss of the active node, `b` seals the recordings in progress as `REC-E005` (incomplete): the session does not continue before PR 13b.
- As on a lone node, a chunk is written without `fsync` until the sealing. A power cut of **both** machines can lose the end of an acknowledged recording.
- A recording in clear (development, without a key) written before the pair is not copied.
- Not tried: two real machines, latency between sites, full disk on the passive node, thousands of sessions.

**Prepared for PR 13b**, without being used: `ostena_recorder::CastState`, the state needed to continue an asciicast elsewhere (last time, counters, end of UTF-8 sequence), of 38 bytes. Trial by properties: a transcript resumed after any frame, several times, gives the same clear text and the same counts. The Matroska recordings and the web logs do not need it: their clear text is the stream of the agent, it is enough to read it again.

### State after PR 13b

**Delivered.** A recording interrupted by the loss or the stop of the core continues in a **new file**, on this node or on the other. The native session does not stop if the agent finds a core again within its grace.

- **Wait.** At the activation, the core no longer seals the open recordings: it waits for the agent during the grace of the session plus 30 s, then seals as incomplete (`REC-E005`), as before. A recording whose end was received is sealed whole, without an agent.
- **Resumption, in order.** The file is cut at its last safe byte, made immutable and copied on the other node (except "alone"). Then a single transaction writes its seal (`REC-E007`, `final` = false) and the row of the next one, with its key. The agent finally receives the offset kept and sends what follows. A stop before the transaction starts everything again; a stop after continues on the new file. No file is sealed twice.
- **Files.** `<session>.cast`, then `<session>.2.cast`, etc. (likewise `.mkv`, `.jsonl`). Table `transcript_segment` for the closed files (migration 0044); `session_transcript` keeps the last one.
- **Resumption state.** The clear text of an asciicast is not enough: `<session>[.n].state` carries the position, the counters and the end of UTF-8 sequence. It is 168 bytes: two slots encrypted and authenticated by a key derived from that of the file, written in turn, hence a cut write leaves the other. It leaves for the passive node with the bytes that it describes and disappears at the sealing. Matroska and web logs are read again.
- **Seals.** `transcript.sealed` carries `segment` and `final` as soon as a session has several files, and the name of the format gains `-segment`. **An older verifier therefore refuses this chain** (`AUD-E020`) instead of validating a part of it. The new one requires ranks that follow one another and a final last file. A session of a single file is written as before.
- **Replay, export, purge** bear on all the files. The portal verifies all the seals before showing the first byte. The purge writes one `recording.purged` per file and destroys all the keys.

**Copy protocol: version 2.** Two nodes of different versions do not copy (`pair.recordings_refused`).

**Checked** with two cores, two relays and two real PostgreSQL: active node killed with sessions at all the stages, 11 resumptions, 7,678 acknowledged messages, all on `b`, once and in order; core killed at each step of a resumption, three formats, 6 files per session, same content on both nodes. Chain and files verified offline. Trial by properties: stops drawn at random during the writing and the resumption.

**Limits.**

- A **lone** node that loses its power may not be able to resume: neither the file nor the state is synchronised at each acknowledgement. The recording is then sealed as incomplete and the session cut.
- A note or the event `access.ssh_exec` received just before the stop can be written twice in the chain.
- Without a resumption, the 3 bytes at most of a cut UTF-8 sequence are not in the file.
- One more file descriptor per SSH recording in progress.

### State after PR 13c

**Delivered.** The **native** RDP and VNC sessions (direct door and RD Gateway) have the grace of the SSH sessions: `[agent.sessions] desktop_grace_secs`, 60 by default, from 0 to 300; 0 cuts them at the loss of the core. The desktops of the portal remain without a grace: their image goes through the core (PR 14b).

- **Freeze instead of cutting**, SSH included. With a full buffer, the agent no longer reads the target: the image stops, then resumes. At the end of the grace, the session is cut (`RFB-E016`, `RDP-E026`, `SSH-E021`).
- **Inputs.** On a frozen desktop, keyboard, mouse, clipboard and drives wait too, in order. Nothing acts on a screen that one no longer sees. In SSH, the keystrokes still pass; their effects wait.
- **Memory of the agent.** Per session: 1 MiB, and 1 MiB of waiting images. During a cut only, a desktop takes up to 7 MiB more in a **reserve of 32 MiB common to the whole agent**, given back once the core has caught up. Beyond that, it freezes earlier.
- **Bound of what is shown without being at a core**: 8 MiB of buffer, 1 MiB waiting, and the images being passed. Measured: 11.5 MiB at most, with noise images of 0.45 MiB.

**Measured** (development binary, VNC screen of 640 × 480 filled with noise at five images per second, the worst case for the encoder; the process measured also contains the targets and the user's machines of the trial):

| | memory of the process before the loss | all sessions frozen |
|---|---|---|
| 2 desktops, first trial | 57 MiB | 95 MiB |
| 2 desktops, second trial | 64 MiB | 116 MiB |
| 8 desktops | 58 MiB | 140 MiB (10 MiB per desktop) |

The image comes back 1.6 to 4 s after the start of the other core.

**Checked**: active node killed under desktops that draw without stopping, promotion of `b`, files of `b` identical to everything that had been recorded (SHA-256); third desktop, shorter grace, cut. Real VNC listener with user's machine, target and core stopped then launched again. RDP loop frozen then launched again against the trial target.

**Limits.**

- Closing one's client while the image is frozen frees the session only at the return of the core or at the end of the grace.
- During the grace, a revocation does not reach the agent: as in SSH.
- Not tried: a real Windows or `mstsc` left frozen for a long time, the Windows agent end to end, two real machines.

### State after PR 14

**Delivered.** A portal session survives the loss of the active core, an intended switchover or a simple cut of the network of the browser. The page displays "Reconnexion…" ("Reconnecting…") and resumes on its own. Duration: the grace of the native sessions, `[agent.ssh] reconnect_grace_secs` for the terminal, `[agent.sessions] desktop_grace_secs` for the desktops and the web applications.

**The ticket (14a).**

- **Drawn by the page**, and not received from the core as section 9 writes it. If the response of the core is lost at the moment of the failover, the page knows the next ticket all the same; a received ticket would have been lost with it, and the session too.
- 256 bits, kept in the memory of the page only. The core keeps only its SHA-256. It passes as a subprotocol, like the grant, never in the URL.
- Single use: each resumption presents the old ticket and announces the next, in the same transaction as `gateway.resumed` (granting).
- **Binding**: the `HttpOnly` cookie of the same sign-in session, the same source, and the ticket. A new sign-in of the same person is not enough: it is stricter than necessary, and simpler to prove. A stolen ticket is of no use without the cookie, nor the cookie without the ticket.
- The new core decides again through the PDP: revocation, expiry and closed window are refused. Codes: `GTW-E008` to `GTW-E010` ([ADR-0020](0020-portail-web-et-passerelle-navigateur.md#codes-and-events)).

**The resumption of the frames (14a).**

- At the resumption, each side announces in `Resume` the last frame received; the other sends what follows, identically. The numbers remain strict: a duplicate or missing frame closes the session.
- The keystrokes already sent and unacknowledged are sent again, and the agent plays none of them twice. Those made during the cut are **ignored**: nothing acts on a screen that one no longer sees. The agent releases the keys and the buttons that stayed pressed.
- Memory of the agent: 256 KiB per session, up to 2 MiB during a cut, taken from the common reserve of 32 MiB of PR 13c. Beyond that, the target waits. Browser: 128 KiB.
- The recording follows PRs 13b and 13c: one segment per core, nothing shown that is not recorded.

**Desktops (14b).** Same mechanism for RDP and VNC: the decoder of the page stays in place and receives the exact continuation, without refreshing the screen.

**Web applications (14c).**

- Application session and digest of its cookie in the database (migration 46). The new core reads them again at the first request, requires the same source, goes through the PDP again and writes `gateway.resumed`. The cookies of the application stay at the agent.
- During the failover: `503` `APP-E006` with `Retry-After`. A navigation receives a "Reconnexion…" page that reloads on its own. A request in progress fails and **is never replayed** by the bastion: a form sent at that instant is to be checked by the user.

**Measured** (two cores and their PostgreSQL, an agent, `sshd`, a VNC target and a web application, on a single machine; four runs of each):

| | the other core serves after | terminal back after |
|---|---|---|
| core killed, then `promote` | 11.5 s | 14 s |
| `ostena update pair cede` and `take` | 0.5 to 1.3 s | 1.2 to 2 s |

**Checked** in these trials (`tests/pair/handover.rs`): 300 lines and 15 commands seen once and only once, on the screen and in the recording in two segments; VNC keys played once, pressed key released; ticket presented by another person, by another sign-in session, invented or already used: refused; application cookie wrong or coming from another source: refused; no ticket in the logs; audit chain verified. In Chromium, cut and resumption of the terminal and of a VNC desktop: message, contrast, focus and keystrokes.

**Limits.**

- **RDP**: the resumption goes through the same code as VNC, but the driver is specific to the Windows agent. It has been tried neither on a real pair, nor with a real Windows.
- Reloading or closing the page ends the session (section 9, point 4).
- Leaving during the cut closes the page at once, but the session stays open on the target until the end of the grace.
- During the grace, a revocation does not reach the agent: as for the native sessions.
- The name of the portal must lead to the active node before the end of the grace (section 7); the page knows only one address.

## Trials required

With real processes, three virtual machines or namespaces, and a writer that notes what is acknowledged to it. After each trial: zero acknowledged absent, zero seq in duplicate, `ostena core audit verify` without an error, heads received by the test SIEM consistent.

1. `kill -9` of the active node, then cut of its machine, under load; repeated, with the maximum time retained as a threshold.
2. Partition: active node isolated from all; active node reachable from the agents only; link between nodes cut alone; witness isolated. The former PostgreSQL must stop **before** the first write of the new one.
3. Former active node launched again isolated, then launched again with the synchronisation lifted by hand: no agent taken back, no head exported.
4. Double failure: witness then passive node, witness then active node. The writing stops rather than being duplicated.
5. Core killed between each write and its acknowledgement: report, seal, activation of a key, opening of a session.
6. Native SSH, RDP and VNC session, then portal, during the failover: same session, continuous recording, compared byte for byte with what the target sent.
7. Witness and relay without an external network; network captures: no byte of PostgreSQL in clear, no PostgreSQL port outside the loopback.
8. Lone node: suites, footprint and benchmarks unchanged.

## Consequences

- The loss of a node no longer loses any acknowledged record. The native sessions go through it after PR 13, the portal after PR 14. For 20 to 35 s, no new session opens and a session may freeze.
- **The customer supplies three machines for an automatic failover.** With two, they gain an up-to-date copy and a recovery by a command, not continuity. A pair without a witness is even less available than a lone node for the new accesses, since the loss of either one requires an operator: the guide says so from the outset.
- Each write waits for a round trip between nodes. As the chain has only one writer, its throughput follows this latency: the pair is meant for one same site or close sites (objective under 2 ms). The path of the sessions is not touched.
- The product depends, for the automatic failover, on a tool whose maintenance is uncertain, tied to PostgreSQL 16. The dependency is isolated and reversible, not removed.
- One more relay and one more account per node, port 8447 between nodes and witness, a new passage at the ceremony.
- The destruction of a recording key (ADR-0035) reaches the replica like any write. The old value can remain in the WAL journals until they are recycled, and on a node out of service: its disk is destroyed or reintegrated.
- **Not covered**: failure of both nodes (backup, PR 21), logical corruption replicated at once, more than two nodes, failover between distant sites, vault in a pair, loss of a gateway agent. An administration error in the database is replicated: the pair does not replace a backup.
