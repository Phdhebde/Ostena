<!-- source: 89d0ee297bd9 -->
# ADR-0045: Live supervision of the sessions

- **Status**: Proposed
- **Date**: 2026-12-24
- **Scope**: milestone M5, lines 5 (cut and message), 6 (watching) and 10 (four eyes) of [plan-m5.md](../plan-m5.md)
- **Complements**: [ADR-0022](0022-pdp-et-roles-d-administration.md) (roles), [ADR-0031](0031-fenetres-horaires-et-approbation.md) (cut during a session), [ADR-0006](0006-framing-passerelle-navigateur.md) (framing), [ADR-0012](0012-chaine-d-audit-du-core.md) (events)

## Context

The core already knows how to end an open session when the policy refuses it (ADR-0031): the agent warns, then cuts at most 30 s later. Nobody can ask for this end. During an incident, the operations team must revoke the whole login session (role `admin`) or a rule (role `policy`), which affects accesses other than the one that is a problem, without a guaranteed delay under one second.

The exit criterion of M5 is a cut in less than 1 s.

## Decision

### 1. A `supervisor` role

- The role sees the **live sessions** of all the users, sends them a message and cuts them. It changes neither a right, nor the inventory, nor an account.
- It is **incompatible with `admin` and `policy`** (`POL-E006`), like `audit`: whoever opens the accesses is not the one who watches them. It is compatible with `audit`: both only read or withdraw.
- It does not give access to the past recordings, which stay with the role `audit`, with a reason.
- The role holds for the whole installation. A scope per group of targets is not offered.

### 2. The cut

- `POST /api/v1/supervision/sessions/{id}/cut`, with a mandatory **reason** (1 to 200 characters). No new authentication is requested: the act only withdraws an access, and it is urgent. The session of the portal, the anti-CSRF token and the role are checked as everywhere.
- The core writes the order (`access_session.cut_at`) and the audit event in **one same transaction**, then sends the message to the agent. The event is **protective** (ADR-0012): if it alone cannot be written, the cut takes place anyway and the failure is logged and counted, as for any revocation. If the database does not answer, nothing is cut and the caller receives an error.
- Message `CoreMessage::SessionCut { session_id }`, version 6 of the messages. The agent cuts **at once, without a warning** (`EndReason::Cut`), unlike a refusal of the policy.
- An older agent receives instead `SessionDeadline { deadline_secs: 1, code: "POL-E001" }`, which it knows: the session ends in about one second, under the reason "duration reached". During an update, the objective of 1 s is therefore not guaranteed.
- The order is repeated when the agent reconnects and every 5 s, like the deadlines, as long as the end is not reported. A cut session is **not resumed** (ADR-0041, sections 8 and 9), even if the agent was unreachable at the time of the order.
- The seal of the recording keeps the reason "revoked": its formats have no reason specific to the cut, and the audit chain names it.
- Cutting a session already cut succeeds without writing anything. A finished or unknown session answers 404.
- A supervisor can cut their own session.
- The user sees that their session was cut by a supervisor, without their name or their reason: the reason can describe an incident in progress. The auditor finds both in the chain.
- The user keeps their right: they can open a session again. To prevent it, the rule or the login session is revoked, with another role. The supervisor's screen says so.

### 3. The message to the user

- `POST /api/v1/supervision/sessions/{id}/message`, text of 1 to 200 characters without a control character or a bidirectional formatting character: the text is displayed in a terminal.
- Message `CoreMessage::SessionMessage { session_id, text }`, version 6. It leaves once and is **neither repeated nor acknowledged**: a message that arrived after a reconnection would no longer make sense. The agent keeps four at most per session, the following ones are discarded.
- Display:

| Session | Where the message is displayed |
| --- | --- |
| Native SSH | error output of the session channel, like the warning of ADR-0031 |
| Terminal of the portal | banner of the portal; in the terminal if the browser speaks an older version of the framing |
| RDP, VNC and isolated browser (ADR-0013) of the portal | banner of the portal |
| Native RDP and VNC, web application of the proxy | no display possible: refusal `SUP-E002`, nothing is sent |

- The banner comes from a `Notice` frame (0x51, version 4 of the framing, to the browser, UTF-8, 1 KiB at most). The portal displays it as text, preceded by "Message from a supervisor".
- The text is written in the chain **before** being sent (granting event): without a trace, no message.
- The text does not enter the recording of the session, which contains only what the target and the user exchanged. It is in the audit chain.

### 4. Audit

| Event | Category | Fields |
| --- | --- | --- |
| `access.session_cut` | protective | session, user of the session, agent, role, reason, agent reached or not |
| `access.session_message_sent` | granting | session, user of the session, agent, role, text |
| `access.session_observed` | granting | session, user of the session, agent, role, reason |
| `access.session_observation_ended` | best effort | session, user of the session, agent, duration |

The actor is the supervisor. A watch ended by the stop of the core has no end event. The reason and the text of the message can name a person: the chain keeps a reference of them, as for the other free texts (ADR-0036). Reading the list of the live sessions writes nothing in the chain, like the list of the role `audit`.

### 5. Watching

The supervisor watches a live session; they cannot act in it. **The person watched knows it as long as it lasts.**

**What is read.** The core reads the recording file as it is being written. The agent does not send a second flow, the target sees nothing, and a watch keeps nothing in memory between two readings. Nothing is shown that is not recorded.

**The routes** (role `supervisor`):

| Route | Effect |
| --- | --- |
| `POST …/sessions/{id}/watch`, reason of 1 to 200 characters | opens the watch: audit event written **before** anything is sent, then agent told |
| `GET …/sessions/{id}/watch?from=` | the rest of the recording, 4 MiB at most; waits 10 s at most if there is nothing new, then answers empty. The header `Ostena-Recording-Next` gives the next position; it is missing once the recording is sealed and read entirely |
| `DELETE …/sessions/{id}/watch` | closes the watch; also succeeds if it was over |

**A lease of 25 s.** Each reading renews it. A page that is closed, hidden or offline therefore stops watching, and the person stops seeing the warning. Four watches at most per login session, 32 for the core (`WEB-E014`). The readings do not count as an activity of the supervisor, unless they have touched the mouse or the keyboard since the previous one: their own session expires as usual.

**The warning.** Message `CoreMessage::SessionObserved { session_id, observers }`, version 7 of the messages, sent at each change and every 5 s. The agent goes back to zero after 20 s of silence: a stopped core does not leave a false warning.

| Session | What the person sees |
| --- | --- |
| Terminal, RDP, VNC and isolated browser of the portal | "Watched live" in the banner of the session, without being able to hide it; `ObserverPresence` frame (0x50, all the versions of the framing) |
| Native SSH | one line at the beginning and at the end of the watch, on the error output of the channel |
| Native RDP and VNC, web application of the proxy | no display possible: **the watch is refused** (`SUP-E002`) |

Watching without the person's knowledge is not offered, even as an option: it would be a hidden surveillance, which the prior information of the persons ([information-des-personnes.md](../conformite/information-des-personnes.md)) excludes. The name of the supervisor is not shown, as for a message. It is in the audit chain.

**Joining a session.** The supervisor sees the session **from its beginning**: a terminal or a video stream cannot be read from the middle. The page displays everything as fast as possible, says "Catching up" as long as the past goes by, then "Live". It reads the rest only when the terminal or the decoder has absorbed what precedes.

### 6. Codes of the watch

- `SUP-E001`: agent of the session not connected, or too old to warn the person; nothing is sent nor shown.
- `SUP-E002`: this type of session can display neither a message nor a warning.
- `SUP-E003`: nothing is recorded for this session at the moment.
- `WEB-E005`: watch unknown, over or whose lease has passed.

A cut requested while the agent is absent is not an error: the answer says `delivered: false`, and the order leaves at the reconnection.

### 7. Four eyes: the required supervisor

The operations team can require that a supervisor follow certain sessions. **As long as nobody follows such a session, nothing of what its user does reaches the target.**

**Where the requirement is declared.** In a separate table, `supervision_requirement`, like the approval requirements (ADR-0039) and for the same reason: one more rule must not be able to lighten it. A row holds for everything, a resource or a group of accounts; a single one is enough.

```bash
ostena core supervision require --resource srv-paie
ostena core supervision require --account-group comptes-tier0
ostena core supervision remove --resource srv-paie
ostena core supervision list
```

Since [ADR-0068](0068-exigences-et-fermes-dans-le-portail.md), the page "Requirements" of the portal makes the same settings.

**What the grant carries.** Bit 11 of the permissions (ADR-0004), signed by the core. The agent has nothing to ask the core to know that it must hold back the inputs, and an agent that is too old refuses the grant.

**What the agent does.** The session opens and can be seen, without a supervisor. The keys, the mouse, the pasting and the clipboard are **discarded**, never queued: nothing leaves all at once when the supervisor arrives. A key or a button held at the moment when they leave is released on the target. The output of the target goes on being displayed and recorded.

**When they leave.** If they close the watch, the inputs stop as soon as the agent receives it. If they disappear without saying so (page closed, network cut), the lease of these sessions is 8 s instead of 25: they stop in about 9 s. If the agent no longer hears the core, in 12 s. If they come back, or if another arrives, the session resumes.

**Who.** Any person with the role `supervisor`, except the user of the session (`SUP-E004`), whatever login session they use. The list of the live sessions puts these sessions first and says which ones are waiting; the portal warns the supervisors within 30 s.

**What is refused.** The requirement is worth something only if the watch is possible, and if no other path goes around it:

| Access | Under the requirement |
| --- | --- |
| Terminal, RDP, VNC and isolated browser of the portal | open, inputs held back without a supervisor |
| Native SSH, RDP and VNC clients, `.rdp` file | refused, `ACC-E012` |
| Web application of the proxy | refused, `ACC-E012` |
| Password of the vault displayed (ADR-0038) | refused, `CKO-E023` |
| Emergency access (ADR-0039) | **exempt**: an emergency cannot wait for a supervisor; it has its own review |

The native SSH client is refused although it can be watched (section 5): it also carries files and port forwardings, which a supervisor does not see.

**A setting that changes.** A grant issued before the requirement no longer opens (`ACC-E013`). A session already open keeps the rule signed in its grant, in both directions: to apply it to a live session, that session has to be cut.

**Audit.** `supervision_requirement.set` and `supervision_requirement.removed` (granting), with the scope. `access.web_granted` and `access.session_opened` carry `supervised` when it is true. Who followed the session and when: `access.session_observed` and `access.session_observation_ended`.

## Measurements

On a development machine (core, agent and database in the same place): the agent receives the order 9 ms after the request (`web_gateway.rs`); in Chromium, the user's page announces the cut 79 to 81 ms after the supervisor's click (`supervision.spec.ts`, which fails beyond 1 s). A VNC desktop open for a few seconds is displayed on the supervisor's side 516 ms after their click (same file, fails beyond 2 s).

## Consequences

- Migration 0049 of the core: role admitted, column `cut_at`. Going back withdraws the `supervisor` roles given.
- Update order unchanged (agents, then core): a recent core speaks to the old agents.
- The database does not keep the author of a cut: they are in the audit chain, with the rules of retention and of pseudonyms that apply there.
- The agent must speak version 7 of the messages for its sessions to be watched; the update order does not change.
- The role `supervisor` gives access to the **content** of the live sessions, no longer only to their list: the information texts for the persons say so.
- Migration 0051 of the core: table `supervision_requirement`, bit 11 admitted in the permissions of a grant. Going back is **refused** as long as a requirement exists: the old version would open these sessions without a supervisor.
- **Limits of the four eyes**: the target is reached and its screen visible before the supervisor arrives; a command already launched goes on after they leave; an input already sent to the target cannot be caught up; the agent knows that a page follows the session, not that someone is looking at it; the requirement is not in the history of the rights (ADR-0040), only in the audit chain.
- **Known limits**: the time to join a long RDP session grows with what has been recorded in it (not measured on a real session of several hours); no scope per group; no message to a native RDP or VNC client; no read receipt.
