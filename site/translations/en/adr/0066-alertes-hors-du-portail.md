<!-- source: e8bfe7243b11 -->
# ADR-0066: Alerts outside the portal

- **Status**: Accepted (request of the maintainer, 2026-12-30; section 6 accepted on 2026-12-31). Core migration `0069_alerts`, reversible.
- **Date**: 2026-12-30
- **Complements**: ADR-0009 (TLS profile), ADR-0012 (audit chain), ADR-0036 (names in the audit), ADR-0057 (administration rights)

## Context

A request is waiting for an answer, a gateway no longer answers, an emergency access opens: all of this is seen in the portal, and only there. Whoever does not have the page open learns of it too late. The export to a SIEM does not fill this role: it sends everything, to a tool, not what matters to a person.

Today the core talks only to the directories, the identity providers, the vault and the collectors. Writing to a mail system or to an online service opens a way out: it must be chosen, bounded and recorded.

## Decision

### 1. Destinations, set in the portal

A **destination** (`alert_destination`) is a mail server with its recipients, a Teams channel or a webhook. Thirty-two at most. None exists at the start: without a destination, nothing leaves and nothing more runs.

The permission is new, `alerts.manage`, in the role `admin`. Each creation, change, trial or deletion asks for a recent authentication and is written in the audit before being applied.

### 2. The alerts are read in the audit chain

A destination follows the chain at its own pace, with its own position (`told_seq`). The code that writes an event knows nothing of the alerts.

- Nothing that the bastion does waits for a mail server.
- A stop, a failure or a switchover of the pair loses nothing: the destination resumes where it was. After an abrupt stop between the sending and the writing of the position, a message can leave **twice**; it is never forgotten.
- The chain is read every 5 s, and one delivery follows another by at least 45 s: what arrives in between leaves together, 25 lines at most and then their number. A burst gives one message, not a hundred.
- A failure is tried again after 30 s, then twice as late each time, up to one hour. A slow destination does not delay another.
- A destination that is created, or started again, learns only what follows.

### 3. Six topics

| Topic | Events | Page opened |
|---|---|---|
| `requests` | `access_request.created`, `checkout.created` | Requests to approve |
| `emergencies` | `emergency.opened`, `emergency.review_overdue` | Emergency access |
| `gateways` | `agent.silent`, `agent.back` | Gateways |
| `expiring` | `right.ending_soon` | Who goes where |
| `accounts` | `login.locked` | Users |
| `health` | `audit.events_lost`, `audit.forward_failed`, `audit.timestamp_failed`, `identity.source_unavailable` | Security |

Three of these events are new: nobody was writing them.

- A gateway is **silent** when the core has not seen it for five minutes. A core that has just started waits five minutes before saying so.
- The accesses that end within seven days are counted once a day, without repeating those of the day before. An access given for less than seven days is not included: its end surprises nobody.

### 4. A message names nobody

A message says **what** is waiting, the time, and the address of the page to open. It says neither who nor which machine: it goes through a mail system or an online service that the organisation does not always run.

An administrator can ask for the names, destination by destination (`with_names`). The portal then says that the names leave Ostena, and the audit keeps this choice. A reason, a ticket number, an IP address or a secret never leaves.

No link gives access to anything: it opens the portal, which asks to sign in. A request is not answered from a message.

### 5. The delivery

- **TLS always**, with verification of the certificate, and no way to turn it off. For mail, TLS from the connection or a mandatory `STARTTLS`: if the server does not offer it, nothing leaves. Anything that follows the answer to `STARTTLS` before the encryption makes the delivery fail (RFC 3207).
- **Refused addresses** (`ALR-E005`): the loopback, the link-local range, the cloud metadata and the addresses of the machine of the core. The name is resolved once and the connection goes to the address that was checked.
- No redirection followed, no proxy, 20 s at most per delivery, answer bounded to 70 KiB. The answers of mail servers have a strict parser, with its fuzzing target (`smtp_reply`).
- **The authorities** are those given with the destination, otherwise those of the system (`/etc/ssl/certs/ca-certificates.crt`). The container image has none: the portal says so and asks for those of the destination.
- **A webhook can be signed**: `ostena-signature: v1=<hex>`, HMAC-SHA-256 of `ostena/alert-webhook/v1\0` followed by the body, with a 256-bit key created by the browser. The header `ostena-alert` carries an identifier specific to each delivery.

**The secrets.** The address of a Teams channel is worth a password: whoever knows it can write there. It is sealed in the database, like the mail password and the key of a webhook, with `core.login.totp_key` under a domain of its own and bound to its destination. None is read back: the API and the portal show only the host and the port. Changing the server or its authorities requires typing the mail password again, otherwise an administrator could have it sent to themselves.

### 6. Accepted deviation: TLS 1.3 with a classical exchange and RSA, destination by destination

The fixed profile (ADR-0009) asks for a hybrid ML-KEM group and an ECDSA P-256 certificate. A relay run by the organisation can comply with it. Microsoft 365, Teams and most mail services do not.

`classic_tls`, off by default, admits for **one** destination: TLS 1.3 only, `TLS13_AES_256_GCM_SHA384`, the groups P-256 and P-384 in addition to `SecP256r1MLKEM768`, RSA signatures of 2048 to 8192 bits, ECDSA P-256 and ECDSA P-384 (the public intermediate authorities). This is the deviation already admitted for the directories, without TLS 1.2.

The portal advises against it (`ADV-E006`), explains the risk (a message recorded today could be read by a quantum computer) and lets it be done. The audit keeps the advice in the field `advice`. Nothing that a message carries opens an access, but the mail password and the address of the channel go through this connection.

### 7. Events

| Event | Class (ADR-0012) | Content |
|---|---|---|
| `alert_destination.created`, `alert_destination.changed` | granting | `alert_destination`, `destination`, `server`, `topics`, `with_names`, `enabled`, `advice` |
| `alert_destination.deleted` | granting | `alert_destination`, `destination` |
| `alert.tested` | granting | `alert_destination`, `destination`, `server`, `code` |
| `alert.failed`, `alert.restored` | best effort | at the first failure and at the return, not at each attempt |
| `agent.silent`, `agent.back` | best effort, taken up at the next round | `agent_id`, `group_id` |
| `right.ending_soon` | best effort, taken up at the next round | `count`, `valid_until` |

A message that left is not an event: the date of the last delivery is on the destination, with a line in the structured log.

## Alternatives rejected

- **Sending at the moment when the event is written**: a mail failure would slow things down or lose messages, and one more queue would be needed.
- **An online sending service**: contrary to offline operation.
- **A mail library**: the useful exchange fits in six commands; one more dependency is not justified.
- **Answering from the message**: a forwarded message would become a right to approve.
- **One topic per event**: 259 boxes to tick. The SIEM receives everything; the alerts, what is waiting for someone.

## Consequences

- The migration adds a permission to the role `admin`. An administration right given action by action does not gain it on its own.
- The portal and `core.login.totp_key` are necessary: without them, there are no alerts.
- The core has one more outgoing flow to open in the firewall, only if a destination exists.
- **Return to schema 68**: the destinations and their secrets are deleted.
- A restored database whose chain is shorter than the position of a destination makes it start again from the end of this chain.
