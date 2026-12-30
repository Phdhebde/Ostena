<!-- source: c595bf823513 -->
# ADR-0054: Administration of the destinations in the portal

- **Status**: Accepted (step 4 of the administration plan, validated by the maintainer on 2026-12-26). Migration 62.
- **Date**: 2026-12-26
- **Complements**: ADR-0008 (tunnel), ADR-0014 (inventory), ADR-0020 (portal), ADR-0037 (display names), ADR-0052 (advising without blocking), ADR-0053 (gateways)

## Context

A resource could be created, and that was all: neither its address nor its key could be changed, nothing disabled or deleted it, and the portal could add only SSH. A typing mistake was discovered at the first connection, through an error code that did not say what had failed.

## Decision

### 1. Vocabulary

On the screen, a **destination** is a resource of the inventory, with its accounts. The word "resource" remains that of the commands and of the audit.

### 2. A single form, a whole destination

The "Destinations" page (role `admin`) lists everything, including the disabled ones. The detail page and the creation share one form for SSH, RDP, VNC and web applications. A change sends the whole destination (`POST /api/v1/admin/destinations/{id}`): what the form does not show is never kept silently. The audit writes the list of the settings changed (`resource.changed`, field `changed_settings`).

- A change applies to the next sessions. The open sessions go on where they are.
- The technical name does not change: the audit, the rights and habits name it.
- An application that trusts Ostena (ADR-0047) changes only its display name here. The hosts of an RDS farm (ADR-0026) are still set on the command line (since [ADR-0068](0068-exigences-et-fermes-dans-le-portail.md), also on the page of the destination), and the form refuses what would contradict them.

### 3. Testing the connection

The gateways try, before or after the creation, what they would do for a session, **up to the identity of the target**, and say where they stopped: protocol not served, name not found, network not allowed, nothing answers, wrong protocol, unexpected identity, account refused. Each step has its sentence on the screen. All the connected machines of the gateway try, because a single one may be badly placed.

- No session is opened and no password is sent. In SSH, the agent can try its key on an account, only if the expected host key is given and recognised.
- The scope control applies as for a session: the test reaches only what the gateway can reach.
- It would otherwise be a means of probing a network: the trial is reserved for the role `admin`, limited per person (20, then one every 3 seconds, `ACC-E009`), to 4 at a time per machine, and written in the audit **before** it is attempted (`resource.tested`).
- A gateway that is too old (messages before version 10, ADR-0008) says so instead of waiting.

### 4. The identity of the target

The test shows what the target presents: the SSH host key, the fingerprint of the RDP or VNC certificate, that of the key of a web application. The person compares it, then accepts it; Ostena never accepts it on its own. This is trust on first reading, weaker than a key copied from the machine: the screen says so and gives the command that shows the fingerprint on the target. When a known identity has changed, the screen says it as a danger, not as a step.

### 5. Disabling, deleting

- **Disabling** a destination or an account closes its sessions and forbids opening any. The rights stay, and serve again when it is enabled again. The event is protective: it is written even if the audit chain is unavailable.
- **Deleting** is possible only if nothing names it: neither a session, nor a right, nor a requirement. It is the database that checks this (foreign keys). Otherwise the refusal (409, field `used`) offers to disable: the audit must be able to name what has been used.

The same gestures exist on the command line: `ostena core resource disable|enable|delete` and `ostena core account disable|enable`.

### 6. Importing a list

A CSV file is read **in the browser**: semicolon, comma or tab as the separator, UTF-8 or Windows-1252, 500 lines and 1 MiB at most. Each line is shown with what is missing before any creation, then created through the same route as by hand. The core gains neither a parser nor a route, and each creation has its audit event. A refused line does not stop the others. No column carries a password.

The missing key or fingerprint is read on the machines, as for a single destination, and is displayed line by line to be compared.

### 7. Advising without blocking

A destination can be added without being tested, or despite a failed test: the machine may arrive later. The less safe choices (unencrypted VNC, TLS 1.2, password sent to Windows) are explained and allowed; the sessions concerned log it, as before.

### 8. Rights and traces

Every route requires the role `admin`. Creating, changing, enabling again and deleting require an authentication less than five minutes old; disabling and testing do not. Events: `resource.changed`, `resource.enabled`, `resource.deleted`, `resource.tested`, `target_account.enabled` (granting), `resource.disabled`, `target_account.disabled` (protective).

## Alternatives rejected

- **Testing by opening a real session**: it would require a right, a recording and a secret, for a trial that most often fails well before.
- **Testing from the core**: it does not reach the targets, and what it would see would say nothing about the gateway.
- **Accepting the key at the first connection**: the person who connects is not the one who knows whose machine it is.
- **Importing through a route of the core**: one more parser to protect, for the same result.

## Consequences

- A destination is created, checked and corrected without a command line.
- The secret of an account is still not typed in the portal: it is on the gateway, or in the vault (ADR-0038).
- Going back before migration 62 enables nothing again: what was disabled stays so, and can then be enabled again only in the database.
