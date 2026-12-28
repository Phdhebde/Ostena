<!-- source: e959f318f58a -->
# ADR-0053: Administration of the gateways in the portal

- **Status**: Accepted (step 3 of the administration plan, validated by the maintainer on 2026-12-26). Migration 61.
- **Date**: 2026-12-26
- **Complements**: ADR-0007 (agent service), ADR-0008 (tunnel), ADR-0020 (portal), ADR-0024 (packages of the agent), ADR-0052 (advising without blocking)
- **Revision**: 2026-12-28, the machines are updated from these pages ([ADR-0063](0063-mise-a-jour-des-agents-depuis-le-portail.md))

## Context

A gateway group, its networks and its enrolment tokens could be created only on the command line, on the machine of the core. Nothing said whether a gateway was connected. A gateway installed by a package served no protocol as long as nobody completed its configuration by hand: the first destination failed, without a useful explanation.

## Decision

### 1. Vocabulary

On the screen, a **gateway** is a group of the inventory (`gateway_group`), and its **machines** are the agents enrolled in this group. The word "agent" remains that of the commands and of the operations documentation.

### 2. What the screen shows

The "Gateways" page (role `admin`) lists the groups: machines connected, networks allowed, number of destinations, machine with another version than the core. The detail page gives for each machine the state of the link (QUIC or TCP, round trip), the address, the version and the last connection.

The live state comes from the registry of the core, in memory. The database keeps what must survive a cut: `last_version`, `last_address` and `last_seen_at`, written at the connection, at the disconnection and at most once a minute while connected. A failure of this write never prevents a gateway from connecting.

### 3. Adding a machine

> Since [ADR-0061](0061-fenetre-de-l-agent-windows.md), a single invitation file replaces the two files and the parameters of the command. The rest of this section still holds.

The assistant asks for the system, the protocols to serve and the address of Ostena, then gives two files and a command:

- `root.pem`: the certificate of the root, public; its fingerprint is in the command;
- `jeton.txt`: an enrolment token valid for 30 minutes, for a single use. The portal writes it in the file **without displaying it**, and the command does not contain it: a command line can be read by any program of the machine and stays in the history;
- the command: `ostena agent setup` of the Debian package, or `msiexec` and its properties (ADR-0024).

The page then waits for the machine and shows it as soon as it is enrolled, then connected.

The fingerprint here comes from the core, through the authenticated session of the administrator, and not from the record of the ceremony. Whoever holds the core can therefore designate another root to a **new** machine; they already hold its scope and its authorisations. An organisation that wants an independent check compares the fingerprint of the command with that of the record.

### 4. Serving from the installation on

`ostena agent setup --serve ssh,rdp,vnc,web` (property `SERVE` of the MSI) writes the corresponding sections of a **new** configuration. Without this option, nothing changes: no protocol, no port. An existing configuration is never completed silently: a missing section is a refusal (`AGT-E012`). `ssh` opens port 2222, and the assistant says so. `rdp` exists only on Windows.

### 5. Allowed networks and ceiling of the machine

The networks are changed on the screen and leave at once for the machines connected. The policy of the agent is the intersection of that of the core and its own: the portal cannot widen the ceiling set on the machine, and a machine without a ceiling reaches nothing.

`--reach` (property `REACH`) writes this ceiling in a new configuration. The assistant offers:

- **the private networks** (RFC 1918 and fc00::/7), plus the public networks already allowed: this is the choice proposed. The networks are then changed from Ostena, and a compromised core still cannot use the gateway towards the Internet;
- **only the networks allowed today**: stricter; adding one will require modifying a file on the machine, and the assistant says so.

The permanent refusals of ADR-0005 (loopback, metadata, components of Ostena) apply in both cases; the machine itself opens if the gateway and the machine accept it ([ADR-0062](0062-machine-de-la-passerelle.md)). The components of Ostena and the protected short names of the policy (`infrastructure`, `short_names`) are kept as they are.

- A change carries the version read (`from_version`): if someone else has changed the networks in the meantime, it is refused (409) instead of erasing this work.
- A network wider than a /16 in IPv4 or a /48 in IPv6 is advised against (`ADV-E004`): said beforehand, allowed, then written in the field `advice` of `gateway_group.updated`.

### 6. Rights and traces

Every route requires the role `admin`; every change requires an authentication less than five minutes old. Events: `gateway_group.updated`, `enroll.token_issued`, `agent.revoked`, and `agent.renamed` for the name of a machine (granting: it is by this name that an administrator chooses the machine to be removed).

## Alternatives rejected

- **Single command with the token inside**: one gesture less, but a secret in the history and in the list of processes.
- **Remote installation from the core**: it would need an administration account on the machine, which Ostena avoids everywhere else.
- **Downloading the package from the core**: it would have to embed two other packages and keep them up to date; to be reconsidered with version 1.0.

## Consequences

- A gateway is installed without touching the machine of the core or a configuration file.
- The core knows the address seen for each machine; behind an address translation, it is that of the router.
- A group cannot be deleted on the screen: it is renamed and emptied. Its destinations and its history remain attached to it.
- Going back before migration 61 loses the names of the machines and their last connection, nothing else.
