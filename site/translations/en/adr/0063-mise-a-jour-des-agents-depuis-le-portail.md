<!-- source: 3985c95095c7 -->
# ADR-0063: Updating the agents from the portal

- **Status**: Accepted (request of the maintainer, 2026-12-28). Migration 67, tunnel messages version 12.
- **Date**: 2026-12-28
- **Complements**: ADR-0007 (agent service), ADR-0008 (tunnel), ADR-0017 (signature of the deliverables), ADR-0024 (packages of the agent), ADR-0053 (gateways in the portal)

## Context

An agent is updated by hand, machine by machine. The portal only says that a machine does not have the version of the core. The maintainer wants a button, per machine or for all of them, with a verified signature and a rollback if the update fails.

Two facts govern the solution:

- the service of the agent has **no right** over its own program (virtual account and restricted SID on Windows, `ProtectSystem=strict` on Debian), and must stay so;
- the core must not be able to have **just anything** run as administrator on the gateways: a compromised core would then hold all the machines.

## Decision

### 1. A signed file

`ostena release agents` produces, on the signing machine, a single file `ostena-agents-<version>.ostena`: the manifest of ADR-0017, its double signature, a description, then the packages as they are (MSI, `.deb`).

```text
ostena-agents-v1
version: <Debian version>
serial: <date of the commit, in seconds>
debian-amd64 <size> ostena-agent_<version>_amd64.deb
debian-amd64 <size> ostena_<version>_amd64.deb
windows-x64 <size> ostena-agent-<version>-x64.msi
```

The **series** only grows: it serves to refuse an older version. A platform may be missing; its machines are then not offered.

### 2. The administrator deposits it in the portal

The core stores it in PostgreSQL, in chunks: the replica of a pair and the backup therefore have it too. A single file is kept, the last one. The core checks the digests on arrival, and the signature if it knows the key, but **this check protects only against a mistake**: the one that counts is made on each machine.

### 3. The agent downloads, a separate program installs

1. The core sends the order with the manifest, the signature and the description. The agent verifies, then downloads the packages of its platform through the tunnel, 32 KiB at a time and at its own request: a keystroke never passes behind a large sending.
2. The agent places everything in its state directory and wakes the **installer**, a separate service that runs only for that time:
   - Debian: `ostena-agent-update.path` watches for the deposit and starts `ostena-agent-update.service`, as root;
   - Windows: service `OstenaAgentUpdate`, LocalSystem account, on demand. The service of the agent has the right to **start** it, nothing else.
3. The installer does not trust the agent. It copies the files into a directory that it alone can write, then makes **all** the checks again: trusted key, signature, description, platform, digests, series greater than the one installed. It reads no path and no command from the agent.
4. It sets aside the packages in place, installs (`dpkg -i`, `msiexec /i … /qn`), then waits for the service to run **and to be connected to the core**, 3 minutes at most.
5. Otherwise, it puts back the previous packages and verifies in the same way.

A compromised agent can therefore, at worst, ask for the installation of a more recent version, signed by the project.

**Previous packages.** Windows keeps the installed MSI (`LocalPackage`): it is copied before the installation. Debian keeps nothing: the installer rebuilds the two `.deb` from the installed files and their scripts, as `dpkg-repack` does. If Windows Installer itself cancelled a failed installation, the previous files are already there: the installer only registers the services again (`agent setup`), and reinstalls the package only if that fails.

### 4. Which keys are authoritative

A machine accepts:

- the publication keys **delivered in the binary** (`crates/ostena-crypto/src/release/published.keys`): whoever installed the agent has already trusted this binary;
- those that an administrator pins on the machine, `ostena agent trust-key`, in `release-keys` beside the configuration.

A test key is refused in production. **The delivered list is empty as long as the [ceremony](../exploitation/cle-de-publication.md) has not taken place.** Until then, the portal says which machines have no key and what to do.

The core cannot add a key to a machine already installed: that would make the signature useless.

### 5. The order, and what follows

- **One machine at a time per group**: the next one waits for the previous one to be connected again. A group of two machines serves during the whole operation.
- **A failure stops the rest** of the same order, in all the groups.
- The update **cuts the sessions** of the machine. The choice offered waits until none is open; the administrator can override it, and the portal tells them how many sessions will be cut.
- A machine that is switched off keeps its order, which runs when it comes back. It can be cancelled as long as it has not left.
- The state is in the database: a restart or a failover of the core loses nothing.
- Without news 15 minutes after the sending, the order fails (`AGU-E013`). If the machine then comes back and says what happened, its report replaces this failure.

### 6. What does not go this way

A machine that also carries the core, the vault or the witness shares the package `ostena` with them: it is updated by the bundle (ADR-0017), and the portal says so (`AGU-E007`). The same goes for an agent installed without a package.

`ostena agent update <file>` does the same thing on the machine, without a portal: same checks, same rollback.

### 7. Rights, traces, codes

Permission `gateways.manage`; depositing a file or giving an order requires an authentication less than five minutes old. Events: `agent.release_added` and `agent.update_ordered` (granting), `agent.update_cancelled`, `agent.update_finished`.

| Code | Meaning |
|---|---|
| `AGU-E001` | no publication key known on this machine |
| `AGU-E002` | unreadable key, or test key in production |
| `AGU-E003` | signature or manifest refused |
| `AGU-E004` | description refused |
| `AGU-E005` | file missing, truncated or modified |
| `AGU-E006` | version that is not more recent than the one installed |
| `AGU-E007` | machine that is not updated this way (core on the same machine, agent installed without a package) |
| `AGU-E008` | no package for this system in the file |
| `AGU-E009` | installation failed; previous version put back |
| `AGU-E010` | agent not connected after the installation; previous version put back |
| `AGU-E011` | failure, and previous version not put back or not connected: act on the machine |
| `AGU-E012` | reading, writing or program of the system failed |
| `AGU-E013` | no news from the machine |
| `AGU-E014` | another update is in progress |

## Alternatives rejected

- **Replace the program alone**: shorter, but the system would still believe the old version installed, and a repair of the MSI or `dpkg` would put it back.
- **Give the agent the right to write its program**: a compromised agent would stay so after a restart.
- **Download from the Internet**: contrary to the air gap.
- **Deliver the packages of the agent with the core**: the Linux core would have to wait for the Windows build and embed it. To be reviewed when the publication of the versions is in place.

## Consequences

- The agents from before this version do not have the installer: a **last update by hand** is necessary. The portal shows them as too old.
- A power failure during the installation leaves the package system to decide the state. The order ends in `AGU-E013`.
- If the core stops during the 3 minutes of waiting, the previous version is put back wrongly. It is harmless; the update is started again.
- One more service is registered on each gateway. It does not run outside an update, and therefore occupies no memory.
