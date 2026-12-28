<!-- source: 7b9d08abd28a -->
# ADR-0032: Offline all-in-one installation

- **Status**: Accepted
- **Date**: 2026-12-22

## Context

The demonstration of milestone M3 begins with the installation of an **all-in-one node** in less than 30 minutes, from the documentation: the core, its PostgreSQL database and a Debian gateway agent on the same Debian 12 machine. Until now:

- the agent has its `.deb` ([ADR-0024](0024-paquets-de-l-agent.md)), but the core is installed by hand, in half a day ([installation of the core](../exploitation/core-installation.md)), or in containers ([ADR-0027](0027-images-conteneurs-du-core.md));
- the agent and a core installed according to the documentation would compete for the account `ostena`, `/etc/ostena/ostena.toml` and `/var/lib/ostena`. A same account for both would give the agent access to the decrypted credentials of the core and to the database through `peer`: this is not acceptable, even on a demonstration node;
- Debian 12 provides only PostgreSQL 15, and the core requires version 16 (`system_user`, check `CORE-E003`);
- the installation must be done **without a network**: a sensitive site has neither a Debian mirror nor access to the PostgreSQL repository;
- the duration of 30 minutes must be proved, not asserted, and the documentation must not drift from what is tested.

## Decision

### Three packages

`packaging/debian/build-deb.sh` builds, still with `dpkg-deb` alone and reproducibly:

| Package | Content | Dependencies |
|---|---|---|
| `ostena` | `/usr/bin/ostena`, the static binary; no script | — |
| `ostena-agent` | scripts of ADR-0024 (account `ostena`, service installed by `ostena agent setup`) | `ostena (= version)`, `systemd (>= 252)`, `passwd` |
| `ostena-core` | unit `ostena-core.service`, `/usr/share/ostena/core.toml.example`, system accounts | `ostena (= version)`, `systemd (>= 252)`, `passwd`, `postgresql-16 \| postgresql (>= 16)` |

Since PR 12d of milestone M4, a fourth one, `ostena-witness`, carries the witness machine of a pair (units and accounts only, incompatible with `ostena-core`, [ADR-0041](0041-haute-disponibilite.md)). It is not in the all-in-one bundle.

The binary moves to a common package, as ADR-0024 announced; `ostena` declares `Replaces`/`Breaks: ostena-agent (<< version)` for the update of an old package of the agent that contained the binary. The administrator's machine and the ceremony machine install only `ostena`.

### The core under its own accounts and its own paths

| | Agent (unchanged) | Core (package) |
|---|---|---|
| Account of the service | `ostena` | `ostena_core` |
| Account of the migrations | — | `ostena_admin` |
| Configuration | `/etc/ostena/ostena.toml` (root:ostena 0640) | `/etc/ostena/core.toml` (root 0644, no secret) |
| Certificates | `/etc/ostena/root.pem` | `/etc/ostena/ca/` |
| Keys | `/var/lib/ostena` | `/etc/ostena/credentials/*.cred` (root 0700), systemd credentials |
| State | `/var/lib/ostena` | `/var/lib/ostena-core` (transcripts, recordings) |

`ostena_core` is the connection role of the service in `[core.database] user`; the roles `ostena_owner` and `ostena_app` of ADR-0011 do not change. The commands `ostena core …` take `/etc/ostena/core.toml` by default if it exists, otherwise `/etc/ostena/ostena.toml`: an existing manual installation does not change.

The unit of the package takes over that of the documentation, hardened like that of the agent (`ProtectSystem=strict`, `PrivateDevices`, filter `@system-service`, address families, `MemoryDenyWriteExecute`…), with `CAP_LINUX_IMMUTABLE` as its only capability (WORM, ADR-0012). It loads through `LoadCredentialEncrypted=` the nine keys of the example configuration; one more key (SIEM, RDP listening, `.rdp` publisher) is added by a *drop-in*. The keys are encrypted by `systemd-creds` (key `auto`: TPM 2.0 and host key when the TPM exists, host key otherwise), then erased.

Scripts of the package:

- `postinst` creates the two accounts and the folders, starts nothing on a first installation (the core is not configured); on an update of an enabled core, it **migrates the schema** under `ostena_admin` then restarts the service, which `prerm` had stopped (the core never migrates by itself, ADR-0011);
- `prerm` stops and disables the service at the removal;
- `postrm purge` deletes **neither the database, nor `/var/lib/ostena-core`, nor the credentials, nor the configuration**: they are audit evidence and what makes it possible to read it. Their deletion is a decision of the operations team, documented.

The configuration of PostgreSQL (no TCP listener, `pg_hba.conf` with three lines `local … peer`) remains an explicit step of the guide rather than a package script that would rewrite the files of another package.

### The offline bundle: a flat, pinned APT repository

`cargo xtask offline-bundle` produces `ostena-bundle-<version>-debian12-amd64.tar`:

- the three Ostena packages and **the whole closure of the dependencies** of PostgreSQL 16 (PGDG repository for PostgreSQL, Debian 12 for the rest), not only what is missing from a reference image: if the machine of the site has a library older than the one PostgreSQL requires, APT updates it from the bundle; if it already has the packages, APT installs nothing more;
- a `Packages` index written by xtask (control fields read by `dpkg-deb -f`, path, size, SHA-256), and `SHA256SUMS`;
- reproducible archive (sorted names, owner root, dates at `SOURCE_DATE_EPOCH`); the CI builds twice and compares.

The third-party packages are pinned by `packaging/bundle/debian12-amd64.lock`: origin, path in the archive, size and SHA-256, as given by the signed indexes of Debian and of the PGDG at the time of the resolution (`packaging/bundle/resolve.sh`, in a Debian 12 container whose fingerprint is noted, key of the PGDG checked by its fingerprint). xtask refuses any file that differs from the lock. The sources are tried in order: mirrors given by `--mirror` (an internal mirror of the site), then `deb.debian.org` and `snapshot.debian.org` at the date of the lock, `apt.postgresql.org` and `apt-archive.postgresql.org`, which keep the old versions. A cache (`target/bundle-cache`) makes it possible to rebuild without a network (`--offline`). Updating PostgreSQL or a Debian package means running `resolve.sh` again and reviewing the lock in a PR.

On the node, the bundle is a `file:` repository marked `[trusted=yes]`: it has no APT signature. Its integrity comes from the fingerprint of the archive, checked against the signed manifest of the version ([ADR-0017](0017-signature-des-livrables.md)), which covers `SHA256SUMS`, hence each package and the index. `apt-get` reads only this repository (`Dir::Etc::sourcelist`), no network request is attempted. A signed APT repository will come with the publication key of the project (work package L15).

### An executable and timed guide

`docs/guide-installation.md` is written for the operations team, in blocks to copy. Each block carries an invisible marker that says where it is run (node, ceremony machine, target, administrator's machine), and so does each file transfer. The CI job `all-in-one` (`tests/packaging/all-in-one.sh`):

- prepares three Debian 12 containers on an **internal** Docker network (no route to the outside): the node has systemd as PID 1, no APT source, and the CI checks that it reaches nothing outside; its `/` is made shared (`mount --make-rshared /`) before systemd starts, as systemd does itself on a machine: without this, the credentials mounted by systemd do not reach the service;
- runs the blocks **as they are written**, in order, and provides the inputs (shares of the root, fingerprint, password, TOTP codes) on the standard input; the blocks read their inputs through `read`, without echo for the secrets, which also serves the operations team;
- times each step and **fails beyond 30 minutes** in total;
- checks that a session `ssh account@resource@bastion` goes through the agent of the node to the target, that `transcript.sealed` is in the journal of the core, that PostgreSQL listens on no TCP port and that the three services are active.

The stopwatch measures the commands; the human time (reading, typing, ceremony) is estimated in the guide, step by step. The ceremony of the root stays there on a machine distinct from the node, as in production.

## Consequences

- A site without a network installs a production node by following one page, and what the page says is what the CI runs: a block that no longer works makes `ci-ok` fail.
- The job depends on the Debian and PGDG archives to fill its cache, the first time for a given lock; afterwards, the cache of the CI is enough.
- The PostgreSQL packages of the bundle receive fixes only with a new bundle: the operations team follows the security advisories of PostgreSQL and of Debian and installs the next bundle ("Update" of the guide, played in CI by the job `all-in-one-update` with the rollback). The bundle is therefore published with each version and at each security fix of these packages.
- `trusted=yes` on the local repository as long as the repository is not signed: checking the fingerprint of the archive is a mandatory step of the guide, not an option.
- The manual installation of the core (`/etc/ostena/ostena.toml`, account `ostena`) remains described and works; the account `ostena` is incompatible there with an agent on the same machine, which the documentation specifies.
- A single architecture (amd64) and a single distribution (Debian 12) for the bundle; Debian 13 provides PostgreSQL 17 and needs only the three Ostena packages.
- The data of the core are never deleted by `apt-get purge`: uninstalling completely requires explicit commands.

## Amendment of 2026-12-24: signed bundle, update of a pair (M4, PR 22)

- **The repository is no longer left in `trusted=yes`.** The installation removes the source as soon as the packages are in place, pins the publication key, checks and unpacks the bundle again with its manifest. Every update goes through `ostena update open` then `ostena update apt` ([ADR-0017, amendment](0017-signature-des-livrables.md)), which replace the checking of `SHA256SUMS` by hand. A repository signed in the sense of APT (OpenPGP) is rejected, for the reasons given there.
- `cargo xtask offline-bundle` also writes `<bundle>.update`. It does not sign: xtask holds no key.
- **First signed update**: a binary without `ostena update` checks the manifest with `ostena release verify` and a key whose fingerprint is checked by `sha256sum`; the new binary is launched only afterwards.
- **Going back to a bundle from before the signature**: compared with the fingerprint of its `SHA256SUMS`, kept at the backup. This path will disappear with the last unsigned version.
- **`postinst` on a pair**: the schema is not migrated on a replica, nor when PostgreSQL is stopped on a machine that has `[pair]`. The active node migrates, the replication carries it.
- **Update of a pair without a witness**: `ostena update pair cede`, `take`, `follow`. `ostena core pair promote` requires a machine that is powered off, because it cannot know what the active node acknowledged last; here the active node, still up, says it. It places `standby.signal` **before** stopping, hence can no longer become primary again by itself, and gives a slip `<database>:<timeline>:<position of the last record>`. The other node is promoted only if it has replayed this position. No copy of the database, no power-off. The promotion is in the chain (`core.pair_solo`, reason `handover`).
- Evidence in CI: `all-in-one-update` plays the refusals then the update and the return, with the packages; `core-db` plays the handover of the service with real PostgreSQL servers and real cores, under load, there and back, including with a schema that lags behind. **The packages on a real pair of machines are not played together.**
