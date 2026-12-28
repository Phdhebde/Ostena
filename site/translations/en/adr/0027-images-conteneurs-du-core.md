<!-- source: bd4252cd2211 -->
# ADR-0027: Container images of the core and of PostgreSQL

- **Status**: Proposed
- **Date**: 2026-12-01

## Context

The reference installation of the core is native: single binary, systemd unit, local PostgreSQL 16, keys in systemd credentials bound to the TPM ([ADR-0011](0011-socle-du-core-et-postgresql.md), [installation of the core](../exploitation/core-installation.md)). It requires a dedicated Debian or Ubuntu and half a day of preparation. Two audiences want something shorter:

- contributors and evaluators, who set up and destroy a laboratory several times a day;
- CISOs and operations teams whose standard foundation is already Docker or Podman, and who want to evaluate Ostena, or to operate it, without installing one more server.

Constraints to hold, without weakening them for the containers:

- **PostgreSQL through the Unix socket and `peer` only**: TCP is refused in production (`CFG-P014`), and the core checks that the server authenticated it through `peer` (`CORE-E003`). Two distinct system accounts, service and migrations (`CORE-E014`).
- **Immutable sealed files** (`core.audit.worm = "required"`, [ADR-0012](0012-chaine-d-audit-du-core.md)): the service must hold `CAP_LINUX_IMMUTABLE`, its only capability. Docker gives no *ambient* capability to a non-root account: `cap_add` alone is not enough.
- **Private keys**: systemd credential recommended, file in clear tolerated until 2027-04-30 (`CFG-P012`).
- **Offline**: no image nor package pulled from the network to build the image of the core; minimal footprint; reproducible build and artefact that can be signed ([ADR-0017](0017-signature-des-livrables.md)).
- **The agent stays native**: it plays the Windows authentication (Kerberos, CredSSP, DPAPI, WTS sessions) on a Windows Server or a Debian dedicated to a group of targets. It has no image.

## Decision

### Two images, built by the project

1. **`ostena/core`**, `FROM scratch`: the static musl binary of the published version (portal embedded), and nothing else. No shell, no package manager, no libc. The file system of the image is a single archive built by `packaging/docker/build-image.sh` (exact owners, modes and dates):
   - `/usr/local/bin/ostena`, root `0555`, file capability `cap_linux_immutable=p`;
   - `/etc/passwd` and `/etc/group`: `ostena` (10001), `ostena_admin` (10002), group `ostena_db` (10000);
   - `/etc/ostena` root `0755` (configuration, mounted read-only), `/etc/ostena/keys` and `/var/lib/ostena` for the account `ostena` in `0700`: a named volume mounted there takes these permissions at its creation.
   - The image runs under `10001:10000`. It weighs 7 MiB compressed.
2. **`ostena/postgres`**: the official image `postgres:16-alpine`, **pinned by digest**, plus one layer: the same accounts with the same uids, a `pg_hba.conf` with three lines `local … peer`, no TCP listener (`listen_addresses = ''`), the socket in `0770` for the group `ostena_db`, an entry point of 40 lines that refuses root. Rebuilding PostgreSQL ourselves would not reduce the surface and would make us carry its security fixes: we keep only the server from the official image, and we remove its initialisation scripts (password, `host` lines).

The image of the core is built **from the published binary**, not from the sources in a `Dockerfile`: the binary is the one that the CI builds, measures and signs, and the building of the image pulls nothing from the network (`--network none`, base `scratch`). Both images are **reproducible**: dates brought back to `SOURCE_DATE_EPOCH` (date of the last commit), sorted archive, no date in `/etc/shadow`. Two builds give the same OCI archive, byte for byte; the CI verifies it.

### PostgreSQL: the socket shared through a volume, `peer` kept

The socket of PostgreSQL lives in a volume (`pg-socket`) mounted in the PostgreSQL container and in those of the core. The kernel gives the server the uid of the client (`SO_PEERCRED`); the server translates it into a name in **its** `/etc/passwd`, hence the identical uids in both images. Result verified: `system_user = peer:ostena`, `CORE-E003` satisfied in production mode, and a uid 10002 that presents itself as `ostena` is refused. The PostgreSQL container has **no network** (`network_mode: none`). No exception to `CFG-P014` is necessary.

`ostena core db init` runs under uid 70 (`postgres` of the image), `ostena core migrate` under 10002, the service under 10001: the separation of the roles of ADR-0011 is the same as in native.

### `CAP_LINUX_IMMUTABLE`: a file capability, raised at the time of need

The binary of the image carries the **permitted, not effective** capability (`=p`). A container that keeps it in its bounding set (`cap_drop: [ALL]`, `cap_add: [LINUX_IMMUTABLE]`) and runs without `no-new-privileges` receives it in its permitted set at `execve`. `ostena-platform::worm` makes it effective, **on the only thread** that sets `+a` or `+i`, just before the call (`capget`/`capset`). Without the effective bit, a container without this capability still launches the binary (an `=ep` capability would have it refused by the kernel); the core then refuses to start with `worm = "required"` (`REC-E006`), as in native. The other containers (tools, `db init`, migrations) run with `no-new-privileges`, which cancels the file capability.

Under systemd, nothing changes: the ambient capability is already effective, and the call has no effect.

### Keys: files in a container, systemd credentials when the container is driven by systemd

- **Laboratory** (`compose.yaml`, `lab.sh`): keys in `0600` files for the account `ostena`, in a volume; `CFG-P012`, logged at each start.
- **Production in a container, recommended**: a container driven by systemd (Podman Quadlet, or a unit that launches `docker run`) receives the keys through `LoadCredentialEncrypted=` bound to the TPM of the host. The folder `$CREDENTIALS_DIRECTORY` of the unit is mounted read-only in the container, and `CREDENTIALS_DIRECTORY` points to it: the configuration keeps `{ credential = "…" }`. The keys stay encrypted at rest, as in native.
- **Production in a container, tolerated**: Docker secrets or files on the host, `{ file = "…" }`, `CFG-P012` until 2027-04-30, then refusal. Setting `CREDENTIALS_DIRECTORY` by hand to files in clear would bypass this safeguard: the documentation forbids it, and the core cannot tell the difference (no more than in native).

### What the repository provides

- `packaging/docker/build-image.sh`: `core <musl binary>` and `postgres`, loaded locally or exported as an OCI archive (`--oci`), to be carried into an isolated environment (`docker load`).
- `packaging/docker/compose.yaml` and `lab.sh`: complete laboratory in four commands (build, `init`, `up`, `admin`). The ceremony of the root is simulated there in a volume; in production, it stays offline and outside a container.
- A CI job `docker`: builds both images twice and compares the OCI archives, signs the archive of the core with the ephemeral test key of ADR-0017, sets up the laboratory, starts the core in production mode and checks the portal.
- **Publication** (decision of the maintainer of 2026-12-01): on the registry of the repository, `ghcr.io/phdhebde/ostena-core` and `ghcr.io/phdhebde/ostena-postgres`, by the job `docker-publish`. Only from `main` and the version tags `v*`, never from `dev` nor a PR, and only if the whole CI is green (`ci-ok`). The archives pushed are those that the job `docker` built twice, compared and signed: `skopeo` copies them as they are, and the job checks that the registry keeps the same digest. Tags: `main` and `sha-<commit>` from `main`; `<version>`, `sha-<commit>` and `latest` from a tag `v<version>`, which must equal the version of the binary.
- **Signature**: as long as the publication key of the project does not exist (ADR-0017, work package L15), the manifest of the archives is signed by the ephemeral test key of the CI, which proves the integrity of the artefact, not its origin. The origin is verified by the reproducibility: the published digest is the one obtained by rebuilding the image from the signed binary. The publication key will also sign the manifest of the images.

### Test environment with an agent (amendment of 2026-12-26)

The laboratory above requires bash, a binary and an agent installed elsewhere: too much for whoever only wants to try. `compose.yaml`, at the root of the repository, also sets up a **Linux agent** and a test **SSH server**, with the `docker compose` commands alone, under Windows as under Linux.

- It is an exception to "the agent stays native", **for trials only**: `development` mode, no agent image published. The tools image (`packaging/docker/test/`) is built on the user's machine, from Ubuntu and the binary of the image of the core; it prepares the PKI and the database, and carries the agent and the target.
- `ostena/core` and `ostena/postgres` are those of the registry there, without a change: `peer` alone, PostgreSQL without a network. The immutable storage is disabled there (`core.audit.worm = "disabled"`, `CFG-P024`): `docker compose down -v` could not erase sealed files.
- A Windows agent, necessary for RDP, connects to this environment from its own machine.
- The job `docker` plays the documented journey with `tests/docker/test-env.py`, up to a real recorded SSH session.

**Web applications and accounts (amendment of 2026-12-27).** A trial must show each web mode and each role without preparing anything.

- Added are third-party applications, pulled from their registry and never redistributed by the project (Grafana, Gitea, Node-RED, nginx), a test bench written for the project, and the isolated browser of the agent (Chromium from Debian, built on the user's machine). This container has no network, but its seccomp and AppArmor profiles are lifted: Chromium needs this for its own sandbox. For trials only; in service, the isolated browser is installed by the package of the agent.
- Seven accounts are created with a password drawn at random, written with their TOTP secret in `ostena-test/comptes.html`. This is contrary to any real use, and it is the purpose: going from one role to another without seven telephones.
- The portal and the applications take names in `.localhost`, which the browsers resolve without a DNS; `core.web.apps_domain` therefore admits `<name>.localhost`. These names never leave the machine.
- An agent is added through the wizard of the portal (ADR-0053), which replaces the command `lab windows-agent`. The native SSH of the Compose is published on 2223, to leave 2222 to an agent installed on the same machine.
- The job `docker` opens each application in a real browser (`tests/docker/web-apps.mjs`).

**Vault, desktop and directory (same day).** The trial must show the whole product.

- The vault (ADR-0038) has its container and its PostgreSQL server: never the database nor the configuration of the core. The PostgreSQL image does not change; the service and the migrations of the vault take the names `ostena` and `ostena_admin` there.
- It initialises and opens on its own, with its shares in its volume, and a step of the Compose makes the validations of an administrator (pairings, records). This is contrary to its threat model, and reserved for this trial; `mode = "development"`, the only one to tolerate the swap space of Docker Desktop.
- The rotation requires knowing the address of the core, which Docker chooses after the start of the vault: the step `vault` then rewrites the configuration and restarts the service.
- A Linux desktop through VNC (VeNCrypt, TLS 1.3) and an OpenLDAP directory (LDAPS) are built on the user's machine from the base image. RDP is left to a Windows agent.

## Consequences

- A complete laboratory starts in less than two minutes on a machine that has only Docker, without weakening `peer`, the WORM or the separation of the PostgreSQL roles. The core runs in production mode in a container.
- The native installation remains the reference path and the only one described for the agent.
- Ports published by Docker: behind the address translation of the bridge, the core sees the address of the bridge for the local connections; the limits per source and the binding of the web session to the source then apply to this address. For remote machines, Docker keeps the source address. A front end that terminates TLS is excluded (hybrid TLS and binding to the source).
- The WORM storage assumes that the volume `state` rests on a file system that accepts `+a`/`+i` (ext4, XFS, Btrfs): not rootless Docker, nor a network volume that does not handle them (`REC-E006`).
- `ostena/postgres` follows the official image: each minor update of PostgreSQL changes the pinned digest in `packaging/docker/postgres/Dockerfile`, through a PR.
- On 2027-04-30, the laboratory in production mode and the CI job will fail on `CFG-P012` as long as production in a container does not have a tooled and tested credentials path (Quadlet). This is intended: the date is a safeguard, not a deadline to postpone in silence.
- A single architecture (x86_64) as long as the CI does not publish the aarch64 binary.
