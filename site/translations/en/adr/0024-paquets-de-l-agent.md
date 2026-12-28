<!-- source: 750d5037f6d9 -->
# ADR-0024: Packages of the agent

- **Status**: Accepted. Implemented in milestone M2, PR 18, with test certificates and a test key drawn at each run of the CI.
- **Date**: 2026-11-26
- **Revision**: 2026-12-28, the packages also install the installer of the updates, without starting it ([ADR-0063](0063-mise-a-jour-des-agents-depuis-le-portail.md)): units `ostena-agent-update.path` and `.service` on Debian, service `OstenaAgentUpdate` on Windows

## Context

The gateway agent installs on Windows Server 2016 to 2025 and on Debian 12 and 13 (ADR-0007). Until now, the administrator copied the binary, wrote the configuration, enrolled the agent then launched `ostena agent install`. Yet a customer deploys their servers with their own tools: group policies (GPO), Intune or SCCM under Windows, `apt` and their configuration management under Debian. They need:

- an **MSI** that installs without interaction (`msiexec /qn`), with its parameters on the command line, and a **`.deb`**;
- an installation that does not duplicate what the binary already does (account, ACLs, unit, service): a single logic, tested once;
- packages built **offline**, with tools whose licence is acceptable, and **signed**;
- the proof, in CI, that the installed package starts, listens on no port when the agent only connects to the core (*dial-back*), and that its control plane stays closed to a non-administrator user.

## Decision

### `ostena agent setup`: all the logic in the binary

The packages place the files, then call a single command, non-interactive and that can be run again:

```bash
ostena agent setup --core-address core.exemple:8443 --gateway-group <UUID> \
  --root-ca root.pem --root-fingerprint <SHA-256 of the record> \
  [--enrollment-address hôte:port] [--token-file jeton.txt] [--log fichier] [--quiet]
```

1. **Root**: the certificate given by `--root-ca` is compared with the SHA-256 fingerprint of the record of the [ceremony](../exploitation/ceremonie-racine.md) (64 hexadecimal digits, upper case, `:` and spaces admitted). `--root-fingerprint` is mandatory with `--root-ca`. If the fingerprint does not match, nothing is written (`AGT-E011`). The root is copied beside the configuration (`root.pem`). A **different** root already in place is never replaced (`AGT-E011`). Given alone, the fingerprint checks the root in place.
2. **Configuration**: if the file exists, it is kept. The parameters given must then match its content (`agent.core_address`, `agent.gateway_group`): otherwise, the command refuses (`AGT-E012`) rather than silently ignore what the deployment asks for. If it does not exist, the command writes a minimal **production** configuration, checked as `install` does before being written:
   - no native SSH server (`[agent.ssh]` absent), hence **no listening port**;
   - key, certificate and anti-replay journal in the state folder (`C:\ProgramData\Ostena\state`, or `/var/lib/ostena` which is the `StateDirectory` of the unit, the only writable path under `ProtectSystem=strict`);
   - under Windows, log in `state\agent.log` (the service has no console); under Linux, standard output, hence journald.

   A new configuration requires the address of the core, the group and a root (`AGT-E012`, `AGT-E011`).
3. **Enrolment**: if the agent does not have a certificate yet and a token file is given, it is enrolled as by `ostena agent enroll` (codes `TUN-E0xx`). Without a token, the command warns and goes on. The agent then starts without a link to the core, and the administrator will enrol it later. The token never appears on a command line, only the path of its file.
4. **Service**: `ostena agent install` (ADR-0007): account, permissions, unit or NT service, start.

An empty value counts as absent: the MSI passes all its properties, filled in or not. `--log` adds each message to a file, because a custom action of the MSI has no console. This file contains only paths, fingerprints and errors, never a secret.

| Code | Error |
|---|---|
| `AGT-E011` | root refused: fingerprint absent, invalid or different, root absent for a new configuration, or another root already in place |
| `AGT-E012` | configuration refused: parameters missing to write it, or configuration in place in disagreement with the parameters |

### Windows service: delayed automatic start

`ostena agent install` now registers the service in **delayed automatic start** (`AUTO_START (DELAYED)`), through `set_delayed_auto_start` of `windows-service`. The agent thus starts once the boot services are in place (network, name resolution, domain), without competing with them for the machine. It does not need to be earlier: its link to the core retries in any case. The recovery on failure remains that of ADR-0007 (3 restarts after 5 s, counter reset to zero after 600 s). The job `windows` checks the new start type (`sc.exe qc`).

### MSI: wixl (msitools), on Linux

| Tool | Licence | What it requires | Verdict |
|---|---|---|---|
| WiX v3 | MS-RL | Windows and .NET Framework 3.5; branch at its end of life | rejected |
| WiX v4 and later | MS-RL | .NET SDK and NuGet packages downloaded at build time; the official binaries of recent versions are moreover subject to maintenance funding conditions for organisations with revenue | rejected |
| **wixl** (msitools) | LGPL-2.1-or-later | Linux, package `wixl` of the Debian and Ubuntu archives | **retained** |

The licence list of CLAUDE.md bears on the dependencies linked to the product. A build tool is not linked to the product, and the MSI that it produces is not a work derived from the tool: this is already the case of `dpkg`, of `gcc` or of `musl-gcc`. MS-RL would therefore have been acceptable. wixl wins because it runs on Linux, beside the building of the `.deb`, from a distribution package that a local mirror provides offline, without .NET or NuGet.

wixl knows only a part of the WiX v3 schema: no graphical interface, and we do not use `ServiceInstall`, since the service is registered by the binary. `packaging/windows/build-msi.sh` checks after the build, with `msiinfo`, the tables that count: types of the custom actions and sequence.

What the package contains (`packaging/windows/ostena-agent.wxs`):

- **Files**: `ostena.exe`, `ostena-agent-gui.exe` and `LICENSE.txt` in `C:\Program Files\Ostena`, x64, per-machine installation. The package has no pages; opened by hand, it opens the window of the agent ([ADR-0061](0061-fenetre-de-l-agent-windows.md)).
- **Public properties**: `COREADDRESS`, `GATEWAYGROUP`, `ENROLLMENTADDRESS`, `SERVE` and `REACH` (protocols served and networks reachable, [ADR-0053](0053-administration-des-passerelles.md)), `ROOTCAFILE`, `ROOTFINGERPRINT`, `ENROLLTOKENFILE`; or `INVITATIONFILE` alone, the invitation file of the portal ([ADR-0061](0061-fenetre-de-l-agent-windows.md)).
- Deferred **custom actions**, run as SYSTEM (`Impersonate="no"`), which call the installed binary: by its row of the `File` table for `setup` (type 3090), by a property set from its folder for `uninstall` (type 3122), because at the uninstallation Windows Installer refuses to resolve a file being removed (error 2731):
  - after `InstallFiles`: `ostena agent setup --quiet --log C:\ProgramData\Ostena\setup.log …` at the installation, at the repair and at the update. A failure makes the installation fail (1603);
  - if the first installation fails, the *rollback* action launches `ostena agent uninstall` while `ostena.exe` is still there. A repair that fails leaves the agent in place running;
  - before `RemoveFiles`, at the uninstallation: `ostena agent uninstall`.
- Major **update** only. Each build has a new `ProductCode`, and a same version replaces itself (rebuild). The old version is removed early (`RemoveExistingProducts` right after `InstallInitialize`): its action unregisters the service, then the new version does `setup` again with the configuration in place. A more recent version installed blocks a downgrade.
- The **Restart Manager** is disabled (`MSIRESTARTMANAGERCONTROL=Disable`): it is our action that stops the service before the replacement of the files.
- **Uninstallation**: the service and the program are removed. `C:\ProgramData\Ostena` (configuration, root, key, state) is kept, as with `ostena agent uninstall`.
- Condition: 64-bit Windows, NT 6.3 or later as Windows Installer sees it (Windows Server 2016 presents itself in this way to an MSI without a manifest).

**Deployment**:

```text
msiexec /i ostena-agent-<version>-x64.msi /qn /l*v install.log ^
  COREADDRESS=core.exemple:8443 GATEWAYGROUP=<UUID> ^
  ROOTCAFILE=\\serveur\ostena\root.pem ROOTFINGERPRINT=<SHA-256> ^
  ENROLLTOKENFILE=\\serveur\ostena\jetons\GW01.txt
```

- **Intune or SCCM**: Win32 application with this command line; uninstallation by `msiexec /x {ProductCode} /qn`.
- **GPO**: a software installation GPO passes no property on the command line. First copy `ostena.toml` and `root.pem` to `C:\ProgramData\Ostena` through the preferences of the GPO, then assign the MSI: `setup` keeps the configuration in place. The second way is a transform (`.mst`) that carries the properties.
- **Token**: it is single-use, so one is needed per machine. A GPO cannot distribute one per machine. In that case, the agent installs without a token, then is enrolled by a script or by hand (`ostena agent enroll`, then restart of the service).

### `.deb`: dpkg-deb

`packaging/debian/build-deb.sh` builds the package with `dpkg-deb` alone, from the static musl binary of the release, the one that the manifest signs. `cargo-deb` (MIT) is rejected: it would be one more tool to fetch from crates.io, and it rebuilds the binary instead of packaging the one that the CI has checked. The build is reproducible: owner `root:root`, dates set to `SOURCE_DATE_EPOCH` (date of the commit), xz compression. The job `package` builds the package twice and compares the two results.

- **Package `ostena-agent`**: `/usr/bin/ostena`, `/usr/share/doc/ostena-agent/copyright`. Dependencies: `systemd (>= 252)` (Debian 12, ADR-0007) and `passwd` (`useradd`). The day a package of the core exists, the binary will move to a common package, with `Replaces`/`Breaks`.
- **`postinst`** (can be run again):
  - creates the system user `ostena` if it does not exist, with the same options as `install`;
  - on an update of an installed agent, rewrites the unit for the new binary and restarts the service (`ostena agent install`);
  - otherwise, displays the command `ostena agent setup` to launch. It starts nothing as long as the agent is not configured: it has no token.
- **`prerm`**: `ostena agent uninstall` at the removal (`remove`). During an update, the service goes on running.
- **`postrm`**: `purge` removes what `setup` and the service have written (configuration, root, `/var/lib/ostena` with the identity of the agent). The system user is kept: the Debian policy does not reuse a uid.
- **The unit** remains the one that `ostena agent install` generates in `/etc/systemd/system`. It is not delivered by the package in `/usr/lib/systemd/system`: a single source for the hardened unit (`systemd_unit`, ADR-0007), and not two units that mask each other. In return, `dpkg -S` does not know the unit. `prerm` and `postrm` remove it.

### Signatures

- **Manifest of ADR-0017**: the job `release-sign` now also signs the `.deb`, the MSI and the public test certificates. `ostena release verify` therefore verifies the packages offline, with the test key of the run.
- **Authenticode** (Windows): `ostena.exe` then the MSI are signed in ECDSA P-256 / SHA-256 (ADR-0009) by `signtool`, the tool of the Windows SDK present on the runner. The certificate is a **test** one: it is drawn in the job, its key is non-exportable and destroyed at the end of the script (`packaging/windows/sign-test.ps1`), only the public certificate is kept. There are therefore two of them: one for the executable (job `windows`), the other for the MSI (job `msi-sign`), because a test key never leaves its job. There is no timestamping: the signature is made offline, and the certificate is only a test one. `osslsigncode` is rejected (OpenSSL, GPL), as in ADR-0017.
- **Debian**: no GPG signature of the `.deb`: `dpkg` does not check `debsigs` by default. A signed `apt` repository will come with work package L15.
- As in ADR-0017, these signatures prove the integrity, **not the origin**. The real code signing certificate and publication key will come with work package L15. Until then, no package of the CI is presented as signed by the project.

### Installation matrix in CI

| Job | Where | What is checked |
|---|---|---|
| `package` | Ubuntu 24.04 | `.deb` reproducible, MSI built and its tables checked |
| `msi-sign` | Windows Server 2025 | signature of the MSI, refusal of a modified copy |
| `install-windows` | Windows Server 2022 and 2025 | `tests/packaging/windows-msi.ps1`, then `windows-gui.ps1` (package opened by hand, window), against a test core |
| `install-debian` | Debian 12 and 13 containers, systemd as PID 1 | `tests/packaging/debian-install.sh` against a test core |
| `lab-agent` | laboratory, `gw2016` (Windows Server 2016) | the same Windows script, without a core |

The test core (example `test_core` of `ostena-tunnel`, built by `cargo xtask footprint`) issues an agent identity, which stands in for an enrolment, and serves the link. On each system, the jobs check:

- the signatures (valid Authenticode, ECDSA key);
- the silent installation with the parameters, and the refusal of a wrong fingerprint (Debian);
- the active service: delayed start, 3 restarts, virtual account and restricted SID under Windows; permissions of the files under Debian;
- `status`: **connected to the core**;
- **no listening port**:
  - no listening TCP socket belonging to the agent (`Get-NetTCPConnection -State Listen -OwningProcess`, `ss -ltnp`);
  - for UDP, at most one socket: that of the QUIC client of the link, on an ephemeral port, which has no server configuration and therefore accepts no connection. The new listening TCP ports of the host are displayed too;
- **control plane refused to a non-administrator**:
  - Windows: a local user created for the test opens the pipe under impersonation; the access is refused;
  - Debian: `runuser -u nobody -- ostena agent status` fails with `AGT-E007` to `E009` without reading anything, and the socket is not even visible;
- a repair (`msiexec /i … REINSTALL=ALL`) or a second `setup` that change nothing, then a contradictory parameter refused without touching the agent in place;
- the reinstallation (`dpkg -i` again);
- the uninstallation: service and program removed, configuration kept. Under Debian, the purge removes everything.

### Windows Server 2016 in the laboratory

The job `lab-agent` calls the reusable workflow of the laboratory (`lab.yml`, ADR-0025) every week and on demand. It stays outside `ci-ok`, because the laboratory takes hours. For this, `lab.yml` receives an input `artifacts`: the artefacts of the calling run that it downloads before the command, under `$LAB_ARTIFACTS`. The command is:

```bash
bash lab/agent-msi.sh "$LAB_ARTIFACTS/ostena-test-signed" gw2016
```

The script first verifies the signed manifest. It then draws a root specific to the run (`ostena ca root init`, laboratory only), places the MSI, the test certificates and the scripts in the folder served by the control service, then has `windows-msi.ps1` run by the gateway `gw2016` of the isolated zone through `lab.sh exec`. No core answers yet in the laboratory. The agent is therefore installed without an enrolment, and its link remains "not connected" towards the host, the only outbound flow allowed. The other checks apply under Windows Server 2016: delayed start, virtual account, restricted SID, no listening port, pipe refused, repair, uninstallation. They replace the manual trial S5 for these points.

## Consequences

- ADR-0007 changes on one point: the Windows service starts in delayed automatic mode.
- The MSI and the `.deb` have no logic of their own. A fix of the installation is made in the binary and holds for both packages and for the manual installation.
- A major update that fails leaves the service unregistered, because the old version was removed before. Launch the installation again, or `ostena agent install`.
- A GPO cannot distribute a token per machine: with a GPO, the enrolment is done after the installation.
- The maintainer address of the `.deb` is provisional (`maintainers@ostena.invalid`) until work package L15.
- Under Windows Server 2016, the link to the core is checked only once a core is installed in the laboratory. The manual trial S5 remains necessary for the token of the process, the squatting of the pipe and the bounded restarts.
- The day the real signing certificate exists (work package L15), only `sign-test.ps1` is replaced: the packages and the tests do not change.
