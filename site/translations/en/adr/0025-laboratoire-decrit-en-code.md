<!-- source: 790e4d3d3663 -->
# ADR-0025: Laboratory described in code

- **Status**: Accepted. Implemented in milestone M2, PR 21 (`m2/lab`).
- **Date**: 2026-11-26

## Context

Milestone M2 is demonstrated on real Windows systems: RDP to Windows Server 2016 and 2022 members of a domain, Kerberos SPNEGO, LDAPS, Windows agent in *dial-back* in an isolated zone. The project has no hypervisor. It has only the GitHub CI of the public repository.

Constraints:

- free standard runners `ubuntu-24.04`: 4 vCPUs, 16 GB of memory, 6 h at most per job;
- no Windows image published or kept as a public artefact: the systems come from the official evaluation ISOs of Microsoft (180 days), downloaded and verified at each build;
- no real password: test accounts drawn at each run;
- the zone of the agent accepts **no inbound flow** and goes out only to the core and the targets;
- the same descriptions and scripts will later have to target a Proxmox or a Hyper-V;
- nothing of this tooling enters the `ostena` binary.

## Decision

### QEMU/KVM in the runner

The Linux runners of GitHub expose `/dev/kvm` (nested virtualisation). The job checks it (`preflight.sh`) and **fails explicitly** if it is missing: software emulation would be unusable for Windows. Measurements of the first run on `ubuntu-24.04`: 4 vCPUs (Xeon 6975P-C), 15 GiB of memory, `/dev/kvm` present, **89 GiB free** on `/` without a clean-up (125 GiB after the removal of the preinstalled SDKs, which takes 127 s). The clean-up is therefore done only if the free space falls below 60 GiB.

Machines (Server Core, Standard, evaluation):

| Machine | System | Segment | Role |
|---|---|---|---|
| `dc01` | Windows Server 2022 | `lab` 10.20.0.0/24 | domain controller `lab.ostena.test`, DNS, enterprise CA AD CS |
| `srv2016` | Windows Server 2016 | `lab` | member of the domain, Remote Desktop (NLA) |
| `srv2022` | Windows Server 2022 | `lab` | member of the domain, Remote Desktop (NLA) |
| `gw2016` | Windows Server 2016 | `dmz` 10.20.1.0/24 | gateway of the agent, workgroup, isolated zone |

Total memory of the guests: 8.5 GiB. The gateway runs under 2016, the oldest version of the matrix of the agent.

**Amendment of 2026-12-01.** Windows Server 2016 is withdrawn from the demonstration and from the tests of the M2 laboratory (decision of the project leader): `srv2016` is no longer started, and the gateway becomes `gw2022` (Windows Server 2022, same address, same zone). The two 2016 machines remain described in `lab/machines.json` (block `machines_2016`); the workflow builds only the images of the machines listed. The supported scope remains Windows Server 2016 and later, without a test on 2016 in M2.

Virtual hardware identical for all: q35, AHCI disk with TRIM, Intel e1000 card (drivers included in Windows Server 2016 and 2022: no virtio driver to download), clock in UTC and Hyper-V enlightenments.

### Base images, differential, in a private cache

1. `fetch-iso.sh` downloads the ISO through the `fwlink` link of the evaluation centre of Microsoft (`lab/images.json`) and verifies its **SHA-256**: a difference deletes the file and stops the job. It downloads likewise, and verifies in the same way, the Microsoft update packages (`.msu`) that the image lists (`updates`); `ostena-base.ps1` installs them through DISM before the generalisation, one per boot. Windows Server 2016 needs them: the evaluation ISO is at 14393.0, with CredSSP 4, and the RDP driver requires version 6 (`RDP-E007`, ADR-0019), brought by the cumulative updates since May 2018. Of these old updates, the Microsoft catalogue keeps only the differential packages: the image takes the most recent complete servicing stack and cumulative update, pinned by their link and their SHA-256; the SHA-1 carried by the name of the file, the one that the catalogue publishes, is verified too. `lab/tools/catalog_url.py` finds the link of the following packages.
2. `build-base.sh` chooses in `install.wim` the *Server Core* Standard image (index read by `wiminfo`, not hard-coded), builds a configuration medium (`autounattend.xml`, `ostena-base.ps1`, `boot.ps1`, `sysprep-unattend.xml`) and starts the unattended installation. At the first logon, `ostena-base.ps1` installs the startup task `OstenaProvision`, erases the password of the automatic logon, then **generalises** the system with `sysprep /generalize /oobe /shutdown`: each machine created from the image receives its own SID, name and password. The generalisation is indispensable: a member cloned from a domain controller without it would have the SID of the domain and could not join it.
3. The disk is compressed (qcow2, zstd) and **cached by `actions/cache`**, one entry per version of Windows. The key depends on the inputs of the build (ISO, base scripts, virtual hardware) and on the quarter: the image is rebuilt at least every three months, well before the end of the 180 days of evaluation. The Actions cache can be read only by the workflows of the repository; no image is published nor uploaded as an artefact.
4. Each machine of the laboratory boots on a qcow2 **differential disk** backed by the base image: instant creation, a few GiB of writes at most.

The build password is drawn for one build, goes out only in the medium of that build and in the cached image, and each machine replaces it with that of the run at its very first boot.

### Description separate from the provider

```text
lab/
  machines.json            domain, segments, outbound rules of the isolated zone, machines, accounts
  images.json              evaluation ISOs: fwlink link, SHA-256, edition; updates
  guest/base/              files of the base image (sysprep answers, startup task)
  guest/provision/         provision.ps1 : rôles dc, member, gateway
  tools/labconfig.py       secrets of the run, configuration of each machine, nftables rules, lab.json
  tools/labhost.py         control service of the laboratory, host side
  providers/qemu-ci/       QEMU/KVM provider for a GitHub runner
```

`machines.json`, `guest/` and `tools/` do not know the hypervisor. A provider has only to: create the segments and apply the isolation, create each machine from the base image with its **configuration medium** (a CD with the volume name `OSTENA_CFG` containing `ostena-vm.json` and `provision.ps1`), run `labhost.py` on the gateway address of each segment. A Proxmox or Hyper-V provider will take the same ISOs, answers and scripts.

### Provisioning by the machine itself

`boot.ps1`, in the base image, waits for the end of the OOBE phase, copies the configuration medium and launches `provision.ps1`. All the role logic is on this medium: changing it does not invalidate the cache of the images. `provision.ps1` chains steps; a step that requires a reboot notes the next step and **reboots the machine itself** (the runner drives no reboot).

- **All**: administrator password of the run, fixed IP address, DNS, name, reboot.
- **dc**: forest `lab.ostena.test` (NetBIOS `LAB`), reboot; then unit `OU=Ostena`, group `ostena-rdp-users`, test accounts, service account `ostena-http` with the SPN `HTTP/bastion.lab.ostena.test` in AES256 only and its *keytab* (`ktpass`), DNS record `bastion` to the host; root enterprise CA **ECDSA P-256 / SHA-256**; certificate of the domain controller (LDAPS).
- **member**: Remote Desktop with NLA, local account `ostena-local`, joining the domain (retried as long as the domain is not ready: all the machines boot at the same time), reboot; then group `LAB\ostena-rdp-users` in "Remote Desktop Users", machine certificate issued by the CA (template `Machine`) installed as the RDP certificate.
- **gateway**: workgroup, Windows firewall blocking every inbound flow, Remote Desktop left disabled.

Each machine reports to the control service (`POST /report/<name>`): step, state, then **facts** (SHA-256 and SHA-1 fingerprints of the RDP and LDAPS certificates, certificate of the CA, *keytab*). The provisioning log also goes out on the first serial port, a file of the host: this is how the building of the images is followed, without a network.

### No inbound flow: a channel pulled by the machines

The control service (`labhost.py`, HTTP on the bridges of the laboratory) only receives. To run a command on a machine, the host places a PowerShell script in a local queue; the machine, once ready, polls `GET /task/<name>` every 3 s, runs the script and returns the result. The host therefore **never** opens a connection to the isolated zone, including to install the agent later (`GET /files/<name>` serves the packages). Nothing that arrives through the network is executed by the host.

The isolation is applied by an nftables table `inet ostena_lab` generated from `machines.json`:

- to the zone `dmz`: every new flow is rejected, whether it comes from the segment `lab` or from the host itself (chain `output`); only the returns of connections opened from the zone pass;
- from the zone `dmz`: to the host, the core (UDP 8443-8444, TCP 8443-8445) and the control service; to the members, TCP 3389 and 445 (closing of the Windows sessions by the agent, ADR-0026, revision of 2026-12-01); to the domain controller, DNS and Kerberos (53, 88, 464); everything else is rejected and counted;
- no segment is routed to the Internet.

The smoke checks verify it at each run: from the gateway, 3389 and 445 of the members, 88 of the DC and the control service are reachable, 135 of the members, 445 and 389 of the DC are not, nor is the Internet; from the host, a connection to the gateway fails and the counter of inbound rejections increases.

### Entry point: `lab.json`

At the end, `labconfig.py assemble` writes `$LAB_WORK/out/lab.json` (mode 0600), whose path is exported in `LAB_JSON`: domain and realm, addresses of the host per segment, machines (role, system, IP, FQDN, RDP or LDAPS certificate with its fingerprints), certificate of the CA (`lab-ca.pem`), accounts with their passwords of the run, path of the *keytab* of the service, durations. The smoke checks compare the fingerprints announced with those actually served on 3389 (X.224 negotiation then TLS) and 636.

### Workflow

`.github/workflows/lab.yml` is triggered on demand, every night, and by `workflow_call`: another workflow provides a command `command`, run in the same job once the laboratory is ready (the machines live in the runner and do not survive the job). On failure, only diagnostics without a secret are uploaded: screenshots of the consoles, serial logs, progress reports, durations; the collection refuses to copy a file that would contain a password of the run.

### Licences

The tooling of the laboratory is free software and **external to the product**: QEMU, xorriso, wimtools, nftables and socat (GPL or LGPL), Python (PSF). They are tools run by the CI, like the compiler: they are neither linked nor distributed with `ostena`, the rule of permissive licences (`deny.toml`) does not apply to them. Python remains excluded in production; it serves here only the test tooling. Windows Server is used under the evaluation licence of Microsoft, without redistribution.

## Consequences

- The Windows end-to-end tests (RDP, Kerberos SPNEGO, LDAPS, Windows agent in an isolated zone) have a real target without a hypervisor. They read `LAB_JSON` and are chained by `workflow_call`.
- Measured duration: **6 min 40 s to 11 min 10 s** from the boot of the machines to the laboratory ready (domain, CA, LDAPS, joined members with their RDP certificate; the spread comes from the first boot of the controller after its promotion), **10 to 14 min** for the complete job with the images in cache, about 16 to 20 min without a cache (installation of a base image: 3 min 40 s). Details in [laboratoire.md](../exploitation/laboratoire.md). It is short enough for a nightly or on-demand job; it does not run at each PR, whose fast RDP tests stay on the test server of IronRDP and the Windows runners (M2 plan).
- The evaluation images expire: the quarterly cache key rebuilds them. As the machines are never activated (no Internet), they display a licence warning without consequence over a few hours of life.
- The Actions cache is limited (10 GiB per repository by default): the two compressed images (3.1 and 2.8 GiB) fit in it, but other large caches could evict them; they would then be rebuilt (about 6 more minutes).
- The addresses and ports of the isolated zone are those of `machines.json`: a change of the ports of the core is carried over there.
- A Proxmox or Hyper-V provider remains to be written; it will reuse `machines.json`, `guest/` and `tools/`.
