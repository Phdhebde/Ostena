<!-- source: f292b7e451b9 -->
# ADR-0050: Appliance

- **Status**: Proposed
- **Date**: 2026-12-25
- **Scope**: milestone M5, line 16 of [plan-m5.md](../plan-m5.md)
- **Operation**: [appliance.md](../exploitation/appliance.md)

## Context

The [all-in-one guide](0032-installation-tout-en-un.md) assumes a Debian 12 already installed, encrypted and hardened by the operations team. It is there that protections beyond the bastion's control are decided: who can start the machine, read its disk, open a shell. The appliance delivers this base ready-made, with the same packages, without a second installation path for the product.

Constraints: no connection to the network, less than 30 minutes, reproducible build, update and rollback through `ostena update`, neither Python nor Node on the machine.

## Decision

### One installation medium, a single system

`packaging/appliance/build.sh` assembles a bootable disk image (USB stick or virtual disk, UEFI; no CD) from the **bundle of the appliance**: that of ADR-0032 with a larger lock file (`packaging/appliance/appliance-debian12-amd64.lock`), which pins the whole of Debian, kernel included. The system of the medium is, byte for byte, the one that is copied to the disk. The same signed bundle then serves for the updates.

The image of the system is built with fixed dates; the CI builds it twice and compares.

### Secure boot with the keys of the site

- Kernel, initrd and command line form **a single signed file** (UKI). The command line can no longer be modified at boot. The initrd is generic and built with the image: the machine has neither dracut nor a compiler, and an update delivers the whole file in the package `ostena-appliance-boot`.
- The signing key is **drawn at the installation**, kept on the encrypted disk and enrolled in the firmware, which must be in *Setup Mode*. The project therefore has no boot key to protect for all its users, and a machine starts only what it has signed itself.
- The factory certificates of the firmware (`dbDefault`, `dbxDefault`) are kept: without them, some boards no longer initialise. Another system signed by them can start, but does not open the disk (see below).
- RSA-3072 and SHA-256: UEFI cannot verify ECDSA. A firmware that accepts only RSA-2048 is **not** supported; accepting it would be a deviation from [ADR-0009](0009-choix-cryptographiques.md), to be decided by the person in charge of the project. This key serves only the firmware and is never used by Ostena; it is drawn by `openssl`, which the signing tool `sbsign` already brings.

### Encrypted disk, opened by the TPM

- Everything is in a LUKS2 volume (AES-256 in XTS, Argon2id), except the boot partition, whose content is signed.
- The TPM 2.0 opens the volume at boot if PCR 7 (secure boot active, same keys, same signer) has not changed.
- PCR 7 alone is not enough: whoever replaces the volume with their own, under a password that they know, has their own system start with the right PCR 7 and asks the TPM for the key. The initrd therefore **closes the door behind it**: the key also depends on PCR 15, which the initrd extends before launching the system. Once the system has started, nothing can ask for the key again, not even as root.
- A **recovery key** is displayed only once at the installation. The first start asks for it: it is at this moment that the TPM is bound, and the installation cannot end if nobody has written it down.
- The TPM opens without a code: the machine restarts on its own after a power cut. The theft of the whole machine is therefore covered only by the access controls of the started system.

### System

- Partitions and mount options of the guide [ANSSI-BP-028]: `/`, `/var`, `/var/log`, `/var/log/audit`, `/home` and `/tmp` separate, `nodev`, `nosuid` and `noexec` where possible.
- Kernel settings of the same guide, kernel lockdown imposed by secure boot, useless modules refused.
- **AppArmor**: the core and the agent are each confined by a profile, applied by their unit, in addition to their systemd sandbox.
- Firewall: everything is refused inbound except the ports of the product.
- Neither an administration SSH server nor a root password.

### Limited console

The account `admin` has no shell: it lands on `ostena appliance console`, a menu (state, network, time, log, password, rebinding of the TPM, shutdown). An entry **Intervention** opens a root shell after the password is typed again. It serves to follow the installation and update guide, and each command in it is recorded by `auditd`.

Removing this shell would make it necessary to redo the ceremony, the backup and the troubleshooting as menus, hence a second installation path that the CI would not play.

## Alternatives rejected

- **Kernel and shim signed by Debian**: would start any version of Debian, including an old vulnerable one, and authenticates neither the initrd nor the command line.
- **Boot key of the project**: one more key to keep for everyone, whose loss would affect every appliance.
- **Read-only system with two partitions (A/B)**: stronger against a modification of the system, but the updates would no longer go through the packages of the bundle. To be reconsidered after 1.0.
- **Preconfigured Debian installer**: it encrypts the disk, but enrols neither boot keys nor the TPM, and its output is not reproducible.

## Consequences

- Whoever is root on the machine can sign another kernel with the local key. Secure boot protects against access to the disk or to the medium, not against a root that is already compromised.
- An update of the firmware or of its revocation list changes PCR 7: the recovery key is asked for once, then the console binds the TPM again.
- The image contains no proprietary firmware: a network card that needs one is not supported.
- The CI plays the installation, the restart and the attacks in a virtual machine (OVMF, software TPM). **No trial on a physical machine** has been made.

[ANSSI-BP-028]: https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux
