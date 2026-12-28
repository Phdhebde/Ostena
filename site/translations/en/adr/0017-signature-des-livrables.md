<!-- source: 6e30025371d5 -->
# ADR-0017: Signing of the deliverables

- **Status**: Accepted. Implemented in work package M1, PR 9a, with a test key drawn at each run of the CI.
- **Date**: 2026-11-25
- **Revision**: 2026-12-24, the signature and the publication key move to ECDSA P-256 + ML-DSA-65 (milestone M5, PR 3; amendment at the end of the document)

## Context

A customer installs Ostena in an isolated environment, from files copied by hand: Linux and Windows binaries, SBOM. They must be able to verify, offline and without a third-party tool, that these files are the ones that the project produced and that they have not been modified on the way.

Constraints:

- all the cryptography goes through `ostena-crypto`, with the algorithms of ADR-0009;
- no external tool: no OpenSSL, no signing tool under a non-permissive licence;
- `xtask` stays without a dependency (ADR-0002): it does not sign itself;
- milestone M1 requires binaries signed by the CI, with a test key.

## Decision

### A signed manifest

We sign a **manifest** that lists the fingerprint of each file, and not each file separately. A single signature thus covers a coherent set: binaries and SBOM of a same build.

```text
ostena-release-manifest-v1
<SHA-256, 64 lower-case hexadecimal digits>  <name>
```

- One line per file, **sorted** by name (byte order), each line ended by `\n`, without an empty line. After the header, the lines are those of `sha256sum`: `tail -n +2 manifest | sha256sum -c` also checks the fingerprints, but not the signature.
- Name: 1 to 128 bytes among `A-Z a-z 0-9 . _ + - ~` (the `~` of the Debian versions since ADR-0063), beginning with a letter or a digit. No directory, no hidden file, nothing that a terminal or a shell would interpret.
- 1 to 256 files; manifest of 50 KiB at most.
- **Strict decoder**: only the canonical encoding is accepted, hence `encode(decode(b)) == b`.

### The signature

> Replaced by the double signature of the [amendment of 2026-12-24](#amendment-of-2026-12-24-double-signature-m5-pr-3): v2 lines, hybrid key. The rest of this section (choice by `kid`, order of the checks) still holds.

- **ECDSA P-256 / SHA-256** (ADR-0009), by `ostena_crypto::p256`, over `ostena/release-manifest/v1\0 ‖ manifest`. The prefix prevents the reuse of the signature of another message of the project.
- File `<manifest>.sig`, one line: `ostena-release-signature-v1:<kid>:<signature>`. The `kid` gives in 16 hexadecimal digits the first 8 bytes of the SHA-256 of the public key, as for the grants and the audit heads. The signature is encoded in base64url without padding, in its canonical form only.
- The key is an ordinary P-256 pair, produced by `ostena ca key new` (PEM PKCS#8 in 0600, public key `ostena-p256-public-key-v1`).
- The verification chooses the trusted key by its `kid` (16 keys at most, for a rotation). It verifies the signature **before** parsing the manifest, then the fingerprint of each file listed. The files of the directory that the manifest does not list are ignored.

Alternative rejected: signing each binary in its own format (Authenticode, ELF signature). This requires tools specific to each platform and leaves the SBOMs aside. An Authenticode signature can be added later for Windows, without replacing the manifest.

### Commands

They are in the `ostena` binary, because the customer verifies with the tool that they install:

```bash
ostena release key new --use publication --key-out release.key --public-out release.pub
ostena release sign --key release.key --out ostena-release.manifest ostena ostena.exe *.cdx.json
ostena release verify ostena-release.manifest --key release.pub [--signature …] [--dir …]
```

- `sign` never overwrites anything. It writes the manifest then `<manifest>.sig`, and removes the manifest if the signature cannot be written.
- `verify` exits with 0 if everything is verified, with 1 as soon as it finds a `REL-E…` error and with 3 for a usage or reading error (manifest, signature or key unreadable), like `ostena audit verify`.

The binary verifies its peers but does not prove itself. In practice, the customer verifies with an `ostena` binary of a version already installed, or cross-checks the manifest with `sha256sum`. The first handover of the public key goes through a trusted channel, like that of the audit key.

### Codes

| Code | Meaning |
|---|---|
| `REL-E001` | malformed manifest (header, line, fingerprint, name, order, duplicate, size) |
| `REL-E002` | malformed signature file |
| `REL-E003` | manifest signed by an unknown key (`kid` absent from the trusted keys) |
| `REL-E004` | invalid signature of the manifest |
| `REL-E005` | listed file absent or unreadable |
| `REL-E006` | modified file: fingerprint different from that of the manifest |
| `REL-E007` | signing key unreadable, or failure of the signature |
| `REL-E008` | manifest or signature already present (never overwritten), or writing impossible |
| `REL-E009` | no trusted key or more than 16 |

### In CI: a disposable test key

The job `release-sign` takes the Linux musl binary, the Windows binary and the SBOMs of the same run. It draws an **ephemeral test key** with `ostena release key new --use test`, signs, destroys the private key, verifies, then makes sure that a modified copy is refused (code 1). The artefact `ostena-test-signed` contains the files, the manifest, its signature and the public test key.

This signature proves the integrity of the artefact, **not its origin**: anyone can draw such a key. We did not want a versioned private test key, because in a public repository it would quickly become a "known" key that people end up trusting.

## Consequences

- A customer verifies a deliverable offline with `ostena release verify` and the public key of the project. `sha256sum` remains a possible cross-check.
- The real **publication key** does not exist yet (see the amendment below for its use). It will come with the industrialisation (work package L15, signed updates): offline generation in a ceremony, private key outside the CI, publication of the public key and of its `kid`. Until then, no artefact of the CI must be presented as signed by the project.
- The signature remains ECDSA P-256 alone. ADR-0009 provides for ECDSA P-256 + ML-DSA-65 for lasting signatures. This is done since the "double signature" amendment below.
- Bit-for-bit reproducibility (ADR-0002) is not verified: the signature attests "what the CI built", not "what the source produces".

## Amendment of 2026-12-24: check before every update (M4, PR 22)

### Context

The manifest existed, but nothing obliged anyone to verify it before installing, and the key to use was given at each command. An old version, properly signed but vulnerable, also passed.

### Decision

**Pinned key.** `/etc/ostena/release-keys/<kid>.pub`, 16 keys at most, written by `ostena update key add` against the fingerprint typed by a person. One line:

```text
ostena-release-key-v1:<publication|test>:<public key>:<signature of the key by itself>
```

The use is signed by the key (`ostena/release-key/v1\0`): a test key does not pass itself off as a publication key without its private half. **A test key is refused in production** (`UPD-E003`), at the pinning as at the verification. Production is the default value: only a machine whose configurations all say `development` escapes it. The use is a declaration of whoever draws the key: it is the pinning by fingerprint, not the use, that protects against a foreign key.

**Rotation.** The key in place signs the next one (`ostena release key approve`, domain `ostena/release-key-endorsement/v1\0`); a machine that has pinned the first accepts the second. A test key and a publication key do not approve each other. No remote revocation: an isolated machine would not learn of it.

**The v1 manifest does not change**, so that a binary already installed can verify the first signed bundle. It covers the archive and a file `<bundle>.update`, canonical:

```text
ostena-update-v1
version: <Debian version>
serial: <date of the commit, in seconds>
sums: <SHA-256 de SHA256SUMS>
```

`sums` makes it possible to verify each file again once the archive is unpacked. The installed version and its serial are in the package (`/usr/share/ostena/release`).

**Order of the checks**: pinned keys and their permissions, signature, description, archive, then version. A manifest that is altered, truncated, signed by another key or older is refused before anything is unpacked. An intended rollback requires `--allow-rollback "reason"`, written in `/var/lib/ostena-update/history.jsonl` and in the journal of the system **before** going on; if the writing fails, nothing is done.

The temporary folder is in 0700 until each file is verified. `open` and `apt` refuse (`UPD-E009`) a path of which a parent folder belongs to another account or is open to it for writing, except with the sticky bit (`/tmp`).

**No native APT signature.** The repository has no signed `Release` file: APT accepts only OpenPGP signatures, whose v4 key identifiers impose SHA-1, one more deviation from ADR-0009, and a second key to keep. Instead, `ostena update apt` verifies the signature and each file, then launches `apt-get` on this repository alone, through a source written in `/run` and removed afterwards. No `trusted=yes` source stays in place.

### Codes

`UPD-E001` to `UPD-E012`, never renumbered nor reused; the table is in the [installation guide](../guide-installation.md#refusals-of-an-update).

### Consequences

- **The first installation remains the blind spot**: a binary does not prove its own origin. The guide asks to verify the manifest on another machine, or to compare a fingerprint obtained through another channel.
- `apt-get` launched by hand, or `dpkg -i`, bypasses the check: root remains root. The check protects against a falsified bundle, not against a malicious administrator.
- The history is local and can be modified by root. It is not in the audit chain: the command also serves on machines without a core, and the core is often stopped at that moment. Sending the journal of the system to the SIEM keeps a copy of it.
- The Windows agent and its MSI are not covered: they are verified with `ostena release verify`.
- The ceremony, the custody, the rotation and the compromise are in [publication key](../exploitation/cle-de-publication.md).

## Amendment of 2026-12-24: double signature (M5, PR 3)

### Context

ADR-0009 requires ECDSA P-256 **and** ML-DSA-65 for lasting signatures, and [ADR-0044](0044-signatures-durables-hybrides.md) gave them to the audit chain. A publication key lives for years and is replaced machine by machine, without a network: it is the first to be protected against a quantum computer. The real key does not exist yet; after the ceremony, this change would cost a rotation at each operations team.

### Decision

**Only the signature changes.** The manifest keeps its format and its v1 header: `sha256sum` cross-checks it as before. The three signed lines move to v2, with the hybrid signature of `ostena_crypto::hybrid::signature`, valid only if both its halves are:

| Line | Context signed |
|---|---|
| `ostena-release-signature-v2:<kid>:<signature>` | `ostena/release-manifest/v2` |
| `ostena-release-key-v2:<use>:<public key>:<signature>` | `ostena/release-key/v2` |
| `ostena-release-key-endorsement-v2:<kid>:<signature>` | `ostena/release-key-endorsement/v2` |

The `kid` and the fingerprint come from the SHA-256 of the encoded hybrid key. A signature takes 4.5 KiB in base64url, a key line 7.2 KiB.

**v1 is refused, without a fallback** (`REL-E002`, `UPD-E002`): no version has been published with a P-256 key of the project, so there is nothing to spare, and a second accepted format would be a downgrade path. A pinned v1 key stops the command with the steps to follow, instead of being ignored.

**A single way to draw the key**: `ostena release key new`. The private file is that of the hybrid keys (`ostena-hybrid-private-key-v1`); `ostena release sign` refuses a P-256 key (`REL-E007`). `ostena release verify --key` takes the key line, `publication.pub`, whose use is signed. The option `--p256-out` disappears.

### Consequences

- A binary earlier than 1.0 does not verify a bundle of 1.0. For that update, the [guide](../guide-installation.md#2-new-bundle) compares the archive with a fingerprint obtained through another channel, before launching anything from it: the same trust as for a first installation. The following ones no longer need anything.
- Going back to a version earlier than 1.0 compares the old bundle with the fingerprint kept before the update.
- The procedure of the ceremony does not change, apart from the option removed.
