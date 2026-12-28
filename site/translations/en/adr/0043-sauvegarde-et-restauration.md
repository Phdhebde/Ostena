<!-- source: 00d016077632 -->
# ADR-0043: Backup and restoration

- **Status**: Proposed
- **Date**: 2026-12-24
- **Complements**: ADR-0011 (database of the core), ADR-0012 and ADR-0034 (audit chain), ADR-0038 (vault)

## Context

The documentation asked for encrypted backups and left the choice of the tool open. Three things were missing:

- a backup that can be read from the machine backed up, or from the storage server, gives whoever compromises them the whole history of the bastion;
- a restored database ends earlier than the signed heads kept elsewhere: this is exactly what a truncated chain shows (`AUD-E013`). The auditor could not tell them apart;
- the vault does not know that its database is old: passwords may have been rotated since.

## Decision

1. **An offline recovery key.** `ostena backup key-new` draws it on the machine of the ceremony. The machines have only its public half. The envelope is that of the vault (P-256 and ML-KEM-768, ADR-0009), the content is in AES-256-GCM in chunks, under a key drawn for each file: chunks moved or removed, or a truncated file, are refused. Everything is in `ostena_crypto::backup`.

2. **The recovery key does not travel.** `ostena backup unlock` reads the header on the offline machine and returns the key of **this** backup. The machine that restores opens only this one.

3. **`pg_dump` and `pg_restore`, as a stream.** `ostena core backup create` and `ostena vault backup create` run under the migrations account, through the Unix socket only, and encrypt the output of `pg_dump` as it comes: never anything in clear on the disk. A shared snapshot (`pg_export_snapshot`) ensures that the announced end of the chain is exactly that of the content. A physical or continuous backup (PITR) remains possible alongside; it is not provided. No Rust dependency added; the tools are those of the PostgreSQL client package, already installed with the server.

4. **The SHA-256 is required for the restoration.** Encryption to a public key does not prove the origin: whoever has this key can make a backup, and a backup runs with the rights of the owner of the database. The fingerprint therefore leaves by another path: `backup.created`, in the log of the system and, for the core, in its chain. A signature by the machine would bring nothing against the machine itself, and would expose one more key.

5. **Verify, then restore, into an empty database.** The whole file is checked before the database is touched, then read again through the same descriptor. `pg_restore` works in one transaction. A database that is not empty is refused: nothing is ever replaced.

6. **The restoration is recorded in the chain.** `audit.restored` (identifier, SHA-256, date of the backup, last record) immediately follows the restored end, which must be the one announced; no new epoch is opened, the chain goes on. `ostena backup check-chain` then compares an export with the heads kept elsewhere. A lost head is **explained** if a restoration occupies a lower or equal number, is dated after it, and carries a SHA-256 **that the auditor gives**; otherwise it is a truncation. Without this last condition, an administrator of the database could write the record that excuses them. `ostena audit verify` does not change.

7. **Retention**: `--keep-days` (30 by default), without ever removing the last one. The systemd timers are delivered disabled: they require the public key.

## Consequences

- Losing the recovery key means losing the backups: two media, two places.
- **Limit**: the creation of a backup of the vault is not in its sealed journal, only in that of the system. The running service refuses a record that it did not write, and the migrations account has no access to its socket.
- **Limit**: the keys, the recordings and the configurations still have to be backed up separately.
- **Limit**: a remote database (TCP) is not supported.
- A restoration brings back to life what has been revoked or erased since: the guide gives the list of what to do again. The lifetime of the copies extends the erasure (ADR-0033).
- The restored vault is checked with `ostena vault rotation check --all`: a password changed since then becomes an incident.
- Evidence: `crates/ostena-cli/tests/backup.rs` (real binary, database lost then restored, truncation told apart) and the job `backup`, which plays the [guide](../exploitation/sauvegarde.md).
