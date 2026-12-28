<!-- source: 85f8d59c7f28 -->
# ADR-0044: Lasting signatures with a double signature

- **Status**: Proposed
- **Date**: 2026-12-24
- **Complements**: ADR-0009 (cryptographic choices), ADR-0012 and ADR-0034 (audit chain), ADR-0038 (vault)
- **Scope**: the audit chain of the core and that of the vault (milestone M5, PRs 1 and 2). The manifest and the publication key (PR 3) are described in the "double signature" amendment of [ADR-0017](0017-signature-des-livrables.md). The grants (PR 4) are described in the "format v3" revision of [ADR-0004](0004-format-des-grants.md).

## Context

A signature that only authenticates an exchange cannot be attacked afterwards. A head of the audit chain can: it must prove in ten years' time what happened today. Whoever is then able to compute the P-256 key of the core will be able to fabricate another history, signed. ADR-0009 provides for these signatures ECDSA P-256 **and** ML-DSA-65; what was blocking has been lifted since `aws-lc-rs` 1.18.

Constraints:

- the existing chains, signed in ECDSA alone, remain verifiable, without being rewritten;
- an update requires no action on the keys, and the rollback remains possible;
- an audit field carries 256 bytes at most, the hybrid public key takes 2,025.

## Decision

1. **A version 2 head.** Same signed part as version 1 (118 bytes), with version 2, algorithm 3 and a `kid` equal to the first 8 bytes of the SHA-256 of the encoded hybrid key. The signature is that of `ostena_crypto::hybrid::signature` (3,381 bytes: ML-DSA-65, then ECDSA P-256 over the message and the ML-DSA signature), under the context `ostena-audit-head-v2`. **Both must be valid.** The head is 3,499 bytes long. The head hash has its own domain, `ostena-audit-head-hash-v2`. The text form is `ostena-audit-head-v2:` followed by 6,998 hexadecimal digits. The records and the export do not change format.

2. **The key decides the version.** `core.audit.signing_key` receives either a P-256 key (PKCS#8, as before), or a hybrid key, a file that begins with `ostena-hybrid-private-key-v1`. `ostena ca key new --hybrid` creates it. No new option, hence no inconsistent combination to refuse.

3. **Never back.** A chain goes from version 1 to version 2, not the reverse. The core refuses to sign with a P-256 key after a v2 head (`core.audit.signing_key` is named in the error; the chain is not declared broken). The verifier reports a v1 head after a v2 head: `AUD-E029`. Without this rule, a broken P-256 key would be enough to continue the chain.

4. **The key is announced in the chain in eight fields**, `hybrid_public_1` to `hybrid_public_8` (256 bytes, the last one shorter), in `audit.signing_started` and `audit.epoch_started`, in place of `p256_public`. Widening the fields would have changed the format of the records for a single use; announcing only a digest would have prevented the core from checking a head signed by the previous key.

5. **Nothing is imposed.** A new installation receives a hybrid key (guide). An existing installation goes on with its P-256 key, with a warning at every start (`audit.signing_classical`). Refusing it in production would have blocked the update.

6. **Database**: migration 47 admits heads of 3,499 bytes. Going back on it refuses if one exists: the old version could neither read it nor continue the chain. Until the key is changed, the rollback of an update therefore remains complete.

7. **CEF**: a value admits 4,000 characters at most in these fields. The text of a v2 head is split between `cs2` (`SignedHead`, 3,600 characters) and `cs3` (`SignedHeadEnd`), to be joined again. OCSF carries it whole.

8. **The vault draws its key itself**, sealed under the master key: there is no file to replace. A new vault receives a hybrid key at its first opening. An existing vault keeps its P-256 key, with a warning at each opening (`vault.journal_signing_classical`), until `ostena vault audit upgrade-key`, with the vault open. The new key, its announcement (`audit.signing_started`, with the uid of the caller) and the first v2 head, which checks the last head of the old key, are written in **a single transaction**: no record, no change. The old key is erased. The sealed form is bound to its kind: a P-256 key put back in the database does not open in place of the hybrid one, and a P-256 key after a v2 head is a break (`VLT-E029`). The role of the service can replace the public half only in this direction, once: a trigger of the database refuses any other change. Migration 10 of the vault and going back on it follow the rule of point 6.

## Consequences

- **The auditor must receive the new public key** through the same safe channel as the first one, and keep the old one for the earlier heads.
- **Limit**: the double signature protects only what it covers. The v1 heads already signed remain in ECDSA alone; on the other hand the first v2 head covers the whole chain that precedes it, by chaining the hashes (SHA-256). A quantum attacker who has the old key could still truncate the chain **at the switching point** and continue it in v1: a v2 head kept elsewhere is needed to see it (`AUD-E013`). Hence the instruction: take one on the day of the change, and no longer give the old key to verify what follows.
- An earlier version of `ostena` refuses a v2 head (`AUD-E002`): the auditor verifies with the version in service.
- Size: at the default rhythm (one head every 5 minutes at rest, one per minute in activity), 1 to 5 MiB per day in the database instead of 0.05 to 0.3. A syslog message stays under 8,192 bytes.
- The RFC 3161 timestamping and its ECDSA signature depend on the authority of the site: they do not change.
- Evidence: `crates/ostena-audit` (forms, switch, going back refused, fuzz seeds in v2), `crates/ostena-core/tests/audit.rs` (`a_chain_goes_hybrid_and_never_back`), `crates/ostena-cli/tests/audit.rs` (real binary, two public keys), `crates/ostena-vault/tests/journal.rs` (`a_former_signing_key_is_replaced_once`). The installation guide and the Docker laboratory use a hybrid key, the trial of the portal keeps a P-256 key: the CI plays both.
