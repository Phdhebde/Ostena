<!-- source: 288c6bbd6f60 -->
# Compliance file (GDPR) for the organisation that runs Ostena

This file helps the organisation that deploys Ostena to meet its data protection obligations. It answers deviation E7 (and part of E9) of the GDPR work package of the [M3 plan](../plan-m3.md#lot-rgpd--protection-des-données-dès-la-conception-et-par-défaut).

> **This is not legal advice.** These documents describe what the software processes and what it lets you set, at the date of the `dev` branch given below. The legal bases, the periods, the recipients and the assessment of the risks are **suggestions**: they belong to the controller, with its data protection officer (DPO), its legal department and, where applicable, its staff representatives. The Ostena project is neither the controller nor a processor of the data of a deployment: it provides software installed and run on site, without any connection to the project.

These documents were written for an organisation in France: the laws and authorities cited are the French ones. Elsewhere, replace them with those of your country.

## Who does what

- **Controller**: the organisation that installs Ostena and decides its settings (periods, identity sources, SIEM export, roles). It keeps the record of processing activities, carries out the impact assessment (DPIA), informs the people and the works council.
- **Processor**, if any: a provider that runs the bastion on behalf of the organisation (managed services). Its contract must cover Article 28 of the GDPR; this file can serve as its technical annex.
- **Data subjects**: the users of the bastion (internal administrators and contractors), the auditors, the approvers, and anyone whose data appear on the screen of the recorded sessions.

## Contents

| Document | Use |
|---|---|
| [inventaire-des-donnees.md](inventaire-des-donnees.md) | each item of personal data processed: field, table or file, purpose, suggested legal basis, default period, recipients, protection |
| [registre-des-traitements.md](registre-des-traitements.md) | entry for the record of processing activities (GDPR, Art. 30), pre-filled, to be completed |
| [modele-aipd.md](modele-aipd.md) | template for the impact assessment (Art. 35) following the outline of the CNIL's PIA tool: context, fundamental principles, risks, validation |
| [information-des-personnes.md](information-des-personnes.md) | template information texts (Art. 13): short notice of `[core.notice]` and full notice |
| [note-cse.md](note-cse.md) | template note for informing and consulting the works council |
| [reglages-recommandes.md](reglages-recommandes.md) | configuration and procedures that protect the data by default: periods, encryption, SIEM pseudonymisation, replay reason, right of access, epochs |
| [conservation-hors-produit.md](conservation-hors-produit.md) | what leaves the bastion and follows the rules of the organisation: SIEM, exports, backups, system logs |

## What the product guarantees, and what it does not

Guaranteed by the software (can be verified in the code and in the ADRs cited):

- **sessions, recordings, access requests and journal kept for a chosen period** in production (the accounts and their rights do not have one yet, see below): without `[core.retention]`, the core refuses to start (`CFG-P034`, [ADR-0033](../adr/0033-conservation-et-purge.md));
- **recordings encrypted at rest**, one key per recording, cryptographic erasure at the purge (`CFG-P035` in production, [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md));
- **information** on the sign-in page of the portal, in the native SSH banner and through the RD Gateway (`[core.notice]`, warning `CFG-W001` as long as the template has not been customised);
- **no keystroke** recorded in SSH, neither keyboard nor mouse in RDP and VNC; SSH commands and unknown identifiers as an HMAC fingerprint in the audit chain ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md));
- **viewing of the recordings** reserved for the person themselves and for the `audit` role, logged (`recording.viewed`), with a mandatory reason for someone else's session;
- **right of access** supported by a tool (`ostena audit user-export`, logged by `user.data_exported`);
- **live sessions** visible to the `supervisor` role, which can write to the person, watch their session (they are warned of it) and cut it; each act is logged, with its reason ([ADR-0045](../adr/0045-supervision-des-sessions-en-direct.md));
- **past accesses** that only the `audit` role can consult, and this consultation is logged (`ostena audit access-at`, Security page of the portal, `access_history.read`, [ADR-0040](../adr/0040-historique-des-droits.md));
- **erasure of accounts**: factors deleted when the account is disabled, account erased after `accounts_days` or by `ostena core user erase` ([ADR-0033](../adr/0033-conservation-et-purge.md), § 7);
- **no name in the audit chain**: references, whose names are erased with the account ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)); the records older than migration 45 keep theirs until their epoch is withdrawn;
- **SIEM export without names** by default; names in clear with an explicit option (`core.audit.siem_names`).

Not covered today (see "Known limits" of the [inventory](inventaire-des-donnees.md#known-limits)): information notice in the direct RDP and VNC clients (these protocols do not allow it), automatic term of the journal of the vault.

## Updating

This file reflects the `dev` branch of 2026-12-22 (migrations up to 28). Any PR that adds a table, an audit field, a recording or a data output updates the [inventory](inventaire-des-donnees.md) (definition of "done", point 6 of `CLAUDE.md`: documentation up to date).
