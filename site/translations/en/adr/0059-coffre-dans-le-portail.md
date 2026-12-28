<!-- source: 9363f90f2c22 -->
# ADR-0059: The vault in the portal

- **Status**: Accepted (requested by the maintainer on 2026-12-27, choices delegated). No migration.
- **Date**: 2026-12-27
- **Complements**: ADR-0038 (vault, sections 4 and 12), ADR-0055 (keeper of the passwords), ADR-0057 (administration rights), ADR-0058 (long lists)

## Context

The portal showed the accounts kept in the vault in a list of one hundred rows at most, with states that were hard to understand. Nothing could be done there: after a person's departure or a doubt, changing a password required opening a session on the machine of the vault. Connecting a vault or entrusting an account to it was something to read in the guide.

ADR-0038 lays down that no role of the core administers the vault, so that a compromised core does not give away the secrets. This rule stays.

## Decision

### 1. Following the accounts

- The **Vault** page searches, filters and paginates in the core, like the other lists. The core asks the vault only for the state of the accounts of the page.
- "To look at" and the numbers of the dashboard ask for the state of **all** the accounts: this round is kept for 30 seconds and stops at 4,096 accounts.
- Vault unreachable: the list is displayed all the same, and each account says that its state is unknown.
- The record of an account says what is happening, what there is to do, and its history: last change, last failure, who saw the password and who accepted it.

### 2. Change now

`POST /api/v1/vault/accounts/change` requests the change of 100 accounts at most. It requires the right to manage the accounts of the destinations (`machines.accounts`) and a recent authentication. The core writes `vault.rotation_ordered` for each account, then sends the message `change` to the vault, which also writes it in its journal.

The vault keeps the last word, because a compromised core can lie. An order from the core:

- waits for the end of the sessions that use the password; only the administrator of the vault can force it;
- does not touch a record that is in incident, without rotation or disabled;
- counts once per minute and per record, so as not to lock an account by dint of attempts.

The answer says, account by account: requested, already in progress, no automatic change, to be handled on the vault, or missing from the vault. It never carries a password.

### 3. Entrusting an account, connecting a vault

Two journeys give the commands to run on the vault, already filled in. A secret is **never** typed in the portal. The rhythm of the changes and the right to see a password are decided on the vault; the page says why and shows the command.

### 4. Seeing a password

The path of ADR-0038 (section 13) does not change. The screen recalls that opening the machine is often enough, and the password is displayed full screen with the time that remains.

## Rejected

- **Forcing from the portal**: a compromised core would cut the sessions at will.
- **Setting the rhythm or the destinations from the portal**: this would be administering the vault with the rights of the core.

## Consequences

- A compromised core can have passwords changed earlier. It learns none of them; the vault and the target keep the trace. Repeated changes load the targets, within the limit of one per minute and per account.
- **The vault is updated before the core.** An older vault refuses the message `change`, and the portal answers that it is unreachable; following up keeps working.
- An order written in the journal of the core may not have reached the vault: it is the journal of the vault that says what was done.
