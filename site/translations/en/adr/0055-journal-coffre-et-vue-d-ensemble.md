<!-- source: 6dc227338761 -->
# ADR-0055: Journal, keeper of the passwords and overview in the portal

- **Status**: Accepted (step 5 of the administration plan, validated by the maintainer on 2026-12-26). No migration.
- **Date**: 2026-12-26
- **Revision**: 2026-12-26, the journal is searched as in a SIEM, at the request of the maintainer (sections 1 and 2)
- **Complements**: ADR-0012 (audit chain), ADR-0022 (separate roles), ADR-0036 (pseudonyms), ADR-0038 (vault), ADR-0052 (advising without blocking), ADR-0053 (gateways), ADR-0054 (destinations)

## Context

Everything that is done in Ostena is written in the audit chain, but it could be read only once exported, on the server. Entrusting an account to the vault required two machines and a guide. And the administration opened on a list, without saying what was wrong.

## Decision

### 1. The journal is read, it does not prove

The "Journal" page (role `audit`) shows the records of the chain, the last ones first, one line each: the time, a sentence, who did it, on which destination, from which address, and the details on demand.

- It is searched like a SIEM: a period (24 hours by default), a text, and filters on six facets (result, theme, event, author, destination, address), kept or excluded. Two values of the same facet add up, two facets combine. Ready-made searches set the usual filters: refusals and failures, sensitive events, sign-ins, changes.
- A timeline shows the activity of the period and what was refused or failed; dragging on it chooses a moment. The values of each facet are counted, 50 at most, the most frequent first; the page shows 8 of them, and the others on demand: in a journal, the rare counts as much as the frequent.
- "Follow live" asks every 10 seconds for what has arrived since, as long as the page is visible.
- The CSV export is made by the browser, from the displayed lines only, hence already recorded. A cell that a spreadsheet would take for a formula is rendered as text.

- The names are those of today, in place of the identifiers. A person or a destination can also be searched by their display name. An erased name (ADR-0033) stays erased.
- By default, everything is shown, except the **automatic activity**: what the core and the gateways do on their own at regular intervals, and the readings of the journal. A box adds it.
- The page checks neither the fingerprints nor the signatures, and says so. The proof remains the export and `ostena-verify`.
- An event that a more recent version would add is displayed under its technical name. A test requires a sentence, in French and in English, for each event of the core.

### 2. Reading the journal leaves a trace

`POST /api/v1/audit/journal` writes `audit.journal_read` before answering: the themes, the text searched and the other filters, the number of entries and their positions. Without this record, nothing is shown. The text and the filters can name a person: they are written by reference, like a name (ADR-0036). It is a `POST`, so that this text goes into no address and no proxy log.

The only exception: the live view that finds nothing new shows nothing, and writes nothing. Otherwise, a page left open would fill the chain with its own readings. The exception applies neither to counts, nor beyond the last 1,000 records: learning that a name is nowhere in the past is a reading.

An answer contains 100 entries at most and reads 20,000 records at most, in 15 seconds at most; the core prepares two of them at a time. Beyond that, it says how far it has read and counted, the page displays it, and the person goes on or narrows the period. A rare text over a long chain is therefore searched in several passes.

### 3. Who keeps the password

The page of a destination says, account by account, who keeps the secret: the gateway, the vault or Windows LAPS, and makes it possible to change it (`POST /api/v1/admin/destinations/{id}/accounts/custody`, role `admin`, authentication less than five minutes old). It is the gesture of `ostena core account source`, with the same event (`target_account.custody_set`).

**The secret itself is not typed in the portal** (ADR-0038): neither the core nor the browser sees it. The screen gives the command to run on the vault, with the identifiers already filled in. The address and the fingerprint of the machine remain to be completed **from another inventory than that of the core**: if the core provided them, a compromised core would choose where the secret goes.

Changing the keeper before having prepared the record, or without a vault connected, is explained and allowed. The sessions of the account are then refused, and the overview shows it.

### 4. The overview

"Administration" opens a page that first says what requires an action, what does not work before what can wait: gateway offline, without a machine or to be updated, destination without an account, account waiting for a missing vault, rights that end within seven days, review pending. Each line leads to the page where it is settled. On a new installation, it gives the first steps in order.

It is computed in the browser, from the lists that the other pages already read and from the person's own roles only. The core gains neither a route nor a right to read. A list that the person cannot read is not counted, and is never presented as empty.

### 5. The roles remain separate

Administering does not give the journal: the role `audit` is needed. The overview says so and leads to the person's page, where an administrator can take this role despite the advice to the contrary (ADR-0052). The combination is written in the audit.

## Alternatives rejected

- **Verifying the chain during the reading**: it would be slow, and a page served by the core would prove nothing against a compromised core.
- **A search index**: a copy of the names to protect and to erase, for searches that fit in one reading of the period.
- **Typing the password in the portal**: rejected by ADR-0038.
- **A summary route for the overview**: it would mix the rights of four roles in a single answer.

## Consequences

- One answers "who changed what" without a command line.
- Searching in a very long chain takes several readings, and the counts then cover only the part read. The export remains the tool of investigations, and the forwarding to the customer's SIEM that of alerts: this page sends none.
- The approval and supervision requirements remain on the command line (ADR-0039, ADR-0045).
