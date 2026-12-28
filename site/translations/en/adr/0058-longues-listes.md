<!-- source: 224d428fff4c -->
# ADR-0058: Long lists: the core searches, filters and paginates

- **Status**: Accepted (requested by the maintainer on 2026-12-27, choices delegated). Migration 65.
- **Date**: 2026-12-27
- **Complements**: ADR-0052 and ADR-0054 (lists of the administration), ADR-0056 (journeys)

## Context

The administration pages read each list in full, then searched and paginated in the browser. The core had caps: 1,000 accesses, 1,000 destinations, 500 items for the inventory. Beyond that, the rest was not only slow, it was **impossible to find**, even by searching. The map "Who goes where" draws one line per access: beyond a few hundred, it can no longer be read.

Volume aimed at: 5,000 people, 20,000 destinations, 10,000 accesses.

## Decision

### 1. A page is requested from the core

- The people, their groups, the accesses, the destinations, the groups of accounts and their members are requested with `q` (search, 64 characters), `offset` and `limit` (200 at most). The answer gives the page and the **total number**. A single strict parser of these parameters: `ostena-common::api::listing`.
- The search ignores case and accents, and each word must be found somewhere. The database and the core flatten the texts in the same way (`plain_text`, `listing::plain`). The special characters of `LIKE` are neutralised.
- The filters are in the core too: "ending soon", "never used", "without a usable account", "expired invitation".
- The scope of a limited administrator (ADR-0057) applies before the pagination: the total says nothing of what they do not see.
- No cursor: a page is a number that can be reached directly, and these lists change little. A row added during the reading can shift what follows by one place.

### 2. A choice field searches

No drop-down list contains all the people or all the machines any more. The field shows the first 40 answers and says to be more specific when there are others. What is chosen stays chosen when the search changes.

### 3. The map groups

- Up to 200 accesses, the map draws each access. Beyond that, it groups: on the left, the groups of people and one row for all the people who have an access in their own name; on the right, the gateways and the groups of accounts. Eight rows at most on each side, the rest in "others". The width of a line follows the number of accesses.
- Choosing a row shows its accesses, one by one as soon as they are few enough.
- The map and the list read the **same** SQL function (`listed_rights`): they cannot contradict each other.

### 4. Giving in number

The portal asks the core which accesses already exist between the people and the destinations chosen, instead of loading all the accesses. One action gives 2,000 accesses at most; beyond that, groups must be used, and the page says so.

### 5. What keeps a cap

Still bounded, with their number displayed: the paused accesses (500), the requests, emergency accesses, passwords checked out and checks (100), the live sessions (500). These are queues to be processed, sorted by urgency, and not inventories. `GET /api/v1/admin/inventory` stays for the existing calls; the portal no longer uses it.

## Consequences

- Everything that exists can be found, whatever the volume, and the browser holds only one page.
- The search reads the whole list in the database: no text index, which would require the extension `pg_trgm` and would slow down the writes. The measurements below allow it; to be reconsidered beyond 100,000 rows.
- Reading a page is not audited more than before: consulting the lists gives no access.

### Measurements

5,000 people, 20,000 destinations, 10,000 accesses; optimised binary, PostgreSQL on the same 4-core machine; median time of the core's answer, network and display excluded:

| Request (50 rows) | First page | Last page | Search |
|---|---|---|---|
| Users | 48 ms | 101 ms | 124 ms |
| Destinations | 141 ms | 146 ms | 129 ms |
| Accesses | 137 ms | 163 ms | 113 ms |

Grouped map: 149 ms. Accesses never used: 248 ms, the slowest request. A page weighs 2 to 37 KiB; the whole inventory, capped, weighed 1 MiB.

Test that can be played again: `cargo test -p ostena-core --release --test web_pg -- --ignored --nocapture large_core`.
