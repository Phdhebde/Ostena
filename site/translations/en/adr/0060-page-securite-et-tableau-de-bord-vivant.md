<!-- source: c4b38eaf3a18 -->
# ADR-0060: Security page and live dashboard

- **Status**: Accepted (requested by the maintainer on 2026-12-27, choices delegated). Migration 0066.
- **Date**: 2026-12-27
- **Complements**: ADR-0040 (history of the rights), ADR-0055 (dashboard and journal), ADR-0056 (journeys), ADR-0058 (long lists)

## Context

A security officer has three questions: what must be looked at, can I show it, and who had access to what on a given day? The answers were scattered over six pages, and the third existed only on the command line. ADR-0040 had postponed its screen.

As for the dashboard, it showed nothing of the activity of the moment.

## Decision

### 1. Numbers, not a verdict

`GET /api/v1/security` returns numbers that name nobody. It requires the right to read the journal (`journal.read`). The page turns them into nine questions, each with its answer in one sentence, a word ("In order", "To look at", "Not applicable") and a link to the page that shows these rows, if the person can open it.

| Question | "To look at" when |
|---|---|
| Who can administer everything? | more than 3 people can give administration rights |
| Do powerful accounts open without approval? | a permanent access opens an account `root`, `admin`, `Administrator`, `sa`, etc. |
| Are some accesses of no use? | an access has never been used |
| Are the accesses checked? | answers are missing, or the last check is more than 6 months old |
| Are some accounts dormant? | nobody has signed in with them for 90 days |
| Have the emergency accesses been reviewed? | a review is missing |
| Are the sessions recorded? | a session ended within 30 days has no sealed recording |
| Are the passwords kept and changed? | an account of the vault needs someone, or the vault does not answer |
| Is the journal signed? | a line has been waiting for its signature for more than an hour, or a break has been reported |

No mark out of 100: it would hide what matters and would read as a compliance rating. What is not known is never said to be "In order".

The numbers come from the same functions as the lists. "Who goes where" gains the filter `powerful` for this, and the addresses `#rights/unused`, `#rights/powerful` and `#people/inactive` open the filtered list.

### 2. Going back in time

One chooses a destination or a person, then an instant. `POST /api/v1/security/access-at` answers with the engine of ADR-0040: who could open what, through which group, on which request accepted by whom, and what has become of the access since.

- `access_history.read` is written **before** the answer, with the channel `web`.
- 500 rows at most; `ostena audit access-at` gives the rest, and the refused accesses.
- An instant older than the history answers "Ostena does not know", not "nobody".

### 3. Printing

The report is the page itself, laid out for paper: the browser prints it or saves it as a PDF. No dependency, nothing is produced or kept by the core.

### 4. Live dashboard

The title says how many things are to be seen. The tasks are on the left, the everyday actions on the right. Whoever can see the live sessions (`sessions.view`) sees them drawn: the person, the bastion, the destination. The last five are shown, read again every 5 seconds when the page is visible. The drawing doubles a readable list, and does not move if the system asks for fewer animations.

## Rejected

- **A PDF signed by the core**: one more library, for a document that the sealed exports of the chain prove better.
- **A trend curve**: readings would have to be kept; to be reconsidered if the need arises.

## Consequences

- The page says that the journal is signed, not that it is intact: the complete proof remains `ostena-verify` on an export.
- A powerful account is recognised by its name. An administration account with an unusual name is not counted.
- The printed report is not a sealed document.
- Measured on 5,000 people, 20,000 destinations and 10,000 accesses (shared machine): 0.6 s for the numbers, 0.36 s for the list of the powerful accounts.
