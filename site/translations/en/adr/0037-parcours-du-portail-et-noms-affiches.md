<!-- source: 432f14706e27 -->
# ADR-0037: Journeys in the portal and display names

- **Status**: Accepted (journey validated on mockups by the maintainer of the project on 2026-12-22)
- **Date**: 2026-12-22
- **Complements**: ADR-0014 (inventory), ADR-0020 (web portal), ADR-0031 (access requests)

## Context

The portal delivered with M2 and M3 is built like an administration console: a table of resources and accounts, one tab per function, technical names everywhere. The audience is wider: anyone who has to connect remotely, often several times a day, without knowing the inventory.

Constraints: strict CSP without inline script or style (ADR-0020), no new dependency, budgets of 400 KB in all and 150 KB for the sign-in page, WCAG 2.1 AA, offline operation.

## Decision

### 1. A journey centred on the destination

- The home page shows **destinations** (one per pair of account and resource), the last ones used first, with a search. One click opens the session.
- The **passage**: at the opening, a full-screen cover names the destination and animates the ring of the logo while the client and the session are being prepared. The animation never lengthens the wait: the session is displayed as soon as it is ready. `prefers-reduced-motion` turns the animations off.
- During the session, a **pill** in a 64 px strip above the desktop gives the name, the time remaining and the way out. It covers nothing of the target. The user can go elsewhere without leaving: the session stays open in the tab.
- A closed access leads to a pre-filled **request**, written like a sentence.
- The account page groups the keys, the display and, depending on the roles, the administration and the audit, which leave the everyday journey.
- No right changes: the portal displays only what the API gives, and the core decides on each opening (ADR-0022).

### 2. An always dark session

The terminal, the remote desktops and the replays take up the whole window on a dark background (`#0f090b`), in both themes. The portal remains light or dark, on an equal footing. This is a **deviation from ADR-0020 (section 5)**, which varied the colours of the terminal by theme: the dark background separates the remote machine from the portal at a glance, and a single ANSI palette has to be checked. The contrast test still requires 4.5:1 for each colour on this background.

### 3. An optional display name per resource

- Column `resource.display_name` (migration 29): 1 to 64 characters, without a control character, without a space at either end, without an invisible or directional character (a name read to choose a target must read as it is written). It is not unique.
- The display name is **never used to decide or to reach a target**. The grant, the policy, the audit chain and the native client keep the name of the resource.
- The portal always shows the technical name and the account in the passage and in the details of the access. When two destinations have the same display name, the home page also shows their account and their technical name.
- It is set by `POST /api/v1/admin/resource-display-names` (role `admin`, authentication less than 5 minutes old) or by `ostena core resource display-name`.
- Event `resource.display_name_set`, classified as **granting**: a misleading name can lead a user to another target than the one they believe they are opening. Fields `resource_id`, `resource`, `display_name` (`-` when erased). If the chain cannot be written to, the change is refused.
- The audit and session lists show the **current** display name; the chain keeps the technical name and each change of name.

### 4. Mapping to the earlier ADRs

| Before (ADR-0019, 0020, 0021, 0023, 0029, 0031) | Now |
|---|---|
| "Catalogue", `#catalog`, `CatalogView` | Home, `#home` (`#catalog` leads there), `HomeView` and `AccessDetails` |
| `TerminalView`, `RdpView`, `VncView`, "Close the session", "Back" | `Passage`, `SessionView` and `SessionPill`, "Leave", "Go elsewhere" |
| "My sessions", "Replay" | "History", "Watch again" |
| "My requests", "Approvals" | "Requests", "To approve" |
| "Security keys", `#keys`, `KeysView` | account page, `#account` (`#keys` leads there) |
| "Sessions (audit)", "Administration" | pages `#audit`, `#admin` and `#groups`, opened from the account depending on the roles |
| choice of the theme and of the language in the header | sign-in page and account page |

The navigation and some of these names are revised by [ADR-0056](0056-parcours-de-bout-en-bout.md).

The codes, the API routes, the audit events and the accessibility rules of these ADRs do not change.

## Consequences

- Without a display name, the portal shows the technical name: nothing to do at the update.
- The API adds an optional field `display_name` to the catalogue, the sessions, the requests and the inventory. An earlier strict client that refuses unknown fields must be updated together with the core; the embedded portal always is.
- Going back to the previous migration erases the display names.
- A session left open in the background still counts in the quotas and remains subject to its deadline and to revocation.
