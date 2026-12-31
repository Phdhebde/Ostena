<!-- source: 9e9005fc3606 -->
# ADR-0056: A journey through the portal that is understood without help, from the home page to the administration

- **Status**: Accepted (journey requested and delegated by the maintainer on 2026-12-27). No migration.
- **Date**: 2026-12-27
- **Complements**: ADR-0020 (portal), ADR-0037 (journeys and display names), ADR-0045 (supervision), ADR-0052 to 0055 (administration)

## Context

A trial of the complete product showed three defects. One gets lost between two different headers, one for use, the other for the administration, which one "leaves". Banners across the pages announce things that call for no action. The word "right" designates both what a person opens and what an administrator manages.

The portal serves three audiences: the person who connects to a machine, the administrator, and the security officer. Each must understand a page without the documentation.

## Decision

### 1. A single header, a single menu

- The header is the same everywhere: Home, Passwords (if the vault displays them), My requests, History, and a single entry **Administration** for whoever has a role.
- The administration has its menu on the left, in four parts: **People**, **Access**, **Machines**, **Follow-up**. A person sees there only what their roles open. The requests to approve, the accesses to check, the live sessions and the emergency accesses, until now in the header, are placed there.
- **Amendment of 2026-12-31** (asked for by the maintainer: the menu had grown too long). A fifth part, **Settings**, gathers Requirements and Alerts. From eight entries, the menu shows one part at a time: that of the open page, or the one that is unfolded. A folded part carries the number of waiting things it holds. A **breadcrumb** at the top of each page of the administration says where one is (Administration, part, entry, then the person or the machine opened) and replaces the back links; the dashboard has none.
- Below 64 rem in width, this menu folds behind a button that says which page one is on.
- The pages take the whole width of the window. The sentences keep a readable length.

The menu protects nothing: the core still refuses what a role does not allow (ADR-0022).

### 2. A bell, no banner

- What is waiting for an answer is behind a **bell**, with a number of things to do and not of items: checking twelve accesses is a single task. Each line says what, why, and leads to the page.
- A brief message appears at the bottom of the window and disappears on its own after 10 seconds, 60 if it carries a single-use link. It stays as long as the pointer or the keyboard focus is on it. A refusal stays until it is closed. None moves the page.
- A session left open remains visible in the same place, with "Go back to it".
- What was already waiting on arrival produces no message: the bell is enough. An emergency access or a session without a supervisor that occurs during the visit produces one.

### 3. The home page is a scene

The home page opens on the question "where are you going?", the search and the last three machines. The destinations follow, as tiles, and the last tile requests an access to another machine. The movement of the ring stops with the system preference for reduced motion.

### 4. The words

| Before | Now |
|---|---|
| "Rights" | "Who goes where": the **accesses**, who opens which machine |
| "To review" | "Accesses to check" |
| "Reviews of the rights" | "Campaigns" (of checks) |
| "Suspended rights" | "Paused accesses" |
| "Overview" | "Dashboard" |
| "Requests", "To approve" | "My requests", "Requests to approve" |
| "In progress", "Audit", "Emergencies" | "Live sessions", "All sessions", "Emergency accesses" |

The word "right" is reserved, in the end, for the administration rights. The texts of the pages follow as they are redone. The commands, the codes, the API routes and the audit events do not change.

### 5. Long lists are read by pages

- The users are served by pages: `GET /api/v1/admin/users` takes `offset` and `limit` (200 at most) and returns `total`. Beyond 200 people, the page showed only some of them. The groups, their members, the destinations and the accesses of a person arrive whole and are shown by pages.
- The filter `inactive` keeps the active accounts without a sign-in for 90 days. An account created more recently than that is not in it.

### 6. Changing several people at once

- A row is chosen by its box, a page by the box at the top, and the whole result of a search by "Choose all N". The choice holds from one page and one search to the next.
- The actions are: add to a group, remove from a group, disable. The number of people changed is said before confirming.
- **No bulk route** is added. The portal sends one request per person: the core decides on each of them and writes it in the audit, as for a single one. An identity to be confirmed (WEB-E007) is confirmed once, then the rest resumes.
- A refusal does not stop the others. At the end, the page names each person refused, with the reason; they stay chosen. "Stop" leaves the rest as it is.
- An addition or a removal is undone in one click, for the people changed only. A disabling is not undone in this way: it erases the factors (ADR-0033), and the dialogue says so.
- One's own account is never disabled with the others. Nor is the last account that administers: this advice (`ADV-E001`) is read and accepted from its page.

### 7. A person's page

One question per tab: what they can open, what they administer, their groups and their sign-in, what they did last (role audit, read in the journal and audited like it). Each role has a name (Administrator, Access manager, Auditor, Supervisor) and says what it allows.

### 8. Giving several accesses in one action

- The page has three columns: **who** (people and groups), **where** (accounts and groups of accounts), **how**. A bar says at any moment what will be done: "3 people × 4 destinations = 12 accesses". It replaces the fill-in sentence of ADR-0052, made for a single access.
- As in section 6, each access is one request and one audit line. No bulk route.
- An access already in place for the same person and the same destination is not doubled: it is left as it is, unless one chooses to replace it.
- A destination receives only the means that it accepts.
- What a session allows is chosen in one word (the minimum, everyday, extended, everything), and the page says what this word contains. The setting permission by permission stays there.
- "Undo everything" takes back the accesses that have just been given. It is not offered when one of them has replaced another, which it could not put back.
- The access without an end and the very privileged account without approval remain advised against, never refused (ADR-0052).

### 9. The map and the list

- "Who goes where" is shown as a map on a large screen: the people on the left, the destinations on the right, one line per access. A person who is chosen lights up theirs. The map shows eight people and eight destinations at a time, the most shared first, and says how many others exist.
- The drawing is hidden from screen readers: the accesses of the person chosen are written below, and the list says everything.
- The list makes it possible to withdraw several accesses, or to change their end. A rule that only removes permissions has no end to change.
- "Check an access" becomes "Test an access", so as not to confuse it with the "Accesses to check".

### 10. Checking the accesses

- The review of the rights becomes a question: **"Are these accesses still useful?"**. The page says why it is asked, what to do, and what happens without an answer. It first shows the accesses that nobody uses.
- Each line is answered by "Keep" or "Withdraw". Nothing is sent before "Save": the answer, final for the core, is read again beforehand.
- **Without an answer**, the administrator chooses at the launch: pause (advised, by default) or keep and report. This is the rule of ADR-0052: what is advised is not imposed. ADR-0040, section 10, gives its exact effect.
- "Accesses to check" and "Campaigns" are now a single entry of the menu. Whoever launches the checks without answering them lands on their list.

## Consequences

- The addresses of the pages (`#rights`, `#reviews`…) do not change.
- The decision and supervision pages are loaded with the administration: the sign-in page becomes lighter.
- The screen of a session, the passage and the sign-in page do not change.
