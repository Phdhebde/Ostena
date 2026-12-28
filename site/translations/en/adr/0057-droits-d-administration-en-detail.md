<!-- source: 4f6a02729380 -->
# ADR-0057: Administration rights in detail: by action, by group, for a time

- **Status**: Accepted (granularity requested and choices delegated by the maintainer on 2026-12-27). Migration 64.
- **Date**: 2026-12-27
- **Complements**: ADR-0022 (administration roles), ADR-0052 (advice, accounts, invitations), ADR-0056 (journeys)

## Context

Only four roles: `admin`, `policy`, `audit`, `supervisor`. Giving a support team what it needs to unlock an account also gives it the machines, the gateways and the right to appoint an administrator. Nothing limits a role to a team or to a period. The administration therefore does not follow the least privilege that the product imposes on the accesses.

## Decision

### 1. A role is a list of permissions

- Twenty-five permissions, one per sort of action ("invite", "answer requests", "cut a session"). Each one belongs to **a single one** of the four roles. The list is in `ostena-common::api::administration` and in the SQL view `admin_permission`; a test checks that they are equal.
- A row of `user_role` carries the **whole** role (column `permissions` null) or a **part** of it. A whole role also includes the permissions to come; a part does not. The roles already given remain whole: nothing changes at the update.
- A permission to act brings the one to read what it acts on.
- No new role is created in the database. The ready-made roles of the portal (support, machine manager) are lists of permissions that the portal proposes, and that can be adjusted.

The separation of duties (ADR-0022, ADR-0052) is still judged by role: a part of `audit` with a part of `admin` remains advised against, and remains possible.

### 2. A scope

- A group of people limits `people.view`, `people.invite`, `people.unlock` and `people.disable`. A group of accounts limits the accesses, the requests and the live sessions. The other permissions always apply everywhere: giving them a scope is refused rather than letting anyone believe in one.
- Outside the scope, everything is **unknown**: filtered lists, 404 for the rest. An access given to a group of accounts is within the scope only if it is that very group.
- A person invited by someone limited joins the group of the scope.
- **Closed by default**: a route that does not know how to apply a scope refuses a permission that has one (WEB-E004). Forgetting a filter on a future route therefore shows nothing too much.

### 3. An end

`valid_until` is read at each question: at the given instant, the permission no longer opens anything, including for the portal sessions already open. A regular pass then removes the row and writes it in the audit (`user.role_revoked`, actor `core`). Last administrator (`ADV-E001`): only whoever has `roles.give` without an end counts.

### 4. What a part does not allow one to become

- **`roles.give` is worth everything**: whoever gives the permissions can give them to themselves. The portal says so when it is ticked.
- Without it, one invites nobody with administration rights, and one neither renews the link, nor disables, nor enables again the account of a person who administers (`PPL-E007`): a new link would be their account.
- Inviting into a group requires `groups.change`, except the group of one's scope: entering a group gives its accesses.
- `groups.change` and `machines.accounts` change what the groups contain, hence what the accesses given to these groups open and what a scope covers. This is why they have no scope, and the portal says so.

### 5. The database checks too

The guard functions of the approvals, of the display of passwords and of the emergency accesses (migrations 34, 41 and 43) read the permission in the view `admin_permission`, with its end, and no longer the name of the role.

### 6. API and commands

- `POST /api/v1/admin/users/{id}/administration` replaces the route of the roles: the page sends **everything** that the person must manage, in one transaction. A lost answer is played again without a double effect.
- `GET /api/v1/session` gives the permissions, those that apply only to a group (`limited`) and the names of the scopes, so that the menu shows only what opens. The core always decides.
- `GET /api/v1/admin/scopes` gives the groups of people and of accounts that can serve as a scope, to whoever has `roles.give`.
- `ostena core user role-grant <name> <role>` still gives the whole role; `--permission`, `--scope` and `--days` give a part of it.
- Audit: `user.role_granted` and `user.role_revoked` carry the permissions, the end and the group.

### 7. The portal

- **Administrators**: who can manage what, on which group and until when. A single page, "What can X manage?", gives, changes and withdraws: a ready-made role in one click, the details below, and a sentence that says plainly what the person will be able to do.
- Choosing a group removes the actions that always apply everywhere, and the page names what it has removed.
- A page to which one has no right says which one is missing. Whoever has `roles.give` adds it to themselves there, for an hour, for the day or without an end, and goes on; the others read whom to ask for it.

## Consequences

- One part of a role does not add up with another part of the same role: a person cannot give accesses on two different groups of accounts under two different conditions. A group that brings both together is enough; several rows per role remain possible later.
- Going back to migration 63 removes the parts of roles, rather than turning them into whole roles.
- A new administration route chooses a permission, or adds one: to the role, to the SQL view, to the OpenAPI and to the texts of the portal.
