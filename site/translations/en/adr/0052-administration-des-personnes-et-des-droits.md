<!-- source: 8c401da89758 -->
# ADR-0052: Administration of the people and of the rights in the portal

- **Status**: Accepted (screens and the "advising without blocking" rule validated by the maintainer on 2026-12-26).
  - Batch 1: people, roles, invitations, groups of people, migration 59.
  - Batch 2: rights (list, creation, modification, check), right on request, right without an end, review of one's own rights, migration 60.
- **Date**: 2026-12-26
- **Complements**: ADR-0020 (portal), ADR-0022 (PDP and roles), ADR-0033 (retention and erasure), ADR-0040 (review of the rights)
- **Amends**: ADR-0022 (combination of roles), ADR-0040, section 10 (reviewer of their own right)

## Context

The people, their roles, their groups and their rights could be managed only on the command line, on the machine of the core. A first trial of the product showed it: the person who installs it looks for these screens in the portal and does not find them.

The command line also refuses what is only advised against: a single person cannot administer and read the journals, nor review their own rights. In a small team, this stops the work or leads to sharing an account, which destroys accountability.

## Decision

### 1. Advising without blocking

What is **recommended** does not block. The portal explains the risk, the person decides, and the audit writes that they went ahead (field `advice`, with the code of the advice).

| Advice | Code | Explicit agreement required by the core |
|---|---|---|
| incompatible roles on a same account | `POL-E006` | yes |
| removing the last account that administers | `ADV-E001` | yes |
| no reviewer for some of the rights | `RVW-E005` | yes |
| very privileged account (`root`, `administrator`…) without prior approval | `ADV-E002` | no: said beforehand, written afterwards |
| right without an end | `ADV-E003` | no: said beforehand, written afterwards |
| very wide network for a gateway ([ADR-0053](0053-administration-des-passerelles.md)) | `ADV-E004` | no: said beforehand, written afterwards |
| opening the machine of a gateway ([ADR-0062](0062-machine-de-la-passerelle.md)) | `ADV-E005` | no: said beforehand, written afterwards |

With "explicit agreement", the request made without `despite_advice` is refused (409) with the code; the same request with `despite_advice: true` passes. A client that ignores the field therefore keeps the strict behaviour.

What **does not change**: a check that protects against a third party (recent authentication, CSRF, required role, scope of the gateways, host key, secrets typed on the vault only) is not a recommendation and always refuses. A person still does not approve their own access request: whoever holds the role `policy` can give themselves the access directly, which reads better in the audit.

**Combination of roles.** `user_role.accepted` notes a role given despite the advice. At startup in production, an accepted combination is logged (`admin.role_cumulation`) and no longer stops the core; a combination that nobody has accepted still stops it. The agreement is named, dated and audited, where `core.admin.allow_role_cumulation` applied to everyone; the option stays. Each use is still recorded (`admin.role_cumulation_used`).

### 2. Invitations

The administrator neither chooses nor sees any password. They create an account and receive a **single-use link** that they pass on as they wish: Ostena sends no e-mail and works without the Internet.

- The token has 256 random bits. The database keeps only its SHA-256. The link carries it in the fragment (`/#invitation/…`), which the browser never sends to the server: it enters no access log.
- It is valid for three days and once. A new link replaces the previous one. Disabling the account destroys it.
- The person chooses their password and links their TOTP application in the same page. The TOTP secret is born with the invitation, sealed under the key of the core, and is shown only to the bearer of the link.
- For an existing account ("new sign-in link"), the current password and TOTP remain valid **until the link is used**. Then all the factors are replaced, security keys included, and the open login sessions are revoked.
- `POST /api/v1/invitation` and `POST /api/v1/invitation/accept` are public, limited like the sign-ins, and give the same answer (`PPL-E001`) to an unknown, used or expired token.
- A person from a directory or an identity provider has no invitation: their factors are those of their source.

**Risks accepted**:

- Whoever intercepts the link before the person can take the account. It is accepted only once, so the person sees it at once ("this link no longer works"), and the audit keeps the address. The rights do not depend on the link: they are given and withdrawn separately.
- An administrator can make a new link for someone else's account and use it themselves, as they already could with `set-password` and `totp-enroll`. The audit shows it (`user.invited` by them, then `user.invitation_used` and its address), and the person finds out: their factors no longer work and their sessions are cut.

### 3. Disabling, enabling again

Disabling keeps its effect (sessions revoked, factors erased, ADR-0033) and admits an optional reason, shown on the page; the audit keeps its length and its fingerprint, as for the other free-text reasons. **Enabling again** makes the account active with its roles, its groups and its rights; as the factors have been erased, it returns a new link. An account disabled by its source is enabled again only by it.

### 4. Groups of people

A group is created in the portal with a free name ("Systems team"); its technical name is derived from it. Only the groups created in this way (`created_by` filled in) change members in the portal: a group fed by a source follows its source.

### 5. Rights

- The portal writes **rules** (ADR-0022), never rights of ADR-0014, and lists both. A rule does not change: modifying it creates the new one and revokes the old one in the same transaction.
- **On request**: a rule can require a person's approval each time (`on_request`). The PDP reads it as a window that is always closed: it opens nothing, the catalogue offers it as "Request", and the existing approval does the rest. No new order of decision. "On request" and a time window exclude each other; an emergency access admitted by the rule remains possible (ADR-0039).
- **Without an end**: an authorisation ends within 366 days, or else at the reserved instant 253402300799 (31 December 9999), displayed "Without an end". A reserved value rather than `NULL`: all the queries that compare an end remain true, reviews and dormant rights included.
- **Checking an access** queries the same PDP as the opening of a session and explains the answer. Nothing is written: it is neither an access nor a refusal.
- **Reviewing one's own rights**: a campaign opened despite `RVW-E005` says so (`self_review`), and only its sole reviewer then decides on their own. The constraint of the database remains for all the other campaigns. Without any reviewer, the opening is still refused: there is nobody to answer.

### 6. Who does what

`admin`: people, roles, groups. `policy`: rights. An administrator can give themselves the role `policy`: it is written in the audit. Every change that grants requires an authentication less than five minutes old.

## Alternatives rejected

- **Invitation e-mail**: a network dependency and one more secret on the bastion; impossible in an isolated network.
- **Temporary password** chosen by the administrator: they know it, so accountability is lost until it is changed.
- **Lifting the check at startup** for everyone: a combination inserted by hand in the database would go unnoticed.

## Consequences

- The commands keep their strict behaviour by default; `ostena core user role-grant --despite-advice` gives the explicit agreement.
- The record of a right without an end or of an accepted combination is found through the field `advice`: an evaluator can list everything that departs from the advice.
- Going back before migration 60 lets no additional right through: a rule on request is revoked, and a right without an end ends at the latest 366 days after its start.
- A right without an end disappears only through a revocation, a review (ADR-0040) or the detection of dormant rights, hence the advice.
