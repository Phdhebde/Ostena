<!-- source: d9fbf9663c4e -->
# ADR-0068: Access requirements and RDS farms in the portal

- **Status**: Accepted (request of the maintainer, 2026-12-30). Migration 70.
- **Date**: 2026-12-30
- **Complements**: ADR-0039 (multiple approvals and tickets), ADR-0042 (RDS farms), ADR-0045 (supervision), ADR-0057 (administration rights)

## Context

Three everyday settings could only be made with the command of the core, on its server: the two approvals and the ticket of a request, the required supervisor, and the hosts of an RDS farm. ADR-0039 had wanted it so for the requirements: whoever answers the requests must not be able to lower what frames them.

## Decision

1. **A separate permission.** `requirements.manage` belongs to the role `admin`, not to the role `policy` that answers the requests. The reason of ADR-0039 is therefore kept. It applies everywhere: a scope would suggest that the general requirement is out of reach. A whole `admin` role receives it with the update, a part of a role does not (ADR-0057).
2. **A single page, "Requirements".** One line per scope (everywhere, a destination, a group of accounts) brings together two approvals, ticket and supervisor. The mechanism does not change: same tables, and the strictest of the requirements wins.
3. **A write replaces the whole scope.** `POST /api/v1/admin/requirements` receives the three settings; everything back to usual removes the line. The password is asked for again, to lower as well as to raise. Only a setting that changes is written, with its event. The approval and the supervision are two transactions, one after the other: if the second fails, making the same request again completes the change.
4. **The farm is on the page of the destination.** `machines.view` is needed to read it and `machines.change` to change it. Adding a host or changing the load balancing information asks for the password again; removing a host, which only closes, does not. The certificate is read by the existing connection test, and the administrator compares it before saving it. The rules of ADR-0042 (64 hosts, mandatory fingerprint if that of the destination is pinned) are still judged by the core.
5. **Audit.** No new event: those of the commands, with the administrator as the actor instead of the account of the database.

## Consequences

- No everyday setting requires the command line any more, which keeps the same operations.
- An account that holds both `admin` and `policy` can lower a requirement and then answer. Holding both is still advised against and recorded (ADR-0052), and the change is in the audit.
- A change applies to the next sessions. A pending request follows a requirement raised in number of approvals, never a lowered one (ADR-0039, section 2).
- Deleting a group of gateways is still impossible, and the secrets of the vault are still typed on the vault (ADR-0038).
