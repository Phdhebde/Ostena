<!-- source: e8cbf317a3eb -->
# ADR-0067: Discovery of the machines and of the privileged accounts in the directory

- **Status**: Accepted (request of the maintainer, 2026-12-30). No migration.
- **Date**: 2026-12-30
- **Complements**: ADR-0021 (directories), ADR-0054 (destinations), ADR-0057 (administration rights)

## Context

A destination is typed by hand or imported from a file. Yet the directory already knows the machines, and the accounts that administer it. The core already reads it, with a read-only service account.

## Decision

1. **Read on demand, never write.** An administrator asks for the reading; it uses the LDAPS connection and the service account of the source. No reading is scheduled and no destination is created without a choice.
2. **Keep nothing in the database.** The list stays thirty minutes in the memory of the core, which searches it, filters it and cuts it into pages, then it is erased. After a restart or a switchover of the pair, it must be read again.
3. **What is read.** Active Directory: the active computers of the domain, or of `computer_base`, and the active accounts whose `adminCount` is 1. FreeIPA: the hosts and the members of `admins`. OpenLDAP has no common schema for machines: the portal says so and offers the import.
4. **What is already known.** A machine is "already in Ostena" when the address of a destination is its DNS name or its short name. A destination registered by its IP address is not recognised: resolving it would make the page depend on the DNS.
5. **Creation through the existing path.** The machines chosen become lines, reviewed, then created one by one through the route of the destinations: same checks, same audit, same scope of the gateways. Windows opens in RDP, with the expected DNS name, the rest in SSH. Five hundred at most per action.
6. **Rights.** Everything requires `machines.change`. The privileged accounts are shown only to those who can add destinations. The readings are limited like the connection tests (`ACC-E009`).
7. **Audit.** `identity.discovered` is written before the reading is returned, with the source and numbers, without any name.

## Consequences

- 5,000 machines are read in less than a second against the test directory, and a page is returned in less than 10 ms (`crates/ostena-core/tests/discovery.rs`). A real domain is slower: what counts is the time the directory takes.
- The memory of the core grows for thirty minutes at most, by one list per source.
- `adminCount` keeps the trace of former administrators, and `lastLogonTimestamp` is accurate to within two weeks: the portal helps to look, it does not prove a right.
- The portal advises an account specific to the machines rather than a domain administrator, without forbidding it.
