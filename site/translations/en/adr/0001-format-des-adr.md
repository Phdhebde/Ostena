<!-- source: 9b682314f524 -->
# ADR-0001: Format of the ADRs

- **Status**: Accepted
- **Date**: 2026-11-11

## Context

Ostena is aiming at a CSPN evaluation. The evaluators and the future contributors alike must be able to find out why a structuring choice was made, without digging through the history of the commits or of the discussions.

## Decision

Each structuring choice is the subject of an ADR (*Architecture Decision Record*) in `docs/adr/`, written in French.

- File name: `NNNN-titre-court-en-kebab-case.md`, a four-digit number, increasing, never reused.
- Header: title `# ADR-NNNN : Titre`, then **Statut** (status: `Proposé`, `Accepté`, `Remplacé par ADR-XXXX`, `Abandonné`, that is proposed, accepted, replaced by, abandoned) and **Date**.
- Three sections, all short:
  - **Context**: the problem, the constraints, the forces at play;
  - **Decision**: what is chosen, in the present indicative;
  - **Consequences**: what it implies, including the drawbacks accepted.
- The substance of an accepted ADR is no longer modified: to go back on a decision, a new ADR is written that replaces the old one, and the status of the old one is updated.
- The ADR is delivered in the same pull request as the change that it justifies, and added to the index `docs/adr/README.md`.

## Consequences

- The trace of the decisions is versioned with the code and read again in review.
- The short format limits the cost of writing; one page is enough in most cases.
- The ADRs that have been replaced can still be consulted, which preserves the history of the reasoning.
