<!-- source: 28a18c50160d -->
# ADR-0051: Metrics

- **Status**: Proposed
- **Date**: 2026-12-25
- **Scope**: milestone M5, line 17 of [plan-m5.md](../plan-m5.md)
- **Operation**: [metriques.md](../exploitation/metriques.md)

## Context

An operations team already watches its servers with Prometheus, or a tool that reads the same format. It wants to know whether the bastion is well without opening the portal or reading the logs: agents connected, sessions open, audit signed, refusals on the rise.

Two risks: a metrics page is one more door on a sensitive machine, and badly chosen labels publish there who connects where.

## Decision

1. **The text format of Prometheus, read only**: `GET /metrics`, nothing else. Disabled by default, turned on by `[metrics] listen`.
2. **On the machine only.** An address outside the loopback is refused at startup, in every mode (`CFG-V032`). The page is therefore in clear and without a password, and adds neither a certificate, nor a secret, nor a port to open. The collector already present on the server reads it and forwards it with its own protections.
3. **No name.** The labels are: the version, the role, the protocol, the level and the name of an event of the program. Neither person, nor account, nor target machine, nor group, nor address. An event name that does not have the form of those of the program is counted under `other`.
4. **Every named event is counted**, where it is written: a layer of the technical log, and the addition to the audit chain. There is no counter to place in the code, hence no forgotten event. The list of the audit events is that of [ADR-0012](0012-chaine-d-audit-du-core.md).
5. **Gauges for what a counter does not say**: open sessions per protocol, agents connected, requests pending, unsigned audit records, link of the agent, time to open a session of the portal (the target is 5 s).
6. **A reading does not load the bastion**: four connections at a time, an answer kept for 5 seconds, two SQL queries at most per reading.
7. **A failure of the metrics stops nothing.** Port already taken: `metrics.unavailable`, and the service goes on. The service of the isolated browser and the witness of a pair have none: the first has no network, the second is watched through its log.

## Alternatives rejected

- **Remote listening in TLS**: one more listener to harden and one more certificate to renew, for a service that any local collector already provides.
- **OpenTelemetry**: a push protocol, hence an outgoing network flow from the bastion, and several dozen dependencies. An OpenTelemetry collector can read this format.
- **A metrics library**: the format fits in a few lines, and no dependency is added.

## Consequences

- The counters start again from zero at each start, as the format intends.
- An audit record whose transaction then fails is counted all the same: the chain is authoritative, not the counter.
- Any account of the machine can read the page. It contains only numbers, but it tells the activity of the bastion.
- The events are counted from the `info` level up, even if the log is set higher.
