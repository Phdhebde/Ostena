<!-- source: 65bca57b1a16 -->
# ADR-0062: Opening the machine of the gateway

- **Status**: Accepted (request of the maintainer, 2026-12-28: "it must be possible to allow it, as a setting for the admin"). No migration.
- **Date**: 2026-12-28
- **Amends**: ADR-0005 (floor: own addresses of the gateway)
- **Complements**: ADR-0008 (messages of the tunnel, version 11), ADR-0024 (packages of the agent), ADR-0052 (advising without blocking), ADR-0053 (administration of the gateways)

## Context

The agent always refuses its own addresses (ADR-0005). For a first trial, a small organisation or a site with a single machine, this makes it necessary to find a second computer. The administrator must be able to decide on it.

The refusal has a reason. The machine of the gateway keeps the key of the agent, the secrets of the accounts of `accounts_dir` and the anti-replay journal, and sees everyone's sessions go by. Whoever opens it with an administrator account can read all this, or stop the agent.

## Decision

### 1. A setting, refused by default

`own_host` in the scope policy makes it possible to reach **the addresses of the interfaces of the machine**, and nothing else. Still refused, with or without it:

- the loopback (`127.0.0.0/8`, `::1`) and the link-local range: services listen there only because they believe themselves out of reach;
- the broadcast addresses of the networks of the machine;
- the components of Ostena (`SCP-E016`), even installed on this machine;
- the forbidden networks, and everything that the allowed networks and ports do not cover: `own_host` allows nothing on its own.

### 2. Two agreements

The effective policy remains the intersection of that of the core and that of the machine. `own_host` is therefore needed **on both sides**:

- **in the portal**, on the gateway: "Permettre d'ouvrir aussi la machine où elle est installée" (also allow the machine where it is installed to be opened);
- **on the machine**, in `[agent.scope]`. The assistant writes it at the installation (`--own-host yes`, MSI property `OWNHOST=yes`), ticked in advance if the gateway allows it.

A compromised core therefore cannot open the machine of a gateway that has not accepted it. An existing configuration is never completed silently: `--own-host` is a refusal there (`AGT-E012`) if the line is missing.

### 3. Admitted in production

It is a weakening admitted in production, unlike the exceptions to the floor (`SCP-E013`). It is advised against (`ADV-E005`): said beforehand, allowed, then written in the field `advice` of `gateway_group.updated`. The agent logs `scope.weakening` (`kind = own_host`) when it applies the policy, and `scope.own_host_used` at each connection.

### 4. A refusal that explains itself

An own address that is refused carries a code of its own, `SCP-E019`, instead of `SCP-E007`: it is the only address of the floor for which the administrator can do something. Through a name, the refusal remains `SCP-E011`.

### 5. Different versions

`own_host` is version 11 of the messages. It is written only if it is true. To an older agent, which would refuse the whole policy, the core sends the same policy without this field: the networks apply, and the machine remains refused.

### 6. Addresses read again every minute

The agent reads the addresses of its machine again every 60 s, as ADR-0005 provided. It read them only at startup: an address received afterwards through DHCP escaped the refusal.

## Alternatives rejected

- **Setting in the portal alone**: simpler, but a compromised core would open all the gateways and their secrets.
- **Allowing the loopback too**: it reaches services without authentication, and the address of the machine is enough for SSH, RDP and VNC.
- **Using `floor_exceptions`**: they also lift the cloud metadata and the infrastructure of Ostena, and remain reserved for development.

## Consequences

- A single machine is enough to try Ostena.
- A right given on the machine of a gateway is worth, with an administrator account, access to its secrets. Prefer an account without privileges, few ports and a separate machine.
- Restarting this machine during a session cuts all the sessions of the gateway.
- A name that also leads to a link-local address (`fe80::…`, common for the name of a Windows machine) remains refused: the destination is declared by its IP address.
- Going back to an earlier core requires the setting to be unticked first: it cannot read a policy that contains it.
- The RDP session of a Windows agent to its own machine has not been tried on a real Windows.
