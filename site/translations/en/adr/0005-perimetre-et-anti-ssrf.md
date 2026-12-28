<!-- source: f7d4c7a864ea -->
# ADR-0005: Scope control and anti-SSRF

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revised**: 2026-11-11 — mandatory deadline of the waiver for short names (`SCP-E017`, `SCP-E018`)
- **Revised**: 2026-12-28 — the gateway's own addresses can be allowed ([ADR-0062](0062-machine-de-la-passerelle.md)); their refusal becomes `SCP-E019`

## Context

Each driver (SSH, RDP, VNC, web proxy) opens a connection to a target designated by the core. If the gateway let itself be directed to any address, it would become a relay to targets that it does not have to reach: cloud metadata services, loopback, its own services, the Ostena infrastructure itself. This is the SSRF risk. The classic tricks to get around a filter are known: ambiguous numeric forms (`0x7f.1`, `2130706433`), IPv4 hidden in IPv6 (`::ffff:127.0.0.1`), DNS rebinding (a name that changes address between the check and the connection), names resolved by unauthenticated protocols.

`ostena-scope` is the single control, applied to **all** the drivers.

## Decision

### Processing chain

1. **Strict parsing of the target**, before any resolution (`SCP-E001` to `SCP-E005`):
   - normalisation to lower case and removal of a final dot;
   - LDH labels (letters, digits, hyphens), `_` refused;
   - **non-ASCII refused: no IDNA for the moment**. An internationalised name must be typed in its ASCII form (`xn--…`). Supporting IDNA (UTS 46) will require a dependency and an ADR;
   - IPv6 zone identifiers (`%eth0`) refused;
   - `localhost`, `*.localhost` (RFC 6761) and `*.local` (mDNS, unauthenticated) refused by their name;
   - **ambiguous numeric form**: if the last label is numeric (digits, or `0x` followed by hexadecimal), the string must be a strict dotted decimal IPv4 (4 parts, without a leading zero, ≤ 255), otherwise refusal. This covers `0x7f.1`, `2130706433`, `0177.0.0.1` and `127.1`. No real name ends with a numeric label.
2. **Single resolution** by the resolver of the system (`getaddrinfo`), which respects the Active Directory DNS, the hosts file and the search suffixes of the customer.
   - A resolution lasts 3 s at most. The number of simultaneous resolutions is bounded to 32: a blocked `getaddrinfo` goes on counting until it returns.
   - At most 32 addresses per answer: beyond that, the target is refused rather than truncated.
   - The resolver is behind a `Resolver` trait, replaced by a fake one in the tests.
3. **Normalisation** of each address. The following are judged **as the IPv4 that they contain**: the mapped IPv4 `::ffff:a.b.c.d`, the SIIT translated IPv4 `::ffff:0:a.b.c.d`, the well-known NAT64 `64:ff9b::/96` and the compatible IPv4 `::a.b.c.d`. Only the IPv4 rules then apply; an IPv6 rule that would cover these ranges is refused at compilation (`SCP-E012`).
4. **Decision**: floor, then forbidden networks, then allowed networks (refusal by default), then port.
5. **Pinning**: **all** the addresses returned must pass; a single one refused entails the refusal of the target (`SCP-E011`), without silent filtering. The result, `PinnedTarget`, can be built only here. It contains only the verified addresses (at most 32, in the order of the resolver) and the original name, kept for SNI, the Kerberos SPNs and the certificate validation. **The driver connects only to these addresses and never resolves again**, which closes the door to DNS rebinding.

### Floor that cannot be disabled

Refused whatever the policy (`SCP-E007`, with the cause):

| Range | Cause |
|---|---|
| `0.0.0.0/8`, `::` | unspecified |
| `127.0.0.0/8`, `::1` | loopback |
| `169.254.0.0/16`, `fe80::/10` | link-local |
| `224.0.0.0/4`, `ff00::/8` | multicast |
| `255.255.255.255` | broadcast |
| `240.0.0.0/4` | reserved |
| `fec0::/10` | IPv6 site-local (obsolete) |
| `2001::/32` | Teredo: refused entirely, without normalisation |
| `2002::/16` | 6to4: refused entirely, without normalisation |
| `64:ff9b:1::/48` | NAT64 for local use (RFC 8215); an option `nat64_prefixes` will come later |
| addresses of the interfaces of the gateway and their broadcast addresses | own address, `SCP-E019`, except with `own_host` ([ADR-0062](0062-machine-de-la-passerelle.md)); broadcast, `SCP-E007` (`if-addrs`, list refreshed every 60 s) |

Addresses of metadata and of cloud platform services, with their sources:

| Address | Service | Source |
|---|---|---|
| `169.254.169.254` | AWS, Azure, GCP, OCI | [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html), [Azure](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service), [GCP](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata), [OCI](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) |
| `fd00:ec2::/64` | AWS IMDS in IPv6 (`fd00:ec2::254`); the whole /64 as a precaution for the neighbouring AWS services | [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) |
| `fd20:ce::254` | GCP, IPv6-only instances | [GCP](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata) |
| `100.100.100.200` | Alibaba Cloud (outside link-local: in 100.64.0.0/10) | [Alibaba Cloud](https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata) |
| `168.63.129.16` | Azure WireServer (agent, DNS, DHCP, probes) | [Azure](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16) |
| `192.0.0.192` | Oracle Compute Classic | [Oracle](https://docs.oracle.com/en/cloud/iaas-classic/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html) |

The private networks (RFC 1918), CGNAT, documentation or benchmarking are **not** in the floor: this is the role of the policy.

**"Ostena infrastructure" floor**: the addresses of the core, of the vault, of the audit and of PostgreSQL, provided by the configuration of the agent, are refused as targets whatever the policy (`SCP-E016`).

**Exception**: an exception to the floor (static, own addresses and infrastructure) exists **only in development mode**. It must carry a reason, is refused in production (`SCP-E013`) and is logged at compilation (`scope.weakening`) then at each use (`scope.floor_exception_used`). It lifts the floor, not the policy.

### Policy

- One policy per group of gateways:
  - **allowed rules**: networks and **ports per rule**;
  - **forbidden rules**: networks, which always win.
- **Refusal by default**: without an allowed rule, nothing passes. Port 0 is always refused.
- **Format**: strict `serde` structures (`deny_unknown_fields`), which can be embedded in the TOML configuration of the agent, until the core pushes the policy. The CIDRs are strict: `10.0.0.1/8` (non-zero host bits) is refused as a probable typing mistake. The ports are written `"22"` or `"8000-8100"`.
- **Compilation**: the policy is converted into sorted disjoint intervals (`u128` per family). The allowed rules that overlap merge their ports. The decision makes a few binary searches, **without allocation**, which a test with `dhat` proves. All the errors of the policy are reported at once. The policy is bounded to 100,000 networks.

### Short names (without a dot)

**Refused by default** (`SCP-E014`). Under Windows, a name without a domain that the DNS does not resolve is then searched for through **LLMNR** and **NetBIOS**: these protocols broadcast the question on the local network, without authentication, and any machine of the segment can answer. An attacker present on the segment of the gateway can thus divert the connection, and collect NTLM authenticators if the protocol lends itself to it.

`allow_short_names = true` is a **weakening**:
- in development, accepted and logged (`scope.weakening`);
- in production, refused **unless** the waiver is complete:
  - `short_names_justification` of at least **20 characters**, leading and trailing spaces not counted. Absent: `SCP-E015`; too short: `SCP-E017`;
  - `short_names_expires`, an **ISO 8601 expiry date** (`YYYY-MM-DD`, strictly parsed), **at most 366 days** after the day of the start. Absent, invalid or too distant: `SCP-E017`. An invalid date is refused in development too;
  - the waiver holds **until the end of the expiry day in UTC**. From the next day at 00:00 UTC, the agent **refuses to start** in production (`SCP-E018`).

The justification and the expiry are logged at each start (`scope.weakening`), and each use of a short name is traced (`scope.short_name_used`).

**The expiry is also checked at each decision** that relies on the waiver, with the current time (injectable clock, tested by crossing midnight UTC). An agent that still runs after the expiry refuses the short names (`SCP-E018`) without waiting for a restart. It then logs once the event `scope.weakening_expired`, and each refusal produces its `scope.refused`. This also holds in development if an expiry is given.

The operations sheet recommends disabling LLMNR and NetBIOS on the host of the agent.

### Codes and audit

| Code | Refusal |
|---|---|
| `SCP-E001` | malformed target (syntax, length, `_`, port) |
| `SCP-E002` | non-ASCII name |
| `SCP-E003` | ambiguous numeric form |
| `SCP-E004` | reserved name (`localhost`, `.local`) |
| `SCP-E005` | IPv6 zone identifier |
| `SCP-E006` | port 0 or not allowed for this network |
| `SCP-E007` | floor (the cause is specified) |
| `SCP-E008` | forbidden network |
| `SCP-E009` | no allowed network |
| `SCP-E010` | resolution failed, empty, too large, timed out, too many simultaneous resolutions |
| `SCP-E011` | a resolved address is refused (the precise cause is attached) |
| `SCP-E012` | invalid policy |
| `SCP-E013` | exception to the floor in production |
| `SCP-E014` | short name refused |
| `SCP-E015` | short names in production without a justification |
| `SCP-E016` | address of the Ostena infrastructure |
| `SCP-E017` | invalid waiver for short names: justification of less than 20 characters, expiry absent, malformed or more than a year away |
| `SCP-E018` | waiver for short names expired (at startup in production, or at the decision) |
| `SCP-E019` | address of the gateway itself, without `own_host` |

Events:
- **`scope.refused`**: code, target requested, address judged (normalised), original address if it hid an IPv4, identifier of the rule (`floor:cloud-metadata`, `deny[2]`, `infrastructure[0]`, `default-deny`, `port`…) and group of gateways. It is ready for the audit;
- **`scope.pinned`**: addresses retained;
- **`scope.weakening`**, **`scope.weakening_expired`**, **`scope.floor_exception_used`**, **`scope.own_host_used`**, **`scope.short_name_used`**;
- **`scope.local_addresses_failed`**: the list of the addresses of the gateway could not be refreshed; the old one is kept.

### Verification

- **Unit tests**: one per rule and per code.
- **Proptest properties**:
  - no address of the floor is ever accepted, even with a policy that allows `0.0.0.0/0` and `::/0`, including in its IPv6 forms;
  - the addresses of the gateway (without `own_host`) and of the infrastructure are never accepted;
  - an IPv4 and its IPv6 forms always give the same decision;
  - the compiled policy decides like a naive oracle, which includes "the forbidden wins". This test revealed a compilation defect (two nested networks of a same rule), fixed and covered by a regression test.
- **Two fuzz targets** (`scope_target`, `scope_policy`); their corpora are replayed on the stable toolchain.
- **Bench** (`cargo bench -p ostena-scope`): 1,000 allowed rules and 100 forbidden ones, about 10 to 50 ns per decision on the development machine.

## Consequences

- All the drivers will depend on `ostena-scope` and will receive only a `PinnedTarget`. A connection opened otherwise must be refused in review.
- The web proxy will have to pass each HTTP redirection through `ostena-scope` again.
- The resolver of the OS cannot be cancelled: a blocked `getaddrinfo` occupies a thread until it returns, hence the bound on the simultaneous resolutions.
- The Active Directory names without a domain do not work without an explicit justification: the targets must be declared by their full name.
- The bench is displayed in CI without a blocking threshold: **the 10% rule of CLAUDE.md remains to be wired in** when a stable reference machine is available (the shared runners are too noisy). The objectives of added latency and of establishment, for their part, have been blocking since M3: they bear on a paired difference, not very sensitive to noise ([benchmarks](../bancs.md)).
- No IDNA: the internationalised names must be typed in ASCII (`xn--…`).
- The list of the addresses of the gateway can lag up to 60 s behind a change of interface.
