<!-- source: d406f6f1a099 -->
# ADR-0064: Restricting an access to its source network

- **Status**: Accepted (request of the maintainer, 2026-12-30). Core migration `0068_origin_networks`, reversible.
- **Date**: 2026-12-30
- **Complements**: ADR-0022 (decision point), ADR-0031 (time windows and approval), ADR-0038 (displayed password), ADR-0039 (emergency access), ADR-0040 (history of the rights), ADR-0052 (administration of the rights)

## Context

A right says who, where, when and to do what. It does not say from where. The stolen account of a contractor then opens from any address that reaches the bastion, and nothing reserves a sensitive account for the machines of the administration network.

The core already knows the address of whoever asks for an access: it writes it in the audit. It did not use it to decide.

## Decision

### 1. A network is named, a rule designates it

A **source network** (`source_network`) is a name and 1 to 32 IPv4 or IPv6 prefixes (`10.2.0.0/16`). Like a time window, it is created, and neither changed nor deleted: the history of the rights stays true. Changing addresses means creating a network and a rule, then revoking the old one.

- **Only an authorisation** designates a network, and only one (constraint in the database and `POL-E004`). A prohibition applies from everywhere: restricting it to a network would make it easy to get around.
- Without a network, a rule opens from everywhere: nothing changes for the rules in place.
- A prefix with bits beyond its length (`10.0.0.1/8`) is refused, not guessed, by the API and the command line. The portal, for its part, offers the network that contains the address typed.
- The list of the prefixes fits in one audit field: about 1,000 characters.

### 2. The decision point compares the address

The address is part of the request made to the decision point, compiled with the rules and compared without an allocation. An IPv4 address written in IPv6 (`::ffff:192.0.2.7`) is read as IPv4.

- An authorisation whose network does not contain the address **does not apply**. A prohibition always wins, and another rule can open.
- If the network is the only cause, the refusal is **`POL-E008`** (outside the network allowed for this access) and names the rule in the audit. A rule that is both outside its window and outside its network gives `POL-E008`: waiting would change nothing. If another rule is set aside only by its window, it is `POL-E007`: a request can open it.
- An **unknown** address is in no network: doubt restricts.

Measured cost (bench of ADR-0022): p99 of 1.07 µs, no allocation.

### 3. Wherever a decision is made

| Moment | Address compared |
|---|---|
| Certificate and grant of native SSH, `.rdp` file, direct door, native VNC | that of the machine that asks the core |
| Session in the portal, web application, federated application | that of the browser |
| Resumption of a portal session | that of the browser that resumes; it replaces the previous one |
| Session in progress, after a change of policy | the last one kept |
| Password of the vault displayed | that of the browser; refusal `CKO-E024` |

An approval and an emergency access **keep the network** of the rule that they extend: they open earlier or faster, not from elsewhere.

### 4. The person reads why

The access stays on the home page, closed: "Closed from this network". Its details say to connect from the intended network or to see the administrator. The name and the addresses of the network are not given to the person: that would tell the thief of an account where to go.

On the administrator's side, the choice "From where" goes with "When": from everywhere, a network already named, or another network whose name and addresses are typed. The list, the map, the review of the accesses and the test of an access show it.

### 5. The address kept, then erased

The address is written with the grant (`access_grant.client_addr`) in order to decide again on a session in progress. It is erased when the session closes, or by the hourly purge if no session followed. The audit keeps its own, as before.

### 6. Events

| Event | Class (ADR-0012) | Content |
|---|---|---|
| `source_network.created` | granting | `network_id`, `network`, `prefixes` |
| `access_rule.created`, `access_request.approved` | unchanged | `network_id` and `network` in addition when the rule has a network |
| `access.ssh_refused`, `access.web_refused`, `access.session_refused` | unchanged | code `POL-E008`, the rule in the reason |

The API gains `GET` and `POST /api/v1/admin/networks`, with the permissions of the time windows.

## Alternatives rejected

- **Prefixes written in each rule**: the same list copied twenty times, then corrected nineteen times.
- **Restricting the sign-in to the portal** rather than the access: all or nothing, when one account has ordinary accesses and sensitive ones.
- **Reading `X-Forwarded-For`**: the address would then be chosen by whoever talks to the core. A declared trusted proxy is a possible evolution.
- **Geolocation**: it needs a database to be kept up to date, is wrong at times, and is worth nothing on a private network.

## Consequences

- Behind a proxy or an address translation, the core sees the address of that device: a source network does not tell the machines behind it apart.
- The address compared is that of the **request**. A native grant is valid for 60 s and a single use: presented from another machine within that time, it opens.
- An SSH, RDP or VNC session in progress is not cut when the machine changes address, only at a resumption or at a change of policy.
- The agent receives `POL-E001`, not `POL-E008`, for the end of a session refused from its network: the agents in place do not know the new code.
- The rights of ADR-0014 (`ostena core right`) have no network, just as they have no window.
- **Return to schema 67**: the rules tied to a network are revoked, otherwise they would open from everywhere.
