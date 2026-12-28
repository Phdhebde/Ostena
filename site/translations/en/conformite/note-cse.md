<!-- source: 50bcd2c2a8c8 -->
# Information note for the works council

> Template note for informing and consulting the works council (in France, the CSE) on the introduction of the bastion. This is not legal advice (see the [README](README.md)): the schedule, the form of the consultation and the content must be validated with the legal and human resources departments.

The works council is informed and consulted, before they are introduced, on the means or techniques that allow the activity of employees to be monitored (French Labour Code, L2312-38). Restrictions on freedoms must be justified by the nature of the task and proportionate to the aim pursued (L1121-1), and each employee is informed beforehand (L1222-4). A bastion that records administration sessions falls within this scope.

---

**Subject**: introduction of an administration bastion (Ostena) for privileged access to the information systems

**Recipients**: members of the works council of `[[site]]`

**Planned date of introduction**: `[[date]]`

### 1. Context and aim

The administration accounts give access to the most sensitive systems of `[[organisation]]`. Their compromise is one of the main attack vectors. The bastion becomes the mandatory passage for administration accesses to the systems `[[scope]]`: it verifies the identity and the rights of the administrator, opens the session in their place without revealing the passwords of the systems to them, and keeps a verifiable trace of the operations.

Aims: to reduce the risk of intrusion and of abuse of rights; to detect and analyse incidents; to prove the operations carried out, including in the administrators' defence.

### 2. Employees concerned

`[[Number and functions: system, network and database administrators; on-call teams; outside contractors (not employees, informed by their contract)]]`. The other employees are not concerned, unless their data appear on the screen of an administered system.

### 3. Data collected

- account: identifier, display name, roles, rights, authentication elements (protected, never readable);
- connections and sessions: dates, lengths, IP address of the machine, systems and accounts used, access requests and their reason;
- content of the sessions: **image of the screen** (RDP and VNC accesses), **text displayed by the terminal** (SSH accesses), **addresses of the pages** (web applications, without their content);
- sealed audit journal of these events.

**Not collected**: the keystrokes, the mouse movements and their timing; the content of the files transferred; the content of the web pages; any location data other than the IP address of the machine; any e-mail address or telephone number.

### 4. Use and access

- The system is not a tool for measuring productivity or for individual assessment `[[commitment to be confirmed]]`.
- The recordings are viewed `[[only in the event of a security incident, of a security check or at the employee's request]]`.
- Only the people authorised for the "audit" role `[[functions, number]]` can view other people's sessions; each viewing requires a written reason, recorded in the sealed journal. The audit role cannot be combined with the roles that grant rights, except by a justified and logged waiver.
- The people authorised for the "supervisor" role `[[functions, number]]` can watch a session in progress, with a reason recorded in the sealed journal. **The person is warned of it on the screen as long as the watching lasts**; watching without their knowledge is not possible in the product.
- Each employee can watch their own sessions again from the portal and obtain the export of the data that concern them.
- `[[A pseudonymised copy of the journal is sent to the security monitoring tool.]]`

### 5. Retention periods

| Data | Period |
|---|---|
| Recordings of the sessions | `[[for example 6 months]]` |
| Audit journal | `[[for example 1 year]]`, plus the time to close the current period (`[[30 days]]`) |
| Sessions, connections and access requests | `[[for example 1 year]]` |

The deletion is automatic at the term; a deleted recording becomes unreadable in all its copies (destruction of its encryption key). A session concerned by a dispute can be kept longer, by a decision that is justified and logged.

### 6. Security

Recordings encrypted, one by one; disks and backups encrypted; two-factor authentication; rights limited in time; sealed and verifiable journal; no connection from the bastion to outside the organisation.

### 7. Informing the employees

- notice displayed at each connection to the portal, for the SSH accesses and for the RDP accesses through the RD Gateway;
- full notice `[[administration charter, intranet]]`, handed over before the first access, in particular for the direct RDP and VNC native accesses, whose clients do not display the notice;
- contact: data protection officer `[[contact]]`.

### 8. Attached documents

- entry of the record of processing activities;
- data protection impact assessment (DPIA) `[[or its summary]]`;
- text of the short notice and of the full notice;
- `[[administration charter]]`.

**Opinion of the works council requested on**: `[[date]]`
