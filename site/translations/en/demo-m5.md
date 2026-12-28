<!-- source: dd0b2a58550e -->
# Evidence file of milestone M5

Milestone M5 is **version 1.0** described in the [plan](plan-m5.md). This document takes its exit criteria, then all the requirements, and gives for each one evidence that can be played again: test (exact file and name), CI job, step of the demonstration.

Four states, as for M3 and M4: **proven** (everything that the criterion asks for has been played), **partial** (one part has been played, the other is named), **not met**, **not measured**. What has not been played is written "not played".

**No real Windows, no real Entra ID tenant, no commercial application in this demonstration.** The steps that require them are in section 5; version 1.0 is not field-tested as long as they have not been played.

**Checking the references.** `tests/docs/demo-refs.sh` checks that each test, file and job cited exists and that each requirement has its state.

## 1. Summary

| Exit criterion of the plan | State | What is missing |
|---|---|---|
| 1. Supervision and search | **partial** | cut: order received by the agent in 5 ms, session cut on the screen in less than 0.1 s. A desktop opened a few seconds ago is joined in 0.5 s. **A long RDP session is joined more slowly**: the supervisor sees it from its beginning, and this delay is not measured. Search over 100 million events: 146 ms at p95 for the index, measured on a prototype ([ADR-0046](adr/0046-recherche-dans-l-historique.md)) |
| 2. Web applications, three modes | **partial** | all three are delivered and played against test applications. An application is closed to any other path only if it trusts nobody but Ostena: this is a setting of the application |
| 3. Windows | **partial** | RemoteApp, LAPS, upstream RD Gateway and Entra ID are written and played against test targets. **No real server** |
| 4. Post-quantum double signature | **proven** | except for the native RDP and VNC clients, whose protocol has no room for it: ECDSA P-256 alone, 60 s grant ([ADR-0004](adr/0004-format-des-grants.md)) |
| 5. Appliance | **partial** | installed without a network, hardened, updated and rolled back without loss in a virtual machine with secure boot and a software TPM (job `appliance`). Two builds give the same image. **No physical machine** |
| 6. Load | **partial** | 5,000 SSH sessions on 4 vCPUs and 50 mixed sessions on an all-in-one, held for 5 h, none lost. **500 RDP sessions and holding for 8 h: not measured** ([benchmarks](bancs.md), section 8) |
| 7. All the requirements verified, freeze, LTS branch | **partial** | matrix below; the LTS branch and its support period await the decision of the maintainer of the project |

## 2. Traceability matrix

When a line refers to an earlier file, its evidence is detailed there and played again by the CI.

| Requirement | What it asks for | State | Evidence | What is not proven |
|---|---|---|---|---|
| **F-01** | Native and browser SSH | **proven** | [M3](demo-m3.md); `crates/ostena-core/tests/ssh_e2e.rs::ssh_access_and_login_revocation_end_to_end` (jobs `ssh-interop`, `portal-e2e`) | — |
| **F-02** | Native and browser RDP | **partial** | [M3](demo-m3.md); `crates/ostena-rdp/tests/native_relay.rs::freerdp_opens_the_desktop_with_the_grant` (job `vnc-interop`), browser against Windows Server (job `rdp-windows`) | **`mstsc`, Windows App and Remmina have never been played** |
| **F-03** | Native and browser VNC | **proven** | [M3](demo-m3.md); `crates/ostena-rfb/tests/native.rs::tigervnc_viewer_joins_the_listener` (job `vnc-interop`) | no commercial hypervisor |
| **F-04** | Web applications: proxy, federated SSO, isolated browser | **proven** | steps 5 to 9; proxy: [M3](demo-m3.md); `crates/ostena-core/tests/federation.rs::an_application_gets_the_account_of_the_person`, `crates/ostena-core/tests/federation.rs::a_saml_application_gets_the_account_of_the_person`, `crates/ostena-cli/tests/webiso_browser/main.rs::a_person_uses_an_application`, `crates/ostena-cli/tests/webiso_browser/files.rs::nothing_remains_of_a_session` | no commercial federated application; SAML: no logout, no entry through the application, no encrypted assertion; isolated browser: no password injection |
| **F-05** | Rights by person, account, resource, protocol and functions | **proven** | [M3](demo-m3.md); `crates/ostena-core/tests/access.rs::access_rules_on_groups_allow_refuse_and_narrow`, `crates/ostena-cli/tests/webiso_browser/files.rs::nothing_passes_without_its_function` | the size limit applies to each file |
| **F-06** | Time windows, maximum length, just-in-time access | **proven** | [M3](demo-m3.md); `crates/ostena-core/tests/ssh_e2e.rs::sessions_are_cut_at_the_end_of_their_window_and_after_a_revocation` | cut played for real for SSH only |
| **F-07** | Request with a reason, approvers, ticket, expiry | **proven** | [M4](demo-m4.md); `crates/ostena-core/tests/approval.rs::two_different_people_approve` | no commercial ticketing tool |
| **F-08** | Rights followed over time | **proven** | [M4](demo-m4.md); `crates/ostena-core/tests/access_history.rs::the_history_tells_what_the_audit_chain_tells`, `crates/ostena-core/tests/review.rs::a_campaign_from_its_opening_to_its_deadline` | no commercial SCIM provider |
| **F-09** | Recording of all the sessions | **partial** | [M3](demo-m3.md); isolated browser: `crates/ostena-cli/tests/webiso_browser/agent.rs::the_agent_opens_an_application_and_records_it` | no fingerprint of the files of `rsync` or of the web applications of the proxy; **a federated application opened by direct access is not recorded**: have it opened by the agent |
| **F-10** | Live watching, four eyes, cut, message | **partial** | steps 1 and 2; `crates/ostena-core/tests/web_gateway.rs::a_supervisor_watches_a_session_whose_user_is_told`, `crates/ostena-core/tests/web_gateway.rs::a_supervised_session_waits_for_someone_else`, `portal/e2e/tests/supervision.spec.ts` (job `portal-e2e`) | native RDP and VNC clients and applications of the proxy: neither watching nor message, by design; time to join a long RDP session |
| **F-11** | Search in the recordings and replay at the instant found | **partial** | step 3; `crates/ostena-core/tests/search.rs::what_the_sessions_showed_is_found`, `crates/ostena-core/tests/web_pg.rs::the_history_is_searched_through_the_portal` | **no RDP window titles**, which are not recorded; no OCR, optional; no search in a session in progress |
| **F-12** | Separate vault, which can be installed later | **proven** | [M4](demo-m4.md); `crates/ostena-cli/tests/vault_pairing.rs::a_core_and_an_agent_are_paired_with_the_vault_then_cut_off`; LAPS: step 11 | rotation against a real Active Directory |
| **F-13** | AD, RDS, RemoteApp, upstream RD Gateway, Entra ID machines | **partial** | steps 10 to 14; `crates/ostena-rdp/tests/remote_app.rs::the_application_is_opened_and_its_window_kept_in_view`, `crates/ostena-rdp/tests/connect.rs::a_machine_of_entra_id_takes_the_assertion`, `crates/ostena-rdp/tests/driver.rs::a_target_behind_the_gateway_of_the_customer`, `crates/ostena-rdp/tests/farm.rs::a_redirection_to_a_member_is_followed` | **no real Connection Broker, licence server, RD Gateway, RemoteApp server or Entra ID tenant**; RemoteApp shows one enlarged application, not separate windows |
| **F-14** | API, CLI, SIEM export | **partial** | [M3](demo-m3.md); `crates/ostena-core/tests/web_openapi.rs::every_route_is_described_and_nothing_else` | **no public gRPC API**: REST only; no commercial SIEM |
| **F-15** | Several directories and SSO providers at the same time | **proven** | `crates/ostena-core/tests/identity.rs::same_identifier_in_two_sources_gives_two_users`, `crates/ostena-core/tests/web_sso.rs::an_oidc_login_with_the_second_factor`, `crates/ostena-core/tests/web_saml.rs::a_saml_login_bound_to_its_browser` (job `core-db`) | no commercial identity provider |
| **NF-01** | Less than 20 ms perceived; share of the bastion at p99 | **partial** | [benchmarks](bancs.md); 5,000 SSH sessions: 0.48 ms at p99, against 0.22 ms directly | **isolated browser: 19 to 24 ms at p99 on a heavy page**, target of 10 ms not met; VNC desktop of the portal: 12 ms at p99 end to end on an all-in-one loaded for 5 h; RDP desktop against a test target |
| **NF-02** | Session established in less than 5 s at p95 | **partial** | [M3](demo-m3.md), [benchmarks](bancs.md) | no p95 against Windows in a domain |
| **NF-03** | No agent on the targets, no plugin, a single strong authentication | **partial** | [M3](demo-m3.md) | Entra ID machine: the person signs in to Entra ID at each session |
| **NF-04** | Sessions not interrupted when a node is lost | **partial** | [M4](demo-m4.md); `crates/ostena-cli/tests/pair/handover.rs::the_sessions_of_the_portal_survive_the_loss_of_the_active_node` | two real machines; RDP with a real Windows |
| **NF-05** | 500 RDP sessions and 5,000 SSH sessions per gateway | **partial** | [benchmarks](bancs.md), section 8; `crates/ostena-tunnel/src/reports/tests.rs::thousands_of_sessions_end_at_once` | 5 h held; **RDP not measured, 8 h not measured** |
| **NF-06** | Any alteration detectable by a third party, offline | **proven** | step 16; `crates/ostena-audit/tests/chain_model.rs::prop_tampering_is_detected`, `crates/ostena-audit/src/verify/tests.rs::a_classical_head_after_a_hybrid_one_is_refused` | known limit: truncation after the last signed head |
| **NF-07** | Complete operation without the Internet, documentation included | **partial** | step 17; embedded guides: `portal/tests/docs.test.mjs`; jobs `offline-build`, `all-in-one`, `all-in-one-update` | ceremony of the publication key; Entra ID requires the Internet, by nature |
| **NF-08** | Complete node in less than 30 min from an appliance; a target in two clicks | **partial** | job `appliance`, machine time: installation 35 s, first start 25 s, configuration up to the agent 25 s; two clicks: `portal/e2e/tests/catalog.spec.ts` (job `portal-e2e`) | **time of a person** who reads the guide and types the commands: **not measured**; physical machine |

## 3. The demonstration

`lab/demo-m5.sh`, as root, with PostgreSQL 16 and a Chromium. Each scenario is named, counted and timed; a test that skips itself is reported as "not played". Reference run: 2026-12-25, shared development machine (4 processors), development binary, 148 s in all.

| Step | Criterion | Result |
|---|---|---|
| 1. Session watched, message, cut | 1 | passed, 3 scenarios |
| 2. Four-eyes session | 1 | passed, 2 scenarios |
| 3. Command found again in more than a year of recordings | 1 | passed, 5 scenarios |
| 4. Desktop of a real Windows joined after several hours | 1 | **not played** |
| 5. Federated application, OpenID Connect | 2 | passed, 4 scenarios |
| 6. Federated application, SAML 2.0 | 2 | passed, 2 scenarios |
| 7. Federated application opened by the agent alone | 2 | passed, 3 scenarios |
| 8. Isolated browser: a person uses an application | 2 | passed, 6 scenarios, real Chromium |
| 9. Nothing leaves the isolated browser, nothing stays in it | 2 | passed, 4 scenarios, thirteen attempts to get out |
| 10. RemoteApp | 3 | passed, 2 scenarios, **test target** |
| 11. Windows LAPS | 3 | passed, 3 scenarios, **test directory** |
| 12. Machine joined to Entra ID | 3 | passed, 3 scenarios, **test target** |
| 13. RD Gateway of the customer | 3 | passed, 3 scenarios, **test gateway** |
| 14. Account held by another person's Windows session | 3 | passed, 1 scenario |
| 15. The same with real servers, `mstsc` included | 3 | **not played** |
| 16. Double signature: grants and audit heads | 4 | passed, 5 scenarios |
| 17. Offline update with a double signature | 4 | passed, 3 scenarios |
| 18. Appliance installed, updated, rolled back | 5 | played by the CI, not by this script (job `appliance`) |
| 19. 8 h load | 6 | **partial**: 5 h played, limit of a CI job ([benchmarks](bancs.md), section 8) |

Single readings: cut requested → order received by the agent, 5.4 ms; display of a session → seen by the supervisor, 4.0 ms at most.

## 4. Defects found

All corrected.

- **The core cut the recorded sessions beyond 512 at a time**, all agents together, and the sign-ins waited. Found by the load benchmark.
- **An agent stopped at about 500 SSH sessions**, the open file limit of its service.
- **End-of-session reports could be lost** when many sessions ended together. `crates/ostena-tunnel/src/reports/tests.rs::thousands_of_sessions_end_at_once`.
- **The root of the appliance could be written by everyone**, in the first image built. Found by the update, which refuses to install in this case (`UPD-E009`); no image had been published.
- **A long paste in the portal cut the session**, a defect present since M3.
- **A request abandoned before its response was missing from the journal of the web applications**, a defect present since M3: the person could start an action and close at once, without a trace of the request. `crates/ostena-webproxy/tests/proxy.rs::a_request_left_without_its_response_is_written`, `crates/ostena-webproxy/src/isolated/control.rs::a_request_without_response_is_written_at_the_end`.
- PT-M5-01 to PT-M5-03, low severity ([report](securite/rapport-test-intrusion-m5.md)).

## 5. What is not proven

To be played before saying that version 1.0 is field-tested:

- **`mstsc`**, before any pilot;
- **real Active Directory**, with Windows LAPS, and a **real RDS farm**: Broker, licences, RD Gateway, RemoteApp;
- **Entra ID tenant**: joined machine, Intune policies of the [guide](exploitation/durcissement-windows.md);
- **500 RDP sessions and 8 h of load**, on a machine with 16 vCPUs;
- **appliance on a physical machine**, with its own firmware and its TPM;
- **a commercial federated application**, in OpenID Connect and in SAML;
- **ceremony of the publication key**, then first update signed by it.

## 6. Feature freeze

From the merge of this file on, `dev` receives only corrections, documentation and what the trials of section 5 show. A new feature waits for the next version. The LTS branch is created from `main`, at the moment when version 1.0 is published, with a support period decided by the maintainer of the project.
