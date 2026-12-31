<!-- source: 806eb828762f -->
# Architecture decisions (ADR)

Each structuring choice is the subject of a short ADR, in the format described in [ADR-0001](0001-format-des-adr.md).

| No. | Title | Status |
|----|-------|--------|
| [0001](0001-format-des-adr.md) | Format of the ADRs | Accepted |
| [0002](0002-chaine-de-build-hors-ligne.md) | Reproducible, offline build chain | Accepted |
| [0003](0003-format-et-validation-de-la-configuration.md) | Format and validation of the configuration | Accepted |
| [0004](0004-format-des-grants.md) | Format of the grants | Accepted |
| [0005](0005-perimetre-et-anti-ssrf.md) | Scope control and anti-SSRF | Accepted |
| [0006](0006-framing-passerelle-navigateur.md) | Binary framing between the gateway and the browser | Accepted |
| [0007](0007-service-agent-et-plan-de-controle.md) | Service of the gateway agent and local control plane | Accepted |
| [0008](0008-tunnel-agent-core-et-enrolement.md) | Tunnel between the agent and the core, and enrolment | Accepted in part |
| [0009](0009-choix-cryptographiques.md) | Cryptographic choices and compliance with the ANSSI guides | Accepted |
| [0010](0010-acces-ssh-natif.md) | Native SSH access | Accepted in part |
| [0011](0011-socle-du-core-et-postgresql.md) | Foundation of the core and PostgreSQL database | Accepted |
| [0012](0012-chaine-d-audit-du-core.md) | Audit chain of the core | Accepted |
| [0013](0013-applications-web-et-navigateur-isole.md) | Web applications through an isolated browser (mode 3, amended by ADR-0030) | Proposed |
| [0014](0014-inventaire-minimal-et-decision-d-acces-ssh.md) | Minimal inventory and SSH access decision of the core | Accepted |
| [0015](0015-transport-https-de-l-api-du-core.md) | HTTPS transport of the core's API | Accepted |
| [0016](0016-transcripts-des-sessions.md) | Session transcripts (amended on 2026-12-07: unknown identifiers of refused sign-ins) | Accepted |
| [0017](0017-signature-des-livrables.md) | Signing of the deliverables | Accepted |
| [0018](0018-gestionnaire-de-sessions-et-trait-driver.md) | Session manager of the agent and `Driver` trait | Accepted |
| [0019](0019-driver-rdp-et-passthrough-navigateur.md) | RDP driver and passthrough to the browser | Proposed |
| [0020](0020-portail-web-et-passerelle-navigateur.md) | Web portal and browser gateway | Proposed |
| [0021](0021-identites-multi-sources.md) | Multi-source identities | Proposed |
| [0022](0022-pdp-et-roles-d-administration.md) | PDP compiled in memory and separate administration roles | Accepted in part |
| [0023](0023-enregistrement-des-sessions-rdp.md) | Recording of the RDP sessions | Proposed |
| [0024](0024-paquets-de-l-agent.md) | Packages of the agent | Accepted |
| [0025](0025-laboratoire-decrit-en-code.md) | Laboratory described in code | Accepted |
| [0026](0026-fermeture-des-sessions-windows-des-cibles.md) | Closing the Windows sessions of the RDP targets | Proposed |
| [0027](0027-images-conteneurs-du-core.md) | Container images of the core and of PostgreSQL | Proposed |
| [0028](0028-rdp-natif-et-rd-gateway.md) | Native RDP and RD Gateway | Accepted |
| [0029](0029-acces-vnc.md) | VNC access | Accepted |
| [0030](0030-applications-web-par-proxy-isole.md) | Web applications through an isolated proxy | Accepted |
| [0031](0031-fenetres-horaires-et-approbation.md) | Time windows and approval | Proposed |
| [0032](0032-installation-tout-en-un.md) | Offline all-in-one installation | Accepted |
| [0033](0033-conservation-et-purge.md) | Retention and purge | Accepted |
| [0034](0034-epoques-de-la-chaine-d-audit.md) | Epochs of the audit chain | Accepted |
| [0035](0035-chiffrement-des-enregistrements.md) | Encryption of the recordings at rest | Accepted |
| [0036](0036-pseudonymes-de-la-chaine-d-audit.md) | Pseudonyms of the audit chain | Proposed |
| [0037](0037-parcours-du-portail-et-noms-affiches.md) | Journeys in the portal and display names | Accepted |
| [0038](0038-coffre-fort.md) | Separate vault | Proposed |
| [0039](0039-approbations-multiples-et-tickets.md) | Multiple approvals, tickets, emergency access | Proposed |
| [0040](0040-historique-des-droits.md) | History of the rights, automatic departures through SCIM, review of the rights | Proposed |
| [0041](0041-haute-disponibilite.md) | High availability | Proposed |
| [0042](0042-fermes-rds.md) | RDS farms and redirection by the Connection Broker | Proposed |
| [0043](0043-sauvegarde-et-restauration.md) | Backup and restoration | Proposed |
| [0044](0044-signatures-durables-hybrides.md) | Lasting signatures with a double signature | Proposed |
| [0045](0045-supervision-des-sessions-en-direct.md) | Live supervision of the sessions | Proposed |
| [0046](0046-recherche-dans-l-historique.md) | Search in the history of the sessions | Accepted |
| [0047](0047-ostena-fournisseur-d-identite.md) | Ostena as an identity provider for web applications | Accepted |
| [0048](0048-remoteapp.md) | A published application instead of the desktop (RemoteApp) | Proposed |
| [0049](0049-acces-aux-parcs-windows-existants.md) | Access to existing Windows estates (LAPS, upstream RD Gateway, Entra ID) | Proposed |
| [0050](0050-appliance.md) | Appliance | Proposed |
| [0051](0051-metriques.md) | Metrics | Proposed |
| [0052](0052-administration-des-personnes-et-des-droits.md) | Administration of the people and of the rights in the portal | Accepted |
| [0053](0053-administration-des-passerelles.md) | Administration of the gateways in the portal | Accepted |
| [0054](0054-administration-des-destinations.md) | Administration of the destinations in the portal | Accepted |
| [0055](0055-journal-coffre-et-vue-d-ensemble.md) | Journal, keeper of the passwords and overview in the portal | Accepted |
| [0056](0056-parcours-de-bout-en-bout.md) | A journey through the portal that is understood without help, from the home page to the administration | Accepted |
| [0057](0057-droits-d-administration-en-detail.md) | Administration rights in detail: by action, by group, for a time | Accepted |
| [0058](0058-longues-listes.md) | Long lists: the core searches, filters and paginates | Accepted |
| [0059](0059-coffre-dans-le-portail.md) | The vault in the portal: following the accounts, changing a password now | Accepted |
| [0060](0060-page-securite-et-tableau-de-bord-vivant.md) | Security page: where things stand, who had access to what, report to print; live sessions drawn on the dashboard | Accepted |
| [0061](0061-fenetre-de-l-agent-windows.md) | Window of the Windows agent and invitation file | Accepted |
| [0062](0062-machine-de-la-passerelle.md) | Opening the machine of the gateway: `own_host` setting, refused by default, granted by the core and by the machine | Accepted |
| [0063](0063-mise-a-jour-des-agents-depuis-le-portail.md) | Updating the agents from the portal: signed file, separate installer, rollback | Accepted |
| [0064](0064-reseau-d-origine.md) | Restricting an access to its source network: named networks, refusal `POL-E008`, address erased at the closing | Accepted |
| [0065](0065-site-vitrine-et-documentation.md) | Showcase site and documentation: Astro, a single source, GitHub Pages | Accepted |
| [0066](0066-alertes-hors-du-portail.md) | Alerts outside the portal: e-mail, Teams and webhook, read in the audit chain, without names by default | Accepted |
| [0067](0067-decouverte-dans-l-annuaire.md) | Discovery of the machines and of the privileged accounts in the directory: read on demand, never written, nothing kept in the database | Accepted |
| [0068](0068-exigences-et-fermes-dans-le-portail.md) | Double approval, required supervision and RDS farms in the portal: permission `requirements.manage`, separate from those who answer the requests | Accepted |
