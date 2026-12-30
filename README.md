<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ostena-logo-sombre.svg">
    <img src="docs/assets/ostena-logo-clair.svg" alt="Ostena" width="320">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Phdhebde/Ostena/actions/workflows/ci.yml?query=branch%3Adev"><img src="https://github.com/Phdhebde/Ostena/actions/workflows/ci.yml/badge.svg?branch=dev" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-AGPL--3.0--or--later-8C1D40" alt="Licence AGPL-3.0-or-later"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.99.1-1A1214" alt="Rust 1.99.1"></a>
</p>

Ostena est un bastion d'administration (PAM) open source, déployé sur site, pour les environnements très sensibles. Il donne des accès SSH, RDP et VNC **natifs**, avec le client habituel de l'administrateur et sans greffon, ainsi qu'un portail web HTML5. Chaque accès est tracé, et les droits sont granulaires et limités dans le temps. Il est conçu comme s'il devait passer une certification CSPN de l'ANSSI.

> **État : fonctions de la 1.0 écrites, pas encore éprouvées en production.** Aucune version n'est publiée. L'essentiel des fonctions prévues pour la 1.0 est écrit et testé en CI ; il reste des essais sur de vrais serveurs (client `mstsc`, ferme RDS, RD Gateway et LAPS du site, Entra ID). Le détail, exigence par exigence, avec ce qui n'est pas prouvé : [dossier de preuves](docs/demo-m5.md), et [celui de la version 1.1](docs/demo-v1.1.md).

## Essayer en local

Il faut Docker avec `docker compose` (Docker Desktop sous Windows ou macOS, ou Docker Engine sous Linux), sur une machine x86_64.

```bash
git clone https://github.com/Phdhebde/Ostena.git && cd Ostena
docker compose up -d --build
```

Ouvrez ensuite `ostena-test/comptes.html`, qui donne les mots de passe et les codes de huit comptes de test, puis <https://ostena.localhost:8446/>. Acceptez le certificat de test, connectez-vous avec `chloe` et ouvrez **Serveur de test** : la session SSH passe par le bastion et elle est enregistrée. `docker compose down -v` efface tout.

Cet environnement contient le core, son portail, PostgreSQL, un agent Linux, un serveur SSH et des applications web (Grafana, Gitea, Node-RED, banc d'essai) pour chaque mode : proxy, navigateur isolé, connexion par Ostena. Le [guide](docs/exploitation/docker.md#essai-en-une-commande) dit quoi essayer avec chaque compte. **RDP n'y est pas** : il demande un agent sur une machine Windows, à [raccorder à cet environnement](docs/exploitation/docker.md#installer-un-agent-sur-son-poste). Il ne sert qu'aux essais : pour une installation réelle, suivez le [guide d'installation](docs/guide-installation.md).

## Ce que fait Ostena

- **Accès** : SSH, RDP et VNC avec les clients natifs ou dans le navigateur, applications web (proxy, navigateur isolé, ou SSO avec Ostena comme fournisseur d'identité), fermes RDS et RemoteApp.
- **Droits** : par personne, groupe, compte, ressource et protocole ; fenêtres horaires, réseau d'origine, demandes approuvées par une ou plusieurs personnes, accès d'urgence, revue périodique et historique.
- **Preuves** : sessions enregistrées et rejouables, recherche dans l'historique, supervision en direct, chaîne d'audit scellée et signée, export vers un SIEM.
- **Identités** : comptes locaux avec TOTP ou WebAuthn, LDAPS et Active Directory (avec découverte des machines), OIDC, SAML, RADIUS, Kerberos, SCIM.
- **Exploitation** : administration dans le portail, alertes par e-mail, Teams ou webhook, haute disponibilité à deux nœuds, sauvegarde et restauration, mises à jour signées hors ligne, appliance, métriques.

## Principes

- **Natif et rapide** : latence ajoutée visée sous 3 ms (p99) en SSH, ouverture de session en moins de 5 s ([mesures](docs/bancs.md)).
- **Sobre** : un binaire unique en Rust, peu de dépendances, une empreinte mémoire mesurée à chaque changement.
- **Sûr par défaut** : toute option qui affaiblit la sécurité est journalisée et refusée en mode production. Algorithmes cryptographiques figés selon les guides de l'ANSSI.
- **Traçable** : chaîne d'audit scellée et signée, vérifiable hors du bastion.
- **Adapté à l'existant** : AD, LDAPS, SSO OIDC et SAML, RDS, Entra ID. Fonctionne entièrement hors ligne.

## Architecture

- **Core** (Linux) : identités, inventaire, politiques d'accès, audit, base PostgreSQL propre au produit.
- **Agent passerelle** (Windows Server 2016+ et Debian 12+) : un agent par groupe de cibles, en passerelle de rebond. Il ouvre les sessions vers les cibles et joue l'authentification ; rien n'est installé sur les cibles. RDP demande un agent Windows. Il rejoint le core par un tunnel mTLS sortant.
- **Coffre-fort** : module séparé et facultatif, installable plus tard sur une autre machine, avec une cryptographie hybride post-quantique.

Les choix structurants sont décrits dans les [ADR](docs/adr/README.md).

## Construire

Prérequis : `rustup` (la version de Rust est épinglée dans `rust-toolchain.toml`) et `cargo install --locked cargo-deny cargo-cyclonedx`.

```bash
cargo build --workspace
cargo test --workspace
cargo xtask ci          # fmt, clippy, tests, cargo-deny, comme la CI
```

Construction hors ligne : voir [CONTRIBUTING.md](CONTRIBUTING.md#construction-hors-ligne).

## Documentation

| Besoin | Où |
|---|---|
| Installer un nœud complet, hors ligne | [guide d'installation](docs/guide-installation.md) |
| Installer un agent Windows ou Debian | [agent passerelle](docs/exploitation/agent-installation.md) |
| Utiliser le portail et les clients natifs | [guide utilisateur](docs/guide-utilisateur.md) |
| Essayer ou exploiter en conteneurs | [Docker et Podman](docs/exploitation/docker.md) |
| Exploiter : annuaires, SSO, coffre-fort, paire de nœuds, sauvegarde, SIEM | [docs/exploitation/](docs/exploitation/) |
| Protection des données : registre, AIPD, information des personnes et du CSE | [docs/conformite/](docs/conformite/README.md) |
| Performances mesurées | [bancs](docs/bancs.md) |
| Tests d'intrusion internes | [docs/securite/](docs/securite/) |

## Contribuer

Les contributions sont bienvenues : lisez [CONTRIBUTING.md](CONTRIBUTING.md) (commits signés selon le DCO, règles de code) et le [code de conduite](CODE_OF_CONDUCT.md). Le développement se fait sur la branche `dev`.

**Une vulnérabilité ne se signale jamais dans un ticket public** : voir [SECURITY.md](SECURITY.md).

## Licence

Ostena est distribué sous la licence [GNU Affero General Public License v3.0 ou ultérieure](LICENSE) (AGPL-3.0-or-later). Toute version modifiée mise à disposition par le réseau doit en offrir le code source à ses utilisateurs : un bastion en service reste ainsi auditable par ceux qui s'en servent.
