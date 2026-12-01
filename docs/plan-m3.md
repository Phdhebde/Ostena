# Plan du jalon M3 : MVP pilote

Ce document découpe le jalon M3 en PR. Il sera complété au lancement du jalon ; pour l'instant, il ne contient que le lot de protection des données personnelles, décidé avant ce lancement. Comme pour le [plan M2](plan-m2.md), la colonne « État » fait foi.

## Lot RGPD : protection des données dès la conception et par défaut

### Pourquoi

Un bastion qui enregistre les sessions des administrateurs est un dispositif de contrôle de leur activité. Le produit ne peut pas être « conforme » à la place de l'organisation qui le déploie (le responsable de traitement), mais il doit lui permettre de l'être et l'y pousser par défaut (RGPD, art. 25). Une évaluation de la branche `dev` du 2026-12-01 confronte Ostena au RGPD (art. 5, 13, 15, 17, 25, 30, 32, 35), aux recommandations de la CNIL (journalisation, surveillance des salariés, sécurité des données) et au Code du travail (L1121-1, L1222-4, L2312-38).

Déjà en place, à garder : modèle de données réduit (ni courriel ni téléphone), aucune entrée clavier, souris ou tactile enregistrée en RDP ([ADR-0023](adr/0023-enregistrement-des-sessions-rdp.md) § 4), commandes SSH en HMAC seulement ([ADR-0016](adr/0016-transcripts-des-sessions.md)), rôle `audit` séparé ([ADR-0022](adr/0022-pdp-et-roles-d-administration.md)), consultation des enregistrements réservée et tracée (`recording.viewed`), flux SSO purgés après une heure.

### Écarts

| Écart | Constat | Preuve |
|---|---|---|
| E1 | Aucune durée de conservation, aucune purge : transcripts et enregistrements jamais supprimés, chaîne d'audit en ajout seul sans rotation, tables de sessions jamais purgées | [audit-verification.md](exploitation/audit-verification.md) (« Rétention »), [ADR-0012](adr/0012-chaine-d-audit-du-core.md) (ajout seul) |
| E2 | Information incomplète des personnes enregistrées : le bureau RDP du portail annonce une session « journalisée » alors que l'écran est enregistré ; aucune mention sur la page de connexion ; aucune bannière en SSH natif | `portal/src/locales/fr.ts` (`desktop.open`) |
| E3 | Enregistrements et transcripts non chiffrés au repos sur le core | ADR-0016, ADR-0023 |
| E4 | Identifiant inconnu écrit en clair dans la chaîne d'audit (souvent un mot de passe tapé dans le mauvais champ) | `crates/ostena-core/src/authn.rs`, `refusal_event` |
| E5 | Pas d'export des données d'une personne (droit d'accès, art. 15) | `ostena core audit export` exporte toute la chaîne |
| E6 | Noms et noms d'affichage en clair dans la chaîne immuable | champs `name`, `display_name` |
| E7 | Aucune documentation de conformité pour l'exploitant : inventaire des données, fiche de registre, modèle d'AIPD, texte d'information, note pour le CSE | aucune occurrence dans `docs/` |
| E8 | Consultation de l'enregistrement d'autrui sans motif | ADR-0023 § 7 |
| E9 | Export SIEM : conservation hors du produit, champs nominatifs | ADR-0012, lot L6 |

### Découpage

| PR | Branche | Écart | Contenu | ADR | Dépend de | État |
|----|---------|-------|---------|-----|-----------|------|
| R1 | `m3/privacy-notice` | E2 | Message exact du bureau RDP (« l'écran est enregistré ») ; mention d'information configurable (`[core.notice]`, FR/EN) sur la page de connexion et en bannière SSH native (`SSH_MSG_USERAUTH_BANNER`) ; avertissement au démarrage en production si le texte modèle n'est pas personnalisé. | — | — | à faire |
| R2 | `m3/unknown-login-hmac` | E4 | Pour un nom inconnu, `login.refused` ne porte que la longueur et un HMAC sous une clé du core, comme les commandes SSH. | 0016 (amendement) | — | à faire |
| R3 | `m3/retention` | E1 | `[core.retention]` (`recordings_days`, `audit_days`, `sessions_days`) ; purge des tables opérationnelles ; purge des enregistrements échus scellée par `recording.purged`, reconnue par `ostena audit verify --transcripts` ; gel pour contentieux, avec motif, journalisé. | à numéroter | — | à faire |
| R4 | `m3/audit-epochs` | E1 | Époques de la chaîne d'audit : clôture par une tête signée et horodatée, export, retrait en bloc sous le compte propriétaire de la base (le rôle du service reste sans `DELETE`), époque suivante liée à la tête de clôture. Reprend le point « Troncature sous la dernière tête » de [points-a-trancher.md](points-a-trancher.md). | à numéroter | R3 | à faire |
| R5 | `m3/recording-encryption` | E3 | Chiffrement AES-256-GCM par morceaux de chaque enregistrement (`ostena-crypto`), clé par enregistrement enveloppée par une clé du core (systemd-creds lié au TPM) ; sceau sur le chiffré, vérification sans la clé ; effacement cryptographique. Mesure de l'empreinte et de la latence. | à numéroter | — | à faire |
| R6 | `m3/user-export` | E5 | `ostena core user export <nom>` : fiche, rôles, droits, sessions, événements de la personne, liste des enregistrements avec empreintes ; export tracé (`user.data_exported`), réservé au rôle `audit`. | — | R3 | à faire |
| R7 | `m3/privacy-docs` | E7, E9 | `docs/conformite/` : inventaire des données (champ, finalité, durée par défaut, destinataires), fiche de registre (art. 30), modèle d'AIPD au format de l'outil PIA de la CNIL, texte modèle d'information, note pour le CSE, réglages recommandés ; conservation dans le SIEM. | — | R1, R3, R5 | à faire |
| R8 | `m3/replay-reason` | E8, E9 | Motif obligatoire pour rejouer la session d'un autre, écrit dans `recording.viewed` ; export SIEM pseudonymisé en option. | — | — | à faire |
| R9 | `m3/audit-pseudonyms` | E6 | Identifiant stable seul dans la chaîne, noms résolus depuis une table modifiable à l'affichage et à l'export ; table jointe à l'export, signée à part. | à numéroter | R4 | selon décision |

### Décisions à prendre au lancement du jalon

Voir [points-a-trancher.md](points-a-trancher.md), section « Jalon M3 — Protection des données (RGPD) ».

### Critère de sortie

Un déploiement en mode production ne conserve aucune donnée personnelle sans durée choisie, informe les personnes enregistrées sur chaque canal (portail, SSH natif, RDP natif quand il existe), chiffre les enregistrements au repos, et livre à l'exploitant le dossier `docs/conformite/` pour son registre et son AIPD.
