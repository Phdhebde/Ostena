# Modèle d'analyse d'impact (AIPD) : bastion d'administration Ostena

> Modèle pré-rempli, structuré comme l'outil PIA de la CNIL (contexte, principes fondamentaux, risques, validation) pour être recopié dans cet outil ou dans le modèle de l'organisme. Ce n'est pas un avis juridique (voir le [README](README.md)). Les mentions `[[…]]` sont à compléter ; les niveaux de gravité et de vraisemblance proposés sont des points de départ à rediscuter avec le DPO, le RSSI et les représentants des personnes concernées.

## 1. Contexte

### 1.1 Vue d'ensemble

**Traitement** : contrôle, traçabilité et enregistrement des accès d'administration aux systèmes d'information par le bastion Ostena (fiche de [registre](registre-des-traitements.md)).

**Responsable de traitement** : `[[organisme]]`. **Sous-traitants** : `[[infogérant, hébergeur du SIEM]]`.

**Enjeux** : les comptes d'administration ouvrent l'accès aux systèmes les plus sensibles ; leur compromission ou leur abus a des conséquences graves pour l'organisme et pour les personnes dont les systèmes administrés traitent les données. Le bastion réduit ce risque (accès nominatifs, limités dans le temps, tracés), mais constitue lui-même un **dispositif de contrôle de l'activité des administrateurs**, qui enregistre ce qu'ils voient et font.

**Référentiels** : RGPD (art. 5, 6, 13, 15, 25, 30, 32, 35) ; Code du travail (L1121-1 : restrictions proportionnées au but recherché ; L1222-4 : information préalable du salarié ; L2312-38 : information-consultation du CSE sur les moyens de contrôle de l'activité) ; recommandations de la CNIL sur la journalisation (conservation de 6 mois à 1 an) et sur la surveillance des salariés ; `[[politique de sécurité de l'organisme, obligations sectorielles]]`.

### 1.2 Données, processus et supports

**Données** : voir l'[inventaire](inventaire-des-donnees.md) (identité, authentification, connexions, contenu des sessions, journal d'audit).

**Cycle de vie** :

1. **Collecte** : création du compte (administrateur, ou synchronisation d'un annuaire LDAPS, ou première connexion par un fournisseur OIDC/SAML, ou annonce SCIM de ce fournisseur) ; connexion (`ostena login` ou portail), avec l'adresse du poste ; demande d'accès éventuelle, avec motif ; ouverture de session par l'agent passerelle.
2. **Enregistrement** : l'agent capte l'écran (RDP, VNC), la sortie du terminal (SSH) ou le journal des requêtes (web) et l'envoie au core par le tunnel mTLS, sans rien écrire sur son disque ; le core chiffre et écrit le fichier en ajout seul, puis le scelle dans la chaîne d'audit.
3. **Consultation** : la personne rejoue ses propres sessions ; le rôle `audit` rejoue toute session (motif obligatoire pour celle d'autrui, tracé dans `recording.viewed`) et lit la chaîne. Une recherche par mots dans ce que les sessions SSH et web ont affiché suit les mêmes règles : ses propres sessions, ou toutes pour le rôle `audit` avec un motif (`recording.searched`, et `recording.excerpt_shown` pour chaque session d'autrui montrée).
4. **Copies** : export SIEM au fil de l'eau ; exports de la chaîne et des époques ; export par personne ; sauvegardes.
5. **Effacement** : purge horaire à l'échéance de `[core.retention]`, scellée (`recording.purged`, `retention.purged`) ; retrait des époques échues de la chaîne par le propriétaire de la base (`audit.epoch_retired`).

**Supports** : serveur Linux du core (`[[nom, localisation]]`) avec PostgreSQL et le répertoire `/var/lib/ostena` ; agents passerelles Windows Server ou Debian (`[[liste]]`) ; postes d'administration (client SSH, RDP, VNC, navigateur) ; SIEM `[[…]]` ; supports de sauvegarde `[[…]]` ; copie de séquestre de la clé maîtresse des enregistrements `[[lieu]]`.

## 2. Principes fondamentaux

### 2.1 Proportionnalité et nécessité

| Question | Réponse proposée | À compléter |
|---|---|---|
| Finalités déterminées, explicites et légitimes ? | Sécurité de l'administration du SI : contrôle d'accès, traçabilité, enquête après incident, preuve (F1 à F4). Pas d'évaluation de la productivité. | `[[exclusions écrites dans la charte]]` |
| Fondement ? | Intérêt légitime (art. 6, 1, f) à sécuriser le SI, obligation de sécurité (art. 32) ; obligation légale (art. 6, 1, c) le cas échéant. | `[[mise en balance : intérêt de l'organisme, attentes raisonnables des administrateurs, garanties ci-dessous]]` |
| Données adéquates, pertinentes et limitées ? | Modèle réduit : ni courriel ni téléphone ; aucune frappe, aucune entrée clavier ou souris, ni leurs instants ; commandes SSH et identifiants inconnus en empreinte HMAC dans la chaîne ; contenu des fichiers transférés et corps des requêtes web non enregistrés. | `[[faut-il enregistrer tous les protocoles et toutes les cibles ? Les droits et règles peuvent limiter l'accès, pas désactiver l'enregistrement]]` |
| Données exactes et à jour ? | Comptes synchronisés avec l'annuaire (renommage suivi, suppression = désactivation, puis effacement après `accounts_days`) ; horodatage par le core, têtes horodatées RFC 3161 en option. | `[[procédure de départ d'un administrateur]]` |
| Durées de conservation ? | Obligatoires en production (`CFG-P034`) ; suggestions 180 jours pour les enregistrements, 365 pour les sessions, la chaîne et les comptes désactivés ; purge automatique et scellée ; facteurs d'authentification supprimés à la désactivation ; gel pour contentieux motivé. | `[[durées retenues et justification]]` ; ce qui reste après l'effacement d'un compte ([limites connues](inventaire-des-donnees.md#limites-connues)) |

### 2.2 Mesures protectrices des droits des personnes

| Question | Réponse proposée | À compléter |
|---|---|---|
| Information des personnes ? | Mention `[core.notice]` sur la page de connexion du portail, en bannière SSH native et par la RD Gateway, avertissement `CFG-W001` tant que le modèle n'est pas personnalisé ; écrans du portail : « l'écran est enregistré, ni le clavier ni la souris ». Notice complète et note au CSE : [textes modèles](information-des-personnes.md), [note CSE](note-cse.md). | Accès natifs RDP et VNC : pas de mention affichée par le bastion, `[[information par la charte ou une note de service]]` |
| Consentement ? | Sans objet (base autre que le consentement). | — |
| Droit d'accès et à la portabilité ? | `ostena audit user-export` : fiche, rôles, droits, demandes, sessions, sceaux des enregistrements, événements de la chaîne, au format JSON ; tracé (`user.data_exported`). Visionnage des enregistrements avec un auditeur. | `[[délai et circuit de réponse]]` |
| Droit de rectification et d'effacement ? | Rectification dans la source d'identités ; effacement à l'échéance. La chaîne d'audit et les enregistrements, preuves scellées, ne se rectifient pas ; l'effacement du compte retire à la chaîne les noms de la personne. | `[[motivation des refus d'effacement anticipé]]` ; pas de suppression de compte dans le produit |
| Droit de limitation et d'opposition ? | Gel pour contentieux (conservation) ; pas d'opposition technique à l'enregistrement d'une session. | `[[procédure]]` |
| Sous-traitance ? | Aucune par l'éditeur du logiciel. | `[[contrats art. 28 : infogérant, SIEM]]` |
| Transferts hors UE ? | Aucun par le logiciel. | `[[SIEM, sauvegardes]]` |

## 3. Risques

### 3.1 Mesures existantes ou prévues

| Mesure | Description | Référence |
|---|---|---|
| Chiffrement des enregistrements | AES-256-GCM par morceaux, une clé par enregistrement enveloppée par la clé maîtresse `core.ssh.recording_key` (credential systemd lié au TPM) ; un fichier copié ou sauvegardé ne se lit pas sans la base et la clé ; obligatoire en production (`CFG-P035`) | [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md) |
| Effacement cryptographique | la purge détruit la clé enveloppée dans la transaction de `recording.purged` (`crypto_erased = true`) | ADR-0035, § 4 |
| Chiffrement des volumes et sauvegardes | LUKS2 pour `/var/lib/ostena` et PostgreSQL ; sauvegardes chiffrées avant de quitter la machine | [installation du core](../exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes) |
| Contrôle d'accès logique | deux facteurs ; sessions de 8 h au plus, liées à la source dans le portail ; rôles `admin`, `policy`, `audit` séparés ; consultation de la session d'autrui réservée à `audit`, motif de 10 à 256 caractères obligatoire (`WEB-E013` sans lui) | [ADR-0022](../adr/0022-pdp-et-roles-d-administration.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md) § 7 |
| Traçabilité des consultations | `recording.viewed` (accordant : rien n'est servi sans lui), `user.data_exported`, `audit.name_hmac_computed`, `audit.exported` | [ADR-0012](../adr/0012-chaine-d-audit-du-core.md) |
| Intégrité de la preuve | chaîne HMAC, têtes signées ECDSA P-256, horodatage RFC 3161, stockage en ajout seul puis immuable, vérification hors ligne sans secret | ADR-0012, [vérification de l'audit](../exploitation/audit-verification.md) |
| Minimisation dans la chaîne | commandes, identifiants inconnus, motifs des demandes en HMAC ; noms, comptes, adresses et motifs par référence, noms dans une table à part, effacés avec le compte | [ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md) |
| Pseudonymisation du SIEM | aucun nom envoyé par défaut ; `core.audit.siem_pseudonym_key` ajoute des pseudonymes à clé, `core.audit.siem_names` les noms en clair `[[réglage retenu]]` | [conservation hors produit](conservation-hors-produit.md) |
| Durées et purge | `[core.retention]`, purge horaire, époques de la chaîne retirées sous le compte propriétaire, jamais par le service | [ADR-0033](../adr/0033-conservation-et-purge.md), [ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md) |
| Cloisonnement | le service n'a aucun droit de suppression sur la chaîne ; l'agent n'a ni base ni enregistrement sur disque ; aucune connexion sortante hors des cibles administrées, des sources d'identités, de l'autorité d'horodatage et du SIEM configurés | [ADR-0011](../adr/0011-socle-du-core-et-postgresql.md) |
| Mesures organisationnelles | `[[charte d'administration, habilitation des auditeurs, revue périodique des consultations, procédure de départ, séquestre de la clé maîtresse]]` | — |

### 3.2 Accès illégitime à des données

| Élément | Proposition |
|---|---|
| Impacts sur les personnes | exposition de l'activité professionnelle détaillée d'un administrateur (horaires, cibles, écrans) ; détournement à des fins disciplinaires hors de la finalité ; exposition des données de tiers et des secrets affichés à l'écran |
| Menaces | auditeur ou administrateur du système qui consulte sans motif légitime ; recherche par mots employée pour surveiller une personne plutôt que pour enquêter sur un incident ; vol du disque ou d'une sauvegarde ; copie des fichiers sur la machine en marche ; SIEM aux droits larges ou conservé longtemps ; export par personne ou enregistrement emporté puis mal protégé |
| Sources de risque | personnel interne habilité (auditeur, administrateur système, infogérant) ; attaquant ayant compromis le core ou le SIEM |
| Mesures | chiffrement par enregistrement et LUKS ; index de recherche sans mots en clair, `[core.search] enabled = false` pour s'en passer ; rôles séparés ; motif obligatoire et tracé ; pseudonymisation du SIEM ; revue des `recording.viewed` et `recording.searched` |
| Risque résiduel | l'administrateur du système du core, qui détient la clé maîtresse sur la machine en marche, peut lire les enregistrements (ADR-0035, conséquences) ; noms en clair dans les enregistrements d'audit antérieurs à la migration 45, jusqu'au retrait de leur époque ; journal du coffre sans terme automatique |
| Gravité | `[[proposition : importante]]` |
| Vraisemblance | `[[proposition : limitée, avec les mesures]]` |

### 3.3 Modification non désirée de données

| Élément | Proposition |
|---|---|
| Impacts sur les personnes | imputation à tort d'une action à un administrateur ; disparition d'une preuve à décharge |
| Menaces | altération d'un enregistrement ou d'un événement par un compte privilégié ; suppression manuelle d'un fichier |
| Sources de risque | administrateur du système ou de la base ; attaquant |
| Mesures | sceau de chaque enregistrement dans la chaîne ; chaîne HMAC, têtes signées et horodatées conservées hors du bastion ; un fichier supprimé ou altéré est une rupture (`AUD-E017`, `AUD-E018`) ; une purge légitime est prouvée par `recording.purged` |
| Risque résiduel | un propriétaire de la base décidé peut désactiver les déclencheurs (ADR-0012) : la rupture reste détectable par les têtes conservées hors du bastion |
| Gravité | `[[proposition : importante]]` |
| Vraisemblance | `[[proposition : négligeable à limitée]]` |

### 3.4 Disparition de données

| Élément | Proposition |
|---|---|
| Impacts sur les personnes | impossibilité de prouver qu'une action n'a pas été faite ; impossibilité de répondre à une demande d'accès |
| Menaces | perte de la clé maîtresse (credential lié au TPM, disparaît avec la carte mère) ; panne disque ; purge trop courte |
| Mesures | copie de séquestre de la clé maîtresse hors du bastion, sous scellé ; sauvegardes chiffrées ; gel pour contentieux ; époques exportées avant retrait, comparées octet pour octet |
| Risque résiduel | sans séquestre, une panne matérielle vaut effacement des enregistrements |
| Gravité | `[[proposition : limitée]]` |
| Vraisemblance | `[[proposition : limitée]]` |

### 3.5 Vue d'ensemble des risques

`[[Cartographie gravité × vraisemblance de l'outil PIA, après mesures.]]`

## 4. Validation

### 4.1 Plan d'action

| Action | Responsable | Échéance |
|---|---|---|
| Personnaliser `[core.notice]` (aucun blanc `[[…]]`, `CFG-W001` absent du journal) | `[[…]]` | avant la mise en service |
| Informer et consulter le CSE ([note](note-cse.md)) | `[[…]]` | avant la mise en service |
| Fixer et justifier `[core.retention]` | `[[…]]` | avant la mise en service |
| Choisir ce que reçoit le SIEM (`siem_pseudonym_key`, `siem_names`) et la durée de conservation du SIEM | `[[…]]` | `[[…]]` |
| Séquestre de la clé maîtresse des enregistrements | `[[…]]` | avant la mise en service |
| Minuterie de retrait des époques échues | `[[…]]` | `[[…]]` |
| Revue périodique des consultations (`recording.viewed`) | `[[…]]` | `[[périodicité]]` |
| Procédure de départ (désactivation le jour même, effacement après `accounts_days`) | `[[…]]` | `[[…]]` |
| Information pour les accès natifs RDP et VNC (charte, note de service) | `[[…]]` | `[[…]]` |

### 4.2 Avis

- **Avis du DPO** : `[[…]]`
- **Avis des personnes concernées ou de leurs représentants** (CSE) : `[[…]]`
- **Décision du responsable de traitement** : `[[…]]`
