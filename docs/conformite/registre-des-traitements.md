# Fiche de registre : bastion d'administration Ostena

> Modèle de fiche du registre des activités de traitement (RGPD, art. 30, 1), à compléter par le responsable de traitement. Ce n'est pas un avis juridique (voir le [README](README.md)). Les mentions entre `[[…]]` sont à remplir ; le reste décrit le logiciel tel qu'il est sur la branche `dev` du 2026-12-22 et doit être ajusté à vos réglages réels.

## Identification

| Rubrique | Contenu |
|---|---|
| Nom du traitement | Contrôle et traçabilité des accès d'administration aux systèmes d'information (bastion Ostena) |
| Responsable de traitement | `[[raison sociale, adresse, représentant]]` |
| Délégué à la protection des données | `[[nom ou service, coordonnées]]` |
| Responsables conjoints | `[[le cas échéant]]` |
| Sous-traitant(s) | `[[infogérant qui exploite le bastion, le cas échéant ; hébergeur du SIEM ; aucun pour le logiciel lui-même, installé sur site et sans connexion vers son éditeur]]` |
| Date de création / mise à jour | `[[date]]` |
| Version du logiciel | `[[version d'Ostena déployée]]` |

## Finalités

Finalité principale : sécuriser l'administration des systèmes d'information en contrôlant, en traçant et en enregistrant les accès privilégiés.

Sous-finalités (codes de l'[inventaire](inventaire-des-donnees.md#légende)) :

- **F1** authentifier les administrateurs, décider de leurs accès (droits limités dans le temps, fenêtres horaires) et ouvrir les sessions vers les cibles ;
- **F2** tenir un journal d'audit scellé et vérifiable des connexions, décisions et actions d'administration, pour détecter les incidents et en apporter la preuve ;
- **F3** enregistrer les sessions (image de l'écran, texte du terminal, journal des requêtes web) pour l'enquête après incident et la preuve des opérations ;
- **F4** gérer les comptes, rôles, droits, demandes d'accès et leur approbation.

Exclusions à inscrire dans la fiche et la charte : le dispositif n'a pas pour finalité l'évaluation de la productivité ou du comportement des personnes ; les enregistrements ne sont consultés qu'en cas d'incident, de contrôle de sécurité ou de demande de la personne `[[à adapter]]`.

## Base légale

`[[à choisir avec le DPO]]`. Suggestion : intérêt légitime de l'organisme à assurer la sécurité de son système d'information (art. 6, 1, f, et art. 32), ou obligation légale (art. 6, 1, c) si un texte impose à l'organisme la traçabilité des accès d'administration. Mettre en balance l'intérêt légitime et les droits des personnes dans l'[AIPD](modele-aipd.md).

## Catégories de personnes concernées

- administrateurs internes utilisateurs du bastion ;
- prestataires et intervenants extérieurs qui administrent par le bastion ;
- auditeurs, approbateurs et administrateurs du bastion lui-même ;
- personnes dont les données s'affichent à l'écran pendant une session enregistrée (usagers, clients, salariés) : données incidentes, non recherchées.

## Catégories de données

Détail champ par champ : [inventaire](inventaire-des-donnees.md).

- identification : identifiant de connexion, nom d'affichage, identifiant interne, identifiant dans l'annuaire ou chez le fournisseur d'identité, nom annoncé par SCIM (`userName`, souvent une adresse de courriel), DN ;
- authentification : empreinte de mot de passe, secret TOTP chiffré, clés publiques WebAuthn, historique d'échecs et de verrouillage ;
- vie professionnelle : rôles, groupes, droits, demandes d'accès et motifs ;
- connexion : adresses IP des postes, dates et durées des sessions, cibles et comptes utilisés, volumes échangés ;
- contenu des sessions : image de l'écran (RDP, VNC), sortie du terminal et commandes `exec` (SSH), chemins des requêtes (applications web) ;
- journal d'audit : événements horodatés, motifs de consultation et de gel.

Données sensibles (art. 9) : aucune n'est collectée en tant que telle ; elles peuvent apparaître à l'écran d'une session enregistrée si les systèmes administrés en traitent. `[[à évaluer selon les cibles]]`

## Destinataires

| Destinataire | Données | Fondement de l'accès |
|---|---|---|
| La personne elle-même | ses sessions et enregistrements (portail), ses demandes, l'export de ses données | droit d'accès |
| Comptes du rôle `audit` | chaîne d'audit, sessions, enregistrements (motif tracé pour la session d'autrui), export par personne | `[[fonction : RSSI, équipe sécurité]]` |
| Comptes du rôle `admin` | comptes, groupes, inventaire | `[[fonction]]` |
| Comptes du rôle `policy` | règles, droits, demandes d'accès à approuver | `[[fonction]]` |
| Administrateurs du système du bastion | accès technique à la machine et à la base | `[[équipe d'exploitation, sous-traitant]]` |
| SIEM de l'organisme | copie de la chaîne d'audit, sans les noms, sauf si `core.audit.siem_names` est activé `[[préciser]]` | `[[centre opérationnel de sécurité]]` |
| Sources d'identités | identifiant présenté à la connexion (annuaire LDAPS, fournisseur OIDC/SAML, serveur RADIUS) | authentification |
| Autorités | sur réquisition | `[[le cas échéant]]` |

Les rôles `audit` d'une part, `admin` et `policy` d'autre part, ne se cumulent pas sur un même compte, sauf accord explicite, écrit dans l'audit ([ADR-0052](../adr/0052-administration-des-personnes-et-des-droits.md)), ou dérogation générale justifiée (`core.admin.allow_role_cumulation`, `CFG-P023`).

## Transferts hors de l'Union européenne

Aucun par le logiciel (fonctionnement sur site, hors ligne). `[[À vérifier pour le SIEM, les sauvegardes et les fournisseurs d'identité externes.]]`

## Durées de conservation

Réglées dans `[core.retention]` ([ADR-0033](../adr/0033-conservation-et-purge.md)) ; le core refuse de démarrer en production sans elles.

| Données | Réglage | Valeur retenue | Suggestion |
|---|---|---|---|
| Enregistrements des sessions | `recordings_days` (1 à 1095) | `[[…]]` | 180 jours |
| Sessions, grants, sessions de connexion et du portail | `sessions_days` (1 à 1095) | `[[…]]` | 365 jours |
| Chaîne d'audit | `audit_days` (30 à 3650, au moins les deux autres), appliqué par époques de `core.audit.epoch_days` jours | `[[…]]` | 365 jours (plus une époque, 30 jours par défaut, et le délai de retrait) |
| Demandes d'accès et motifs, historique des droits | purge automatique après `sessions_days` | `[[durée]]` | — |
| Comptes, droits | `accounts_days` (1 à 3650) après la désactivation ; effacement anticipé par `ostena core user erase` | `[[…]]` | 365 jours |
| Facteurs d'authentification (mot de passe, TOTP, clés WebAuthn) | supprimés à la désactivation du compte, 72 heures après si l'annuaire ne fait que ne plus le montrer | — | — |
| Répertoires des noms de la chaîne (`--names`) | hors produit | `[[…]]` | le plus court possible, détruits avant les exports |
| Journal du coffre | sans terme automatique | `[[…]]` | à fixer ([inventaire](inventaire-des-donnees.md)) |
| Exports de la chaîne et époques retirées | hors produit | `[[…]]` | à fixer, par exemple la durée de prescription utile à la preuve |
| SIEM | hors produit | `[[…]]` | au plus la durée de la chaîne, pseudonymisé ([conservation hors produit](conservation-hors-produit.md)) |
| Sauvegardes | hors produit | `[[…]]` | bornent la durée réelle de l'effacement cryptographique |

Exception : une session gelée pour contentieux (`ostena core retention hold add <session> --reason <motif>`) est conservée, avec les comptes qu'elle désigne, jusqu'au retrait du gel, motif tracé dans la chaîne.

## Mesures de sécurité (art. 32)

Résumé ; détail dans les [réglages recommandés](reglages-recommandes.md) et l'[AIPD](modele-aipd.md#3-risques).

- **Accès** : authentification à deux facteurs (TOTP, WebAuthn, RADIUS), sessions de 8 h au plus, droits nominatifs limités dans le temps, rôles séparés, consultation des enregistrements tracée et motivée.
- **Chiffrement** : enregistrements chiffrés par enregistrement (AES-256-GCM, clé maîtresse en credential systemd liée au TPM) ; volume chiffré LUKS pour `/var/lib/ostena` et la base ; sauvegardes chiffrées ; flux en TLS 1.3 (tunnel des agents, portail, SIEM).
- **Minimisation** : aucune frappe ni entrée enregistrée ; commandes SSH, identifiants inconnus et motifs des demandes en empreinte HMAC dans la chaîne ; noms, comptes, adresses et motifs hors de la chaîne et de l'export SIEM, effaçables avec le compte.
- **Intégrité et traçabilité** : chaîne d'audit scellée (HMAC, têtes signées, horodatage RFC 3161), stockage en ajout seul, vérification hors ligne (`ostena audit verify`).
- **Effacement** : purge horaire à échéance, scellée (`recording.purged`) ; destruction de la clé de l'enregistrement dans la même transaction (effacement cryptographique).

## Droits des personnes

| Droit | Moyen |
|---|---|
| Information (art. 13) | mention `[core.notice]` sur la page de connexion, en bannière SSH et par la RD Gateway ; notice complète et charte ([textes modèles](information-des-personnes.md)) |
| Accès (art. 15) | `ostena audit user-export <nom> --out <fichier>` par un auditeur ; visionnage des enregistrements avec un auditeur, dans le portail |
| Rectification (art. 16) | nom d'affichage et état du compte : dans la source d'identités ou par l'administrateur ; la chaîne d'audit, preuve scellée, ne se modifie pas |
| Effacement (art. 17) | à l'échéance des durées ; compte désactivé effacé sans attendre par `ostena core user erase <nom> --reason <motif>` (tracé, sans le nom), ce qui retire aussi ses noms à la chaîne d'audit ; pas de suppression anticipée des données de preuve tant que la finalité de sécurité le justifie `[[à motiver]]` |
| Limitation, opposition (art. 18, 21) | `[[procédure de l'organisme]]` ; l'opposition à l'enregistrement d'une session d'administration n'est en général pas compatible avec la finalité de sécurité `[[à apprécier]]` |
| Point de contact | `[[adresse du DPO]]` |

## AIPD

`[[réalisée le …, référence …]]` — voir le [modèle d'AIPD](modele-aipd.md). La liste de la CNIL des traitements pour lesquels une analyse d'impact est requise vise notamment la surveillance constante de l'activité des employés : un bastion qui enregistre les sessions en relève vraisemblablement.
