# Décisions d'architecture (ADR)

Chaque choix structurant fait l'objet d'un ADR court, au format décrit dans [ADR-0001](0001-format-des-adr.md).

| N° | Titre | Statut |
|----|-------|--------|
| [0001](0001-format-des-adr.md) | Format des ADR | Accepté |
| [0002](0002-chaine-de-build-hors-ligne.md) | Chaîne de build reproductible et hors ligne | Accepté |
| [0003](0003-format-et-validation-de-la-configuration.md) | Format et validation de la configuration | Accepté |
| [0004](0004-format-des-grants.md) | Format des grants | Accepté |
| [0005](0005-perimetre-et-anti-ssrf.md) | Contrôle de périmètre et anti-SSRF | Accepté |
| [0006](0006-framing-passerelle-navigateur.md) | Framing binaire entre la passerelle et le navigateur | Accepté |
| [0007](0007-service-agent-et-plan-de-controle.md) | Service de l'agent passerelle et plan de contrôle local | Accepté |
| [0008](0008-tunnel-agent-core-et-enrolement.md) | Tunnel entre l'agent et le core, et enrôlement | Accepté en partie |
| [0009](0009-choix-cryptographiques.md) | Choix cryptographiques et conformité aux guides ANSSI | Accepté |
| [0010](0010-acces-ssh-natif.md) | Accès SSH natif | Accepté en partie |
| [0011](0011-socle-du-core-et-postgresql.md) | Socle du core et base PostgreSQL | Accepté |
| [0012](0012-chaine-d-audit-du-core.md) | Chaîne d'audit du core | Accepté |
| [0013](0013-applications-web-et-navigateur-isole.md) | Applications web par navigateur isolé (mode 3, amendé par l'ADR-0030) | Proposé |
| [0014](0014-inventaire-minimal-et-decision-d-acces-ssh.md) | Inventaire minimal et décision d'accès SSH du core | Accepté |
| [0015](0015-transport-https-de-l-api-du-core.md) | Transport HTTPS de l'API du core | Accepté |
| [0016](0016-transcripts-des-sessions.md) | Transcripts des sessions (amendé le 2026-12-07 : identifiants inconnus des refus de connexion) | Accepté |
| [0017](0017-signature-des-livrables.md) | Signature des livrables | Accepté |
| [0018](0018-gestionnaire-de-sessions-et-trait-driver.md) | Gestionnaire de sessions de l'agent et trait `Driver` | Accepté |
| [0019](0019-driver-rdp-et-passthrough-navigateur.md) | Driver RDP et passthrough vers le navigateur | Proposé |
| [0020](0020-portail-web-et-passerelle-navigateur.md) | Portail web et passerelle navigateur | Proposé |
| [0021](0021-identites-multi-sources.md) | Identités multi-sources | Proposé |
| [0022](0022-pdp-et-roles-d-administration.md) | PDP compilé en mémoire et rôles d'administration séparés | Accepté en partie |
| [0023](0023-enregistrement-des-sessions-rdp.md) | Enregistrement des sessions RDP | Proposé |
| [0024](0024-paquets-de-l-agent.md) | Paquets de l'agent | Accepté |
| [0025](0025-laboratoire-decrit-en-code.md) | Laboratoire décrit en code | Accepté |
| [0026](0026-fermeture-des-sessions-windows-des-cibles.md) | Fermeture des sessions Windows des cibles RDP | Proposé |
| [0027](0027-images-conteneurs-du-core.md) | Images conteneurs du core et de PostgreSQL | Proposé |
| [0028](0028-rdp-natif-et-rd-gateway.md) | RDP natif et RD Gateway | Accepté |
| [0029](0029-acces-vnc.md) | Accès VNC | Accepté |
| [0030](0030-applications-web-par-proxy-isole.md) | Applications web par proxy isolé | Accepté |
| [0031](0031-fenetres-horaires-et-approbation.md) | Fenêtres horaires et approbation | Proposé |
| [0032](0032-installation-tout-en-un.md) | Installation tout-en-un hors ligne | Accepté |
| [0033](0033-conservation-et-purge.md) | Conservation et purge | Accepté |
| [0034](0034-epoques-de-la-chaine-d-audit.md) | Époques de la chaîne d'audit | Accepté |
| [0035](0035-chiffrement-des-enregistrements.md) | Chiffrement des enregistrements au repos | Accepté |
| [0036](0036-pseudonymes-de-la-chaine-d-audit.md) | Pseudonymes de la chaîne d'audit | Proposé |
| [0037](0037-parcours-du-portail-et-noms-affiches.md) | Parcours du portail et noms affichés | Accepté |
| [0038](0038-coffre-fort.md) | Coffre-fort séparé | Proposé |
| [0039](0039-approbations-multiples-et-tickets.md) | Approbations multiples, tickets, accès d'urgence | Proposé |
| [0040](0040-historique-des-droits.md) | Historique des droits, départs automatiques par SCIM, revue des droits | Proposé |
| [0041](0041-haute-disponibilite.md) | Haute disponibilité | Proposé |
| [0042](0042-fermes-rds.md) | Fermes RDS et redirection par le Connection Broker | Proposé |
| [0043](0043-sauvegarde-et-restauration.md) | Sauvegarde et restauration | Proposé |
| [0044](0044-signatures-durables-hybrides.md) | Signatures durables en double signature | Proposé |
| [0045](0045-supervision-des-sessions-en-direct.md) | Supervision des sessions en direct | Proposé |
| [0046](0046-recherche-dans-l-historique.md) | Recherche dans l'historique des sessions | Accepté |
| [0047](0047-ostena-fournisseur-d-identite.md) | Ostena fournisseur d'identité pour les applications web | Accepté |
| [0048](0048-remoteapp.md) | Une application publiée au lieu du bureau (RemoteApp) | Proposé |
| [0049](0049-acces-aux-parcs-windows-existants.md) | Accès aux parcs Windows existants (LAPS, RD Gateway en amont, Entra ID) | Proposé |
| [0050](0050-appliance.md) | Appliance | Proposé |
| [0051](0051-metriques.md) | Métriques | Proposé |
| [0052](0052-administration-des-personnes-et-des-droits.md) | Administration des personnes et des droits dans le portail | Accepté |
| [0053](0053-administration-des-passerelles.md) | Administration des passerelles dans le portail | Accepté |
| [0054](0054-administration-des-destinations.md) | Administration des destinations dans le portail | Accepté |
| [0055](0055-journal-coffre-et-vue-d-ensemble.md) | Journal, gardien des mots de passe et vue d'ensemble dans le portail | Accepté |
| [0056](0056-parcours-de-bout-en-bout.md) | Un parcours du portail compris sans aide, de l'accueil à l'administration | Accepté |
| [0057](0057-droits-d-administration-en-detail.md) | Droits d'administration en détail : par action, par groupe, pour un temps | Accepté |
| [0058](0058-longues-listes.md) | Longues listes : le core cherche, filtre et découpe | Accepté |
| [0059](0059-coffre-dans-le-portail.md) | Le coffre dans le portail : suivre les comptes, changer un mot de passe maintenant | Accepté |
| [0060](0060-page-securite-et-tableau-de-bord-vivant.md) | Page Sécurité : où en est-on, qui avait accès à quoi, rapport à imprimer ; sessions en cours dessinées au tableau de bord | Accepté |
| [0061](0061-fenetre-de-l-agent-windows.md) | Fenêtre de l'agent Windows et fichier d'invitation | Accepté |
| [0062](0062-machine-de-la-passerelle.md) | Ouvrir la machine de la passerelle : réglage `own_host`, refusé par défaut, accordé par le core et par la machine | Accepté |
| [0063](0063-mise-a-jour-des-agents-depuis-le-portail.md) | Mise à jour des agents depuis le portail : fichier signé, installateur séparé, retour arrière | Accepté |
| [0064](0064-reseau-d-origine.md) | Limiter un accès à son réseau d'origine : réseaux nommés, refus `POL-E008`, adresse effacée à la fermeture | Accepté |
| [0065](0065-site-vitrine-et-documentation.md) | Site vitrine et documentation : Astro, une seule source, GitHub Pages | Accepté |
| [0066](0066-alertes-hors-du-portail.md) | Alertes hors du portail : e-mail, Teams et webhook, lues dans la chaîne d'audit, sans nom par défaut | Accepté |
| [0067](0067-decouverte-dans-l-annuaire.md) | Découverte des machines et des comptes à privilèges dans l'annuaire : lue à la demande, jamais écrite, rien gardé en base | Accepté |
| [0068](0068-exigences-et-fermes-dans-le-portail.md) | Double accord, supervision exigée et fermes RDS dans le portail : permission `requirements.manage`, séparée de qui répond aux demandes | Accepté |
