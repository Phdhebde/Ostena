# Dossier de conformité (RGPD) pour l'exploitant

Ce dossier aide l'organisme qui déploie Ostena à tenir ses obligations de protection des données. Il répond à l'écart E7 (et en partie E9) du lot RGPD du [plan M3](../plan-m3.md#lot-rgpd--protection-des-données-dès-la-conception-et-par-défaut).

> **Ce n'est pas un avis juridique.** Ces documents décrivent ce que le logiciel traite et ce qu'il permet de régler, à la date de la branche `dev` indiquée plus bas. Les bases légales, les durées, les destinataires et l'appréciation des risques sont des **suggestions** : ils reviennent au responsable de traitement, avec son délégué à la protection des données (DPO), son service juridique et, le cas échéant, ses représentants du personnel. Le projet Ostena n'est ni responsable de traitement ni sous-traitant des données d'un déploiement : il fournit un logiciel installé et exploité sur site, sans aucune connexion vers le projet.

## Qui fait quoi

- **Responsable de traitement** : l'organisme qui installe Ostena et décide de ses réglages (durées, sources d'identités, export SIEM, rôles). C'est lui qui tient le registre, mène l'AIPD, informe les personnes et le CSE.
- **Sous-traitant** éventuel : un prestataire qui exploite le bastion pour le compte de l'organisme (infogérance). Son contrat doit reprendre l'article 28 du RGPD ; ce dossier peut lui servir d'annexe technique.
- **Personnes concernées** : les utilisateurs du bastion (administrateurs internes et prestataires), les auditeurs, les approbateurs, et toute personne dont les données apparaissent à l'écran des sessions enregistrées.

## Contenu

| Document | Usage |
|---|---|
| [inventaire-des-donnees.md](inventaire-des-donnees.md) | chaque donnée personnelle traitée : champ, table ou fichier, finalité, base légale suggérée, durée par défaut, destinataires, protection |
| [registre-des-traitements.md](registre-des-traitements.md) | fiche de registre (RGPD, art. 30) pré-remplie, à compléter |
| [modele-aipd.md](modele-aipd.md) | modèle d'analyse d'impact (art. 35) au plan de l'outil PIA de la CNIL : contexte, principes fondamentaux, risques, validation |
| [information-des-personnes.md](information-des-personnes.md) | textes modèles d'information (art. 13) : mention courte de `[core.notice]` et notice complète |
| [note-cse.md](note-cse.md) | modèle de note d'information-consultation du comité social et économique |
| [reglages-recommandes.md](reglages-recommandes.md) | configuration et procédures qui protègent les données par défaut : durées, chiffrement, pseudonymisation SIEM, motif de rejeu, droit d'accès, époques |
| [conservation-hors-produit.md](conservation-hors-produit.md) | ce qui sort du bastion et suit les règles de l'exploitant : SIEM, exports, sauvegardes, journaux système |

## Ce que le produit garantit, et ce qu'il ne garantit pas

Garanti par le logiciel (vérifiable dans le code et les ADR cités) :

- **sessions, enregistrements, demandes d'accès et journal conservés pour une durée choisie** en production (les comptes et leurs droits n'en ont pas encore, voir plus bas) : sans `[core.retention]`, le core refuse de démarrer (`CFG-P034`, [ADR-0033](../adr/0033-conservation-et-purge.md)) ;
- **enregistrements chiffrés au repos**, une clé par enregistrement, effacement cryptographique à la purge (`CFG-P035` en production, [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md)) ;
- **information** sur la page de connexion du portail en bannière SSH native et par la RD Gateway (`[core.notice]`, avertissement `CFG-W001` tant que le modèle n'est pas personnalisé) ;
- **aucune frappe** enregistrée en SSH, ni clavier ni souris en RDP et VNC ; commandes SSH et identifiants inconnus en empreinte HMAC dans la chaîne d'audit ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md)) ;
- **consultation des enregistrements** réservée à la personne elle-même et au rôle `audit`, tracée (`recording.viewed`), avec un motif obligatoire pour la session d'autrui ;
- **droit d'accès** outillé (`ostena audit user-export`, tracé par `user.data_exported`) ;
- **sessions en cours** visibles du rôle `supervisor`, qui peut écrire à la personne, observer sa session (elle en est avertie) et la couper ; chaque acte est tracé, avec sa raison ([ADR-0045](../adr/0045-supervision-des-sessions-en-direct.md)) ;
- **accès passés** consultables par le rôle `audit` seulement, consultation tracée (`ostena audit access-at`, page Sécurité du portail, `access_history.read`, [ADR-0040](../adr/0040-historique-des-droits.md)) ;
- **effacement des comptes** : facteurs supprimés à la désactivation, compte effacé après `accounts_days` ou par `ostena core user erase` ([ADR-0033](../adr/0033-conservation-et-purge.md), § 7) ;
- **aucun nom dans la chaîne d'audit** : des références, dont les noms s'effacent avec le compte ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)) ; les enregistrements antérieurs à la migration 45 gardent les leurs jusqu'au retrait de leur époque ;
- **export SIEM sans nom** par défaut ; noms en clair sur option explicite (`core.audit.siem_names`).

Non couvert aujourd'hui (voir « Limites connues » de l'[inventaire](inventaire-des-donnees.md#limites-connues)) : mention d'information dans les clients RDP directs et VNC (ces protocoles ne le permettent pas), terme automatique du journal du coffre.

## Mise à jour

Ce dossier reflète la branche `dev` du 2026-12-22 (migrations jusqu'à 28). Toute PR qui ajoute une table, un champ d'audit, un enregistrement ou une sortie de données met à jour l'[inventaire](inventaire-des-donnees.md) (définition de « terminé », point 6 du `CLAUDE.md` : documentation à jour).
