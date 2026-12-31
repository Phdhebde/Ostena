# Plan de la version 1.1

Ce document découpe la version 1.1 en PR. Il est tenu à jour à chaque PR fusionnée : la colonne « État » fait foi. Le jalon M5 est terminé ([plan M5](plan-m5.md), [dossier de preuves](demo-m5.md)).

## Objectif

Quatre manques constatés à l'usage, dans l'ordre où ils sont traités :

1. **Réseau d'origine.** Un accès peut n'être ouvert que depuis certains réseaux : le poste d'un prestataire depuis son site, un compte sensible depuis le réseau d'administration.
2. **Alertes hors du portail.** Une demande qui attend, une passerelle muette, un accès d'urgence arrivent par e-mail, dans Teams ou dans un autre outil, sans que quelqu'un garde le portail ouvert.
3. **Découverte.** L'administrateur choisit ses machines et leurs comptes dans une liste lue dans son annuaire, au lieu de les saisir.
4. **Réglages restés en ligne de commande.** Le double accord, la supervision exigée et les fermes RDS se règlent dans le portail.

**Critères de sortie.**

1. Un accès limité à un réseau est refusé depuis un autre, même par une session reprise ou un jeton déjà signé, et la personne lit pourquoi.
2. Une alerte part en moins d'une minute, n'est ni perdue ni répétée après un redémarrage du core, et ne contient aucun secret.
3. 5 000 machines sont lues dans un annuaire et les destinations choisies sont créées en une action ; l'annuaire n'est jamais écrit.
4. Aucun réglage courant ne demande plus la ligne de commande.
5. Les quatre fonctions tournent sur l'environnement de test complet, hors ligne, sans dépendance nouvelle.

Hors périmètre : bases de données avec journal des requêtes (version 1.2), Kubernetes (plus tard).

## Ce que l'existant impose

| Constat | Conséquence |
|---|---|
| Le PDP est seul juge d'un accès et n'alloue rien ([ADR-0022](adr/0022-pdp-et-roles-d-administration.md)) | Le réseau est une condition de la règle, compilée comme les fenêtres horaires ([ADR-0031](adr/0031-fenetres-horaires-et-approbation.md)) |
| Une session en cours est réévaluée à chaque changement de politique | L'adresse de la demande est gardée tant que la session vit, puis effacée |
| Le core n'écrit aujourd'hui à personne ; l'export SIEM suit la chaîne d'audit et retient sa position | Les alertes suivent la même chaîne, avec leur propre position |
| Les annuaires sont lus par un compte de service en lecture seule ([ADR-0021](adr/0021-identites-multi-sources.md)) | La découverte emprunte la même connexion, sans droit nouveau |
| Les exigences d'accord et de supervision ont déjà leurs tables ([ADR-0039](adr/0039-approbations-multiples-et-tickets.md), [ADR-0045](adr/0045-supervision-des-sessions-en-direct.md)) | Il manque les routes, les permissions et les pages, pas le mécanisme |

## Règles de travail

Celles de M5 : une PR par ligne, base `dev`, fusion quand `ci-ok` est vert, `dev` dans `main` avec l'accord du mainteneur du projet. Une fonction nouvelle est coupée ou sans effet tant qu'un administrateur ne la règle pas.

## Découpage

| PR | Nom | Contenu | ADR | Migration | État |
|----|-----|---------|-----|-----------|------|
| 1 | `origin-network` | Réseaux nommés, condition d'une règle, refus `POL-E008`, catalogue, portail et ligne de commande. | 0064 | 0068 | fusionnée (#287) |
| 2 | `alerts` | Destinations d'alerte (e-mail, Teams, webhook), choix des événements, essai d'envoi, reprise. | 0066 | 0069 | fusionnée (#288) |
| 3 | `directory-discovery` | Machines et comptes à privilèges lus dans l'annuaire, création en nombre. | 0067 | — | fusionnée (#289) |
| 4 | `portal-requirements` | Double accord, supervision exigée et fermes RDS dans le portail. | 0068 | 0070 | fusionnée (#290) |
| 5 | `v1-1-trial` | Essai de bout en bout, guides, captures. | — | — | fusionnée (#291) ; la version est dans `main` depuis le 2026-12-31 (#292) |
