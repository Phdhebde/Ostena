# Dossier de preuves de la version 1.1

Ce document reprend les critères de sortie du [plan](plan-v1.1.md) et donne pour chacun ce qui a été joué. Les états sont ceux du [dossier M5](demo-m5.md) : **prouvé**, **partiel**, **non tenu**, **non mesuré**. `tests/docs/demo-refs.sh` vérifie que chaque test cité existe.

**Rien n'a été joué contre un vrai Active Directory, un vrai canal Teams, une vraie messagerie du commerce ni une vraie ferme RDS.** Les annuaires et les serveurs des essais sont des programmes de test.

| Critère | État | Preuves | Ce qui n'est pas prouvé |
|---|---|---|---|
| **V11-1** | **partiel** | un accès lié à un réseau est refusé d'ailleurs (`POL-E008`), et une session en cours est jugée de nouveau quand la règle change : `crates/ostena-core/tests/access.rs::an_access_bound_to_a_network_is_refused_from_elsewhere` ; une session du portail ne se reprend pas depuis un autre réseau : `crates/ostena-core/tests/web_gateway.rs::a_session_is_not_resumed_from_another_network` ; dans le portail : `portal/e2e/tests/rights.spec.ts` (job `portal-e2e`) | **un grant natif déjà signé ouvre depuis un autre poste pendant 60 s**, une seule fois ; un poste derrière une traduction d'adresses se confond avec ses voisins ([ADR-0064](adr/0064-reseau-d-origine.md)) |
| **V11-2** | **partiel** | rien n'est perdu après un échec : `crates/ostena-core/tests/alerts.rs::a_failure_is_said_once_and_nothing_is_lost` ; ni nom ni secret, envoi signé : `crates/ostena-core/tests/alerts.rs::a_webhook_hears_what_waits_signed_and_without_names` ; jamais en clair : `crates/ostena-core/tests/alerts.rs::a_mail_never_leaves_in_clear` | après un arrêt brutal entre l'envoi et l'écriture de la position, **un message peut partir deux fois** ([ADR-0066](adr/0066-alertes-hors-du-portail.md)) ; Teams et Microsoft 365 non joués |
| **V11-3** | **partiel** | 5 000 machines lues et cherchées : `crates/ostena-core/tests/discovery.rs::five_thousand_machines_are_read_and_searched` ; choisies puis créées : `portal/e2e/tests/discovery.spec.ts` | création en nombre jouée sur quelques machines, 500 au plus par action ; aucun vrai domaine |
| **V11-4** | **prouvé** | exigences et fermes : `crates/ostena-core/tests/web_pg.rs::the_requirements_and_the_farms_are_set_from_the_portal`, `portal/e2e/tests/requirements.spec.ts` | session réelle vers une ferme réglée depuis le portail |
| **V11-5** | **partiel** | aucune dépendance nouvelle ; construction sans réseau : job `offline-build` ; image et environnement de test : job `docker` | les quatre fonctions sont jouées par `portal-e2e`, contre un core et une base réels, mais pas dans l'environnement Docker complet |

Les critères, dans l'ordre du plan : **V11-1** réseau d'origine ; **V11-2** alertes en moins d'une minute, ni perdues ni répétées, sans secret ; **V11-3** 5 000 machines et création en une action ; **V11-4** plus de réglage courant en ligne de commande ; **V11-5** environnement complet, hors ligne, sans dépendance nouvelle.

## Mesures

Machine de développement partagée, binaire de développement, 2026-12-30.

| Mesure | Résultat |
|---|---|
| Décision d'accès avec un réseau, p99 | 1,07 µs, aucune allocation |
| Lecture de 5 000 machines d'un annuaire de test | 0,28 s |
| Une page de cette liste | 7 ms |
| Portail complet, compressé | 406 Ko (seuil 440) |

## Ce qui reste à jouer sur de vrais serveurs

1. Lire un domaine Active Directory et ajouter quelques machines.
2. Recevoir une alerte par la messagerie de l'organisme, puis dans un canal Teams avec le chiffrement classique.
3. Ouvrir une session à travers une ferme RDS réglée depuis la fiche de la destination.
