# ADR-0037 : Parcours du portail et noms affichés

- **Statut** : Accepté (parcours validé sur maquettes par le mainteneur du projet le 2026-12-22)
- **Date** : 2026-12-22
- **Complète** : ADR-0014 (inventaire), ADR-0020 (portail web), ADR-0031 (demandes d'accès)

## Contexte

Le portail livré avec M2 et M3 est construit comme une console d'administration : un tableau de ressources et de comptes, un onglet par fonction, des noms techniques partout. La cible est plus large : toute personne qui doit se connecter à distance, souvent plusieurs fois par jour, sans connaître l'inventaire.

Contraintes : CSP stricte sans script ni style en ligne (ADR-0020), aucune nouvelle dépendance, budgets de 400 Ko au total et de 150 Ko pour la page de connexion, WCAG 2.1 AA, fonctionnement hors ligne.

## Décision

### 1. Un parcours centré sur la destination

- L'accueil montre des **destinations** (une par couple compte et ressource), les dernières utilisées d'abord, avec une recherche. Un clic ouvre la session.
- Le **passage** : à l'ouverture, une couverture plein écran nomme la destination et anime l'anneau du logo pendant que le client et la session se préparent. L'animation n'allonge jamais l'attente : la session s'affiche dès qu'elle est prête. `prefers-reduced-motion` coupe les animations.
- Pendant la session, une **pastille** dans une bande de 64 px au-dessus du bureau donne le nom, le temps restant et la sortie. Elle ne recouvre rien de la cible. L'utilisateur peut aller ailleurs sans quitter : la session reste ouverte dans l'onglet.
- Un accès fermé mène à une **demande** préremplie, écrite comme une phrase.
- Le compte regroupe les clés, l'affichage et, selon les rôles, l'administration et l'audit, qui sortent du parcours courant.
- Aucun droit ne change : le portail n'affiche que ce que l'API donne, et le core décide de chaque ouverture (ADR-0022).

### 2. Une session toujours sombre

Le terminal, les bureaux distants et les relectures occupent toute la fenêtre sur un fond sombre (`#0f090b`), dans les deux thèmes. Le portail reste clair ou sombre, à rang égal. C'est un **écart à l'ADR-0020 (section 5)**, qui déclinait les couleurs du terminal par thème : le fond sombre sépare d'un coup d'œil la machine distante du portail, et une seule palette ANSI est à vérifier. Le test des contrastes exige toujours 4,5:1 pour chaque couleur sur ce fond.

### 3. Un nom affiché, facultatif, par ressource

- Colonne `resource.display_name` (migration 29) : 1 à 64 caractères, sans caractère de contrôle, sans espace au bord, sans caractère invisible ou de direction (un nom lu pour choisir une cible doit se lire comme il est écrit). Il n'est pas unique.
- Le nom affiché **ne sert jamais à décider ni à joindre une cible**. Le grant, la politique, la chaîne d'audit et le client natif gardent le nom de la ressource.
- Le portail montre toujours le nom technique et le compte dans le passage et dans les détails de l'accès. Quand deux destinations portent le même nom affiché, l'accueil montre aussi leur compte et leur nom technique.
- Il se fixe par `POST /api/v1/admin/resource-display-names` (rôle `admin`, authentification de moins de 5 minutes) ou par `ostena core resource display-name`.
- Événement `resource.display_name_set`, classé **accordant** : un nom trompeur peut mener un utilisateur vers une autre cible que celle qu'il croit ouvrir. Champs `resource_id`, `resource`, `display_name` (`-` effacé). Si la chaîne n'est pas inscriptible, le changement est refusé.
- Les listes d'audit et de sessions montrent le nom affiché **actuel** ; la chaîne garde le nom technique et chaque changement de nom.

### 4. Correspondance avec les ADR antérieurs

| Avant (ADR-0019, 0020, 0021, 0023, 0029, 0031) | Maintenant |
|---|---|
| « Catalogue », `#catalog`, `CatalogView` | Accueil, `#home` (`#catalog` y mène), `HomeView` et `AccessDetails` |
| `TerminalView`, `RdpView`, `VncView`, « Fermer la session », « Retour » | `Passage`, `SessionView` et `SessionPill`, « Quitter », « Aller ailleurs » |
| « Mes sessions », « Rejouer » | « Historique », « Revoir » |
| « Mes demandes », « Approbations » | « Demandes », « À valider » |
| « Clés de sécurité », `#keys`, `KeysView` | page du compte, `#account` (`#keys` y mène) |
| « Sessions (audit) », « Administration » | pages `#audit`, `#admin` et `#groups`, ouvertes depuis le compte selon les rôles |
| choix du thème et de la langue dans l'en-tête | page de connexion et page du compte |

La navigation et une partie de ces noms sont revus par l'[ADR-0056](0056-parcours-de-bout-en-bout.md).

Les codes, les routes de l'API, les événements d'audit et les règles d'accessibilité de ces ADR ne changent pas.

## Conséquences

- Sans nom affiché, le portail montre le nom technique : rien à faire à la mise à jour.
- L'API ajoute un champ facultatif `display_name` au catalogue, aux sessions, aux demandes et à l'inventaire. Un client strict antérieur qui refuse les champs inconnus doit être mis à jour avec le core ; le portail embarqué l'est toujours.
- Le retour à la migration précédente efface les noms affichés.
- Une session laissée ouverte en arrière-plan compte toujours dans les quotas et reste soumise à son échéance et à la révocation.
