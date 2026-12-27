# ADR-0060 : Page Sécurité et tableau de bord vivant

- **Statut** : Accepté (demandé par le mainteneur le 2026-12-27, choix délégués). Migration 0066.
- **Date** : 2026-12-27
- **Complète** : ADR-0040 (historique des droits), ADR-0055 (tableau de bord et journal), ADR-0056 (parcours), ADR-0058 (longues listes)

## Contexte

Un responsable de la sécurité a trois questions : que faut-il regarder, puis-je le montrer, et qui avait accès à quoi tel jour ? Les réponses étaient dispersées entre six pages, et la troisième n'existait qu'en ligne de commande. L'ADR-0040 avait remis son écran à plus tard.

Le tableau de bord, lui, ne montrait rien de l'activité du moment.

## Décision

### 1. Des nombres, pas de verdict

`GET /api/v1/security` rend des nombres qui ne nomment personne. Il faut le droit de lire le journal (`journal.read`). La page en fait neuf questions, chacune avec sa réponse en une phrase, un mot (« En ordre », « À regarder », « Sans objet ») et un lien vers la page qui montre ces lignes, si la personne peut l'ouvrir.

| Question | « À regarder » quand |
|---|---|
| Qui peut tout administrer ? | plus de 3 personnes peuvent donner des droits d'administration |
| Des comptes puissants s'ouvrent-ils sans accord ? | un accès permanent ouvre un compte `root`, `admin`, `Administrator`, `sa`, etc. |
| Des accès ne servent-ils à rien ? | un accès n'a jamais servi |
| Les accès sont-ils vérifiés ? | des réponses manquent, ou la dernière vérification a plus de 6 mois |
| Des comptes dorment-ils ? | personne ne s'est connecté avec depuis 90 jours |
| Les accès d'urgence ont-ils été relus ? | une relecture manque |
| Les sessions sont-elles enregistrées ? | une session finie depuis 30 jours n'a pas d'enregistrement scellé |
| Les mots de passe sont-ils gardés et changés ? | un compte du coffre demande quelqu'un, ou le coffre ne répond pas |
| Le journal est-il signé ? | une ligne attend sa signature depuis plus d'une heure, ou une rupture a été signalée |

Pas de note sur 100 : elle cacherait ce qui compte et se lirait comme une conformité. Ce qui n'est pas su n'est jamais dit « En ordre ».

Les nombres viennent des mêmes fonctions que les listes. « Qui va où » gagne pour cela le filtre `powerful`, et les adresses `#rights/unused`, `#rights/powerful` et `#people/inactive` ouvrent la liste filtrée.

### 2. Remonter dans le temps

On choisit une destination ou une personne, puis un instant. `POST /api/v1/security/access-at` répond avec le moteur de l'ADR-0040 : qui pouvait ouvrir quoi, par quel groupe, sur quelle demande acceptée par qui, et ce qu'est devenu l'accès depuis.

- `access_history.read` est écrit **avant** la réponse, avec le canal `web`.
- 500 lignes au plus ; `ostena audit access-at` donne le reste, et les accès refusés.
- Un instant plus ancien que l'historique répond « Ostena ne sait pas », pas « personne ».

### 3. Imprimer

Le rapport est la page elle-même, mise en forme pour le papier : le navigateur l'imprime ou l'enregistre en PDF. Aucune dépendance, rien n'est produit ni gardé par le core.

### 4. Tableau de bord vivant

Le titre dit combien de choses sont à voir. Les tâches sont à gauche, les gestes courants à droite. Qui peut voir les sessions en cours (`sessions.view`) les voit dessinées : la personne, le bastion, la destination. Les cinq dernières sont montrées, relues toutes les 5 secondes quand la page est visible. Le dessin double une liste lisible, et ne bouge pas si le système demande moins d'animations.

## Écarté

- **Un PDF signé par le core** : une bibliothèque de plus, pour un document que les exports scellés de la chaîne prouvent mieux.
- **Une courbe d'évolution** : il faudrait garder des relevés ; à revoir si le besoin vient.

## Conséquences

- La page dit que le journal est signé, pas qu'il est intact : la preuve complète reste `ostena-verify` sur un export.
- Un compte puissant est reconnu à son nom. Un compte d'administration au nom inhabituel n'est pas compté.
- Le rapport imprimé n'est pas une pièce scellée.
- Mesuré sur 5 000 personnes, 20 000 destinations et 10 000 accès (machine partagée) : 0,6 s pour les nombres, 0,36 s pour la liste des comptes puissants.
