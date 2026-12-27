# ADR-0056 : Un parcours du portail compris sans aide, de l'accueil à l'administration

- **Statut** : Accepté (parcours demandé et délégué par le mainteneur le 2026-12-27). Aucune migration.
- **Date** : 2026-12-27
- **Complète** : ADR-0020 (portail), ADR-0037 (parcours et noms affichés), ADR-0045 (supervision), ADR-0052 à 0055 (administration)

## Contexte

Un essai du produit complet a montré trois défauts. On se perd entre deux en-têtes différents, l'un pour l'usage, l'autre pour l'administration, dont on « sort ». Des bandeaux en travers des pages annoncent des choses qui n'appellent aucun geste. Le mot « droit » désigne à la fois ce qu'une personne ouvre et ce qu'un administrateur gère.

Le portail sert trois publics : la personne qui se connecte à une machine, l'administrateur, et le responsable de la sécurité. Chacun doit comprendre une page sans la documentation.

## Décision

### 1. Un seul en-tête, un seul menu

- L'en-tête est le même partout : Accueil, Mots de passe (si le coffre les affiche), Mes demandes, Historique, et une seule entrée **Administration** pour qui a un rôle.
- L'administration a son menu à gauche, en quatre parties : **Personnes**, **Accès**, **Machines**, **Suivi**. Une personne n'y voit que ce que ses rôles ouvrent. Les demandes à valider, les accès à vérifier, les sessions en cours et les accès d'urgence, jusque-là dans l'en-tête, y sont rangés.
- Sous 64 rem de large, ce menu se replie derrière un bouton qui dit sur quelle page on est.
- Les pages prennent toute la largeur de la fenêtre. Les phrases gardent une longueur lisible.

Le menu ne protège rien : le core refuse toujours ce qu'un rôle ne permet pas (ADR-0022).

### 2. Une cloche, pas de bandeau

- Ce qui attend une réponse est derrière une **cloche**, avec un nombre de choses à faire et non d'éléments : vérifier douze accès est une seule tâche. Chaque ligne dit quoi, pourquoi, et mène à la page.
- Un message bref apparaît en bas de la fenêtre et s'efface seul après 10 secondes, 60 s'il porte un lien à usage unique. Il reste tant que le pointeur ou le clavier est dessus. Un refus reste jusqu'à ce qu'on le ferme. Aucun ne déplace la page.
- Une session laissée ouverte reste visible au même endroit, avec « Y retourner ».
- Ce qui attendait déjà à l'arrivée ne produit aucun message : la cloche suffit. Un accès d'urgence ou une session sans superviseur qui survient pendant la visite en produit un.

### 3. L'accueil est une scène

L'accueil s'ouvre sur la question « où allez-vous ? », la recherche et les trois dernières machines. Les destinations suivent, en tuiles, et la dernière tuile demande un accès à une autre machine. Le mouvement de l'anneau s'arrête avec la préférence système de réduction des animations.

### 4. Les mots

| Avant | Maintenant |
|---|---|
| « Droits » | « Qui va où » : les **accès**, qui ouvre quelle machine |
| « À revoir » | « Accès à vérifier » |
| « Revues des droits » | « Campagnes » (de vérification) |
| « Droits suspendus » | « Accès en pause » |
| « Vue d'ensemble » | « Tableau de bord » |
| « Demandes », « À valider » | « Mes demandes », « Demandes à valider » |
| « En cours », « Audit », « Urgences » | « Sessions en cours », « Toutes les sessions », « Accès d'urgence » |

Le mot « droit » est réservé, à terme, aux droits d'administration. Les textes des pages suivent au fil de leur refonte. Les commandes, les codes, les routes de l'API et les événements d'audit ne changent pas.

### 5. Les longues listes se lisent par pages

- Les utilisateurs sont servis par pages : `GET /api/v1/admin/users` prend `offset` et `limit` (200 au plus) et rend `total`. Au-delà de 200 personnes, la page n'en montrait qu'une partie. Les groupes, leurs membres, les destinations et les accès d'une personne arrivent entiers et se montrent par pages.
- Le filtre `inactive` retient les comptes actifs sans connexion depuis 90 jours. Un compte créé depuis moins longtemps n'y est pas.

### 6. Changer plusieurs personnes à la fois

- Une ligne se choisit par sa case, une page par la case du haut, et tout le résultat d'une recherche par « Choisir les N ». Le choix tient d'une page et d'une recherche à l'autre.
- Les actions sont : ajouter à un groupe, retirer d'un groupe, désactiver. Le nombre de personnes changées est dit avant de confirmer.
- **Aucune route groupée** n'est ajoutée. Le portail envoie une requête par personne : le core décide et écrit dans l'audit chacune d'elles, comme pour une seule. Une identité à confirmer (WEB-E007) l'est une fois, puis la suite reprend.
- Un refus n'arrête pas les autres. À la fin, la page nomme chaque personne refusée, avec la raison ; elles restent choisies. « Arrêter » laisse la suite en l'état.
- Un ajout ou un retrait s'annule d'un clic, pour les seules personnes changées. Une désactivation ne s'annule pas ainsi : elle efface les facteurs (ADR-0033), et le dialogue le dit.
- Son propre compte n'est jamais désactivé avec les autres. Le dernier compte qui administre non plus : ce conseil (`ADV-E001`) se lit et s'accepte depuis sa fiche.

### 7. La fiche d'une personne

Une question par onglet : ce qu'elle peut ouvrir, ce qu'elle administre, ses groupes et sa connexion, ce qu'elle a fait en dernier (rôle audit, lu dans le journal et audité comme lui). Chaque rôle a un nom (Administrateur, Gestionnaire des accès, Auditeur, Superviseur) et dit ce qu'il permet.

## Conséquences

- Les adresses des pages (`#rights`, `#reviews`…) ne changent pas.
- Les pages de décision et de supervision sont chargées avec l'administration : la page de connexion s'allège.
- L'écran d'une session, le passage et la page de connexion ne changent pas.
