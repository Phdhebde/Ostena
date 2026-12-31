# ADR-0056 : Un parcours du portail compris sans aide, de l'accueil à l'administration

- **Statut** : Accepté (parcours demandé et délégué par le mainteneur le 2026-12-27). Aucune migration.
- **Date** : 2026-12-27
- **Révision** : 2026-12-31, modification d'un accès dans un volet et options avancées regroupées (section 8 bis)
- **Complète** : ADR-0020 (portail), ADR-0037 (parcours et noms affichés), ADR-0045 (supervision), ADR-0052 à 0055 (administration)

## Contexte

Un essai du produit complet a montré trois défauts. On se perd entre deux en-têtes différents, l'un pour l'usage, l'autre pour l'administration, dont on « sort ». Des bandeaux en travers des pages annoncent des choses qui n'appellent aucun geste. Le mot « droit » désigne à la fois ce qu'une personne ouvre et ce qu'un administrateur gère.

Le portail sert trois publics : la personne qui se connecte à une machine, l'administrateur, et le responsable de la sécurité. Chacun doit comprendre une page sans la documentation.

## Décision

### 1. Un seul en-tête, un seul menu

- L'en-tête est le même partout : Accueil, Mots de passe (si le coffre les affiche), Mes demandes, Historique, et une seule entrée **Administration** pour qui a un rôle.
- L'administration a son menu à gauche, en quatre parties : **Personnes**, **Accès**, **Machines**, **Suivi**. Une personne n'y voit que ce que ses rôles ouvrent. Les demandes à valider, les accès à vérifier, les sessions en cours et les accès d'urgence, jusque-là dans l'en-tête, y sont rangés.
- **Amendement du 2026-12-31** (demandé par le mainteneur : le menu était devenu trop long). Une cinquième partie, **Réglages**, regroupe Exigences et Alertes. À partir de huit entrées, le menu ne montre qu'une partie à la fois : celle de la page ouverte, ou celle qu'on déplie. Une partie repliée porte le nombre de choses en attente qu'elle contient. Un **fil d'Ariane** en haut de chaque page de l'administration dit où l'on est (Administration, partie, entrée, puis la personne ou la machine ouverte) et remplace les liens de retour ; le tableau de bord n'en a pas.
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

### 8. Donner plusieurs accès en une action

- La page a trois colonnes : **qui** (personnes et groupes), **où** (comptes et groupes de comptes), **comment**. Une barre dit à tout moment ce qui sera fait : « 3 personnes × 4 destinations = 12 accès ». Elle remplace la phrase à trous de l'ADR-0052, faite pour un seul accès.
- Comme à la section 6, chaque accès est une requête et une ligne d'audit. Aucune route groupée.
- Un accès déjà en place pour la même personne et la même destination n'est pas doublé : il est laissé tel quel, sauf si l'on choisit de le remplacer.
- Une destination ne reçoit que les moyens qu'elle accepte.
- Ce qu'une session permet se choisit d'un mot (le minimum, courant, étendu, tout), et la page dit ce que ce mot contient. Le réglage permission par permission reste là, sous « Sur mesure ».
- « Tout annuler » reprend les accès que l'on vient de donner. Il n'est pas proposé quand l'un d'eux en a remplacé un autre, qu'il ne saurait pas remettre.
- L'accès sans fin et le compte très privilégié sans accord restent déconseillés, jamais refusés (ADR-0052).

### 8 bis. Modifier un accès (2026-12-31)

- L'accès se modifie dans un **volet** ouvert sur la page d'où on le demande : liste, carte, fiche d'une personne, « Tester un accès ». La page garde sa recherche et sa place. L'adresse `#rights/edit:<id>` ouvre la liste et le volet.
- Un réglage tient sur **une ligne**, qui dit sa valeur et s'ouvre pour la changer, une à la fois. « Donner des accès » a les mêmes lignes.
- Les réglages rares sont derrière une ligne **« Options avancées »** : réseau d'origine, durée maximale, moyens, interdiction. Elle dit leurs valeurs même fermée : rien n'est caché, seulement rangé.
- L'ancienne valeur est montrée à côté de la nouvelle, et les changements sont comptés. Sans changement, rien à enregistrer. Fermer avec des changements demande d'abord quoi en faire.
- Depuis la fiche d'une personne, le point de décision dit quelle règle ouvre l'accès. Si elle est donnée à un groupe, le volet prévient que tous ses membres sont concernés.
- Aucune route ni aucun événement d'audit ne change : une modification reste une règle qui en remplace une autre.

### 9. La carte et la liste

- « Qui va où » se montre en carte sur un grand écran : les personnes à gauche, les destinations à droite, un trait par accès. Une personne choisie allume les siens. La carte montre huit personnes et huit destinations à la fois, les plus partagées d'abord, et dit combien d'autres existent.
- Le dessin est caché aux lecteurs d'écran : les accès de la personne choisie sont écrits dessous, et la liste dit tout.
- La liste permet de retirer plusieurs accès, ou de changer leur fin. Une règle qui ne fait que retirer des permissions n'a pas de fin à changer.
- « Vérifier un accès » devient « Tester un accès », pour ne pas le confondre avec les « Accès à vérifier ».

### 10. Vérifier les accès

- La revue des droits devient une question : **« Ces accès servent-ils encore ? »**. La page dit pourquoi on la pose, quoi faire, et ce qui arrive sans réponse. Elle montre d'abord les accès dont personne ne se sert.
- Chaque ligne se répond par « Garder » ou « Retirer ». Rien n'est envoyé avant « Enregistrer » : la réponse, définitive pour le core, se relit avant.
- **Sans réponse**, l'administrateur choisit au lancement : mettre en pause (conseillé, par défaut) ou garder et signaler. C'est la règle de l'ADR-0052 : ce qui est conseillé n'est pas imposé. L'ADR-0040, section 10, en donne l'effet exact.
- « Accès à vérifier » et « Campagnes » ne font plus qu'une entrée du menu. Qui lance les vérifications sans y répondre arrive sur leur liste.

## Conséquences

- Les adresses des pages (`#rights`, `#reviews`…) ne changent pas.
- Les pages de décision et de supervision sont chargées avec l'administration : la page de connexion s'allège.
- L'écran d'une session, le passage et la page de connexion ne changent pas.
