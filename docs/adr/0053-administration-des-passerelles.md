# ADR-0053 : Administration des passerelles dans le portail

- **Statut** : Accepté (étape 3 du plan d'administration, validé par le mainteneur le 2026-12-26). Migration 61.
- **Date** : 2026-12-26
- **Complète** : ADR-0007 (service agent), ADR-0008 (tunnel), ADR-0020 (portail), ADR-0024 (paquets de l'agent), ADR-0052 (conseiller sans bloquer)
- **Révision** : 2026-12-28, les machines se mettent à jour depuis ces pages ([ADR-0063](0063-mise-a-jour-des-agents-depuis-le-portail.md))

## Contexte

Un groupe de passerelles, ses réseaux et ses jetons d'enrôlement ne se créaient qu'en ligne de commande, sur la machine du core. Rien ne disait si une passerelle était reliée. Une passerelle installée par un paquet ne servait aucun protocole tant que personne ne complétait sa configuration à la main : la première destination échouait, sans explication utile.

## Décision

### 1. Vocabulaire

À l'écran, une **passerelle** est un groupe de l'inventaire (`gateway_group`), et ses **machines** sont les agents enrôlés dans ce groupe. Le mot « agent » reste celui des commandes et de la documentation d'exploitation.

### 2. Ce que l'écran montre

La page « Passerelles » (rôle `admin`) liste les groupes : machines reliées, réseaux permis, nombre de destinations, machine d'une autre version que le core. La fiche donne pour chaque machine l'état de la liaison (QUIC ou TCP, aller-retour), l'adresse, la version et la dernière connexion.

L'état en direct vient du registre du core, en mémoire. La base garde ce qui doit survivre à une coupure : `last_version`, `last_address` et `last_seen_at`, écrits à la connexion, à la déconnexion et au plus une fois par minute pendant la liaison. Un échec de cette écriture n'empêche jamais une passerelle de se relier.

### 3. Ajouter une machine

> Depuis l'[ADR-0061](0061-fenetre-de-l-agent-windows.md), un seul fichier d'invitation remplace les deux fichiers et les paramètres de la commande. Le reste de cette section tient toujours.

L'assistant demande le système, les protocoles à servir et l'adresse d'Ostena, puis donne deux fichiers et une commande :

- `root.pem` : le certificat de la racine, public ; son empreinte est dans la commande ;
- `jeton.txt` : un jeton d'enrôlement de 30 minutes, à usage unique. Le portail l'écrit dans le fichier **sans l'afficher**, et la commande ne le contient pas : une ligne de commande se lit par tout programme de la machine et reste dans l'historique ;
- la commande : `ostena agent setup` du paquet Debian, ou `msiexec` et ses propriétés (ADR-0024).

La page attend ensuite la machine et la montre dès qu'elle est enrôlée, puis reliée.

L'empreinte vient ici du core, par la session authentifiée de l'administrateur, et non du procès-verbal de la cérémonie. Qui tient le core peut donc désigner une autre racine à une **nouvelle** machine ; il tient déjà son périmètre et ses autorisations. Une organisation qui veut une vérification indépendante compare l'empreinte de la commande à celle du procès-verbal.

### 4. Servir dès l'installation

`ostena agent setup --serve ssh,rdp,vnc,web` (propriété `SERVE` du MSI) écrit les sections correspondantes d'une configuration **nouvelle**. Sans cette option, rien ne change : aucun protocole, aucun port. Une configuration en place n'est jamais complétée en silence : une section absente est un refus (`AGT-E012`). `ssh` ouvre le port 2222, et l'assistant le dit. `rdp` n'existe que sous Windows.

### 5. Réseaux permis et plafond de la machine

Les réseaux se changent à l'écran et partent aussitôt vers les machines reliées. La politique de l'agent est l'intersection de celle du core et de la sienne : le portail ne peut pas élargir le plafond fixé sur la machine, et une machine sans plafond ne joint rien.

`--reach` (propriété `REACH`) écrit ce plafond dans une configuration nouvelle. L'assistant propose :

- **les réseaux privés** (RFC 1918 et fc00::/7), plus les réseaux publics déjà permis : c'est le choix proposé. Les réseaux se changent ensuite depuis Ostena, et un core compromis ne peut toujours pas se servir de la passerelle vers Internet ;
- **seulement les réseaux permis aujourd'hui** : plus strict ; en ajouter un demandera de modifier un fichier sur la machine, et l'assistant le dit.

Les refus permanents de l'ADR-0005 (boucle locale, métadonnées, composants d'Ostena) s'appliquent dans les deux cas ; la machine elle-même s'ouvre si la passerelle et la machine l'acceptent ([ADR-0062](0062-machine-de-la-passerelle.md)). Les composants d'Ostena et les noms courts protégés de la politique (`infrastructure`, `short_names`) sont gardés tels quels.

- Un changement porte la version lue (`from_version`) : si quelqu'un d'autre a changé les réseaux entre-temps, il est refusé (409) au lieu d'effacer ce travail.
- Un réseau plus large qu'un /16 en IPv4 ou un /48 en IPv6 est déconseillé (`ADV-E004`) : dit avant, permis, écrit ensuite dans le champ `advice` de `gateway_group.updated`.

### 6. Droits et traces

Toute route exige le rôle `admin` ; tout changement exige une authentification de moins de cinq minutes. Événements : `gateway_group.updated`, `enroll.token_issued`, `agent.revoked`, et `agent.renamed` pour le nom d'une machine (accordant : c'est sur ce nom qu'un administrateur choisit la machine à retirer).

## Alternatives écartées

- **Commande unique avec le jeton dedans** : un geste de moins, mais un secret dans l'historique et dans la liste des processus.
- **Installation à distance depuis le core** : il lui faudrait un compte d'administration sur la machine, ce qu'Ostena évite partout ailleurs.
- **Télécharger le paquet depuis le core** : il devrait embarquer et tenir à jour deux autres paquets ; à revoir avec la version 1.0.

## Conséquences

- Une passerelle s'installe sans toucher à la machine du core ni à un fichier de configuration.
- Le core connaît l'adresse vue de chaque machine ; derrière une traduction d'adresses, c'est celle du routeur.
- Un groupe ne se supprime pas à l'écran : il se renomme et se vide. Ses destinations et son historique y restent attachés.
- Revenir avant la migration 61 perd les noms des machines et leur dernière connexion, rien d'autre.
