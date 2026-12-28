# ADR-0062 : Ouvrir la machine de la passerelle

- **Statut** : Accepté (demande du mainteneur, 2026-12-28 : « il faut pouvoir le permettre à paramétrer par l'admin »). Aucune migration.
- **Date** : 2026-12-28
- **Amende** : ADR-0005 (plancher : adresses propres de la passerelle)
- **Complète** : ADR-0008 (messages du tunnel, version 11), ADR-0024 (paquets de l'agent), ADR-0052 (conseiller sans bloquer), ADR-0053 (administration des passerelles)

## Contexte

L'agent refuse toujours ses propres adresses (ADR-0005). Pour un premier essai, une petite structure ou un site à une seule machine, cela oblige à trouver un second ordinateur. L'administrateur doit pouvoir en décider.

Le refus a une raison. La machine de la passerelle garde la clé de l'agent, les secrets des comptes de `accounts_dir` et le journal anti-rejeu, et voit passer les sessions de tout le monde. Qui l'ouvre avec un compte administrateur peut lire tout cela, ou arrêter l'agent.

## Décision

### 1. Un réglage, refusé par défaut

`own_host` de la politique de périmètre permet de joindre **les adresses des interfaces de la machine**, et rien d'autre. Restent refusés, avec ou sans lui :

- la boucle locale (`127.0.0.0/8`, `::1`) et le lien local : des services n'y écoutent que parce qu'ils se croient hors d'atteinte ;
- les adresses de diffusion des réseaux de la machine ;
- les composants d'Ostena (`SCP-E016`), même installés sur cette machine ;
- les réseaux interdits, et tout ce que les réseaux et les ports permis ne couvrent pas : `own_host` n'autorise rien à lui seul.

### 2. Deux accords

La politique effective reste l'intersection de celle du core et de celle de la machine. Il faut donc `own_host` **des deux côtés** :

- **dans le portail**, sur la passerelle : « Permettre d'ouvrir aussi la machine où elle est installée » ;
- **sur la machine**, dans `[agent.scope]`. L'assistant l'écrit à l'installation (`--own-host yes`, propriété MSI `OWNHOST=yes`), coché d'avance si la passerelle le permet.

Un core compromis ne peut donc pas ouvrir la machine d'une passerelle qui ne l'a pas accepté. Une configuration en place n'est jamais complétée en silence : `--own-host` y est un refus (`AGT-E012`) si la ligne manque.

### 3. Admis en production

C'est un affaiblissement admis en production, à la différence des exceptions au plancher (`SCP-E013`). Il est déconseillé (`ADV-E005`) : dit avant, permis, écrit ensuite dans le champ `advice` de `gateway_group.updated`. L'agent journalise `scope.weakening` (`kind = own_host`) quand il applique la politique, et `scope.own_host_used` à chaque connexion.

### 4. Un refus qui s'explique

Une adresse propre refusée porte un code à elle, `SCP-E019`, au lieu de `SCP-E007` : c'est la seule adresse du plancher pour laquelle l'administrateur peut quelque chose. Par un nom, le refus reste `SCP-E011`.

### 5. Versions différentes

`own_host` est la version 11 des messages. Il n'est écrit que s'il est vrai. À un agent plus ancien, qui refuserait la politique entière, le core envoie la même politique sans ce champ : les réseaux s'appliquent, et la machine reste refusée.

### 6. Adresses relues chaque minute

L'agent relit les adresses de sa machine toutes les 60 s, comme l'ADR-0005 le prévoyait. Il ne les lisait qu'au démarrage : une adresse reçue ensuite par DHCP échappait au refus.

## Alternatives écartées

- **Réglage du portail seul** : plus simple, mais un core compromis ouvrirait toutes les passerelles et leurs secrets.
- **Permettre aussi la boucle locale** : elle atteint des services sans authentification, et l'adresse de la machine suffit à SSH, RDP et VNC.
- **Se servir de `floor_exceptions`** : elles lèvent aussi les métadonnées cloud et l'infrastructure d'Ostena, et restent réservées au développement.

## Conséquences

- Une seule machine suffit pour essayer Ostena.
- Un droit donné sur la machine d'une passerelle vaut, avec un compte administrateur, un accès à ses secrets. Préférer un compte sans privilège, peu de ports et une machine à part.
- Redémarrer cette machine pendant une session coupe toutes les sessions de la passerelle.
- Un nom qui mène aussi à une adresse de lien local (`fe80::…`, courant pour le nom d'un poste Windows) reste refusé : la destination se déclare par son adresse IP.
- Revenir à un core antérieur demande de décocher d'abord le réglage : il ne lit pas une politique qui le contient.
- La session RDP d'un agent Windows vers sa propre machine n'a pas été essayée sur un vrai Windows.
