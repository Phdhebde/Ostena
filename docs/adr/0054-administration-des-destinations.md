# ADR-0054 : Administration des destinations dans le portail

- **Statut** : Accepté (étape 4 du plan d'administration, validé par le mainteneur le 2026-12-26). Migration 62.
- **Date** : 2026-12-26
- **Complète** : ADR-0008 (tunnel), ADR-0014 (inventaire), ADR-0020 (portail), ADR-0037 (noms affichés), ADR-0052 (conseiller sans bloquer), ADR-0053 (passerelles)

## Contexte

Une ressource se créait, et c'était tout : ni son adresse ni sa clé ne se changeaient, rien ne la désactivait ni ne la supprimait, et le portail ne savait ajouter que SSH. Une faute de frappe se découvrait à la première connexion, par un code d'erreur qui ne disait pas ce qui avait échoué.

## Décision

### 1. Vocabulaire

À l'écran, une **destination** est une ressource de l'inventaire, avec ses comptes. Le mot « ressource » reste celui des commandes et de l'audit.

### 2. Un seul formulaire, une destination entière

La page « Destinations » (rôle `admin`) liste tout, les désactivées comprises. La fiche et la création partagent un formulaire pour SSH, RDP, VNC et les applications web. Un changement envoie la destination entière (`POST /api/v1/admin/destinations/{id}`) : ce que le formulaire ne montre pas n'est jamais gardé en silence. L'audit écrit la liste des réglages changés (`resource.changed`, champ `changed_settings`).

- Un changement vaut pour les prochaines sessions. Les sessions ouvertes continuent là où elles sont.
- Le nom technique ne change pas : l'audit, les droits et les habitudes le nomment.
- Une application qui fait confiance à Ostena (ADR-0047) ne change ici que de nom affiché. Les hôtes d'une ferme RDS (ADR-0026) restent réglés en ligne de commande (depuis l'[ADR-0068](0068-exigences-et-fermes-dans-le-portail.md), aussi sur la fiche de la destination), et le formulaire refuse ce qui les contredirait.

### 3. Tester la connexion

Les passerelles essaient, avant ou après la création, ce qu'elles feraient pour une session, **jusqu'à l'identité de la cible**, et disent où elles se sont arrêtées : protocole non servi, nom introuvable, réseau non permis, rien ne répond, mauvais protocole, identité inattendue, compte refusé. Chaque étape a sa phrase à l'écran. Toutes les machines reliées de la passerelle essaient, parce qu'une seule peut être mal placée.

- Aucune session n'est ouverte et aucun mot de passe n'est envoyé. En SSH, l'agent peut essayer sa clé sur un compte, seulement si la clé d'hôte attendue est donnée et reconnue.
- Le contrôle de périmètre s'applique comme pour une session : le test ne joint que ce que la passerelle peut joindre.
- Ce serait sinon un moyen de sonder un réseau : l'essai est réservé au rôle `admin`, limité par personne (20, puis un toutes les 3 secondes, `ACC-E009`), à 4 à la fois par machine, et écrit dans l'audit **avant** d'être tenté (`resource.tested`).
- Une passerelle trop ancienne (messages avant la version 10, ADR-0008) le dit au lieu d'attendre.

### 4. L'identité de la cible

Le test montre ce que la cible présente : la clé d'hôte SSH, l'empreinte du certificat RDP ou VNC, celle de la clé d'une application web. La personne la compare, puis l'accepte ; Ostena ne l'accepte jamais seul. C'est une confiance à la première lecture, plus faible qu'une clé recopiée depuis la machine : l'écran le dit et donne la commande qui montre l'empreinte sur la cible. Quand une identité connue a changé, l'écran le dit comme un danger, pas comme une étape.

### 5. Désactiver, supprimer

- **Désactiver** une destination ou un compte ferme ses sessions et interdit d'en ouvrir. Les droits restent, et servent de nouveau à la réactivation. L'événement est protecteur : il est écrit même si la chaîne d'audit est indisponible.
- **Supprimer** n'est possible que si rien ne la nomme : ni session, ni droit, ni exigence. C'est la base qui le vérifie (clés étrangères). Sinon le refus (409, champ `used`) propose de désactiver : l'audit doit pouvoir nommer ce qui a servi.

Les mêmes gestes existent en ligne de commande : `ostena core resource disable|enable|delete` et `ostena core account disable|enable`.

### 6. Importer une liste

Un fichier CSV est lu **dans le navigateur** : séparateur point-virgule, virgule ou tabulation, UTF-8 ou Windows-1252, 500 lignes et 1 Mio au plus. Chaque ligne est montrée avec ce qui manque avant toute création, puis créée par la même route qu'à la main. Le core ne gagne ni analyseur ni route, et chaque création a son événement d'audit. Une ligne refusée n'arrête pas les autres. Aucune colonne ne porte de mot de passe.

La clé ou l'empreinte manquante se lit sur les machines, comme pour une seule destination, et s'affiche ligne par ligne pour être comparée.

### 7. Conseiller sans bloquer

Une destination s'ajoute sans être testée, ou malgré un test en échec : la machine peut arriver plus tard. Les choix moins sûrs (VNC non chiffré, TLS 1.2, mot de passe envoyé à Windows) sont expliqués et permis ; les sessions concernées le journalisent, comme avant.

### 8. Droits et traces

Toute route exige le rôle `admin`. Créer, changer, réactiver et supprimer exigent une authentification de moins de cinq minutes ; désactiver et tester, non. Événements : `resource.changed`, `resource.enabled`, `resource.deleted`, `resource.tested`, `target_account.enabled` (accordants), `resource.disabled`, `target_account.disabled` (protecteurs).

## Alternatives écartées

- **Tester en ouvrant une vraie session** : il faudrait un droit, un enregistrement et un secret, pour un essai qui échoue le plus souvent bien avant.
- **Tester depuis le core** : il ne joint pas les cibles, et ce qu'il verrait ne dirait rien de la passerelle.
- **Accepter la clé à la première connexion** : la personne qui se connecte n'est pas celle qui sait à qui est la machine.
- **Importer par une route du core** : un analyseur de plus à protéger, pour le même résultat.

## Conséquences

- Une destination se crée, se vérifie et se corrige sans ligne de commande.
- Le secret d'un compte ne se saisit toujours pas dans le portail : il est sur la passerelle, ou dans le coffre (ADR-0038).
- Revenir avant la migration 62 ne réactive rien : ce qui était désactivé le reste, et ne se réactive alors qu'en base.
