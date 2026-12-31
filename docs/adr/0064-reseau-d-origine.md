# ADR-0064 : Limiter un accès à son réseau d'origine

- **Statut** : Accepté (demande du mainteneur, 2026-12-30). Migration core `0068_origin_networks`, réversible.
- **Date** : 2026-12-30
- **Complète** : ADR-0022 (point de décision), ADR-0031 (fenêtres horaires et approbation), ADR-0038 (mot de passe affiché), ADR-0039 (accès d'urgence), ADR-0040 (historique des droits), ADR-0052 (administration des droits)

## Contexte

Un droit dit qui, où, quand et pour quoi faire. Il ne dit pas d'où. Un compte de prestataire volé s'ouvre alors depuis n'importe quelle adresse qui atteint le bastion, et rien ne réserve un compte sensible aux postes du réseau d'administration.

Le core connaît déjà l'adresse de qui demande un accès : il l'écrit dans l'audit. Il ne s'en servait pas pour décider.

## Décision

### 1. Un réseau est nommé, une règle le désigne

Un **réseau d'origine** (`source_network`) est un nom et de 1 à 32 préfixes IPv4 ou IPv6 (`10.2.0.0/16`). Comme une fenêtre horaire, il se crée, il ne se modifie ni ne se supprime : l'historique des droits reste vrai. Changer d'adresses, c'est créer un réseau et une règle, puis révoquer l'ancienne.

- **Seule une autorisation** désigne un réseau, un seul (contrainte en base et `POL-E004`). Une interdiction vaut de partout : la limiter à un réseau la rendrait facile à contourner.
- Sans réseau, une règle s'ouvre de partout : rien ne change pour les règles en place.
- Un préfixe dont des bits dépassent la longueur (`10.0.0.1/8`) est refusé, pas deviné, par l'API et la ligne de commande. Le portail, lui, propose le réseau qui contient l'adresse saisie.
- La liste des préfixes tient dans un champ d'audit : 1 000 caractères environ.

### 2. Le point de décision compare l'adresse

L'adresse entre dans la demande faite au point de décision, compilée avec les règles et comparée sans allocation. Une adresse IPv4 écrite en IPv6 (`::ffff:192.0.2.7`) est lue comme IPv4.

- Une autorisation dont le réseau ne contient pas l'adresse **ne s'applique pas**. L'interdiction l'emporte toujours, et une autre règle peut ouvrir.
- Si le réseau est la seule cause, le refus est **`POL-E008`** (« hors du réseau autorisé pour cet accès ») et nomme la règle dans l'audit. Une règle à la fois hors de sa fenêtre et hors de son réseau donne `POL-E008` : attendre n'y changerait rien. Si une autre règle n'est écartée que par sa fenêtre, c'est `POL-E007` : une demande peut l'ouvrir.
- Une adresse **inconnue** n'est dans aucun réseau : le doute restreint.

Coût mesuré (banc de l'ADR-0022) : p99 de 1,07 µs, aucune allocation.

### 3. Partout où une décision est prise

| Moment | Adresse comparée |
|---|---|
| Certificat et grant du SSH natif, fichier `.rdp`, porte directe, VNC natif | celle du poste qui demande au core |
| Session dans le portail, application web, application fédérée | celle du navigateur |
| Reprise d'une session du portail | celle du navigateur qui reprend ; elle remplace la précédente |
| Session en cours, après un changement de politique | la dernière gardée |
| Mot de passe du coffre affiché | celle du navigateur ; refus `CKO-E024` |

Une approbation et un accès d'urgence **gardent le réseau** de la règle qu'ils prolongent : ils ouvrent plus tôt ou plus vite, pas d'ailleurs.

### 4. La personne lit pourquoi

L'accès reste à l'accueil, fermé : « Fermé depuis ce réseau ». Ses détails disent de se connecter depuis le réseau prévu ou de voir avec l'administrateur. Le nom et les adresses du réseau ne sont pas donnés à la personne : ce serait dire à un voleur de compte où aller.

Côté administrateur, le choix « Depuis où » accompagne « Quand » : de partout, un réseau déjà nommé, ou un autre réseau dont on saisit le nom et les adresses. La liste, la carte, la vérification des accès et « Tester un accès » le montrent.

### 5. L'adresse gardée, puis effacée

L'adresse est écrite avec le grant (`access_grant.client_addr`) pour décider de nouveau d'une session en cours. Elle est effacée à la fermeture de la session, ou par la purge horaire si aucune session n'a suivi. L'audit garde la sienne, comme avant.

### 6. Événements

| Événement | Classe (ADR-0012) | Contenu |
|---|---|---|
| `source_network.created` | accordant | `network_id`, `network`, `prefixes` |
| `access_rule.created`, `access_request.approved` | inchangée | `network_id` et `network` en plus quand la règle a un réseau |
| `access.ssh_refused`, `access.web_refused`, `access.session_refused` | inchangée | code `POL-E008`, la règle dans la raison |

L'API gagne `GET` et `POST /api/v1/admin/networks`, avec les permissions des fenêtres horaires.

## Alternatives écartées

- **Des préfixes écrits dans chaque règle** : la même liste recopiée vingt fois, puis corrigée dix-neuf.
- **Limiter la connexion au portail** plutôt que l'accès : tout ou rien, quand un même compte a des accès ordinaires et des accès sensibles.
- **Lire `X-Forwarded-For`** : l'adresse serait alors choisie par qui parle au core. Un mandataire de confiance déclaré est une évolution possible.
- **La géolocalisation** : elle demande une base à tenir à jour, se trompe, et ne vaut rien sur un réseau privé.

## Conséquences

- Derrière un mandataire ou une traduction d'adresses, le core voit l'adresse de celui-ci : un réseau d'origine n'y distingue pas les postes.
- L'adresse comparée est celle de la **demande**. Un grant natif vaut 60 s et un seul usage : présenté depuis un autre poste dans ce délai, il ouvre.
- Une session SSH, RDP ou VNC en cours n'est pas coupée quand le poste change d'adresse, seulement à une reprise ou à un changement de politique.
- L'agent reçoit `POL-E001`, et non `POL-E008`, pour la fin d'une session refusée depuis son réseau : les agents en place ne connaissent pas le nouveau code.
- Les droits de l'ADR-0014 (`ostena core right`) n'ont pas de réseau, comme ils n'ont pas de fenêtre.
- **Retour au schéma 67** : les règles liées à un réseau sont révoquées, faute de quoi elles s'ouvriraient de partout.
