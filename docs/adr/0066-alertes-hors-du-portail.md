# ADR-0066 : Alertes hors du portail

- **Statut** : Accepté (demande du mainteneur, 2026-12-30 ; section 6 acceptée le 2026-12-31). Migration core `0069_alerts`, réversible.
- **Date** : 2026-12-30
- **Complète** : ADR-0009 (profil TLS), ADR-0012 (chaîne d'audit), ADR-0036 (noms dans l'audit), ADR-0057 (droits d'administration)

## Contexte

Une demande attend une réponse, une passerelle ne répond plus, un accès d'urgence s'ouvre : tout cela se voit dans le portail, et là seulement. Qui n'a pas la page ouverte l'apprend trop tard. L'export vers un SIEM ne remplit pas ce rôle : il envoie tout, à un outil, pas ce qui compte à une personne.

Le core ne parle aujourd'hui qu'aux annuaires, aux fournisseurs d'identité, au coffre et aux collecteurs. Écrire à une messagerie ou à un service en ligne ouvre un chemin de sortie : il doit être choisi, borné et tracé.

## Décision

### 1. Des destinations, réglées dans le portail

Une **destination** (`alert_destination`) est un serveur de messagerie avec ses destinataires, un canal Teams ou un webhook. Trente-deux au plus. Aucune n'existe au départ : sans destination, rien ne sort et rien ne tourne en plus.

La permission est nouvelle, `alerts.manage`, dans le rôle `admin`. Chaque création, changement, essai ou suppression demande une authentification récente et s'écrit dans l'audit avant d'être appliqué.

### 2. Les alertes sont lues dans la chaîne d'audit

Une destination suit la chaîne à son rythme, avec sa propre position (`told_seq`). Le code qui écrit un événement ne sait rien des alertes.

- Rien de ce que fait le bastion n'attend un serveur de messagerie.
- Un arrêt, une panne ou une bascule de paire ne perd rien : la destination reprend où elle en était. Après un arrêt brutal entre l'envoi et l'écriture de la position, un message peut partir **deux fois** ; il n'est jamais oublié.
- La chaîne est lue toutes les 5 s, et un envoi en suit un autre d'au moins 45 s : ce qui arrive entre-temps part ensemble, 25 lignes au plus puis leur nombre. Une rafale donne un message, pas cent.
- Un échec se réessaie après 30 s, puis deux fois plus tard à chaque fois, jusqu'à une heure. Une destination lente n'en retarde pas une autre.
- Une destination créée, ou remise en marche, n'apprend que la suite.

### 3. Six sujets

| Sujet | Événements | Page ouverte |
|---|---|---|
| `requests` | `access_request.created`, `checkout.created` | Demandes à valider |
| `emergencies` | `emergency.opened`, `emergency.review_overdue` | Accès d'urgence |
| `gateways` | `agent.silent`, `agent.back` | Passerelles |
| `expiring` | `right.ending_soon` | Qui va où |
| `accounts` | `login.locked` | Utilisateurs |
| `health` | `audit.events_lost`, `audit.forward_failed`, `audit.timestamp_failed`, `identity.source_unavailable` | Sécurité |

Trois de ces événements sont nouveaux : personne ne les écrivait.

- Une passerelle est **muette** quand le core ne l'a pas vue depuis cinq minutes. Un core qui vient de démarrer attend cinq minutes avant de le dire.
- Les accès qui finissent dans les sept jours sont comptés une fois par jour, sans redire ceux de la veille. Un accès donné pour moins de sept jours n'y est pas : sa fin n'est une surprise pour personne.

### 4. Un message ne nomme personne

Un message dit **ce qui** attend, l'heure, et l'adresse de la page à ouvrir. Il ne dit ni qui, ni quelle machine : il traverse une messagerie ou un service en ligne que l'organisme ne tient pas toujours.

Un administrateur peut demander les noms, destination par destination (`with_names`). Le portail dit alors que les noms sortent d'Ostena, et l'audit garde ce choix. Un motif, un numéro de ticket, une adresse IP ou un secret ne sortent jamais.

Aucun lien ne donne accès à quoi que ce soit : il ouvre le portail, qui demande de se connecter. On ne répond pas à une demande depuis un message.

### 5. L'envoi

- **TLS toujours**, avec vérification du certificat, sans moyen de la couper. Pour la messagerie, TLS dès la connexion ou `STARTTLS` exigé : si le serveur ne le propose pas, rien ne part. Ce qui suit la réponse à `STARTTLS` avant le chiffrement fait échouer l'envoi (RFC 3207).
- **Des adresses refusées** (`ALR-E005`) : la boucle locale, le lien local, les métadonnées cloud et les adresses de la machine du core. Le nom est résolu une fois et la connexion va à l'adresse contrôlée.
- Aucune redirection suivie, aucun mandataire, 20 s au plus par envoi, réponse bornée à 70 Kio. Les réponses de messagerie ont un analyseur strict, avec sa cible de fuzzing (`smtp_reply`).
- **Les autorités** sont celles données avec la destination, sinon celles du système (`/etc/ssl/certs/ca-certificates.crt`). L'image de conteneur n'en a pas : le portail le dit et demande celles de la destination.
- **Un webhook peut être signé** : `ostena-signature: v1=<hex>`, HMAC-SHA-256 de `ostena/alert-webhook/v1\0` suivi du corps, avec une clé de 256 bits créée par le navigateur. L'en-tête `ostena-alert` porte un identifiant propre à chaque envoi.

**Les secrets.** L'adresse d'un canal Teams vaut un mot de passe : qui la connaît y écrit. Elle est scellée en base, comme le mot de passe de messagerie et la clé d'un webhook, avec `core.login.totp_key` sous un domaine propre et liée à sa destination. Aucune n'est relue : l'API et le portail ne montrent que l'hôte et le port. Changer le serveur ou ses autorités exige de saisir de nouveau le mot de passe de messagerie, faute de quoi un administrateur pourrait se le faire envoyer.

### 6. Écart accepté : TLS 1.3 à échange classique et RSA, destination par destination

Le profil figé (ADR-0009) demande un groupe hybride ML-KEM et un certificat ECDSA P-256. Un relais tenu par l'organisme peut s'y conformer. Microsoft 365, Teams et la plupart des messageries ne le font pas.

`classic_tls`, coupé par défaut, admet pour **une** destination : TLS 1.3 seulement, `TLS13_AES_256_GCM_SHA384`, les groupes P-256 et P-384 en plus de `SecP256r1MLKEM768`, les signatures RSA de 2048 à 8192 bits, ECDSA P-256 et ECDSA P-384 (les autorités intermédiaires publiques). C'est l'écart déjà admis pour les annuaires, sans TLS 1.2.

Le portail le déconseille (`ADV-E006`), explique le risque (un message enregistré aujourd'hui pourrait être lu par un ordinateur quantique) et laisse faire. L'audit garde le conseil dans le champ `advice`. Rien de ce que porte un message n'ouvre un accès, mais le mot de passe de messagerie et l'adresse du canal passent par cette liaison.

### 7. Événements

| Événement | Classe (ADR-0012) | Contenu |
|---|---|---|
| `alert_destination.created`, `alert_destination.changed` | accordant | `alert_destination`, `destination`, `server`, `topics`, `with_names`, `enabled`, `advice` |
| `alert_destination.deleted` | accordant | `alert_destination`, `destination` |
| `alert.tested` | accordant | `alert_destination`, `destination`, `server`, `code` |
| `alert.failed`, `alert.restored` | au mieux | au premier échec et au retour, pas à chaque essai |
| `agent.silent`, `agent.back` | au mieux, repris au tour suivant | `agent_id`, `group_id` |
| `right.ending_soon` | au mieux, repris au tour suivant | `count`, `valid_until` |

Un message parti n'est pas un événement : la date du dernier envoi est sur la destination, et une ligne au journal structuré.

## Alternatives écartées

- **Envoyer au moment où l'événement s'écrit** : une panne de messagerie ralentirait ou perdrait, et il faudrait une file de plus.
- **Un service d'envoi en ligne** : contraire au fonctionnement hors ligne.
- **Une bibliothèque de messagerie** : l'échange utile tient en six commandes ; une dépendance de plus n'est pas justifiée.
- **Répondre depuis le message** : un message transféré deviendrait un droit d'approuver.
- **Un sujet par événement** : 259 cases à cocher. Le SIEM reçoit tout ; les alertes, ce qui attend quelqu'un.

## Conséquences

- La migration ajoute une permission au rôle `admin`. Un droit d'administration donné action par action ne la gagne pas seul.
- Le portail et `core.login.totp_key` sont nécessaires : sans eux, il n'y a pas d'alertes.
- Le core a une sortie de plus à ouvrir dans le pare-feu, seulement si une destination existe.
- **Retour au schéma 68** : les destinations et leurs secrets sont supprimés.
- Une base restaurée dont la chaîne est plus courte que la position d'une destination la fait repartir de la fin de cette chaîne.
