# Format `web-jsonl-v1` : journal des sessions d'application web

Le moteur `ostena-webproxy` (ADR-0030, mode 1) écrit un événement par requête relayée ou refusée et deux par WebSocket. Le journal est un fichier JSON Lines (RFC 8259, UTF-8) : **une ligne par événement**, terminée par `\n`, sans retour à la ligne à l'intérieur, et **une ligne de fin** (`end`) qui le clôt.

L'agent l'envoie au core sur le flux d'enregistrement de la session (ADR-0016), ouvert avant la première requête servie. Le core lit chaque ligne avec un lecteur strict (`ostena_recorder::web`), l'écrit telle quelle dans `<session>.jsonl`, chiffrée par l'écrivain des enregistrements (ADR-0035, contenu 3), et la scelle (`transcript.sealed`, `format = "web-jsonl"`, sceau sur le chiffré). Le portail le lit déchiffré dans la page des sessions.

En navigateur isolé (mode 3), les mêmes lignes sont dans l'enregistrement de l'écran, sans la ligne de fin : [`mkv-web`](mkv-web.md).

## Ce que le journal ne contient jamais

- aucun corps de requête ni de réponse ;
- aucune valeur d'en-tête : ni `Cookie`, ni `Set-Cookie`, ni `Authorization`, ni `Referer` ;
- ni la requête (`?…`) ni le fragment (`#…`) de l'URL, qui portent souvent des jetons ;
- ni le jeton de l'origine publique de la session.

## Champs

Les champs paraissent toujours dans cet ordre ; `code`, `scope_code` et `sha256` seulement quand ils ont une valeur. La ligne de fin a ses propres champs (plus bas).

| Champ | Type | Contenu |
|---|---|---|
| `v` | chaîne | toujours `"web-jsonl-v1"` |
| `ts_ms` | entier | instant où l'événement est complet, en millisecondes depuis l'époque Unix (UTC) |
| `session` | chaîne | identifiant de la session d'application |
| `kind` | chaîne | `request`, `denied`, `login`, `ws_open`, `ws_close` ou `file` (plus bas) |
| `origin` | chaîne | origine autorisée de l'application (`https://hôte[:port]`) ; vide si la requête n'a pas pu être rattachée à une origine de la session |
| `method` | chaîne | méthode HTTP reçue du navigateur |
| `path` | chaîne | chemin reçu du navigateur, sans requête ni fragment ; coupé à 1 024 octets et terminé par `…` au-delà |
| `status` | entier | statut rendu au navigateur (`101` pour une WebSocket) |
| `bytes_in` | entier | octets de corps reçus du navigateur (pour `ws_close` : octets du navigateur vers l'application) |
| `bytes_out` | entier | octets de corps rendus au navigateur (pour `ws_close` : octets de l'application vers le navigateur) |
| `duration_ms` | entier | de la réception de la requête au dernier octet rendu, ou à la fin de la WebSocket |
| `code` | chaîne | pour `denied`, pour `login` en échec et pour `request` sans réponse : code `WPX-E…` du refus (ADR-0030, section 8) |
| `scope_code` | chaîne | quand le contrôle de périmètre a refusé (`WPX-E005`) : code `SCP-E…` de l'ADR-0005 |
| `sha256` | chaîne | pour `file` : SHA-256 du fichier, en hexadécimal |

## Types d'événements

| `kind` | Quand |
|---|---|
| `request` | une requête relayée à l'application, écrit quand le corps de la réponse a été entièrement rendu, ou abandonné par le navigateur (`bytes_out` dit alors ce qui a été rendu). Avec `code` = `WPX-E008` et `status` = `502` : la requête est partie vers l'application et **sa réponse n'a pas été vue**, parce que le navigateur l'a abandonnée ou que la session a pris fin ; l'application a pu agir. En navigateur isolé, cette ligne est écrite à la fin de la session, et `duration_ms` compte depuis le départ de la requête |
| `denied` | une requête refusée par le bastion et jamais relayée : hôte inconnu, origine étrangère, lecture seule, redirection hors liste, périmètre, connexion, certificat, réponse invalide, WebSocket refusée, requête mal formée |
| `login` | une requête jouée par l'agent pour la connexion par formulaire de l'application (PR 7b2), à l'ouverture de la session et avant toute requête du navigateur : le `GET` de la page puis le `POST` du formulaire, sur l'origine d'entrée ; `bytes_in` est la taille du formulaire envoyé (jamais son contenu), `status` celui de l'application ; une réponse ni `2xx` ni `3xx` au `POST` porte `code` = `WPX-E015`. Quand la page est lue (`hidden_fields`, amendement du 2026-12-23), s'ajoutent les `GET` des redirections suivies, et `code` dit aussi une page inutilisable (`WPX-E016`) ou une réponse qui redemande le mot de passe (`WPX-E015`, avec le statut `200` de l'application) |
| `ws_open` | l'application a accepté une WebSocket (`101`) |
| `ws_close` | la WebSocket est terminée, avec ses volumes dans les deux sens |
| `file` | en navigateur isolé seulement : un fichier est passé en entier. `method` vaut `UPLOAD` (vers l'application), `DOWNLOAD` ou `PRINT` (vers la personne), `path` est le **nom du fichier**, `origin` est vide, `sha256` est là. Un fichier refusé ou coupé est un `denied` avec la même `method` : `bytes_in` ou `bytes_out` dit ce qui est passé, `code` pourquoi |
| `end` | la session est terminée : dernière ligne du journal |

## Ligne de fin

Champs, dans cet ordre : `v`, `ts_ms`, `session`, `kind` (`"end"`), `reason`, qui vaut `closed` (fermée par l'utilisateur ou le core), `expired` (durée maximale ou inactivité), `revoked`, `shutdown` (arrêt de l'agent) ou `error`. Elle est écrite une fois les connexions de la session fermées (deux secondes au plus), pour que leurs dernières requêtes la précèdent.

Un journal se termine par **exactement une** ligne de fin, et rien après. Sans elle, il est **incomplet** (`REC-E005`), même coupé entre deux lignes : session coupée parce que le journal n'était plus pris par le core, connexion perdue, arrêt du core.

Une redirection refusée (`WPX-E004`) est un `denied` : la requête a atteint l'application mais sa réponse n'a pas atteint le navigateur.

Un fichier arrêté à la taille maximale du droit (`WPX-E018`) est un `denied` : quand sa taille n'était pas annoncée, `bytes_in` ou `bytes_out` dit ce qui est passé avant l'arrêt.

## Ce que le lecteur du core refuse

Un journal mal formé est refusé (`REC-E001`) et la session coupée : ligne hors UTF-8 ou au-delà de 16 Kio, objet JSON non plat (valeur autre qu'une chaîne ou un entier non signé), clé répétée, champ du format absent ou mal typé, version autre que `web-jsonl-v1`, session autre que celle du flux, type inconnu, statut hors de 100 à 599, refus sans `code`, octets après la ligne de fin. Au-delà de 256 Mio, le journal est refusé (`REC-E003`). Les champs inconnus, chaînes ou entiers, sont admis (section « Évolution »).

## Exemples

```json
{"v":"web-jsonl-v1","ts_ms":1796000000123,"session":"5f0c…","kind":"request","origin":"https://bmc.lan.example","method":"GET","path":"/ui/index.html","status":200,"bytes_in":0,"bytes_out":5120,"duration_ms":4}
{"v":"web-jsonl-v1","ts_ms":1796000000456,"session":"5f0c…","kind":"denied","origin":"https://bmc.lan.example","method":"GET","path":"/redirect","status":502,"bytes_in":0,"bytes_out":9,"duration_ms":3,"code":"WPX-E004"}
{"v":"web-jsonl-v1","ts_ms":1796000000789,"session":"5f0c…","kind":"denied","origin":"https://meta.lan.example","method":"GET","path":"/","status":502,"bytes_in":0,"bytes_out":9,"duration_ms":1,"code":"WPX-E005","scope_code":"SCP-E011"}
{"v":"web-jsonl-v1","ts_ms":1796000900000,"session":"5f0c…","kind":"end","reason":"closed"}
```

## Évolution

Un lecteur ignore les champs qu'il ne connaît pas. Retirer un champ, en changer le type ou le sens demande une nouvelle version (`web-jsonl-v2`).
