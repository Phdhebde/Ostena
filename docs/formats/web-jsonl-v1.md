# Format `web-jsonl-v1` : journal des sessions d'application web

Le moteur `ostena-webproxy` (ADR-0030, mode 1) écrit un événement par requête relayée ou refusée et deux par WebSocket. Le journal est un fichier JSON Lines (RFC 8259, UTF-8) : **une ligne par événement**, terminée par `\n`, sans retour à la ligne à l'intérieur. Il part vers le core avec l'enregistrement de la session (ADR-0030, PR 7).

## Ce que le journal ne contient jamais

- aucun corps de requête ni de réponse ;
- aucune valeur d'en-tête : ni `Cookie`, ni `Set-Cookie`, ni `Authorization`, ni `Referer` ;
- ni la requête (`?…`) ni le fragment (`#…`) de l'URL, qui portent souvent des jetons ;
- ni le jeton de l'origine publique de la session.

## Champs

Les champs paraissent toujours dans cet ordre ; `code` et `scope_code` seulement quand ils ont une valeur.

| Champ | Type | Contenu |
|---|---|---|
| `v` | chaîne | toujours `"web-jsonl-v1"` |
| `ts_ms` | entier | instant où l'événement est complet, en millisecondes depuis l'époque Unix (UTC) |
| `session` | chaîne | identifiant de la session d'application |
| `kind` | chaîne | `request`, `denied`, `ws_open` ou `ws_close` (plus bas) |
| `origin` | chaîne | origine autorisée de l'application (`https://hôte[:port]`) ; vide si la requête n'a pas pu être rattachée à une origine de la session |
| `method` | chaîne | méthode HTTP reçue du navigateur |
| `path` | chaîne | chemin reçu du navigateur, sans requête ni fragment ; coupé à 1 024 octets et terminé par `…` au-delà |
| `status` | entier | statut rendu au navigateur (`101` pour une WebSocket) |
| `bytes_in` | entier | octets de corps reçus du navigateur (pour `ws_close` : octets du navigateur vers l'application) |
| `bytes_out` | entier | octets de corps rendus au navigateur (pour `ws_close` : octets de l'application vers le navigateur) |
| `duration_ms` | entier | de la réception de la requête au dernier octet rendu, ou à la fin de la WebSocket |
| `code` | chaîne | pour `denied` : code `WPX-E…` du refus (ADR-0030, section 8) |
| `scope_code` | chaîne | quand le contrôle de périmètre a refusé (`WPX-E005`) : code `SCP-E…` de l'ADR-0005 |

## Types d'événements

| `kind` | Quand |
|---|---|
| `request` | une requête relayée à l'application, écrit quand le corps de la réponse a été entièrement rendu, ou abandonné par le navigateur (`bytes_out` dit alors ce qui a été rendu) |
| `denied` | une requête refusée par le bastion et jamais relayée : hôte inconnu, origine étrangère, lecture seule, redirection hors liste, périmètre, connexion, certificat, réponse invalide, WebSocket refusée, requête mal formée |
| `ws_open` | l'application a accepté une WebSocket (`101`) |
| `ws_close` | la WebSocket est terminée, avec ses volumes dans les deux sens |

Une redirection refusée (`WPX-E004`) est un `denied` : la requête a atteint l'application mais sa réponse n'a pas atteint le navigateur.

## Exemples

```json
{"v":"web-jsonl-v1","ts_ms":1796000000123,"session":"5f0c…","kind":"request","origin":"https://bmc.lan.example","method":"GET","path":"/ui/index.html","status":200,"bytes_in":0,"bytes_out":5120,"duration_ms":4}
{"v":"web-jsonl-v1","ts_ms":1796000000456,"session":"5f0c…","kind":"denied","origin":"https://bmc.lan.example","method":"GET","path":"/redirect","status":502,"bytes_in":0,"bytes_out":9,"duration_ms":3,"code":"WPX-E004"}
{"v":"web-jsonl-v1","ts_ms":1796000000789,"session":"5f0c…","kind":"denied","origin":"https://meta.lan.example","method":"GET","path":"/","status":502,"bytes_in":0,"bytes_out":9,"duration_ms":1,"code":"WPX-E005","scope_code":"SCP-E011"}
```

## Évolution

Un lecteur ignore les champs qu'il ne connaît pas. Retirer un champ, en changer le type ou le sens demande une nouvelle version (`web-jsonl-v2`).
