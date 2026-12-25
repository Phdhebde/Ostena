# ADR-0046 : Recherche dans l'historique des sessions

- **Statut** : Accepté, mis en œuvre (ligne 11)
- **Date** : 2026-12-25
- **Portée** : jalon M5, lignes 7 (cet ADR) et 11 (mise en œuvre) de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0016](0016-transcripts-des-sessions.md) (transcripts), [ADR-0030](0030-applications-web-par-proxy-isole.md) (journal des applications web), [ADR-0033](0033-conservation-et-purge.md) (purge), [ADR-0035](0035-chiffrement-des-enregistrements.md) (chiffrement), [ADR-0011](0011-socle-du-core-et-postgresql.md) (PostgreSQL)

## Contexte

Après un incident, l'auditeur demande : « qui a lancé `iptables -F` cette année ? ». Le core garde tout ce que les terminaux ont affiché, mais il faut ouvrir chaque enregistrement pour le savoir.

Le critère de sortie de M5 : une recherche sur 100 millions d'événements répond en moins de 1 s au p95.

Une difficulté domine les autres. Les enregistrements sont chiffrés un par un et leur clé est détruite à la purge (ADR-0035). Un index en clair **referait à côté une copie lisible de tout ce qui a été affiché**, mots de passe compris, dans la base et dans ses sauvegardes.

## Décision

### 1. PostgreSQL, sans moteur de plus

L'index est une table de la base du core, avec un index GIN. Pas de moteur embarqué, pas de service, pas d'extension.

### 2. L'index ne contient pas de mots, seulement leurs empreintes à clé

- Chaque mot est remplacé par `HMAC-SHA-256(clé du mois, mot normalisé)`, tronqué à 32 bits. Une recherche calcule l'empreinte des mots demandés et compare.
- **Une clé par mois** (un douzième d'année moyenne, compté depuis 1970), tirée au hasard, enveloppée comme les clés des enregistrements. Elle est détruite avec la partition du mois : une vieille sauvegarde de l'index devient muette, comme les enregistrements qu'elle accompagne.
- 32 bits suffisent, parce que le résultat est **toujours vérifié** : le core ouvre le passage de l'enregistrement et y cherche les vrais mots. Une collision coûte une lecture, jamais un faux résultat.
- Ce qui reste visible de qui lit la base sans la clé : combien de passages partagent une même empreinte dans un mois. C'est bien moins que le texte, mais ce n'est pas rien. Le volume chiffré reste exigé.

### 3. Une ligne d'index pour un passage, pas pour un mot ni une ligne de terminal

- Un **passage** regroupe 32 lignes affichées au plus. La ligne d'index porte l'instant, la session, le segment, la position dans l'enregistrement et le tableau des empreintes distinctes.
- La table est **partitionnée par mois**. La recherche va du mois le plus récent au plus ancien et s'arrête dès qu'elle a 50 résultats. Un mot fréquent se trouve donc dans le dernier mois, un mot rare parcourt douze index presque vides : les deux sont rapides.

### 4. Ce qui est indexé

| Source | Contenu indexé |
|---|---|
| Terminal SSH | ce qui est affiché, séquences d'échappement retirées, la commande d'un `exec`, et les notes de transfert (noms des fichiers) |
| Application web en mode 1 | méthode, hôte et chemin du journal `web-jsonl-v1`, qui n'a déjà ni requête ni corps |
| Application web en navigateur isolé ([ADR-0013](0013-applications-web-et-navigateur-isole.md)) | les mêmes lignes, prises dans l'enregistrement de l'écran ; rien des images |
| RDP | rien : l'enregistrement ne garde que des images. Le titre des fenêtres de RemoteApp, prévu ici d'abord, n'est pas enregistré ([ADR-0048](0048-remoteapp.md)) |
| VNC | rien |

Les frappes ne sont pas enregistrées (ADR-0016), donc pas indexées. Une commande se retrouve parce que le terminal l'affiche. Un mot de passe tapé sans écho n'est ni dans l'enregistrement, ni dans l'index.

Reconnaître du texte dans l'image d'un bureau (OCR) reste hors de portée de la version 1.0.

### 5. Découpage en mots

Minuscules, sans accents. Un mot est une suite de lettres, chiffres et `_`, de 128 octets au plus. Deux mots voisins que seule de la ponctuation sépare sont aussi indexés **ensemble** : `/etc/ssh/sshd_config` donne `etc`, `ssh`, `sshd_config`, `etc/ssh` et `ssh/sshd_config`. Une adresse IP ou un début de chemin se cherchent donc tels quels, sans ramener tout ce qui contient un `10` ou un `etc`.

Un passage se termine dès que la ligne en cours est finie après 32 lignes, et au plus tard à 64 lignes ou 8 Kio. Il se relit seul, sans rien de ce qui précède.

Une ligne de terminal est suivie avec ses corrections (retour arrière, déplacements et effacements dans la ligne) : une commande tapée lettre à lettre se retrouve entière. Ce qui a été affiché puis recouvert est gardé.

La recherche trouve les passages qui contiennent **tous** les mots. Un texte entre guillemets doit se suivre tel quel, sur une même ligne : la vérification dans l'enregistrement s'en charge. **Pas de recherche par début de mot ni par motif** : une empreinte ne s'y prête pas. C'est le prix de la section 2, et la page le dit.

### 6. Quand l'index se fait

Après le scellement, par une tâche de fond qui relit l'enregistrement. Rien ne s'ajoute au chemin d'une session. La tâche reprend où elle en était après un arrêt et indexe aussi les enregistrements antérieurs à la mise à jour. **Une session en cours ne se trouve donc pas** ; elle s'observe (ADR-0045).

Sur une paire, seul le nœud actif indexe ; l'index suit la réplication de la base.

### 7. Qui cherche, et ce qui en reste

- Chacun cherche dans **ses** sessions. Le rôle `audit` cherche dans toutes, avec un motif, comme pour un rejeu.
- Un résultat donne la personne, la cible, l'instant, un extrait de trois lignes, et ouvre le rejeu à cet instant. Le rejeu garde son propre motif et son propre événement.
- Événement `recording.searched` (**accordant** : sans trace, pas de résultat), avec le motif et le nombre d'extraits montrés. Quand le rôle `audit` voit l'extrait de la session d'un autre, un `recording.excerpt_shown` (accordant lui aussi, dans la même transaction) nomme la session, la personne et le nombre d'extraits : son export de données le contient. **Les mots cherchés n'y figurent pas en clair** : on cherche parfois un mot de passe qui a fui. La chaîne en garde l'empreinte à clé, comme pour une commande `exec` (ADR-0014).
- Au plus 200 passages ouverts par recherche et 4 recherches à la fois. Au-delà, ou après 15 s, la page demande de préciser. Codes : `SCH-E001` (recherche coupée, ou pas de `recording_key`), `SCH-E002` (trop longue), `SCH-E003` (trop de recherches à la fois).

### 8. Purge

Les lignes d'index d'un enregistrement sont effacées dans la transaction qui le purge. Une partition vide est supprimée, sa clé avec elle. Un enregistrement gelé pour contentieux garde les siennes, et la clé de son mois. L'effacement d'une personne ne change rien à l'index, qui ne porte pas son nom.

## Mesures

100 millions de lignes sur douze mois, 10 mots par ligne : neuf tirés d'un vocabulaire de 200 000 mots selon une loi de Zipf, un presque unique (adresse, numéro). 264 recherches : un, deux ou trois mots, mots rares, très fréquents, absents. 50 résultats demandés, les plus récents d'abord. Machine de 4 cœurs et 15 Gio, PostgreSQL 16 avec ses réglages d'origine.

| | Empreintes par passage | Texte et `tsvector` | `tantivy` 0.25 |
|---|---|---|---|
| p50 | 7 ms | 10 ms (1) | 8 ms |
| **p95** | **146 ms** | **plus de 3 s** (1) | 256 à 277 ms |
| p99 | 189 ms | plus de 3 s (1) | 406 à 501 ms |
| p95 à froid (caches vidés) | 148 ms | non mesuré | non mesuré |
| Disque | 11 Gio, dont 8 d'index | 21 Gio, dont 9 d'index | 3,5 Gio |
| Construction | 6 min 32 s | 16 min 4 s | 10 min 18 s |
| Contenu lisible sans clé | non | oui | oui |
| Dépendances de plus | 0 | 0 | environ 125 crates |

(1) Un échantillon de 47 des 264 recherches, arrêtées à 3 s : 10 l'ont été, celles des mots fréquents, dont PostgreSQL lit et trie toutes les lignes du mois avant d'en garder 50. Le p50 est celui des 37 autres. Un index de plus sur l'instant pourrait aider ces mots-là ; il n'a pas été essayé, le texte en clair suffisant à écarter la solution.

Les passages s'ajoutent à un index déjà plein au rythme de 27 000 lignes par seconde sur un cœur.

Ces temps ne comprennent pas la vérification dans les enregistrements. Mesurée à part (ligne 11, binaire non optimisé, 200 enregistrements chiffrés de 600 Kio, cache du système chaud), elle ajoute 0,2 s pour 50 résultats et 0,8 s dans le pire cas, 200 passages ouverts pour rien. Au p95, le total reste sous 1 s ; le pire cas s'en approche. Les deux mesures n'ont pas été faites ensemble sur 100 millions de lignes. Le texte est synthétique ; un vrai terminal répète davantage ses mots, ce qui réduit l'index et concentre les résultats.

## Solutions écartées

- **`tantivy`** : le plus petit sur disque, et rapide. Mais l'index est un ensemble de fichiers à côté de la base : il faut le répliquer sur la paire, le sauvegarder au même instant, le purger et le chiffrer nous-mêmes. Il ajoute quelque 125 crates à un binaire de sécurité.
- **Recherche plein texte de PostgreSQL sur le texte** : simple, avec la recherche par début de mot, mais elle garde le texte ou ses mots en clair. Une ligne d'index par ligne affichée la rend aussi deux fois plus grosse, et trop lente sur les mots fréquents.
- **Elasticsearch ou OpenSearch** : une machine virtuelle Java, exclue du produit.
- **Pas d'index, lecture de tous les enregistrements** : des heures sur un an d'historique.

## Conséquences

- Aucune dépendance nouvelle. La recherche exige `core.ssh.recording_key`, déjà obligatoire en production : sans elle, rien n'est indexé. Une clé de plus dans la hiérarchie des clés d'enregistrement, sans réglage nouveau.
- Le disque de la base croît d'environ 110 octets par ligne affichée : le guide de dimensionnement le dit.
- L'extraction du texte d'un terminal est un nouvel analyseur de données hostiles : tests de propriétés et cible de fuzz.
- `[core.search] enabled = false` coupe l'indexation. Elle est active par défaut : l'index ne contient rien que l'enregistrement ne contienne déjà.
- **Limites connues** : pas de recherche par début de mot ; pas de sessions en cours ; rien sur le contenu d'un bureau ; un programme plein écran (éditeur, moniteur) donne un texte haché, dont certains mots peuvent manquer.
