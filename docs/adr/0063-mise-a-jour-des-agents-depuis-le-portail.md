# ADR-0063 : Mise à jour des agents depuis le portail

- **Statut** : Accepté (demande du mainteneur, 2026-12-28). Migration 67, messages du tunnel version 12.
- **Date** : 2026-12-28
- **Complète** : ADR-0007 (service agent), ADR-0008 (tunnel), ADR-0017 (signature des livrables), ADR-0024 (paquets de l'agent), ADR-0053 (passerelles dans le portail)

## Contexte

Un agent se met à jour à la main, machine par machine. Le portail dit seulement qu'une machine n'a pas la version du core. Le mainteneur veut un bouton, par machine ou pour toutes, avec signature vérifiée et retour arrière si la mise à jour échoue.

Deux faits commandent la solution :

- le service de l'agent n'a **aucun droit** sur son propre programme (compte virtuel et SID restreint sous Windows, `ProtectSystem=strict` sous Debian), et doit rester ainsi ;
- le core ne doit pas pouvoir faire exécuter **n'importe quoi** en administrateur sur les passerelles : un core compromis tiendrait alors toutes les machines.

## Décision

### 1. Un fichier signé

`ostena release agents` produit, sur le poste qui signe, un seul fichier `ostena-agents-<version>.ostena` : le manifeste de l'ADR-0017, sa double signature, une description, puis les paquets tels quels (MSI, `.deb`).

```text
ostena-agents-v1
version: <version Debian>
serial: <date du commit, en secondes>
debian-amd64 <taille> ostena-agent_<version>_amd64.deb
debian-amd64 <taille> ostena_<version>_amd64.deb
windows-x64 <taille> ostena-agent-<version>-x64.msi
```

La **série** ne fait que croître : elle sert à refuser une version plus ancienne. Une plateforme peut manquer ; ses machines ne sont alors pas proposées.

### 2. L'administrateur le dépose dans le portail

Le core le range dans PostgreSQL, par morceaux : la réplique d'une paire et la sauvegarde l'ont donc aussi. Un seul fichier est gardé, le dernier. Le core contrôle les empreintes à l'arrivée, et la signature s'il connaît la clé, mais **ce contrôle ne protège que d'une erreur** : celui qui compte est fait sur chaque machine.

### 3. L'agent télécharge, un programme à part installe

1. Le core envoie l'ordre avec le manifeste, la signature et la description. L'agent vérifie, télécharge les paquets de sa plateforme par le tunnel, 32 Kio à la fois et à sa demande : une frappe au clavier ne passe jamais derrière un gros envoi.
2. L'agent dépose le tout dans son dossier d'état et réveille l'**installateur**, un service séparé qui ne tourne que ce temps-là :
   - Debian : `ostena-agent-update.path` guette le dépôt et lance `ostena-agent-update.service`, en root ;
   - Windows : service `OstenaAgentUpdate`, compte LocalSystem, à la demande. Le service de l'agent a le droit de le **démarrer**, rien d'autre.
3. L'installateur ne croit pas l'agent. Il recopie les fichiers dans un dossier que lui seul peut écrire, puis refait **tous** les contrôles : clé de confiance, signature, description, plateforme, empreintes, série supérieure à celle installée. Il ne lit de l'agent aucun chemin, aucune commande.
4. Il met de côté les paquets en place, installe (`dpkg -i`, `msiexec /i … /qn`), puis attend que le service tourne **et soit relié au core**, 3 minutes au plus.
5. Sinon, il remet les paquets précédents et vérifie de même.

Un agent compromis peut donc, au pire, demander l'installation d'une version plus récente, signée par le projet.

**Paquets précédents.** Windows garde le MSI installé (`LocalPackage`) : il est copié avant l'installation. Debian ne garde rien : l'installateur reconstruit les deux `.deb` à partir des fichiers installés et de leurs scripts, comme le fait `dpkg-repack`. Si Windows Installer a annulé lui-même une installation ratée, les fichiers précédents sont déjà là : l'installateur réinscrit seulement les services (`agent setup`), et ne réinstalle le paquet que si cela échoue.

### 4. Quelles clés font foi

Une machine accepte :

- les clés de publication **livrées dans le binaire** (`crates/ostena-crypto/src/release/published.keys`) : qui a installé l'agent a déjà fait confiance à ce binaire ;
- celles qu'un administrateur épingle sur la machine, `ostena agent trust-key`, dans `release-keys` à côté de la configuration.

Une clé de test est refusée en production. **La liste livrée est vide tant que la [cérémonie](../exploitation/cle-de-publication.md) n'a pas eu lieu.** D'ici là, le portail dit quelles machines n'ont pas de clé et quoi faire.

Le core ne peut pas ajouter une clé à une machine déjà installée : ce serait rendre la signature inutile.

### 5. L'ordre, et la suite

- **Une machine à la fois par groupe** : la suivante attend que la précédente soit reliée de nouveau. Un groupe de deux machines sert pendant toute l'opération.
- **Un échec arrête la suite** du même ordre, dans tous les groupes.
- La mise à jour **coupe les sessions** de la machine. Le choix proposé attend qu'aucune ne soit ouverte ; l'administrateur peut passer outre, et le portail lui dit combien de sessions seront coupées.
- Une machine éteinte garde son ordre, qui s'exécute à son retour. Il s'annule tant qu'il n'est pas parti.
- L'état est en base : un redémarrage ou une bascule du core ne perd rien.
- Sans nouvelles 15 minutes après l'envoi, l'ordre échoue (`AGU-E013`). Si la machine revient ensuite et dit ce qui s'est passé, son compte rendu remplace cet échec.

### 6. Ce qui ne passe pas par là

Une machine qui porte aussi le core, le coffre ou le témoin partage avec eux le paquet `ostena` : elle se met à jour par le bundle (ADR-0017), et le portail le dit (`AGU-E007`). De même un agent installé sans paquet.

`ostena agent update <fichier>` fait la même chose sur la machine, sans portail : mêmes contrôles, même retour arrière.

### 7. Droits, traces, codes

Permission `gateways.manage` ; déposer un fichier ou donner un ordre demande une authentification de moins de cinq minutes. Événements : `agent.release_added` et `agent.update_ordered` (accordants), `agent.update_cancelled`, `agent.update_finished`.

| Code | Signification |
|---|---|
| `AGU-E001` | aucune clé de publication connue sur cette machine |
| `AGU-E002` | clé illisible, ou clé de test en production |
| `AGU-E003` | signature ou manifeste refusé |
| `AGU-E004` | description refusée |
| `AGU-E005` | fichier absent, tronqué ou modifié |
| `AGU-E006` | version qui n'est pas plus récente que celle installée |
| `AGU-E007` | machine qui ne se met pas à jour ainsi (core sur la même machine, agent installé sans paquet) |
| `AGU-E008` | aucun paquet pour ce système dans le fichier |
| `AGU-E009` | installation en échec ; version précédente remise |
| `AGU-E010` | agent non relié après l'installation ; version précédente remise |
| `AGU-E011` | échec, et version précédente non remise ou non reliée : intervenir sur la machine |
| `AGU-E012` | lecture, écriture ou programme du système en échec |
| `AGU-E013` | sans nouvelles de la machine |
| `AGU-E014` | une autre mise à jour est en cours |

## Alternatives écartées

- **Remplacer le seul programme** : plus court, mais le système croirait encore l'ancienne version installée, et une réparation du MSI ou `dpkg` la remettrait.
- **Donner à l'agent le droit d'écrire son programme** : un agent compromis le resterait après un redémarrage.
- **Télécharger depuis Internet** : contraire à l'air gap.
- **Livrer les paquets de l'agent avec le core** : le core Linux devrait attendre et embarquer la construction Windows. À revoir quand la publication des versions sera en place.

## Conséquences

- Les agents d'avant cette version n'ont pas l'installateur : une **dernière mise à jour à la main** est nécessaire. Le portail les montre comme trop anciens.
- Une panne de courant pendant l'installation laisse le système de paquets décider de l'état. L'ordre finit en `AGU-E013`.
- Si le core s'arrête pendant les 3 minutes d'attente, la version précédente est remise à tort. C'est sans danger ; on relance.
- Un service de plus est inscrit sur chaque passerelle. Il ne tourne pas hors d'une mise à jour, et n'occupe donc pas de mémoire.
