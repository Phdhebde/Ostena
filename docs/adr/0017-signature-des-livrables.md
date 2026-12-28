# ADR-0017 : Signature des livrables

- **Statut** : Accepté. Implémenté dans le lot M1, PR 9a, avec une clé de test tirée à chaque exécution de la CI.
- **Date** : 2026-11-25
- **Révision** : 2026-12-24, la signature et la clé de publication passent en ECDSA P-256 + ML-DSA-65 (jalon M5, PR 3 ; amendement en fin de document)

## Contexte

Un client installe Ostena en environnement isolé, à partir de fichiers copiés à la main : binaires Linux et Windows, SBOM. Il doit pouvoir vérifier, hors ligne et sans outil tiers, que ces fichiers sont ceux que le projet a produits et qu'ils n'ont pas été modifiés en chemin.

Contraintes :

- toute la cryptographie passe par `ostena-crypto`, avec les algorithmes de l'ADR-0009 ;
- aucun outil externe : pas d'OpenSSL, pas d'outil de signature sous licence non permissive ;
- `xtask` reste sans dépendance (ADR-0002) : il ne signe pas lui-même ;
- le jalon M1 demande des binaires signés par la CI, avec une clé de test.

## Décision

### Un manifeste signé

On signe un **manifeste** qui liste l'empreinte de chaque fichier, et non chaque fichier séparément. Une seule signature couvre ainsi un ensemble cohérent : binaires et SBOM d'une même construction.

```text
ostena-release-manifest-v1
<SHA-256, 64 chiffres hexadécimaux minuscules>  <nom>
```

- Une ligne par fichier, **triée** par nom (ordre des octets), chaque ligne terminée par `\n`, sans ligne vide. Après l'en-tête, les lignes sont celles de `sha256sum` : `tail -n +2 manifeste | sha256sum -c` vérifie aussi les empreintes, mais pas la signature.
- Nom : 1 à 128 octets de `A-Z a-z 0-9 . _ + - ~` (le `~` des versions Debian depuis l'ADR-0063), commençant par une lettre ou un chiffre. Pas de répertoire, pas de fichier caché, rien qu'un terminal ou un shell interpréterait.
- 1 à 256 fichiers ; manifeste de 50 Kio au plus.
- **Décodeur strict** : seul l'encodage canonique est accepté, donc `encode(decode(b)) == b`.

### La signature

> Remplacée par la double signature de l'[amendement du 2026-12-24](#amendement-du-2026-12-24--double-signature-m5-pr-3) : lignes v2, clé hybride. Le reste de cette section (choix par `kid`, ordre des contrôles) tient toujours.

- **ECDSA P-256 / SHA-256** (ADR-0009), par `ostena_crypto::p256`, sur `ostena/release-manifest/v1\0 ‖ manifeste`. Le préfixe empêche de réutiliser la signature d'un autre message du projet.
- Fichier `<manifeste>.sig`, une ligne : `ostena-release-signature-v1:<kid>:<signature>`. Le `kid` donne en 16 chiffres hexadécimaux les 8 premiers octets du SHA-256 de la clé publique, comme pour les grants et les têtes d'audit. La signature est encodée en base64url sans remplissage, sous sa forme canonique uniquement.
- La clé est une paire P-256 ordinaire, produite par `ostena ca key new` (PEM PKCS#8 en 0600, clé publique `ostena-p256-public-key-v1`).
- La vérification choisit la clé de confiance par son `kid` (16 clés au plus, pour une rotation). Elle vérifie la signature **avant** d'analyser le manifeste, puis l'empreinte de chaque fichier listé. Les fichiers du répertoire que le manifeste ne liste pas sont ignorés.

Alternative écartée : signer chaque binaire dans son format (Authenticode, signature ELF). Cela demande des outils propres à chaque plateforme et laisse les SBOM de côté. Une signature Authenticode pourra s'ajouter plus tard pour Windows, sans remplacer le manifeste.

### Commandes

Elles sont dans le binaire `ostena`, parce que le client vérifie avec l'outil qu'il installe :

```bash
ostena release key new --use publication --key-out release.key --public-out release.pub
ostena release sign --key release.key --out ostena-release.manifest ostena ostena.exe *.cdx.json
ostena release verify ostena-release.manifest --key release.pub [--signature …] [--dir …]
```

- `sign` n'écrase jamais rien. Il écrit le manifeste puis `<manifeste>.sig`, et retire le manifeste si la signature ne peut pas être écrite.
- `verify` sort en 0 si tout est vérifié, en 1 dès qu'il trouve une erreur `REL-E…` et en 3 pour une erreur d'utilisation ou de lecture (manifeste, signature ou clé illisible), comme `ostena audit verify`.

Le binaire vérifie ses pairs mais ne se prouve pas lui-même. En pratique, le client vérifie avec un binaire `ostena` d'une version déjà installée, ou recoupe le manifeste avec `sha256sum`. La première remise de la clé publique passe par un canal de confiance, comme celle de la clé d'audit.

### Codes

| Code | Signification |
|---|---|
| `REL-E001` | manifeste mal formé (en-tête, ligne, empreinte, nom, ordre, doublon, taille) |
| `REL-E002` | fichier de signature mal formé |
| `REL-E003` | manifeste signé par une clé inconnue (`kid` absent des clés de confiance) |
| `REL-E004` | signature du manifeste invalide |
| `REL-E005` | fichier listé absent ou illisible |
| `REL-E006` | fichier modifié : empreinte différente de celle du manifeste |
| `REL-E007` | clé de signature illisible, ou échec de la signature |
| `REL-E008` | manifeste ou signature déjà présent (jamais écrasé), ou écriture impossible |
| `REL-E009` | aucune ou plus de 16 clés de confiance |

### En CI : une clé de test, jetable

Le job `release-sign` reprend le binaire Linux musl, le binaire Windows et les SBOM de la même exécution. Il tire une **clé de test éphémère** avec `ostena release key new --use test`, signe, détruit la clé privée, vérifie, puis s'assure qu'une copie modifiée est refusée (code 1). L'artefact `ostena-test-signed` contient les fichiers, le manifeste, sa signature et la clé publique de test.

Cette signature prouve l'intégrité de l'artefact, **pas son origine** : n'importe qui peut tirer une telle clé. Nous n'avons pas voulu d'une clé privée de test versionnée, parce que dans un dépôt public elle deviendrait vite une clé « connue » qu'on finit par croire.

## Conséquences

- Un client vérifie un livrable hors ligne avec `ostena release verify` et la clé publique du projet. `sha256sum` reste un recoupement possible.
- La **clé de publication** réelle n'existe pas encore (voir l'amendement ci-dessous pour son usage). Elle viendra avec l'industrialisation (lot L15, mises à jour signées) : génération hors ligne en cérémonie, clé privée hors de la CI, publication de la clé publique et de son `kid`. D'ici là, aucun artefact de la CI ne doit être présenté comme signé par le projet.
- La signature reste ECDSA P-256 seule. L'ADR-0009 prévoit ECDSA P-256 + ML-DSA-65 pour les signatures durables. C'est fait depuis l'amendement « double signature » ci-dessous.
- La reproductibilité bit à bit (ADR-0002) n'est pas vérifiée : la signature atteste « ce que la CI a construit », pas « ce que le source produit ».

## Amendement du 2026-12-24 : contrôle avant toute mise à jour (M4, PR 22)

### Contexte

Le manifeste existait, mais rien n'obligeait à le vérifier avant d'installer, et la clé à utiliser était donnée à chaque commande. Une version ancienne, bien signée mais vulnérable, passait aussi.

### Décision

**Clé épinglée.** `/etc/ostena/release-keys/<kid>.pub`, 16 clés au plus, écrit par `ostena update key add` contre l'empreinte tapée par une personne. Une ligne :

```text
ostena-release-key-v1:<publication|test>:<clé publique>:<signature de la clé par elle-même>
```

L'usage est signé par la clé (`ostena/release-key/v1\0`) : une clé de test ne se fait pas passer pour une clé de publication sans sa moitié privée. **Une clé de test est refusée en production** (`UPD-E003`), à l'épinglage comme à la vérification. La production est la valeur par défaut : seule une machine dont toutes les configurations disent `development` y échappe. L'usage est une déclaration de celui qui tire la clé : c'est l'épinglage par empreinte, pas l'usage, qui protège d'une clé étrangère.

**Rotation.** La clé en place signe la suivante (`ostena release key approve`, domaine `ostena/release-key-endorsement/v1\0`) ; une machine qui a épinglé la première accepte la seconde. Une clé de test et une clé de publication ne s'approuvent pas. Pas de révocation à distance : une machine isolée ne l'apprendrait pas.

**Le manifeste v1 ne change pas**, pour qu'un binaire déjà installé puisse vérifier le premier bundle signé. Il couvre l'archive et un fichier `<bundle>.update`, canonique :

```text
ostena-update-v1
version: <version Debian>
serial: <date du commit, en secondes>
sums: <SHA-256 de SHA256SUMS>
```

`sums` permet de vérifier de nouveau chaque fichier une fois l'archive déballée. La version installée et sa série sont dans le paquet (`/usr/share/ostena/release`).

**Ordre des contrôles** : clés épinglées et leurs droits, signature, description, archive, puis version. Un manifeste altéré, tronqué, signé par une autre clé ou plus ancien est refusé avant que quoi que ce soit soit déballé. Un retour arrière voulu demande `--allow-rollback "motif"`, écrit dans `/var/lib/ostena-update/history.jsonl` et au journal du système **avant** de continuer ; si l'écriture échoue, rien ne se fait.

Le dossier provisoire est en 0700 jusqu'à la vérification de chaque fichier. `open` et `apt` refusent (`UPD-E009`) un chemin dont un dossier parent appartient à un autre compte ou lui est ouvert en écriture, sauf bit collant (`/tmp`).

**Pas de signature APT native.** Le dépôt n'a pas de fichier `Release` signé : APT n'accepte que des signatures OpenPGP, dont les identifiants de clé v4 imposent SHA-1, un écart de plus à l'ADR-0009, et une seconde clé à garder. À la place, `ostena update apt` vérifie la signature et chaque fichier, puis lance `apt-get` sur ce dépôt seul, par une source écrite dans `/run` et retirée ensuite. Aucune source `trusted=yes` ne reste en place.

### Codes

`UPD-E001` à `UPD-E012`, jamais renumérotés ni réemployés ; la table est dans le [guide d'installation](../guide-installation.md#refus-dune-mise-à-jour).

### Conséquences

- **La première installation reste l'angle mort** : un binaire ne prouve pas sa propre origine. Le guide demande de vérifier le manifeste sur une autre machine, ou de comparer une empreinte obtenue par un autre canal.
- `apt-get` lancé à la main, ou `dpkg -i`, contourne le contrôle : root reste root. Le contrôle protège d'un bundle falsifié, pas d'un administrateur malveillant.
- L'historique est local et modifiable par root. Il n'est pas dans la chaîne d'audit : la commande sert aussi sur des machines sans core, et le core est souvent arrêté à ce moment. L'envoi du journal du système au SIEM en garde une copie.
- L'agent Windows et son MSI ne sont pas couverts : ils se vérifient avec `ostena release verify`.
- La cérémonie, la garde, la rotation et la compromission sont dans [clé de publication](../exploitation/cle-de-publication.md).

## Amendement du 2026-12-24 : double signature (M5, PR 3)

### Contexte

L'ADR-0009 demande ECDSA P-256 **et** ML-DSA-65 pour les signatures durables, et l'[ADR-0044](0044-signatures-durables-hybrides.md) les a données à la chaîne d'audit. Une clé de publication vit des années et se remplace machine par machine, sans réseau : c'est elle qu'il faut protéger en premier d'un calculateur quantique. La clé réelle n'existe pas encore ; après la cérémonie, ce changement coûterait une rotation chez chaque exploitant.

### Décision

**Seule la signature change.** Le manifeste garde son format et son en-tête v1 : `sha256sum` le recoupe comme avant. Les trois lignes signées passent en v2, avec la signature hybride d'`ostena_crypto::hybrid::signature`, valide seulement si ses deux moitiés le sont :

| Ligne | Contexte signé |
|---|---|
| `ostena-release-signature-v2:<kid>:<signature>` | `ostena/release-manifest/v2` |
| `ostena-release-key-v2:<usage>:<clé publique>:<signature>` | `ostena/release-key/v2` |
| `ostena-release-key-endorsement-v2:<kid>:<signature>` | `ostena/release-key-endorsement/v2` |

Le `kid` et l'empreinte viennent du SHA-256 de la clé hybride encodée. Une signature fait 4,5 Kio en base64url, une ligne de clé 7,2 Kio.

**La v1 est refusée, sans repli** (`REL-E002`, `UPD-E002`) : aucune version n'a été publiée avec une clé P-256 du projet, il n'y a donc rien à ménager, et un second format accepté serait un chemin de rétrogradation. Une clé v1 épinglée arrête la commande avec la marche à suivre, au lieu d'être ignorée.

**Une seule façon de tirer la clé** : `ostena release key new`. Le fichier privé est celui des clés hybrides (`ostena-hybrid-private-key-v1`) ; `ostena release sign` refuse une clé P-256 (`REL-E007`). `ostena release verify --key` prend la ligne de clé, `publication.pub`, dont l'usage est signé. L'option `--p256-out` disparaît.

### Conséquences

- Un binaire antérieur à la 1.0 ne vérifie pas un bundle de la 1.0. Pour cette mise à jour-là, le [guide](../guide-installation.md#2-nouveau-bundle) compare l'archive à une empreinte obtenue par un autre canal, avant d'en lancer quoi que ce soit : la même confiance que pour une première installation. Les suivantes n'ont plus besoin de rien.
- Un retour à une version antérieure à la 1.0 compare l'ancien bundle à l'empreinte gardée avant la mise à jour.
- La procédure de cérémonie ne change pas, hors l'option retirée.
