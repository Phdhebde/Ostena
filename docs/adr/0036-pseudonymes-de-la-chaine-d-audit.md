# ADR-0036 : Pseudonymes de la chaîne d'audit

- **Statut** : Proposé
- **Date** : 2026-12-24
- **Complète** : ADR-0012 (chaîne d'audit, export SIEM), ADR-0033 (§ 7, effacement des comptes), ADR-0034 (époques), ADR-0038 (journal du coffre). Écart E6 et ligne R9 du [plan M3](../plan-m3.md), ligne 23 du [plan M4](../plan-m4.md).

## Contexte

La chaîne d'audit portait en clair des noms, des identifiants de connexion, des DN, des comptes, des adresses et des motifs. Elle est scellée : rien ne s'y corrige ni ne s'y efface avant le retrait d'une époque entière. Un compte effacé (ADR-0033) y restait donc nommé, comme dans chaque export et dans le SIEM.

Il faut à la fois :

- qu'une personne effacée ne puisse plus être nommée à partir de la chaîne, ni d'un export fait ensuite ;
- qu'un auditeur puisse encore lire un export hors ligne, et qu'un nom affiché soit prouvé ;
- que les enregistrements déjà écrits restent valides, sans réécriture.

## Décision

### 1. La chaîne porte une référence, jamais le texte

Une personne est dans la chaîne par son **UUID** (`user_id`, ou l'acteur). Tout texte qui la désigne, ou peut la désigner, est remplacé par une **référence** de 32 octets :

`HMAC-SHA-256(sel, "ostena/audit-name/v1\0" ‖ personne connue ou non ‖ UUID ‖ texte)`

Le sel fait 32 octets tirés au hasard pour ce texte. Le sel, l'UUID et le texte forment l'**ouverture**. Elle reste hors de la chaîne, dans la table `audit_name` (migration 45 du core, migration 8 du coffre).

- **Avec l'ouverture**, n'importe qui vérifie sans clé que ce texte est celui que le core a enregistré. Un texte modifié dans la table ne se prouve plus : il n'est pas affiché (`audit.name_altered` au journal du système ; `VLT-E009` au coffre).
- **Sans elle**, la référence ne dit rien, pas même à qui devine le texte. Détruire l'ouverture efface le nom de tous les enregistrements et de tous les exports à la fois, sans changer un seul hash.

Un même texte sur une même personne garde sa référence : les événements se corrèlent. Un acteur administrateur (compte du système) ou pair (adresse) s'écrit `ref:` et 64 chiffres hexadécimaux ; un administrateur du portail reste `user:<uuid>`. Le port d'une adresse a son propre champ (`client_port`, `peer_port`), pour qu'une adresse n'ait qu'une référence.

Les émetteurs d'événements n'ont rien à savoir : le remplacement se fait au seul point d'écriture de chaque chaîne. `ChainTip::append` refuse un événement qui contient encore un texte personnel. **Un champ inconnu est personnel par défaut**, et un test exige une décision pour chaque champ.

### 2. Inventaire des champs

| Classe | Champs | Dans la chaîne |
|---|---|---|
| Désigne directement | `name`, `display_name`, `directory_dn`, `principal`, `account` ; acteur administrateur | référence |
| Désigne indirectement | `client_addr`, `peer_addr`, `source` (adresse à laquelle une session du portail est liée) ; acteur pair | référence, sans le port |
| Texte libre | `reason` | référence |
| Déjà en empreinte à clé | `name_hmac`, `command_hmac`, `reason_hmac`, `ticket_hmac` (et les longueurs) | inchangé (ADR-0016, ADR-0039) |
| Identifiant de personne | `user_id`, `login_session`, `access_session`, `approvers`, `earlier_approvers`, acteur utilisateur | UUID en clair |
| Machines et inventaire | `host`, `resource`, `host_names`, `addresses`, `destination`, `user_group`, `identity_source`, `scim_client`, `scim_group`, `node`… | en clair |
| Mots du produit | codes, protocoles, modes, rôles, versions, empreintes de clés, dates, compteurs | en clair |

`name`, `display_name` et `reason` restent en clair dans les seuls événements où ils nomment une chose (ressource, groupe de passerelles, nœud) ou viennent d'une liste fermée du produit. La liste est dans `ostena_audit::names`. Aucun événement ne porte de nom de poste, de courriel ni de téléphone. Le numéro de ticket n'est dans la chaîne qu'en empreinte.

Une ouverture appartient à une personne : celle que l'événement concerne pour un nom, un compte ou un motif ; celle qui agit pour une adresse. Elle n'appartient à personne quand l'événement ne désigne aucun utilisateur (compte du système d'un administrateur, inconnu, compte cible créé à l'inventaire).

### 3. Effacement

- **Compte effacé** (échéance ou `ostena core user erase`) : ses ouvertures partent dans la transaction de l'effacement. Un événement resté en file et écrit ensuite reçoit une référence que rien n'ouvre.
- **Époque retirée** : partent les ouvertures qu'aucun enregistrement plus récent n'emploie.
- **Droits** : le service ne peut supprimer que les ouvertures d'un compte effacé (déclencheur), et ne peut modifier aucun texte.
- **Retour à la migration 44** : la table est mise de côté dans le schéma `ostena_reverted` ; la remontée la reprend, moins les comptes effacés entre-temps.

### 4. Lecture et export

L'export ne contient que des références. `ostena core audit export --names <fichier>` écrit à côté un **répertoire des noms** : une ligne d'en-tête `ostena-audit-names-v1 <chaîne>`, puis `<sel> <UUID ou -> <texte>` par ligne.

Il n'est **ni signé ni scellé**, parce qu'il n'en a pas besoin : chaque ligne se prouve contre la chaîne signée. On le détruit seul, en entier ou ligne par ligne (`grep -v <UUID>`), sans toucher à la preuve. Une ligne manquante ne se voit que comme un nom inconnu.

- `ostena audit read <export> [--names <fichier>]` lit un export hors ligne. Un répertoire mal formé est refusé (`AUD-E028`).
- `ostena audit verify` ne change pas et ne demande pas les noms.
- `ostena audit reconcile` compare les comptes seulement avec `--core-names` et `--vault-names` : le core et le coffre tirent chacun leurs références. Sans eux, les comptes sont comptés « non comparés », sans changer le code de sortie. Le reste est toujours comparé.
- `ostena audit user-export` et l'affichage du core résolvent les noms depuis la table.

### 5. SIEM

| Réglage de `[core.audit]` | Ce que reçoit le collecteur |
|---|---|
| aucun (**défaut**) | les références seules ; un texte d'un ancien enregistrement est remplacé par `masqué` |
| `siem_pseudonym_key` | en plus, un pseudonyme à clé (`ps-…`), le même pour un texte où qu'il soit |
| `siem_names = true` | en plus, les noms **en clair** ; journalisé à chaque démarrage (`audit.siem_names`) |

Les deux réglages ensemble sont refusés (`CFG-V012`). `siem_names` est admis en production : l'organisme peut avoir besoin des noms dans son centre de supervision, et la copie est alors à inscrire au registre. Les noms suivent l'événement (`enrichments` en OCSF, extensions après `OstenaNames` en CEF) : la partie prouvable reste la même dans les trois modes. `verify-siem --names` compare aussi les noms ; sans le répertoire, ils sont comptés comme non prouvés.

**Coût du défaut** : deux personnes derrière une même adresse ont deux références. Corréler par adresse dans le SIEM demande l'une des deux options.

### 6. Enregistrements antérieurs

Rien n'est réécrit : ils restent valides et vérifiables, **et leurs noms y restent lisibles, même après l'effacement de la personne**, jusqu'au retrait de leur époque. Aucune commande ne clôt une époque : celle qui est ouverte à la mise à jour se clôt seule après `epoch_days`, et c'est la dernière à contenir des noms en clair. Son retrait, `audit_days` après, enlève les derniers de la base. Baisser `epoch_days` à 1 le temps d'une clôture avance ce terme. Les exports déjà faits sont à effacer par l'exploitant.

### 7. Journal du coffre

Même mécanisme, autre table. Le journal du coffre nomme surtout des comptes de fiches, des administrateurs (`uid:<n>`) et des adresses de pairs ; une personne n'y figure par son UUID que pour la consultation d'un mot de passe. **Le service du coffre ne supprime aucune ouverture** : il ne sait pas quand le core efface quelqu'un. Seul le propriétaire du schéma peut le faire, à la main. Le journal du coffre n'a pas d'époques.

### 8. Journal du système

Une ligne qui concerne une personne connue porte son UUID, sans nom, DN, principal, compte ni adresse. L'adresse reste pour un inconnu (connexion refusée, limitation de débit), où elle est la seule information utile. Un test relit les macros de journalisation du core, du coffre et du binaire.

## Alternatives écartées

- **Une clé de chiffrement par personne, détruite à l'effacement** : même effet, mais le texte chiffré reste dans la chaîne. L'effacement dépendrait de la destruction de toute copie de la clé et de la solidité du chiffrement pendant la vie de la preuve. Donner les noms à un auditeur, ce serait lui donner des clés.
- **Un HMAC sous une clé unique** : qui a la clé retrouve par essais tous les noms, effacés ou non. On ne peut pas oublier une seule personne.
- **Un numéro aléatoire et une table signée** : la chaîne ne prouve pas le nom ; il faut signer la table, et la resigner à chaque effacement.
- **L'UUID seul, sans référence** : on perdrait la trace d'un renommage, du compte cible, de l'adresse et du motif, dont l'enquête a besoin.

## Conséquences

- Une personne effacée n'est plus nommable depuis les nouveaux enregistrements, y compris dans les exports et copies de la chaîne déjà faits, si le répertoire des noms qui les accompagnait est détruit.
- **Ce qui reste** :
  - les enregistrements antérieurs (section 6) ;
  - l'UUID, donc le fait qu'une même personne, sans nom, a agi ;
  - le nom d'un compte cible inscrit à l'inventaire, le compte du système d'un administrateur, et ce que d'autres ont écrit dans un texte libre, jusqu'au retrait de l'époque ;
  - les noms de machines, de ressources et de groupes, s'ils sont nominatifs ;
  - les noms du journal du coffre, sans terme automatique ;
  - les répertoires des noms, les copies SIEM avec noms et les sauvegardes, à la charge de l'exploitant. Restaurer une sauvegarde ramène les noms : les effacements faits depuis sont à refaire.
- Une base perdue sans sauvegarde emporte les noms, pas la preuve.
- Les outils qui lisaient un nom dans un export demandent désormais `--names`. Les règles d'un SIEM fondées sur un nom ou une adresse sont à revoir, ou une option à choisir.
- Chaque enregistrement qui porte un texte personnel coûte une écriture de plus dans la même transaction.
- Les tests couvrent la résolution (propriétés), l'absence de nom dans tout événement, l'effacement de bout en bout, la lecture hors ligne, le rapprochement et le SIEM. Le répertoire des noms est lu par la cible de fuzzing `audit_decode`.
