# Conservation hors du produit : SIEM, exports, sauvegardes, journaux

> Ce n'est pas un avis juridique (voir le [README](README.md)). Répond à l'écart E9 du lot RGPD du [plan M3](../plan-m3.md) : ce qui sort du bastion n'est plus soumis à `[core.retention]` ; l'exploitant fixe et applique ses propres durées, et les inscrit dans son [registre](registre-des-traitements.md).

Le bastion purge ce qu'il garde ([ADR-0033](../adr/0033-conservation-et-purge.md)) et retire sa chaîne par époques ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)). Il ne peut rien effacer de ce qui a été copié ailleurs. Inventaire des copies et règle proposée pour chacune :

| Copie | Produite par | Contenu | Durée proposée | Protection |
|---|---|---|---|---|
| SIEM | `[[audit.outputs]]`, au fil de l'eau | chaque enregistrement de la chaîne, en OCSF ou en CEF, sans les noms par défaut | au plus `audit_days` | réglage par défaut ou `siem_pseudonym_key` ; contrôle d'accès du SIEM |
| Alertes | destinations de la page **Alertes**, quand quelque chose attend | ce qui attend et l'heure, sans nom ni machine par défaut ; avec l'option « Dire qui et où », le nom de la personne et de la machine | celle de la messagerie ou du service choisi | laisser l'option coupée ; préférer un relais ou un outil interne ([Alertes](../exploitation/alertes.md)) |
| Exports de la chaîne | `ostena core audit export --out`, `ostena vault audit export --out` | la chaîne entière ou une époque : UUID et références, sans nom (sauf enregistrements antérieurs à la migration 45) | époques retirées : durée de la preuve `[[à fixer]]` ; exports de travail : supprimés après vérification | fichier 0600 ; stockage chiffré |
| Répertoires des noms | `--names` des mêmes commandes | noms, comptes, adresses et motifs derrière les références | **le plus court possible**, et avant l'export | fichier 0600 ; stockage chiffré, à part de l'export |
| Exports par personne | `ostena audit user-export --out` | toutes les données d'une personne | le temps de la réponse, puis suppression de la copie de travail | fichier 0600 ; canal sûr |
| Enregistrements emportés | rejeu du portail par le rôle `audit` | clair d'origine (asciicast, Matroska) | le temps de l'enquête | à la charge de qui l'emporte |
| Sauvegardes | outil de l'exploitant | base (dont clés enveloppées) et `/var/lib/ostena` | alignée sur `recordings_days`, ou écart documenté | chiffrées avant de quitter la machine |
| Têtes de la chaîne | `ostena core audit head` et copies | empreintes, numéros, dates ; aucune donnée personnelle | durée de la preuve | non secrètes |
| Journaux du système | journald du core, du coffre et des agents | événements techniques : UUID des personnes connues, adresses des connexions refusées | `[[par exemple 30 jours]]` | droits du système |

## Export SIEM

### Ce qui part

Avec `[[audit.outputs]]`, **chaque** enregistrement de la chaîne part vers le collecteur, en syslog TLS (RFC 5425), un événement OCSF ou CEF par enregistrement, tous les champs de l'enregistrement sous `unmapped` ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), « Export syslog TLS en OCSF »). Trois réglages ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)) :

| `[core.audit]` | Ce que le SIEM sait d'une personne |
|---|---|
| rien (**défaut**) | son UUID et des références illisibles hors du bastion |
| `siem_pseudonym_key` | en plus, un pseudonyme à clé par nom, compte, adresse ou motif : corrélation possible |
| `siem_names = true` | les noms, adresses, comptes et motifs **en clair**. Ils y restent après l'effacement du compte : inscrivez cette copie et sa durée au registre |

Un enregistrement antérieur à la migration 45, encore envoyé (nouveau collecteur, reprise), a ses textes remplacés par `masqué`, sauf option. **Ce que le SIEM a reçu avant la mise à jour y reste** : à purger dans le SIEM.

### Pseudonymisation (R8b)

Avec `core.audit.siem_pseudonym_key` ([réglage](reglages-recommandes.md#4-pseudonymisation-de-lexport-siem-r8b)), le core ajoute dans ce qu'il envoie, et seulement là, un pseudonyme `ps-` et 32 chiffres hexadécimaux (HMAC-SHA-256 sous cette clé, domaine propre) pour :

- les champs texte `name`, `display_name`, `directory_dn`, `principal`, `account`, `reason` ;
- l'adresse des champs `client_addr` et `peer_addr` (le port est retiré : une adresse garde un pseudonyme) ;
- l'acteur d'un administrateur (compte du système) ou d'un pair (adresse).

**Ce qui reste en clair** dans le SIEM : les identifiants techniques (UUID des utilisateurs, sessions de connexion et d'accès, agents, ressources), les noms des cibles (`resource`, `host`), la source d'identité (`source`, `identity_source`), les dates, protocoles, résultats et codes. Les UUID ne se résolvent que sur le bastion, tant que le compte n'est pas effacé (`accounts_days` après sa désactivation) ; les empreintes déjà présentes dans la chaîne (`command_hmac`, `name_hmac`, `reason_hmac`) restent des empreintes. Un même texte donne le même pseudonyme dans tous les champs : la corrélation reste possible dans le SIEM. Seul le bastion, qui détient la clé, peut dire quel texte se cache derrière un pseudonyme, en recalculant celui d'un texte donné.

Ce sont donc des données **pseudonymisées, pas anonymes** : elles restent des données personnelles au sens du RGPD et doivent figurer au registre.

Changer de clé change tous les pseudonymes : les événements d'avant et d'après ne se corrèlent plus par eux. Une rotation périodique `[[par exemple annuelle]]` limite la durée pendant laquelle un profil peut être reconstitué dans le SIEM.

### Durée de conservation dans le SIEM

Recommandations :

1. **Ne pas dépasser `audit_days`** pour les événements du bastion, sauf justification écrite (par exemple une obligation sectorielle de conservation des journaux) ; régler la rétention de l'index ou de la source dans le SIEM lui-même.
2. **Restreindre l'accès** aux événements du bastion aux analystes du centre de supervision ; le SIEM ne doit pas devenir un accès détourné aux données que le rôle `audit` est seul à voir sur le bastion.
3. Vérifier que le SIEM ne **réidentifie** pas les pseudonymes par jointure avec d'autres sources (annuaire, journaux des postes) hors du besoin d'une enquête.
4. Si le SIEM est hébergé ou exploité par un tiers : contrat de sous-traitance (art. 28), localisation, transferts.
5. Le SIEM sert la corrélation et l'alerte ; **la preuve reste la chaîne** et ses têtes ([vérification de l'audit](../exploitation/audit-verification.md)). Une conservation longue « pour la preuve » se fait par les exports d'époque, pas par le SIEM.

## Exports de la chaîne et époques retirées

Une époque retirée n'existe plus que dans son export (`ostena core audit export --epoch N`), comparé octet pour octet avant le retrait ; son SHA-256 reste dans la chaîne (`audit.epoch_retired`). Cet export ne contient pas de nom, sauf ceux des enregistrements antérieurs à la migration 45. Le retrait supprime aussi de la base les noms que cette époque était seule à employer : s'il faut pouvoir la lire avec eux, exportez-la avec `--names` avant. Fixez sa durée selon la finalité de preuve `[[par exemple la durée de prescription des actions que la trace doit permettre de prouver]]`, conservez-le chiffré hors du bastion, et effacez-le à son terme. Les exports de travail (vérification ponctuelle) sont supprimés une fois vérifiés.

**Répertoires des noms.** Gardez-les à part des exports, et détruisez-les d'abord : l'export reste une preuve complète, sans nom. Quand une personne est effacée du bastion, effacez-la aussi des répertoires gardés, d'après son UUID (`user.erased`) :

```bash
grep -v ' <UUID> ' noms.txt > noms-expurges.txt   # puis détruire noms.txt
```

Les autres lignes restent valables : chacune se prouve seule contre l'export.

## Sauvegardes

La purge détruit la clé enveloppée d'un enregistrement (effacement cryptographique, [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md), § 4) : les copies du fichier dans les sauvegardes de `/var/lib/ostena` deviennent illisibles aussitôt. En revanche, une **sauvegarde de la base** antérieure à la purge contient encore la clé enveloppée et, avec la clé maîtresse, rend ces copies lisibles. La durée de conservation des sauvegardes de la base est donc la durée réelle de l'effacement : alignez-la sur `recordings_days`, ou inscrivez l'écart au registre. Les mêmes sauvegardes contiennent les lignes purgées de la base (sessions, grants), les comptes effacés et la chaîne d'audit avant le retrait de ses époques. **Restaurer une sauvegarde ramène les comptes effacés depuis** : la purge efface de nouveau ceux dont l'échéance est passée, mais un effacement fait par `ostena core user erase` avant l'échéance est à refaire. Gardez-en la liste (UUID, date) dans votre registre. Une sauvegarde de la base contient aussi les noms de la chaîne (`audit_name`) : tant qu'elle existe, une personne effacée depuis reste nommable par qui la restaure. Il en va de même au coffre.

## Journaux du système

Le core et les agents écrivent un journal technique (journald sous Linux, journal d'événements sous Windows). Celui du core et du coffre désigne une personne connue par son seul UUID ; il garde l'adresse des connexions refusées ou limitées. Celui d'un agent peut porter l'adresse du poste et le nom de compte présentés à la RD Gateway. Les journaux écrits avant la mise à jour contiennent encore des identifiants de connexion. Ce journal n'est pas purgé par le bastion : bornez-le dans la configuration du système (par exemple `MaxRetentionSec=` dans `journald.conf`) `[[durée retenue]]`, et ne le transférez pas vers un collecteur sans l'inscrire au registre.
