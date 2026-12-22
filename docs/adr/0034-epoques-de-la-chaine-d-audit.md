# ADR-0034 : Époques de la chaîne d'audit

- **Statut** : Accepté (le principe, des époques qui permettent de retirer la chaîne échue, est celui du plan M3, lot RGPD, décision du mainteneur du projet du 2026-12-07 ; choix détaillés acceptés le 2026-12-22 avec la fin du jalon M3)
  - PR R4 (jalon M3, lot RGPD, écart E1) : clôture, export, retrait, vérification, migration 25.
- **Date** : 2026-12-07
- **Complète** : ADR-0011 (rôles séparés de la base), ADR-0012 (chaîne d'audit), ADR-0033 (conservation et purge)
- **Tranche** : le point « Troncature sous la dernière tête » de [points-a-trancher.md](../points-a-trancher.md)

## Contexte

La chaîne d'audit est en ajout seul (ADR-0012) : rien n'en sort jamais. Or elle contient des données personnelles (acteurs, sources, cibles, noms des comptes) et l'ADR-0033 fixe sa durée de conservation, `core.retention.audit_days`, sans pouvoir l'appliquer. Contraintes :

- la preuve ne doit pas s'affaiblir : ce qui reste doit se vérifier seul, et un retrait doit se distinguer d'une troncature ou d'une altération ;
- le rôle du service, `ostena_app`, n'obtient aucun droit de suppression sur la chaîne (ADR-0011) ;
- la chaîne prouve les sessions et scelle les enregistrements : elle ne disparaît pas avant ce qu'elle prouve (`audit_days` au moins `recordings_days` et `sessions_days`, ADR-0033), ni tant qu'une session est gelée pour contentieux ;
- le format d'export v1, son vérificateur et leurs cibles de fuzzing sont acquis : un nouveau format serait un nouveau code exposé à des données hostiles.

La question laissée en suspens par l'ADR-0012 (troncature sous la dernière tête : faut-il une nouvelle chaîne liée à l'ancienne ?) relève du même sujet.

## Décision

### 1. Une époque est un segment de la chaîne

La chaîne garde son identifiant, ses seq et ses numéros de tête. Une époque est une suite d'enregistrements consécutifs : la première commence au seq 1 (`audit.chain_started`), chacune des suivantes à l'enregistrement `audit.epoch_started` qui suit la clôture de la précédente.

**Clôture** (par le core, qui détient la clé de signature), dans une seule transaction sous le verrou de la chaîne :

1. contrôle du segment depuis la dernière tête, comme pour toute tête (ADR-0012) ;
2. `audit.epoch_closed` au seq C : `epoch` (numéro), `first_seq` (premier seq de l'époque) ;
3. la **tête de clôture**, signée sur-le-champ, qui couvre C ;
4. `audit.epoch_started` au seq C + 1 : `epoch` (numéro suivant), `head_no` et `head_hash` de la tête de clôture, `kid` et `p256_public` de la clé de signature (la clé reste annoncée dans chaque époque, même quand celle qui l'annonçait d'abord est retirée).

Les trois enregistrements sont accordants. Le core clôt l'époque en cours dès que son premier enregistrement a `core.audit.epoch_days` jours (30 par défaut, de 1 à 365, `CFG-V012` hors bornes). Il regarde toutes les heures, et au démarrage.

**Horodatage** : avec `[core.audit.timestamping]`, le core fait horodater la tête de clôture aussitôt, et à chaque passe tant qu'elle ne l'est pas (`audit.head_timestamped` pour ce `head_no`, au début de l'époque suivante). Le jeton date la clôture par un tiers.

### 2. Export d'une époque close

`ostena core audit export --epoch N --out <fichier>` écrit l'époque N seule, au **format d'export v1 inchangé** : export complet pour une époque qui commence au seq 1, sinon export partiel ancré sur la tête de clôture de l'époque N − 1. Il se termine par la tête de clôture de N. `audit.exported` porte le champ `epoch`. Aucun nouveau format, donc aucune nouvelle cible de fuzzing ; la cible `audit_verify` exerce aussi les règles des époques et leur lien.

### 3. Retrait sous le compte propriétaire de la base

`ostena core audit epoch retire N --export <fichier>`, sous le compte des migrations (`migration_user`, puis `ostena_owner`), comme `ostena core migrate`. Refusé (`CORE-E012`) sauf si :

- N est la plus ancienne époque encore en base (les époques se retirent dans l'ordre) ;
- l'époque N + 1 a déjà une tête signée (le contrôle du core ne s'ancre jamais sur une tête dont l'enregistrement est retiré) ;
- le dernier enregistrement de N a au moins `core.retention.audit_days` jours ;
- avec `[core.audit.timestamping]`, la tête de clôture est horodatée dans la chaîne ;
- aucun enregistrement de N ne nomme (`access_session`) une session gelée pour contentieux (ADR-0033, section 5) : l'époque, et donc les suivantes, restent tant que le gel existe ;
- le fichier reproduit l'époque **octet pour octet** : même en-tête, même ancre, mêmes enregistrements et mêmes têtes, trame de fin, rien après. L'export a pu être copié hors du bastion avant ; c'est la copie qui sert de preuve ensuite.

Puis, dans une transaction : suppression des têtes qui couvrent un seq inférieur à C et des enregistrements jusqu'à C. La **tête de clôture reste** : elle est l'ancre de ce qui suit. `audit.epoch_retired` (accordant, acteur le compte de la base) porte `epoch`, `first_seq`, `last_seq`, `head_no`, `head_count` (têtes supprimées), `sha256` (de l'export comparé) et `retention_days`.

**Droits** : le rôle du service garde `SELECT` et `INSERT` seuls ; le core refuse toujours de démarrer s'il obtient davantage (`CORE-E013`). La migration 25 :

- retire la clé étrangère de `audit_head.record_seq` (la tête de clôture gardée couvre un enregistrement retiré) ; le déclencheur d'insertion des têtes vérifie à sa place que l'enregistrement couvert existe ;
- laisse passer une suppression seulement dans une transaction qui a posé `ostena.audit_retire_through` (dernier seq de l'époque retirée), et seulement en dessous ; `UPDATE` et `TRUNCATE` restent refusés. Ce garde-fou arrête les erreurs du propriétaire ; il n'arrête pas un propriétaire décidé, qui peut désactiver un déclencheur depuis toujours (ADR-0012, ADR-0011).

Le core journalise `audit.epoch_retirement_due` à chaque passe tant que la plus ancienne époque close a dépassé `audit_days` : le retrait se planifie sous le compte propriétaire (minuterie de l'exploitant), jamais par le service.

### 4. Ce qui reste se vérifie seul

Après un retrait, `ostena core audit export` (sans option) et `ostena core audit verify` partent de la tête de clôture de la dernière époque retirée : export partiel ancré, vérifié avec la clé publique, comme `--from-head`. Le contrôle du core avant chaque tête est inchangé.

### 5. Vérification

Dans un export, le vérificateur contrôle (`AUD-E023`) :

- qu'un `audit.epoch_closed` est suivi de sa tête de clôture, puis de `audit.epoch_started` au seq suivant, numéro + 1, qui nomme cette tête (numéro et hash) ;
- qu'un `audit.epoch_started` ne paraît qu'après une clôture, ou en premier enregistrement d'un export partiel, en nommant alors la tête d'ancrage ;
- que le numéro et le premier seq annoncés par `audit.epoch_closed` sont ceux de l'époque lue, quand elle est connue ; et que les champs sont bien formés.

Un export qui se termine par une époque close n'est pas « en retard » : `AUD-W004` (dernière tête ancienne au moment de l'export) n'est pas émis pour lui.

`ostena audit verify e1.ostaud e2.ostaud … --key …` prend plusieurs exports dans l'ordre de la chaîne. Chacun est vérifié seul, puis chaque paire consécutive doit se suivre : même chaîne, le premier se termine par une époque close, le second est ancré sur sa tête de clôture et commence l'époque suivante. Sinon `AUD-E023`. Le dernier peut être l'export courant de la base. Une tête externe (`--head`) est comparée à l'export qui contient son enregistrement ; `--transcripts` prend les sceaux et purges de tous les exports. Le code de sortie est le plus grave de tous.

### 6. Troncature sous la dernière tête : pas de nouvelle chaîne

Une nouvelle chaîne (nouvel identifiant) par époque, ou après une troncature, est écartée :

- elle exigerait une colonne de chaîne dans les deux tables et dans toutes leurs requêtes, deux suites de seq qui coexistent jusqu'au retrait, et changerait ce que l'auditeur note (l'identifiant de chaîne) ;
- les époques donnent le seul retrait légitime, **au début** de la chaîne, scellé par une tête signée (et horodatée), par l'export comparé et par `audit.epoch_retired`.

Un retrait ailleurs reste une rupture. La troncature de la fin sous la dernière tête garde le traitement de l'ADR-0012 : rupture, acquittement accepté une fois la chaîne repassée au-delà du seq couvert par cette tête. Le point quitte la liste des points à trancher.

## Conséquences

- La chaîne d'audit a une durée de conservation effective, entre `audit_days` et `audit_days` + `epoch_days` (plus le délai de l'exploitant à lancer le retrait), sans que le service puisse rien supprimer.
- Une époque retirée n'existe plus que dans son export : l'exploitant le conserve hors du bastion aussi longtemps qu'il le juge nécessaire, et l'efface à son tour selon son registre (copies hors du bastion, écart E9, PR R7). Son SHA-256 reste dans la chaîne.
- La vérification d'une époque seule ne demande que la clé publique ; l'enchaînement de toutes les époques conservées se vérifie d'un trait.
- Un gel pour contentieux bloque le retrait de son époque et des suivantes : la chaîne grossit tant que dure le gel. C'est voulu : la preuve d'une session gelée ne disparaît pas.
- Le retrait compare l'export en lisant l'époque une fois (instantané en lecture seule) puis supprime sans tenir le verrou de la chaîne, sauf pour l'écriture de `audit.epoch_retired` : il ne retarde pas les opérations accordantes.
- Nouveaux événements : `audit.epoch_closed`, `audit.epoch_started`, `audit.epoch_retired` (accordants) ; nouveau champ `epoch` ; nouveau code `AUD-E023` ; nouveau réglage `core.audit.epoch_days` ; journal : `audit.epoch_closed`, `audit.epoch_retired`, `audit.epoch_retirement_due`, `audit.epoch_failed`. Pas de nouvelle dépendance.
- R9 (pseudonymes dans la chaîne, après M3) pourra s'appuyer sur les époques : les noms disparaissent avec l'époque échue.
