# Points à trancher, par lot

Questions ouvertes laissées volontairement en suspens, avec le lot où elles seront traitées. Chaque point renvoie à l'ADR qui l'a soulevé. Une fois tranché, il quitte cette liste pour entrer dans un ADR.

## Lot L6 — Audit

Points soulevés par l'[ADR-0012](adr/0012-chaine-d-audit-du-core.md) (chaîne d'audit du core).

### Têtes hybrides post-quantiques

**Situation en M1.** Les têtes sont signées par ECDSA P-256 seul. Une tête doit rester vérifiable des années, et l'ADR-0009 prévoit ECDSA P-256 + ML-DSA-65 pour les têtes de chaîne d'audit.

**Piste :** une tête de version 2, avec son propre identifiant d'algorithme, portant les deux signatures concaténées ; les enregistrements ne changent pas, le vérificateur accepte les deux versions.
- Bloquant : ML-DSA n'est exposé par `aws-lc-rs` que derrière une fonctionnalité instable (ADR-0009).

### Ancrage externe des têtes : syslog, SIEM

**Situation en M1.** Les têtes sortent du core par le journal (`audit.head_signed`) et par `ostena core audit head`, relevée à la main ([procédure](exploitation/audit-verification.md)). Rien ne garantit qu'une copie existe hors du bastion.

**Depuis M2 (PR 11b, 11c).** Les enregistrements partent vers le SIEM (syslog TLS, OCSF, `[[audit.outputs]]`) et les têtes peuvent être horodatées par l'autorité du site ; les têtes elles-mêmes ne sont pas envoyées au SIEM.

**Pistes :**
1. Envoyer aussi chaque tête au SIEM, et le documenter comme ancre : `ostena audit verify --head` lirait les têtes depuis l'export de ce SIEM.
2. Compter les têtes envoyées et non acquittées, et alerter.

### Suivi d'une rotation de clé à la vérification (`--follow-rotation`)

**Situation en M1.** Après un changement de clé de signature, le core ancre son contrôle sur la dernière tête de l'ancienne clé, dont il lit la clé publique dans `audit.signing_started`. L'auditeur, lui, doit fournir toutes les clés (`--key` répété).

**Piste :** une option `--follow-rotation` qui accepte une nouvelle clé annoncée par un `audit.signing_started` lui-même couvert par une tête d'une clé déjà de confiance. À trancher : une clé annoncée ainsi vaut-elle une clé remise par un canal sûr ?

### État de la chaîne hors de la base

**Situation en M1.** Si les deux tables d'audit sont vidées par le propriétaire de la base, le redémarrage du core crée une nouvelle chaîne ; seuls les têtes conservées hors du bastion et l'identifiant de chaîne noté par l'auditeur le révèlent.

**Piste (durcissement ultérieur) :** conserver sur la machine du core, hors de la base, un fichier d'état (identifiant de chaîne, dernier numéro de tête signé), écrit à chaque tête et contrôlé au démarrage : une chaîne absente ou plus courte que l'état refuse le démarrage (`CORE-E011`) au lieu d'en créer une nouvelle. À trancher : droits et emplacement du fichier, procédure de réinitialisation légitime (restauration de sauvegarde).

### Troncature sous la dernière tête

**Situation en M1.** Si des enregistrements sont supprimés sous la dernière tête signée (tête conservée), les nouveaux ajouts réutilisent leurs seq, et l'acquittement de la rupture n'est accepté qu'une fois la chaîne repassée au-delà du seq couvert par cette tête. À trancher : démarrer une nouvelle chaîne (nouvel identifiant) liée à l'ancienne par un enregistrement dédié ?

## Lot L15 — Industrialisation : HA, appliance, sauvegarde, mises à jour signées, documentation

### Révocation du certificat serveur du core

Soulevé par l'[ADR-0008](adr/0008-tunnel-agent-core-et-enrolement.md) (clé de la CA du core, compromission du certificat serveur).

**Situation en v1, acceptée.** Les agents n'acceptent qu'un certificat du core signé directement par la racine hors ligne, valide 1 an, mais ils n'ont pas de liste de révocation. Si la clé de ce certificat est volée, l'attaquant peut usurper le core auprès des agents jusqu'à l'expiration du certificat, même après une cérémonie qui en certifie un nouveau.

**Pistes :**
1. **Distribuer une liste de révocation aux agents**, signée par la racine lors des cérémonies et poussée par le tunnel ou déposée avec la configuration. L'agent refuserait un certificat serveur listé.
   - Inconvénient : la racine doit signer périodiquement, ou la liste ne contient que des révocations ponctuelles décidées en cérémonie.
2. **Raccourcir les certificats serveur** (de l'ordre d'une semaine à un mois) pour borner la fenêtre d'usurpation.
   - Inconvénient : la racine étant hors ligne, il faudrait soit des cérémonies fréquentes, soit une délégation contrainte, par exemple un intermédiaire limité au seul nom du core et à l'EKU serverAuth, ce qui revient à réintroduire une CA serveur en ligne.

## Jalon M3 — Protection des données (RGPD)

Points soulevés par l'évaluation du 2026-12-01, reprise dans le [plan M3](plan-m3.md). À trancher au lancement du jalon.

### Durées de conservation par défaut

**Situation.** Rien n'a de durée de conservation (écart E1).

**Pistes :**
1. Refuser le démarrage en production tant que `[core.retention]` n'est pas renseignée (nouveau code `CFG-P…`), avec des valeurs suggérées dans la documentation (enregistrements 6 mois, journal 1 an, borne haute de la recommandation de la CNIL sur la journalisation).
2. Livrer ces valeurs par défaut.

**Recommandation :** piste 1. La durée dépend du contexte de l'exploitant (obligations sectorielles, contentieux) ; l'obliger à la choisir la fait entrer dans son registre, et c'est la lecture la plus sûre de l'art. 25.2.

### Calendrier du chiffrement des enregistrements

**Situation.** Enregistrements et transcripts en clair sur le disque du core (écart E3).

**Pistes :**
1. PR R5 en tête du lot, avant tout site pilote.
2. En attendant R5, exiger dans la documentation d'exploitation un volume chiffré (LUKS) pour `/var/lib/ostena` et la base, et des sauvegardes chiffrées.

**Recommandation :** les deux. La consigne LUKS tout de suite dans R7 ou plus tôt, R5 avant l'installation chez le pilote : un écran d'administrateur peut montrer n'importe quelle donnée des systèmes administrés.

### Pseudonymisation des noms dans la chaîne d'audit

**Situation.** Les noms sont en clair dans une chaîne immuable (écart E6). L'art. 17.3 limite l'effacement pendant la durée de conservation justifiée ; le problème se pose surtout au-delà.

**Pistes :**
1. R9 dans M3.
2. R9 après M3 : les époques de R4 permettent déjà de retirer les noms en même temps que l'époque échue.

**Recommandation :** piste 2, sauf demande d'un pilote. R4 règle l'essentiel ; R9 change la lisibilité des exports vérifiés hors ligne et mérite son propre ADR sans presser.
