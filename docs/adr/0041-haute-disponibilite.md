# ADR-0041 : Haute disponibilité, paire de nœuds core

- **Statut** : Proposé
  - PR 5 du [plan M4](../plan-m4.md) (lot L15, exigence NF-04) : essai et décision.
  - PR 12a (`pair-relay`), 2026-12-23 : relais, `[pair]`, certificats de paire, transfert des clés, préparation de PostgreSQL et mode « seul » livrés ; voir [État après la PR 12a](#état-après-la-pr-12a). Aucune bascule.
  - PR 12b (`core-two-nodes`), 2026-12-24 : core actif ou passif, barrière d'activation, mandat, `promote` et `rejoin` ; voir [État après la PR 12b](#état-après-la-pr-12b), qui précise les sections 3 et 4. **Bascule par commande seulement.**
  - PR 12c (`agent-addresses`), 2026-12-24 : listes d'adresses, mandat gardé par l'agent, versions des messages, `GET /api/v1/health` ; voir [État après la PR 12c](#état-après-la-pr-12c).
  - PR 12d (`pair-witness`), 2026-12-24 : témoin et bascule automatique ; voir [État après la PR 12d](#état-après-la-pr-12d), qui précise les sections 3 à 5.
  - PR 13a (`recording-copies`), 2026-12-24 : enregistrements copiés avant l'accusé, rattrapage, purge des deux côtés ; voir [État après la PR 13a](#état-après-la-pr-13a), qui précise la section 8.
  - PR 13b (`recording-handover`), 2026-12-24 : segments, enregistrement poursuivi par l'autre core ; voir [État après la PR 13b](#état-après-la-pr-13b).
  - PR 13c (`desktop-grace`), 2026-12-24 : grâce des bureaux RDP et VNC natifs, session figée au lieu de coupée ; voir [État après la PR 13c](#état-après-la-pr-13c).
  - PR 14a, 14b, 14c (`web-session-handover`), 2026-12-24 : reprise des sessions du portail, terminal, bureaux, applications web ; voir [État après la PR 14](#état-après-la-pr-14), qui précise la section 9.
  - Mise en œuvre : PR 12 (`core-two-nodes`), PR 13 (`recording-handover`), PR 14 (`web-session-handover`), PR 22 (`signed-updates`).
- **Date** : 2026-12-23
- **Complète** : ADR-0008 (tunnel, reconnexion), ADR-0011 (base, socket local), ADR-0012 (chaîne d'audit), ADR-0016 et ADR-0023 (enregistrements), ADR-0020 (portail), ADR-0032 (installation tout-en-un)
- **Choix révisable** : témoin sur une troisième machine et `pg_auto_failover`, retenus le 2026-12-23 pour ne pas abandonner le critère 4. Le mainteneur du projet peut encore en décider autrement ; la section 3 dit ce que cela changerait et comment la bascule reste remplaçable

## Contexte

Le critère 4 du jalon M4 : perte brutale d'un nœud core, sans session interrompue, sans enregistrement d'audit acquitté perdu, avec une seule chaîne sans fourche. Aujourd'hui, un core est seul. Sa perte coupe toutes les sessions en 60 s au plus, et la perte de son disque emporte la base et les enregistrements.

Contraintes :

- en production, le core ne joint PostgreSQL que par le socket local, en `peer` (`CFG-P014`, `CORE-E003`) ;
- toute la cryptographie du produit passe par `ostena-crypto`, pas d'OpenSSL ;
- fonctionnement hors ligne ; ni Python (donc pas Patroni), ni consensus écrit par le projet ;
- une session native survit à l'absence du core pendant sa grâce seulement : 60 s par défaut, 300 s au plus (ADR-0016), et encore, pour SSH seulement ;
- un nœud tout-en-un isolé ne doit rien payer.

### Ce qu'un core garde pour lui seul

Relevé dans `ostena-core` le 2026-12-23.

| État | Où | À la bascule |
|---|---|---|
| Copie du registre des agents, politique compilée, clés JWKS, serveur d'annuaire préféré | mémoire | relu ou recalculé au démarrage |
| Compteurs de tentatives et de débit, connexions par source, budget de journal | mémoire | remis à zéro : une fenêtre d'une minute de tentatives en plus. Le verrouillage des comptes, lui, est en base |
| File « au mieux » de l'audit (256 événements) et compteur des pertes | mémoire | **perdus sans décompte** |
| Dernière tête et enregistrements récents du signataire | mémoire | relus en base ; le contrôle de ce qu'il a écrit lui-même repart de zéro |
| Tunnels, relais du portail (`Relays`), sessions des applications web (`AppSessions`), lectures d'enregistrements ouvertes | mémoire | perdus : l'agent se reconnecte, le portail non (PR 14) |
| Transcripts en cours : décodeur, fichier ouvert, clé de données en clair, table des reprises | mémoire | perdus : une reprise est refusée (`REC-E002`), donc la session est coupée (PR 13) |
| Enregistrements | **disque local** | absents de l'autre nœud (PR 13) |
| Clés et credentials, chiffrés pour la machine (TPM) | disque local | à installer sur chaque nœud (section 6) |
| Grants et jti consommés, sessions de connexion, `web_session` (empreinte du cookie), flux SSO, rejeux d'assertions, pas TOTP, position de l'export SIEM (dans la chaîne) | base | répliqués |

**Tâches qui ne doivent tourner que sur un nœud** : écouteurs (tunnel, enrôlement, connexion, portail), signature des têtes et battement, écriture de la file d'audit, export SIEM, horodatage, clôture des époques, purge et effacement des comptes, synchronisation des annuaires, réévaluation des sessions et échéances, renouvellement des certificats d'hôte, balayage des sessions web, scellement des transcripts interrompus.

Deux défauts trouvés pendant ce relevé :

- `access.session_closed` est mis dans la file en mémoire **puis** le bilan est accusé à l'agent, qui l'oublie. Un core tué entre les deux perd cet enregistrement, et un nouvel envoi n'écrirait rien puisque la ligne est déjà close. Cela existe aussi sur un nœud seul.
- Les enregistrements RDP et VNC n'ont **aucune** grâce, portes natives comprises : la perte du core coupe ces sessions aussitôt. Le plan ne comptait que le portail.

### Essai

Machine Linux à 4 cœurs, partagée, Ubuntu 24.04, PostgreSQL 16.16, `pg_auto_failover` 2.1-2ubuntu0.1. Instances réelles sur des ports et sockets à part, un espace de noms réseau par nœud pour les partitions, coupées par `iptables`. L'écrivain imite la chaîne d'audit : verrou consultatif, lecture du bout, ajout du seq suivant ; un seq n'est noté qu'une fois acquitté.

**Réplication synchrone nue**, par sockets Unix en `peer`, sans écouteur TCP :

| Essai | Résultat |
|---|---|
| Ajout, une connexion | 0,47 ms avec réplique synchrone, 0,23 ms sans |
| Perte de la réplique | l'ajout attend sans limite, le verrou consultatif reste tenu : **toute la chaîne s'arrête**, et reprend dès le retour de la réplique. `statement_timeout` ne débloque pas l'attente |
| `kill -9` du primaire sous charge (4 écrivains, 6 essais) | 0 acquitté perdu sur 402 à 1 148 selon l'essai, aucun trou |
| Promotion manuelle | 115 à 127 ms jusqu'à la première écriture acquittée, une fois la commande lancée |
| Ancien primaire redémarré tel quel | **deux primaires**. Tant que la réplique est exigée, l'ancien n'acquitte rien. Mais l'écriture bloquée est déjà dans son journal local |
| Synchronisation levée à la main sur l'ancien | **fourche** : les seq 1149 et 1150 existent des deux côtés avec des contenus différents |
| Attente annulée (`pg_cancel_backend`) | l'écriture est validée et visible localement sans être répliquée |
| Retour de l'ancien par `pg_rewind` | 0,4 à 0,6 s sur une base minuscule ; la branche morte disparaît |
| Réglage `synchronous_standby_names` | propre à chaque instance : posé après la copie de base, il manquait sur la réplique promue |

**`pg_auto_failover`**, un témoin et deux nœuds :

| Essai | Réglages par défaut | Réglages resserrés (ci-dessous) |
|---|---|---|
| Primaire tué, écritures interrompues | 52,4 s | 13,2, 18,4 et 18,5 s |
| Primaire isolé du témoin et de la réplique : ancien arrêté / nouveau écrit | 51,0 s / 56,3 s | **11,0 s / 22,4 s** |
| Acquittés perdus ; seq acquittés en double | 0 ; 0 | 0 ; 0 |
| Réplique tuée | non mesuré | écritures suspendues 1 s, puis primaire seul |
| Témoin tué | non mesuré | aucun effet sur les écritures |
| Témoin tué, puis réplique tuée | non mesuré | écritures arrêtées jusqu'au retour du témoin ; le primaire se démet |
| Primaire redémarré pendant son isolement | non mesuré | PostgreSQL n'est **jamais** relancé tant que le témoin est injoignable |

Réglages resserrés : contrôle toutes les 1 s, délai 2 s, 2 reprises à 1 s, nœud déclaré perdu après 6 s, démission laissée au primaire 12 s, partition constatée après 8 s, `wal_sender_timeout` et `wal_receiver_timeout` à 4 s.

Ce que l'essai a révélé et que ses valeurs par défaut cachent :

1. **`wal_sender_timeout` fait partie de la sécurité.** Resserré sans lui (60 s par défaut), le primaire isolé croit encore avoir une réplique et **ne s'arrête pas avant la promotion** : deux primaires coexistent. Seule la réplication synchrone a alors empêché une fourche acquittée.
2. **Lien coupé entre les deux nœuds seulement**, témoin joignable des deux : la version 2.1 ne réagit pas. Écritures bloquées pendant les 40 s de l'essai, jusqu'au retour du lien. La documentation de la branche principale décrit un réglage qui traite ce cas (`replication_stall_timeout`), absent de la 2.1.
3. **Double panne** (témoin et réplique, puis primaire tué avant que l'état soit réconcilié) : aucune promotion, alors que la réplique était saine. Il faut un opérateur.
4. Des noms d'hôtes sont exigés : un chemin de socket Unix est refusé. PostgreSQL doit donc écouter en TCP.
5. En chiffrement propre : TLS 1.3, P-256 et `TLS_AES_256_GCM_SHA384` négociés, mais TLS 1.2 reste admis par défaut, et OpenSSL 3.0 ne connaît aucun groupe hybride post-quantique.

**Relais TLS** (programme jetable en Python, qui tient la place d'un relais du produit) :

- réplication de socket Unix à socket Unix : PostgreSQL sans aucun écouteur TCP, réplique synchrone, 0,9 à 1,1 ms par ajout au lieu de 0,4 à 0,5 ;
- `pg_auto_failover` entier derrière le relais, PostgreSQL et témoin n'écoutant que sur `127.0.1.x` : bascule après partition en 22,7 s, ancien primaire arrêté à 14,6 s, aucune perte, `pg_rewind` réussi.

**Ce que la machine n'a pas pu montrer** : vraie coupure de courant et perte de cache disque, latence entre deux sites, base volumineuse, tenue sur plusieurs jours, dérive d'horloge, temps d'activation d'un core réel, comportement des navigateurs et des agents pendant la bascule. Les temps ci-dessus sont ceux de quelques essais, pas des garanties.

**`pg_auto_failover`, état du projet** : écrit en C, licence PostgreSQL (permissive), sans accès réseau autre que ses nœuds ; il lie `libpq`, donc OpenSSL. Version 2.2 empaquetée le [3 avril 2025](https://ftp.postgresql.org/pub/repos/apt/pool/main/p/pg-auto-failover/pg-auto-failover_2.2-4.pgdg%2B1.changelog), reconstruite depuis. Le wiki de PostgreSQL le classe parmi les extensions [abandonnées pour PostgreSQL 18](https://wiki.postgresql.org/wiki/PostgreSQL_18_Extension_Bugs) (« mainteneur absent »), ce que confirme une [réponse du 8 décembre 2026](https://www.postgresql.org/message-id/DD2FEFAC-8238-4EE7-82FC-37F948613A1D%40yesql.se) sur la liste du projet. Sa [documentation](https://pg-auto-failover.readthedocs.io/en/main/faq.html) évolue pourtant encore. Le dépôt amont n'était pas joignable depuis la machine d'essai : l'activité des derniers mois n'a pas été vérifiée à la source.

## Décision

### 1. Actif/passif, chaque core avec sa base

Deux nœuds identiques portent chacun un core et un PostgreSQL. **Le core actif est celui dont le PostgreSQL local est primaire.** L'autre réplique la base et les enregistrements, et n'ouvre aucun écouteur aux clients ni aux agents.

- `CFG-P014` et `CORE-E003` ne changent pas : le core joint toujours sa base par le socket local en `peer`. Seule la réplication passe d'une machine à l'autre.
- **Deux cores actifs écartés** : il faudrait une base en réseau, partager entre cores les tunnels, relais, quotas et notifications, et la base resterait un point unique. Le gain (répartir la charge) ne répond à aucune exigence.
- Un seul primaire donne un seul écrivain de la chaîne et une seule exécution de chaque tâche unique, sans verrou réparti.

### 2. Réplication synchrone, et repli déclaré

`synchronous_commit = on`, une réplique synchrone nommée des deux côtés, sommes de contrôle et `wal_log_hints` activés. Rien n'est acquitté (à un agent, un navigateur, un SIEM) avant le retour du `COMMIT` : ce qui est acquitté est sur deux disques.

Quand la réplique manque, le primaire ne peut continuer que **seul**, et ce passage est toujours décidé et visible :

- avec témoin, `pg_auto_failover` le décide (1 s dans l'essai) et retient que l'absente n'est plus promouvable ;
- sans témoin, les écritures attendent, et l'exploitant lance `ostena core pair solo`. Un repli automatique serait dangereux : la réplique ne saurait pas qu'elle a pris du retard, et sa promotion perdrait des enregistrements acquittés.

« Seul », la garantie du critère 4 est suspendue jusqu'au retour de la réplique : c'est affiché, alerté et écrit dans la chaîne.

Le core n'annule jamais une requête en attente de réplication. L'emplacement de réplication est borné (`max_slot_wal_keep_size`), pour qu'une réplique absente ne remplisse pas le disque.

### 3. Bascule : automatique avec un témoin, ou par une commande

| | Avec témoin (**recommandé**) | Sans témoin |
|---|---|---|
| Machines à fournir | **trois** | deux |
| Perte du nœud actif | bascule seule, 13 à 23 s dans l'essai, plus l'activation du core | `ostena core pair promote`, au rythme de l'exploitant |
| Perte du nœud passif | l'actif continue seul | nouveaux accès et écritures arrêtés jusqu'à `ostena core pair solo` |
| Critère 4 | tenu, après les PR 13 et 14 | **non tenu** : aucune astreinte n'agit de façon sûre en moins d'une minute |

**Ce que le client doit fournir.** Le témoin est une troisième machine, petite (une instance PostgreSQL de quelques dizaines de Mio, sans donnée du bastion), dans un troisième domaine de panne : autre hôte physique, autre alimentation, et réseau propre si possible. Sur l'un des deux nœuds, il ne servirait à rien. Il ne peut pas être la machine du coffre-fort : le témoin se connecte aux nœuds pour les contrôler, et le coffre n'ouvre aucune connexion vers le bastion (ADR-0038). Ni un agent passerelle, moins protégé que le core.

Deux machines seules ne peuvent pas distinguer « l'autre est morte » de « je suis coupée ». Toute bascule automatique à deux finit un jour en deux primaires. Le produit n'en propose pas.

**`pg_auto_failover`, sous conditions.** C'est le seul candidat essayé qui respecte les règles du projet, et il n'a perdu ni dédoublé aucun enregistrement acquitté. Son suivi incertain est le principal risque de cet ADR :

- il est limité à PostgreSQL 16, seule version livrée pour une paire ;
- les réglages resserrés ci-dessus sont posés par le produit, contrôlés au démarrage et rejoués en CI ; l'ordre `wal_sender_timeout` < partition constatée < perte déclarée + démission laissée est vérifié ;
- la version livrée est choisie en PR 12, après avoir rejoué ces essais sur la 2.2 et regardé l'activité amont à la source ;
- **le core ne lui parle pas** : il ne lit que le rôle de son PostgreSQL local. Changer d'outil, ou revenir à la commande, ne touche pas au core ;
- s'il n'est plus corrigé, la paire garde le mode sans témoin, et un nouvel ADR choisit la suite avant de quitter PostgreSQL 16.

**Ce choix peut être revu**, par le mainteneur du projet ou si l'amont s'arrête. Pour que cela reste peu coûteux :

- les deux modes sont livrés, et la PR 12b (rôle actif ou passif, mandat) est finie et essayée **sans témoin** avant que la PR 12d n'ajoute l'outil ;
- tout ce qui connaît `pg_auto_failover` (réglages, installation, lecture de son état) tient dans la PR 12d et dans un seul module ; le core, le relais et les quatre barrières de la section 4 n'en dépendent pas ;
- une paire avec témoin repasse au mode manuel par une commande documentée, sans refaire la base.

Sans témoin, le critère 4 n'est plus tenu et doit être réécrit. Cela ne se décide pas en silence.

**`ostena core pair promote`** (sans témoin ; `rejoin` est livré par copie complète seulement, voir [État après la PR 12b](#état-après-la-pr-12b)) refuse si l'autre nœud répond encore, affiche l'heure du dernier état synchrone connu, puis exige de l'exploitant qu'il confirme par saisie que l'autre machine est **éteinte ou débranchée**, et qu'elle n'était pas passée « seule ». `ostena core pair rejoin` réintègre l'ancien nœud (`pg_rewind`, sinon copie complète). Aucun nœud ne redevient actif de lui-même après une panne.

### 4. Isolement de l'ancien actif et chaîne sans fourche

Quatre barrières successives. La première suffit contre une fourche acquittée tant que personne ne la lève à la main ; les suivantes couvrent ce cas et réduisent le temps où deux primaires coexistent :

1. **Réplication synchrone** : un primaire isolé n'acquitte aucune écriture.
2. **Arrêt du primaire isolé** par `pg_auto_failover`, avant la promotion, et refus de le relancer sans le témoin.
3. **Barrière d'activation du core.** Avant tout écouteur et tout envoi, le core actif prend un verrou de session dans sa base (un seul core par base), refuse de continuer si la réplication synchrone n'est ni exigée ni levée par un mode « seul » déclaré, puis écrit `core.node_activated` (nœud, mandat, ligne de temps PostgreSQL, raison). Ce `COMMIT` n'aboutit que si tout ce qui le précède est répliqué : une écriture locale orpheline, visible après un redémarrage, ne peut donc être ni signée ni exportée.
4. **Mandat** (`term`) : la ligne de temps de PostgreSQL, puis un numéro tiré de la séquence `push_version` dans la même transaction (la séquence seule ne suffit pas, voir [État après la PR 12b](#état-après-la-pr-12b)), envoyé dans `hello_ack`. L'agent garde le plus haut sur son disque, comme la version du jeu de clés, et refuse un core au mandat inférieur. Un ancien actif relancé à tort ne reprend aucun agent.

Dès que le core perd son verrou, ou que son PostgreSQL s'arrête ou repasse en réplique, il ferme écouteurs et tunnels en moins d'une seconde, n'écrit rien de plus et redémarre en passif. Une écriture bloquée depuis 10 s ne ferme rien (le lien entre nœuds peut seul être en cause) : elle alerte et fait refuser les nouveaux accès.

**Limite.** Un administrateur de la base qui lève la synchronisation sur un nœud isolé peut fabriquer une seconde branche. Elle se voit : deux têtes de même numéro, donc `AUD-E013` face à une tête externe ou au SIEM (`AUD-E026`).

**Événements « au mieux »** : au plus 256 événements non acquittés peuvent disparaître avec la mémoire du nœud, sans décompte. `core.node_activated` porte `clean = false` après un arrêt non constaté, ce qui date la perte possible. En contrepartie, `access.session_closed` devient accordant, écrit dans la transaction qui clôt la session, **avant** l'accusé rendu à l'agent.

### 5. Le lien entre nœuds : un relais d'Ostena

PostgreSQL chiffre avec OpenSSL. La règle du projet interdit OpenSSL dans son propre code, pas dans PostgreSQL, déjà admis comme logiciel externe. Mais ce qui passe ici est toute la base du bastion, sur le réseau :

| | TLS de PostgreSQL | Relais d'Ostena |
|---|---|---|
| Cryptographie | OpenSSL du système ; TLS 1.3 à imposer ; pas de groupe hybride en 3.0, donc un trafic capté aujourd'hui serait lisible par un calcul quantique futur | `ostena-crypto`, profil du tunnel : TLS 1.3, `SecP256r1MLKEM768`, AES-256-GCM |
| Surface réseau de PostgreSQL | port 5432 ouvert entre machines | aucune |
| Coût | rien à écrire | un composant à écrire et à tester ; environ 0,5 ms par écriture dans l'essai |

**Le relais est retenu.** `ostena pair run`, unité `ostena-pair.service`, compte `ostena_pair`, distinct du core : il doit tourner quand le core est passif ou arrêté. TCP 8447, TLS 1.3 au profil du tunnel, certificat exigé des deux côtés. Chaque machine a un certificat de paire signé par la racine à la cérémonie, et n'accepte que les empreintes nommées dans `[pair]`. Un octet d'en-tête choisit une destination parmi une liste fixe (réplication, témoin, copie des enregistrements) : ce n'est pas un transfert de port générique, et ce décodeur a sa cible de fuzz.

- **Sans témoin** : du socket Unix au socket Unix. PostgreSQL garde `listen_addresses = ''`. Le rôle `ostena_repl` n'a que `REPLICATION`, réservé en `peer` au compte `ostena_pair`.
- **Avec témoin** : `pg_auto_failover` exige TCP. PostgreSQL écoute alors sur la **boucle locale seulement** (`127.0.1.x`), et le relais fait le reste. L'authentification locale y est SCRAM-SHA-256, mots de passe tirés à l'installation, lisibles par le seul compte `postgres` (remplacé par `peer` et des adresses `127.0.84.x`, voir [État après la PR 12d](#état-après-la-pr-12d)). **Écart à l'ADR-0011, à accepter** : SCRAM et TCP local pour les rôles de `pg_auto_failover` ; les rôles du core restent en `local … peer`, et `pg_hba.conf` leur refuse TCP. Le chiffrement de PostgreSQL est désactivé sur la boucle locale ; OpenSSL ne protège rien sur le réseau.

### 6. Clés et certificats

**Propres à chaque machine** : clé et certificat TLS du serveur (`core.tls_private_key`), clé et certificat de paire. Le certificat serveur porte le nom du nœud **et** le nom commun du portail ; `ostena ca server sign` accepte déjà plusieurs noms.

**Identiques sur les deux nœuds** :

| Clé | Si elle différait |
|---|---|
| CA émettrice | agents enrôlés par l'un inconnus de l'autre |
| Grants (`grant_signing_key`, `grant_hybrid_key`) | chaque bascule activerait une autre clé et changerait le jeu poussé |
| Têtes d'audit | l'auditeur aurait deux clés à suivre ; la chaîne le permet, sans rien y gagner |
| CA SSH (utilisateurs, hôtes), CA des écouteurs RDP | certificats refusés après la bascule |
| Clé maîtresse des enregistrements et précédentes | enregistrements illisibles |
| TOTP, HMAC des commandes, pseudonymes SIEM | seconds facteurs refusés, empreintes et pseudonymes incomparables |
| SAML, éditeur `.rdp`, secrets OIDC, LDAP et RADIUS, keytab du portail | fédération en échec |

**Transport.** Un credential est chiffré pour sa machine : le fichier `.cred` ne se copie pas. Le nœud B crée une clé d'enveloppe hybride éphémère (`ostena core pair keys request`). Sur A, `keys export` enveloppe toutes les clés pour elle (`ostena_crypto::hybrid`, P-256 + ML-KEM-768), après comparaison de l'empreinte affichée des deux côtés. Sur B, `keys import` les rechiffre en credentials liés à son TPM et détruit la clé éphémère. Le fichier peut voyager par n'importe quel support, l'export est écrit dans la chaîne, et aucune clé ne passe par le relais ni par la base. Une rotation suit le même chemin : B d'abord, puis A.

**Contrôle.** Le passif compare ses clés à celles de l'actif par leurs identifiants publics (`kid`, empreintes à clé d'une constante), et sa configuration par champ. Un écart alerte (`pair.mismatch`) avant la bascule, pas pendant.

**Coût de sécurité accepté** : les secrets du core sont sur deux machines. Compromettre le passif vaut compromettre l'actif ; il se durcit et se surveille de même.

**Versions poussées aux agents.** Jeu de clés, politique et confiance SSH viennent de la séquence `push_version`, répliquée. Une version n'est poussée qu'après son `COMMIT` : le nouvel actif n'en a jamais une inférieure. Au pire, la séquence saute en avant, ce que les agents acceptent. Un test le vérifie, tué entre l'activation d'une clé et la poussée.

### 7. Adresses

- **Agents** : `core_addresses`, une liste de 1 à 4 ; `core_address` reste admis seul. Même racine épinglée, nom vérifié pour chaque adresse. L'agent essaie d'abord la dernière qui a répondu, puis les autres en parallèle après 1 s. Le passif n'écoute pas : le refus est immédiat ; une machine morte coûte le délai. L'enrôlement suit la même liste.
- **`ostena login`** : même liste dans son `config.toml`, essayée dans l'ordre. Un refus d'authentification n'est jamais rejoué sur l'autre nœud.
- **Portail** : **un seul nom** pour les deux nœuds, exigé par le cookie, WebAuthn, OIDC, SAML et Kerberos. Trois façons de l'amener à l'actif, au choix du client : une adresse virtuelle ou un répartiteur de niveau 4 qui interroge `/api/v1/health` (recommandé), ou deux adresses dans le DNS. Le répartiteur ne termine pas TLS. Avec le DNS seul, un nœud mort sans refus de connexion fait attendre le navigateur ; ce délai est à mesurer en PR 14. Le produit ne fournit pas d'adresse virtuelle.
- **Portes natives** (SSH, RDP, VNC, RD Gateway) : sur les agents, inchangées.

### 8. Enregistrements : deux copies, puis des segments (PR 13)

**Deux copies avant l'accusé.** L'actif écrit le morceau chiffré, l'envoie au passif par le relais, et n'accuse à l'agent que ce que les deux ont écrit. L'accusé ne retarde aucun affichage : il libère seulement le tampon de l'agent. « Seul », l'accusé redevient local. Le passif rattrape ensuite les fichiers scellés manquants, vérifiés par leur SHA-256. Il applique lui-même les purges qu'il lit dans sa réplique, et les deux retraits sont constatés avant `removed_at`.

**Segments.** Un fichier scellé n'est jamais rouvert, et une clé de données ne sert qu'à un fichier (ADR-0035). Le nouvel actif scelle donc le segment 1 tel qu'il l'a (raison « poursuivi », prochain code `REC` libre), puis ouvre `<session>.2` avec sa propre clé.

- L'agent demande une reprise ; le core répond par l'offset que porte la copie, toujours au moins égal à ce qui a été accusé. Les sorties non accusées sont renvoyées : ni trou, ni doublon.
- La copie porte, avec chaque morceau, l'état de reprise borné de l'écrivain (offset, dernier temps, compteurs, fin de séquence UTF-8), chiffré comme lui.
- Le **clair** des segments mis bout à bout est l'enregistrement canonique : un seul lecteur, aucun nouveau format de contenu.
- `transcript.sealed` gagne `segment` et `final`. Le vérificateur accepte plusieurs sceaux pour une session si les numéros se suivent et que le dernier est final (`AUD-E020` et `AUD-E019` sont précisés).
- À l'activation, le core **ne scelle plus aussitôt** les transcripts laissés ouverts : il attend leur reprise pendant la grâce plus 30 s.

**Grâce.** Bascule de base (13 à 23 s mesurées), activation du core (objectif 5 s), reconnexion de l'agent (4 s au plus) : environ 32 s, dans les 60 s par défaut. Une paire conseille 120 s. Trois changements sont nécessaires pour qu'elle serve :

- **RDP et VNC natifs reçoivent la grâce**, qu'ils n'ont pas aujourd'hui ;
- pendant la coupure, un tampon plein **fige** la session (contre-pression) au lieu de la couper. À 10 Mbit/s, 1 Mio est plein en moins d'une seconde. L'image s'arrête, puis reprend ; au-delà de la grâce, la coupure reste la règle. Rien n'est montré sans être gardé ;
- le tampon des sessions graphiques est relevé, borné par agent, valeur fixée par mesure.

### 9. Sessions du portail (PR 14)

La session de connexion survit déjà : cookie et `web_session` sont en base. C'est la session d'accès qui meurt avec sa WebSocket. L'agent la garde désormais **détachée**, liaison vers la cible ouverte, pendant la même grâce.

1. À l'ouverture, le navigateur reçoit un **ticket de reprise** de 256 bits, dont la base garde le SHA-256. Usage unique, remplacé à chaque reprise. Il suit les règles du grant : jamais dans l'URL, `Origin` vérifiée.
2. WebSocket perdue, la page reste en place, affiche « reconnexion » et retente. Le nouvel actif vérifie cookie, source, ticket et session ouverte, décide de nouveau par le PDP, écrit `gateway.resumed` (accordant) et demande à l'agent de rattacher la session. Aucun nouveau grant.
3. Navigateur et agent échangent `Resume` (ADR-0006) et renvoient ce que l'autre n'a pas reçu. Le décodeur graphique du navigateur n'a pas été détruit : une suite exacte suffit, sans rafraîchir l'écran. L'agent garde au plus une fenêtre de trames non acquittées, et la cible attend au-delà. Les frappes non acquittées sont renvoyées une fois, dans l'ordre, jamais en double.
4. Recharger la page perd le ticket et la session : limite acceptée.

**Applications web** : l'empreinte du cookie d'application passe en base ; cookies et connexions vers la cible sont déjà chez l'agent. Une requête en cours échoue et se relance.

Ordre : terminal SSH, puis RDP et VNC, puis applications web, une PR chacun. L'essai commence dès la fin de la PR 12, comme le prévoit le plan. S'il échoue, le critère 4 vaut pour les accès natifs, et l'écart est écrit dans le dossier.

### 10. Mise à jour d'une paire (PR 22)

Réplication physique : même version majeure de PostgreSQL et **même version du système** (un ordre de tri différent dans la glibc corrompt les index de texte). Ordre :

1. bundle vérifié et installé sur le **passif**, PostgreSQL compris ;
2. bascule volontaire : l'actif vide ses files, écrit `core.stopped`, signe une tête, puis cède ;
3. sur le nouvel actif, `ostena core migrate`, puis activation. Une bascule vers un schéma en retard refuse d'activer (`CORE-E005`) ;
4. même mise à jour sur l'autre nœud, qui revient en passif.

La bascule automatique est suspendue pendant l'opération. La migration compte dans la grâce : une migration longue est annoncée dans les notes de version. Retour arrière par `--revert-to`, tant que le second nœud n'est pas mis à jour. Un core plus récent n'envoie à un agent plus ancien que les messages de sa version : aujourd'hui, un type inconnu ferme le tunnel (`TUN-E010`), ce qui couperait tout à la première mise à jour.

### 11. Surveillance

- `GET /api/v1/health` : 200 sur l'actif prêt, 503 s'il est bloqué, connexion refusée sur le passif. Aucun détail sans authentification.
- `ostena core pair status [--json]` sur chaque nœud : rôle, mandat, état synchrone, retard de la réplique et des enregistrements, témoin, écarts de clés et de configuration, échéance des certificats. Code de sortie non nul si une panne de plus ne serait pas couverte.
- Chaîne et SIEM : `core.node_activated`, `core.pair_solo`, `core.pair_restored`, `core.pair_keys_exported`. Journal : `pair.link_lost`, `pair.replication_stalled` (10 s), `pair.mismatch`, `pair.witness_lost`.
- La perte du **témoin** n'interrompt rien, donc ne se remarque pas : elle alerte comme une panne.

### 12. Nœud seul

Sans section `[pair]`, rien ne change : ni relais, ni second compte, ni écouteur, ni port. Restent l'activation (verrou et `core.node_activated`, sans réplique exigée) et la correction de `access.session_closed`. Un nœud seul devient une paire sans réinstallation : second nœud, cérémonie des certificats, transfert des clés, copie de base en ligne.

## Travail par PR

| PR | Contenu |
|---|---|
| **12a** | crate du relais, `[pair]`, certificats de paire, `ostena core pair init, status, solo`, transfert des clés |
| **12b** | `ostena core pair promote` et `rejoin`, rôle actif ou passif du core, barrière d'activation, mandat, arrêt à la perte du rôle, `access.session_closed` accordant |
| **12c** | listes d'adresses de l'agent et d'`ostena login`, mandat gardé par l'agent, versions des messages |
| **12d** | témoin : version choisie, paquet, réglages contrôlés ; laboratoire à trois nœuds ; essais de partition en CI |
| **13a** | copie des enregistrements avant l'accusé, rattrapage, purge sur les deux nœuds |
| **13b** | segments, reprise par l'autre core, vérificateur, rejeu ; amendement de l'ADR-0016 |
| **13c** | grâce et contre-pression pour RDP et VNC natifs |
| **14a, b, c** | reprise du terminal, des bureaux, des applications web |
| **22** | mise à jour ordonnée d'une paire, retour arrière, en plus du manifeste signé |

Sans la PR 13, une bascule coupe encore toutes les sessions : la PR 12 seule ne tient que « aucun enregistrement acquitté perdu » et « une seule chaîne ».

### État après la PR 12a

**Livré.**

- Crate `ostena-pair`, sans SQL : le relais (`ostena pair run`) et l'enveloppe des clés. Le SQL est dans `ostena_core::pair`.
- Protocole : ALPN `ostena-pair/1`, un octet de destination (`0x01` réplication ; `0x02` témoin et `0x03` enregistrements réservés, refusés), un octet de réponse (accepté, refusé, indisponible, occupé), puis les octets de PostgreSQL. Au plus 32 poignées de main à la fois, 8 par source, 10 s chacune ; 2 à 16 connexions relayées par sens ; tampons fixes de 32 Kio, avec contre-pression ; 300 s sans aucun octet ferment une connexion.
- Certificats : `ostena ca pair sign`, signés directement par la racine, au nom réservé `<nœud>.pair.ostena.invalid`. Un certificat de paire ne peut donc pas passer pour le core auprès d'un agent. La racine **et** l'empreinte sont exigées, dans les deux sens.
- Sockets locaux : celui de la réplication n'accepte que le compte de PostgreSQL, et le relais vérifie que c'est bien ce compte qui sert le socket de la base. PostgreSQL vérifie le relais par `requirepeer`. Un second socket donne l'état du lien : la clé de paire n'est lisible que du relais.
- `ostena core pair init` règle PostgreSQL mais ne touche jamais à `pg_hba.conf` ni à `pg_ident.conf` : il les contrôle et dit quelles lignes manquent.
- `ostena core pair solo` refuse si la réplique suit ou si son PostgreSQL répond encore, puis demande de taper le nom de l'autre nœud. `solo --end` exige de nouveau la réplique, une fois qu'elle suit. **Une paire naît « seule »** : la même commande l'active après la première copie.
- Événements `core.pair_solo`, `core.pair_restored`, `core.pair_keys_exported`. Le dernier est écrit avant l'enveloppe. Les deux premiers suivent le changement : `core.pair_solo` ne peut pas être acquitté avant lui, et `core.pair_restored` est la première écriture confirmée par les deux nœuds.
- Codes : `CFG-V029`, `CFG-P039`, `PAIR-E001` (démarrage), `PAIR-E002` (écoute), `PAIR-E003` (relais local injoignable), `PAIR-E004` (transfert des clés refusé).

**Attendait la PR 12b, et pourquoi.**

- `promote` et `rejoin` : les commandes n'existent pas. Sans verrou d'activation ni mandat, un ancien actif relancé reprendrait les agents, et `promote` donnerait l'illusion d'une garde qu'il n'a pas. Le guide décrit la promotion manuelle, avec ses conditions.
- Le core ne connaît pas encore son rôle : `ostena-core.service` reste **désactivé** sur la réplique, à la main.
- `core pair status` ne montre ni mandat, ni écarts de clés et de configuration (`pair.mismatch`), ni retard des enregistrements. `pair.replication_stalled` et `GET /api/v1/health` ne sont pas livrés non plus.
- Rien n'empêche encore de promouvoir une réplique laissée en arrière par un passage « seul » : la commande l'annonce, la chaîne du primaire le garde, l'opérateur doit le savoir.

**Vérifié** par `crates/ostena-cli/tests/pair.rs`, avec deux PostgreSQL 16 et le vrai binaire : copie puis réplication synchrone par les deux relais, relais tué puis relancé, certificat de la même racine mais non nommé refusé, aucun marqueur en clair sur le réseau, `kill -9` du primaire et de son relais sous charge puis promotion manuelle. Les deux nœuds sont sur la même machine : ni coupure de courant, ni latence de réseau, ni les partitions des essais ci-dessous.

### État après la PR 12b

**Livré**, sans témoin, et sans rien dans le core qui connaisse un outil de bascule.

- **Rôle** (`ostena_core::node`). Avec `[pair]`, `ostena core run` démarre toujours passif. Il ne devient actif que si son PostgreSQL local est primaire **et** que `fsync` et `synchronous_commit` sont actifs **et** que l'autre nœud est exigé, ou qu'un passage « seul » est déclaré en base (`pair_mode`). Une synchronisation levée à la main n'est pas déclarée : le core refuse de s'activer, et un core actif s'arrête après 5 s.
- **Passif** : aucun écouteur, aucune des tâches uniques de la liste ci-dessus. Il regarde son PostgreSQL chaque seconde. Le service est `READY` dès cet état : passif n'est pas une panne.
- **Activation** : verrou de session sur une connexion à part, conditions relues verrou tenu, 2 s d'attente si l'activation précédente n'a pas fini en ordre, puis une transaction qui tire le mandat et écrit `core.node_activated`. Rien n'est lu, signé ni ouvert avant son `COMMIT`, donc avant que la réplique ait tout ce qui le précède. L'attente n'est jamais annulée.
- **Arrêt** : à la perte du verrou ou du rôle, le pool est fermé d'abord (plus aucune écriture), puis les écouteurs et les tunnels. Le processus **se relance ensuite lui-même** (`exec`) : le noyau ferme tout ce qui reste, et le compteur de redémarrages de systemd n'est pas consommé.
- **`promote`** : l'autre machine doit être totalement muette. Une connexion refusée, un relais qui répond, un PostgreSQL arrêté là-bas suffisent à refuser : cette machine tourne. La commande refuse aussi une réplique qui reçoit encore, jamais exigée, ou laissée en arrière, puis demande deux saisies : le nom de l'autre nœud (éteint), et « jamais seul ».
- **`rejoin`** : sur l'ancien actif, sous le compte de PostgreSQL. L'autre nœud doit être primaire de la même base, et sa ligne de temps issue de la nôtre. La copie se fait à côté, PostgreSQL en marche ; les dossiers sont ensuite échangés, et l'ancien est gardé. Refusé si ce nœud a écrit seul : il a pu acquitter ce que l'autre n'a pas.
- Mandat dans `hello` et `hello_ack` (ADR-0008). `CORE-E016` (activation refusée), `TUN-E031` (mandat dépassé), `PAIR-E005` (autre nœud non prévenu).

**Pourquoi l'ancien est arrêté avant que le nouveau soit actif.**

| Côté perdu | Délai | Côté promu | Délai |
|---|---|---|---|
| PostgreSQL disparu : connexion fermée par le noyau, vue au regard suivant | 250 ms | `promote` : autre machine muette deux fois, à 3 s d'écart au moins | ≥ 3 s |
| arrêt du core | 100 ms | promotion, puis attente avant activation | 2 s |
| **borne retenue** | **1 s** | **au plus tôt** | **5 s** |

Un PostgreSQL figé est abandonné après 3 s sans réponse ; il n'acquitte rien pendant ce temps. Aucune horloge ne couvre une machine suspendue ou coupée du réseau, dont le PostgreSQL est encore primaire : c'est la réplication synchrone qui la couvre. Elle n'acquitte aucune écriture, donc n'accorde rien. Ses sessions déjà ouvertes et ses écouteurs restent, d'où la saisie exigée : « éteint ou débranché ».

**Écarts à la décision.**

- **Mandat = ligne de temps × 2⁴⁰ + `push_version`**, au lieu de la séquence seule. PostgreSQL réserve les valeurs d'une séquence par avance et une transaction non répliquée en consomme : un ancien actif isolé pouvait tirer un numéro plus haut que le nouveau. Une promotion change la ligne de temps, donc le nouveau est toujours au-dessus.
- **Marque « laissé en arrière »**. Avant de lever la synchronisation, `solo` la dépose par le relais (destination `0x04`) sur le disque de l'autre nœud (`pair.state_dir`), si sa machine répond. `promote` la lit. Une marque plus ancienne que la copie ne compte plus. Si PostgreSQL seul est arrêté là-bas et que la marque échoue, `solo` refuse. Si la machine est éteinte, rien ne peut la prévenir : `solo` le dit, et la seconde saisie de `promote` couvre ce cas.
- **Pas de `pg_rewind`**. Il lui faudrait un superutilisateur ou un rôle qui lit tout fichier du serveur, joignable par le relais, alors que `ostena_repl` n'a que `REPLICATION`. Il dépend aussi du journal encore présent depuis la divergence. La copie complète n'a qu'un défaut, sa durée, et ne bloque pas l'actif.

**Limites connues.**

- Un administrateur de la base qui annule une attente (`pg_cancel_backend`), ou qui déclare « seul » à la main dans `pair_mode`, contourne la barrière : la limite de la section 4 demeure.
- Une bascule volontaire demande d'éteindre l'autre machine. Une bascule ordonnée viendra avec la PR 22.
- L'agent envoyait `term = 0` : il retient le mandat depuis la PR 12c.
- Non livrés : `pair.mismatch`, retard des enregistrements dans `status`.

**Vérifié** par `crates/ostena-cli/tests/pair/active.rs`, avec deux PostgreSQL 16, deux relais et deux `ostena core run` réels : `kill -9` de l'actif sous charge (817 bilans et 308 enregistrements acquittés dans un essai, tous présents sur l'autre nœud), puis `promote` ; service rendu 7,9 s après la commande, dont 5 s d'attentes voulues ; ancien actif relancé seul, qui n'écoute ni ne signe ; `rejoin`, puis bascule dans l'autre sens ; deux activations concurrentes ; core tué entre l'écriture et l'accusé de `core.node_activated`, `audit.signing_started`, `grant.key_activated`, `core.started` et `agent.reports_lost` ; réplique laissée en arrière refusée. PostgreSQL arrêté ou verrou perdu : écouteurs fermés en 0,2 s ; PostgreSQL figé : 3,2 s. La chaîne finale est exportée et vérifiée hors ligne avec la seule clé publique. Ce sont les temps de quelques essais, pas des garanties. Les deux nœuds sont sur la même machine ; la machine éteinte est imitée par un port qui ne répond plus.

### État après la PR 12c

**Livré.**

- **Agent** : `core_addresses`, de 1 à 4, ou `core_address` seul, jamais les deux (`CFG-V007`). La dernière adresse qui a répondu d'abord, puis toutes les autres en parallèle, après 1 s ou dès qu'elle échoue. Le premier tunnel établi reste, les autres essais sont abandonnés. Le renouvellement passe par le tunnel, donc par la même liste.
- **Enrôlement** : même ordre, avec `enrollment_addresses` (une par adresse du core) ou, à défaut, le port 8444 de chaque hôte. Un core qui refuse le jeton a le dernier mot : le jeton n'est pas montré au suivant.
- **Périmètre** : avec une liste, chaque hôte est protégé comme un composant du core, sans le redéclarer dans `[[agent.infrastructure]]`. Un nom introuvable refuse donc le démarrage en production (`CFG-P010`), même celui du nœud passif.
- **`ostena login`** : `--core a,b`, gardé en `cores = [...]` dans `config.toml`. L'adresse suivante n'est essayée que si la connexion ou TLS a échoué, donc avant l'envoi du moindre octet de la requête. Ensuite, la réponse est définitive, une réponse perdue comprise. Vaut aussi pour `logout`, `config ssh`, `audit user-export`, `access-at` et `hmac`.
- **Mandat** : l'agent garde le plus haut dans `core.term` (dossier d'état, privé, écriture atomique), **avant** de se servir de la connexion. Il l'envoie dans `hello` et refuse aussi de son côté un `hello_ack` au mandat inférieur ou absent (`TUN-E031`). Fichier illisible : refus de démarrer (`TUN-E015`).
- **Mandat qui recule** : une base restaurée dans une instance neuve repart de la ligne de temps 1. L'agent ne peut pas distinguer ce cas d'un ancien actif : il refuse, et l'opérateur tranche, agent par agent, avec `ostena agent core-term reset` (agent arrêté, saisie exigée, ancien fichier gardé, `core_term.reset` journalisé). Une restauration à un instant donné (PITR) change de ligne de temps : rien à faire.
- **Versions des messages** : `messages` dans `hello` et `hello_ack`, 1 pour cette PR. Chaque message connaît sa version, et n'est pas envoyé à un pair plus ancien (`TUN-E032`), qui fermerait le tunnel. Les champs inconnus de ces deux premiers messages sont tolérés désormais ; tous les autres restent stricts. Un test fige les champs de chaque message : en ajouter un sans relever la version échoue.
- **`GET /api/v1/health`** : 503 quand une écriture attend la réplique depuis 10 s.

**Écarts à la décision.**

- `health` répond **204** et non 200 sur l'actif : la route existait, sans corps, et un répartiteur accepte tout code 2xx.
- Avec plusieurs adresses, l'attente entre deux tentatives est bornée à **10 s** au lieu de 60, et une poignée de main à **4 s** au lieu de 10. Sans cela, un agent pouvait attendre une minute un core déjà promu. La « reconnexion en 4 s au plus » de la section 8 ne vaut que pendant la grâce d'une session.

**Limites connues.**

- **Le core se met à jour en premier** : un core de la PR 12b ou plus ancien refuse le `hello` d'un agent plus récent, champ inconnu. Les versions suivantes n'auront plus cette contrainte pour `hello`.
- Un ancien actif coupé de l'autre nœud, mais encore joignable des agents, garde ceux qui lui sont connectés : ils n'ont pas vu le nouveau mandat. Il n'accorde plus rien (réplication synchrone), mais leurs sessions restent. D'où « éteint ou débranché » avant `promote`.
- La dernière adresse qui a répondu n'est gardée qu'en mémoire : un agent relancé reprend l'ordre de la configuration, au prix d'une seconde.

**Vérifié** : ordre des essais en temps simulé et par propriétés ; agent réel et core de test pour le nom refusé, l'adresse suivante et le mandat inférieur après redémarrage ; dans `crates/ostena-cli/tests/pair/active.rs`, un vrai `ostena agent run` sur deux cores réels. L'actif perdu (machine muette), le second nœud promu à la main 15 s plus tard, l'agent s'y connecte seul **0,4 à 4,0 s après sa mise en service** (quatre essais), soit 23,5 à 27 s après la perte, dont ces 15 s et les attentes voulues de `promote`. Au pire, il faut compter l'attente bornée (10 s), plus un essai qui venait de commencer (4 s). Les deux nœuds sont sur la même machine.

### État après la PR 12d

**Livré.** `ostena witness`, seul module qui connaisse `pg_auto_failover`, et deux unités, `ostena-witness` (lance l'outil, qui lance PostgreSQL) et `ostena-witness-follow` (écrit ses décisions dans la chaîne) ; paquet `ostena-witness` pour la troisième machine ; laboratoire `tests/pair/witness-lab.sh`, joué en CI (job `pair-lab`). Le core n'a rien appris de l'outil.

**Version** : 2.1 et 2.2 admises, toutes deux essayées ; toute autre est refusée. `replication_stall_timeout` n'existe dans aucune version publiée.

**Qui décide, qui déclare.** L'outil arrête, promeut et recopie. Quand il laisse un primaire écrire sans réplique, `follow` vérifie que c'est bien sa décision, puis la déclare comme le ferait `solo` (`core.pair_solo`, raison `witness`). Sans cette déclaration, le core ne sert pas : une synchronisation levée à la main reste refusée.

**Pourquoi l'ancien est arrêté avant que le nouveau écrive.**

| Ancien actif isolé | Délai | Nouvel actif | Délai |
|---|---|---|---|
| ne voit plus la réplique (`wal_sender_timeout`) | 4 s | nœud déclaré perdu | 6 s |
| partition constatée | 6 s | temps laissé à l'ancien pour s'arrêter | 12 s |
| tour de l'outil, au pire | 5 s | | |
| **au plus tard** | **15 s** | **au plus tôt** | **18 s** |

Cet ordre est vérifié à la compilation, et les réglages en place à chaque démarrage. Si le délai était dépassé (machine suspendue), la réplication synchrone reste la barrière : l'ancien n'acquitte rien.

**Écarts à la décision.**

- **Partition constatée à 6 s** au lieu de 8 : avec 8, la marge était nulle au pire cas.
- **Premier isolement.** L'outil n'arrête un primaire isolé que s'il a déjà noté un contact avec sa réplique, ce qui n'arrive qu'après un premier incident. `run` écrit donc cette date dans son fichier d'état avant de le lancer, puis la fait relire par l'outil. Le format est contrôlé ; inconnu, le démarrage est refusé.
- **PostgreSQL figé.** L'outil regarde seulement si le processus existe : un PostgreSQL présent mais muet bloquait la paire sans fin. `follow` tue tous ses processus après 10 s sans réponse, ce qui équivaut à un plantage, puis l'outil le relance ou bascule.
- **Arrêt qui attend les sessions.** Au retour d'un ancien actif, l'outil relance PostgreSQL pour sa récupération, puis l'arrête dans le mode qui attend la fin des sessions : une seule session ouverte, y compris l'une des nôtres, et le nœud ne revenait jamais. Le laboratoire l'a montré. `follow` coupe ces sessions après 2 s.
- **Garde dans la base du témoin** (ajoutée le 2026-12-24). L'outil lit l'état d'un nœud, attend son verrou, puis décide sur ce qu'il avait lu (versions 2.1 et 2.2). Quand l'ancien actif revient à l'instant où l'autre nœud est choisi, il ordonne aux deux d'écrire : l'ancien actif écrit seul une dizaine de secondes, et ces enregistrements acquittés sont perdus. Le laboratoire l'a montré une fois, sur « PostgreSQL figé sur l'actif » : 1 226 perdus. `ostena witness run` pose donc, avant de lancer l'outil, un déclencheur sur sa table des nœuds (`ostena.one_writer`). Il refuse deux décisions : laisser écrire un nœud pendant que l'autre est promu ou primaire, et promouvoir un nœud quand l'autre a écrit seul ou que sa copie n'est pas complète. La transaction refusée est rejouée une seconde plus tard par le nœud, sur l'état vrai. Sans cette garde, le témoin ne démarre pas.
- **`pg_rewind` admis** avec un témoin, contre l'avis de la PR 12b : le rôle de réplication reçoit l'exécution de quatre fonctions de lecture, limitées au dossier de données, qu'il peut déjà copier en entier. Ni superutilisateur ni `pg_read_server_files`. Si le journal manque, copie complète.
- **Aucun mot de passe.** PostgreSQL écoute sur `127.0.84.1` (premier nœud par ordre de nom), `.2` ou `.3` (témoin). Le rôle de réplication passe par le socket en `peer`, et le relais ne sert que les comptes attendus. Seul le rôle de contrôle `pgautofailover_monitor`, sans aucun droit, est admis en TCP local, en `trust` ; tout autre rôle y est refusé. L'écart à l'ADR-0011 se réduit à cela.
- **`ostena witness switch`** : bascule voulue, core arrêté d'abord. Elle n'attend plus la PR 22.

**Un témoin compromis** ne lit aucune donnée et n'a pas les clés de la chaîne. Mais il commande : il peut arrêter le service, ou ordonner à deux nœuds séparés d'écrire chacun seul, donc créer une fourche. Un seul cas est arrêté : promouvoir un nœud que l'autre a prévenu qu'il continuait seul. Le core n'y sert pas (`witness.wrong_promotion`). Le reste se voit après coup (`AUD-E013`, `AUD-E026`). Le témoin se protège comme un nœud.

**Mesuré** par le laboratoire, sur une machine partagée, un essai par version. Un écrivain note chaque enregistrement acquitté ; à chaque étape, zéro perdu, zéro numéro en double, mandat strictement croissant.

| Panne | 2.1 | 2.2 |
|---|---|---|
| actif isolé : ancien PostgreSQL arrêté / nouveau écrit / core actif | 10,7 / 21,7 / 23,9 s | 10,5 / 21,6 / 24,8 s |
| actif perdu : écrit / core actif | 22,4 / 24,5 s | 21,6 / 25,0 s |
| ancien actif relancé isolé | rien ne tourne | rien ne tourne |
| passif perdu : écritures en attente | 9,1 s | 9,1 s |
| témoin perdu : écritures en attente | 0 s | 0 s |
| témoin puis passif : après le retour du témoin | 10,5 s | 10,5 s |
| témoin puis actif : écrit / core actif après le retour du témoin | 22,8 / 25,2 s | 22,8 / 25,4 s |
| lien entre nœuds coupé 25 s | rien d'acquitté, reprise en 0,1 s | rien d'acquitté, reprise en 0,1 s |
| puis passif arrêté par l'opérateur | 6,4 s | 6,2 s |
| PostgreSQL figé, sur l'actif / sur le passif | 16,5 / 12,1 s | 15,8 / 10,6 s |
| bascule voulue : core actif | 1,8 s | 2,6 s |
| retour d'un nœud, paire de nouveau couverte | 1,6 à 2,5 s | 1,5 à 3,9 s |
| nœud remplacé, disque vide | 1,7 s | 2,9 s |
| retour au mode manuel, sans copie | 2,5 s | 2,4 s |
| enregistrements acquittés / perdus / en double | 13 704 / 0 / 0 | 14 872 / 0 / 0 |

La base du laboratoire est minuscule : les temps de retour et de copie ne valent que pour elle.

**Limites connues.**

- **Lien coupé entre les deux nœuds seulement**, le témoin les voyant tous les deux : aucune version publiée de l'outil ne réagit. Les écritures, donc les accès, s'arrêtent jusqu'au retour du lien ; rien n'est perdu ni dédoublé. L'opérateur qui ne peut pas rétablir le lien arrête `ostena-witness` sur le passif : l'actif continue alors seul.
- Témoin perdu, puis un nœud : l'écriture s'arrête jusqu'au retour du témoin. C'est voulu.
- Actif perdu alors qu'il écrivait seul, ou avant que la paire soit de nouveau couverte : aucune promotion, il doit revenir. L'autre nœud n'a pas tout ce qui a été acquitté.
- Si PostgreSQL ne démarre pas du tout pendant cette récupération (socket ou mémoire partagée encore tenus), l'outil attend sans fin : `systemctl restart ostena-witness` sur ce nœud. L'actif, lui, sert.
- Un disque bloqué dont PostgreSQL répond encore à la première question n'est pas vu ; un processus que le noyau ne peut plus tuer non plus. Les écritures attendent alors, et `health` répond 503.
- Les réglages de PostgreSQL de l'actif remplacent ceux de l'autre à son retour : ils doivent être identiques.
- Les paquets de `pg_auto_failover` ne sont pas dans le bundle hors ligne : il faut les ajouter à son verrou.
- Non essayé : trois vraies machines, base volumineuse, latence entre sites, plusieurs jours, mise à jour de la paire (PR 22).

### État après la PR 13a

**Livré.** Avec `[pair]` et `[core.ssh]`, ce que l'actif écrit d'un enregistrement est aussi dans le fichier de l'autre nœud avant que l'agent en reçoive l'accusé.

- **Chemin.** Destination `0x03` du relais, et un socket local `recordings.sock` réservé à `pair.core_account` (`ostena_core` par défaut). Les deux cores s'y connectent : aucun n'ouvre d'écouteur. Le core passif y laisse une connexion en attente, que le relais joint à celle de l'actif. Messages dans `ostena_pair::recordings` : décodeurs stricts, 256 Kio au plus par morceau.
- **Ce qui passe** : le fichier tel qu'il est stocké, chiffré (ADR-0035), et sa clé enveloppée par la clé maîtresse. Les relais voient des tailles et des identifiants de session. `[pair]` avec `[core.ssh]` sans `recording_key` est donc refusé au démarrage.
- **Intégrité à l'arrivée.** Le core passif a la clé maîtresse : il authentifie chaque morceau avant de l'écrire. Un morceau de rang donné n'est chiffré qu'une fois sous une clé donnée : un fichier dont tous les morceaux s'authentifient est donc un début exact de celui de l'actif. Au retour du passif, son fichier est relu, coupé après le dernier morceau authentique, puis continué. Un morceau reçu hors de sa place est refusé : rien n'est écrit deux fois. À la fin, taille et SHA-256 du sceau, `fsync`, puis fichier immuable. Un fichier annoncé comme scellé n'est accepté que si la **réplique du passif** porte ce sceau : un relais compromis ne peut pas remplacer une copie scellée.
- **Le fichier est la file d'attente.** L'actif relit son propre fichier : une coupure ne coûte aucune mémoire. Au plus 32 morceaux de 256 Kio en cours sur un lien, soit 8 Mio par nœud.
- **« Seul »** (`solo` ou témoin) : l'accusé redevient local aussitôt, sessions en cours comprises.
- **Rattrapage.** À chaque retour du lien, tout enregistrement scellé dont la ligne ne nomme pas le stockage de l'autre nœud (`session_transcript.copied_to`, migration 0042) est copié, un à la fois. Le stockage a un identifiant tiré au sort (`store.id`) : un disque remplacé se remplit de nouveau tout seul. Dans l'autre sens, un fichier scellé absent de l'actif est repris du passif.
- **Purge.** L'actif retire son fichier puis demande le retrait à l'autre nœud, qui vérifie d'abord la purge **dans sa propre réplique**. `removed_at` n'est écrit qu'après les deux ; sinon, nouvelle demande à la passe suivante (une heure). La clé est détruite dès la purge : la copie restante est déjà illisible.
- `ostena core pair status` compte les enregistrements sans copie : la paire n'est pas « couverte » tant qu'il en reste.

**Écart avec la section 8** : le passif ne purge pas de lui-même, il vérifie et répond à l'actif. Le constat des deux retraits et la purge sont ainsi un seul échange.

**Choix à connaître : pas de repli automatique.** Si le core passif est arrêté et que `a` n'est pas déclaré seul, rien n'est accusé : l'agent coupe les sessions enregistrées à la fin de leur tampon ou de leur grâce. `pair.recordings_stalled` le dit après 10 s. Accuser sans copie ferait croire à une garantie qui n'existe plus. Le témoin ne surveille que PostgreSQL : il ne lève pas ce blocage si seul le core passif est en panne.

**Vérifié** par `crates/ostena-cli/tests/pair/recordings.rs` (deux cores, deux relais, deux PostgreSQL réels) et `crates/ostena-core/tests/copies.rs` : fichier de `b` relu et déchiffré après chacun des 50 premiers accusés ; core passif tué 4 fois et lien coupé 12 fois pendant une session, chaque message une seule fois et dans l'ordre ; `solo`, puis rattrapage ; actif tué avec 11 sessions à des étapes différentes (ouverte, en cours, en train d'écrire, finie, scellée) : les 5 890 messages accusés sont tous sur `b`. Purge avec `b` absent, puis revenu ; copies coupées, altérées ou étrangères remises à neuf.

**Mesuré**, deux nœuds sur la même machine partagée, binaire de développement, un seul essai :

| | copié sur `b` | déclaré seul |
|---|---|---|
| accusé, médiane / p99 / maximum | 1,5 / 4,1 / 8,2 ms | 0,7 / 1,3 / 4,4 ms |
| débit d'un enregistrement | 37 Mio/s | 47 Mio/s |

L'accusé ne retarde pas l'affichage. Entre deux machines, ajoutez un aller-retour.

**Limites.**

- À la perte de l'actif, `b` scelle `REC-E005` (incomplets) les enregistrements en cours : la session ne continue pas avant la PR 13b.
- Comme sur un nœud seul, un morceau est écrit sans `fsync` jusqu'au scellement. Une panne de courant des **deux** machines peut perdre la fin d'un enregistrement accusé.
- Un enregistrement en clair (développement, sans clé) écrit avant la paire n'est pas copié.
- Non essayé : deux vraies machines, latence entre sites, disque plein sur le passif, des milliers de sessions.

**Préparé pour la PR 13b**, sans être utilisé : `ostena_recorder::CastState`, l'état qu'il faut pour continuer un asciicast ailleurs (dernier temps, compteurs, fin de séquence UTF-8), de 38 octets. Essai par propriétés : un transcript repris après n'importe quelle trame, plusieurs fois, donne le même clair et les mêmes comptes. Les enregistrements Matroska et les journaux web n'en ont pas besoin : leur clair est le flux de l'agent, il suffit de le relire.

### État après la PR 13b

**Livré.** Un enregistrement interrompu par la perte ou l'arrêt du core continue dans un **nouveau fichier**, sur ce nœud ou sur l'autre. La session native ne s'arrête pas si l'agent retrouve un core dans sa grâce.

- **Attente.** À l'activation, le core ne scelle plus les enregistrements ouverts : il attend l'agent pendant la grâce de la session plus 30 s, puis scelle incomplet (`REC-E005`), comme avant. Un enregistrement dont la fin était reçue est scellé entier, sans agent.
- **Reprise, dans l'ordre.** Le fichier est coupé à son dernier octet sûr, rendu immuable et copié sur l'autre nœud (sauf « seul »). Puis une seule transaction écrit son sceau (`REC-E007`, `final` = faux) et la ligne du suivant, avec sa clé. L'agent reçoit enfin l'offset gardé et renvoie la suite. Un arrêt avant la transaction recommence tout ; un arrêt après continue sur le nouveau fichier. Aucun fichier n'est scellé deux fois.
- **Fichiers.** `<session>.cast`, puis `<session>.2.cast`, etc. (de même `.mkv`, `.jsonl`). Table `transcript_segment` pour les fichiers clos (migration 0044) ; `session_transcript` garde le dernier.
- **État de reprise.** Le clair d'un asciicast ne suffit pas : `<session>[.n].state` porte la position, les compteurs et la fin de séquence UTF-8. Il fait 168 octets : deux emplacements chiffrés et authentifiés par une clé dérivée de celle du fichier, écrits à tour de rôle, donc une écriture coupée laisse l'autre. Il part au passif avec les octets qu'il décrit et disparaît au scellement. Matroska et journaux web sont relus.
- **Sceaux.** `transcript.sealed` porte `segment` et `final` dès qu'une session a plusieurs fichiers, et le nom du format gagne `-segment`. **Un vérificateur plus ancien refuse donc cette chaîne** (`AUD-E020`) au lieu d'en valider une partie. Le nouveau exige des rangs qui se suivent et un dernier fichier final. Une session d'un seul fichier s'écrit comme avant.
- **Rejeu, export, purge** portent sur tous les fichiers. Le portail vérifie tous les sceaux avant de montrer le premier octet. La purge écrit un `recording.purged` par fichier et détruit toutes les clés.

**Protocole de copie : version 2.** Deux nœuds de versions différentes ne copient pas (`pair.recordings_refused`).

**Vérifié** avec deux cores, deux relais et deux PostgreSQL réels : actif tué avec des sessions à toutes les étapes, 11 reprises, 7 678 messages accusés, tous sur `b`, une fois et dans l'ordre ; core tué à chaque étape d'une reprise, trois formats, 6 fichiers par session, même contenu sur les deux nœuds. Chaîne et fichiers vérifiés hors ligne. Essai par propriétés : arrêts tirés au sort pendant l'écriture et la reprise.

**Limites.**

- Un nœud **seul** qui perd son courant peut ne pas pouvoir reprendre : ni le fichier ni l'état ne sont synchronisés à chaque accusé. L'enregistrement est alors scellé incomplet et la session coupée.
- Une note ou l'événement `access.ssh_exec` reçu juste avant l'arrêt peut être écrit deux fois dans la chaîne.
- Sans reprise, les 3 octets au plus d'une séquence UTF-8 coupée ne sont pas dans le fichier.
- Un descripteur de fichier de plus par enregistrement SSH en cours.

### État après la PR 13c

**Livré.** Les sessions RDP et VNC **natives** (porte directe et RD Gateway) ont la grâce des sessions SSH : `[agent.sessions] desktop_grace_secs`, 60 par défaut, de 0 à 300 ; 0 les coupe à la perte du core. Les bureaux du portail restent sans grâce : leur image passe par le core (PR 14b).

- **Figer au lieu de couper**, SSH compris. Tampon plein, l'agent ne lit plus la cible : l'image s'arrête, puis reprend. À la fin de la grâce, la session est coupée (`RFB-E016`, `RDP-E026`, `SSH-E021`).
- **Entrées.** Sur un bureau figé, clavier, souris, presse-papiers et lecteurs attendent aussi, dans l'ordre. Rien n'agit sur un écran qu'on ne voit plus. En SSH, les frappes passent encore ; leurs effets attendent.
- **Mémoire de l'agent.** Par session : 1 Mio, et 1 Mio d'images en attente. Pendant une coupure seulement, un bureau prend jusqu'à 7 Mio de plus dans une **réserve de 32 Mio commune à tout l'agent**, rendue une fois le core rattrapé. Au-delà, il se fige plus tôt.
- **Borne de ce qui est montré sans être chez un core** : 8 Mio de tampon, 1 Mio en attente, et les images en cours de passage. Mesuré : 11,5 Mio au plus, avec des images de bruit de 0,45 Mio.

**Mesuré** (binaire de développement, écran VNC de 640 × 480 rempli de bruit à cinq images par seconde, le pire cas pour l'encodeur ; le processus mesuré contient aussi les cibles et les postes de l'essai) :

| | mémoire du processus avant la perte | toutes sessions figées |
|---|---|---|
| 2 bureaux, premier essai | 57 Mio | 95 Mio |
| 2 bureaux, second essai | 64 Mio | 116 Mio |
| 8 bureaux | 58 Mio | 140 Mio (10 Mio par bureau) |

L'image revient 1,6 à 4 s après le démarrage de l'autre core.

**Vérifié** : nœud actif tué sous des bureaux qui dessinent sans arrêt, promotion de `b`, fichiers de `b` identiques à tout ce qui avait été enregistré (SHA-256) ; troisième bureau, grâce plus courte, coupé. Écoute VNC réelle avec poste, cible et core arrêté puis relancé. Boucle RDP figée puis relancée contre la cible d'essai.

**Limites.**

- Fermer son client pendant que l'image est figée ne libère la session qu'au retour du core ou à la fin de la grâce.
- Pendant la grâce, une révocation n'atteint pas l'agent : comme en SSH.
- Non essayé : un vrai Windows ou `mstsc` laissés figés longtemps, l'agent Windows de bout en bout, deux vraies machines.

### État après la PR 14

**Livré.** Une session du portail survit à la perte du core actif, à une bascule voulue ou à une simple coupure du réseau du navigateur. La page affiche « Reconnexion… » et reprend seule. Durée : la grâce des sessions natives, `[agent.ssh] reconnect_grace_secs` pour le terminal, `[agent.sessions] desktop_grace_secs` pour les bureaux et les applications web.

**Le ticket (14a).**

- **Tiré par la page**, et non reçu du core comme l'écrit la section 9. Si la réponse du core se perd au moment de la bascule, la page connaît quand même le ticket suivant ; un ticket reçu aurait été perdu avec elle, et la session aussi.
- 256 bits, gardés dans la mémoire de la page seulement. Le core n'en garde que le SHA-256. Il passe en sous-protocole, comme le grant, jamais dans l'URL.
- Usage unique : chaque reprise présente l'ancien ticket et annonce le suivant, dans la même transaction que `gateway.resumed` (accordant).
- **Liaison** : le cookie `HttpOnly` de la même session de connexion, la même source, et le ticket. Une reconnexion de la même personne ne suffit pas : c'est plus strict que nécessaire, et plus simple à prouver. Un ticket volé ne sert à rien sans le cookie, ni le cookie sans le ticket.
- Le nouveau core décide de nouveau par le PDP : révocation, expiration et fenêtre fermée sont refusées. Codes : `GTW-E008` à `GTW-E010` ([ADR-0020](0020-portail-web-et-passerelle-navigateur.md#codes-et-événements)).

**La reprise des trames (14a).**

- À la reprise, chaque côté annonce dans `Resume` la dernière trame reçue ; l'autre renvoie la suite, à l'identique. Les numéros restent stricts : une trame en double ou manquante ferme la session.
- Les frappes déjà envoyées et non acquittées sont renvoyées, et l'agent n'en joue aucune deux fois. Celles faites pendant la coupure sont **ignorées** : rien n'agit sur un écran qu'on ne voit plus. L'agent relâche les touches et les boutons restés enfoncés.
- Mémoire de l'agent : 256 Kio par session, jusqu'à 2 Mio pendant une coupure, pris dans la réserve commune de 32 Mio de la PR 13c. Au-delà, la cible attend. Navigateur : 128 Kio.
- L'enregistrement suit les PR 13b et 13c : un segment par core, rien de montré qui ne soit enregistré.

**Bureaux (14b).** Même mécanisme pour RDP et VNC : le décodeur de la page reste en place et reçoit la suite exacte, sans rafraîchir l'écran.

**Applications web (14c).**

- Session d'application et empreinte de son cookie en base (migration 46). Le nouveau core les relit à la première requête, exige la même source, repasse par le PDP et écrit `gateway.resumed`. Les cookies de l'application restent chez l'agent.
- Pendant la bascule : `503` `APP-E006` avec `Retry-After`. Une navigation reçoit une page « Reconnexion… » qui se recharge seule. Une requête en cours échoue et **n'est jamais rejouée** par le bastion : un formulaire envoyé à cet instant est à vérifier par l'utilisateur.

**Mesuré** (deux cores et leurs PostgreSQL, un agent, `sshd`, une cible VNC et une application web, sur une seule machine ; quatre passages de chaque) :

| | l'autre core sert après | terminal de retour après |
|---|---|---|
| core tué, puis `promote` | 11,5 s | 14 s |
| `ostena update pair cede` et `take` | 0,5 à 1,3 s | 1,2 à 2 s |

**Vérifié** dans ces essais (`tests/pair/handover.rs`) : 300 lignes et 15 commandes vues une fois et une seule, à l'écran et dans l'enregistrement en deux segments ; touches VNC jouées une fois, touche enfoncée relâchée ; ticket présenté par une autre personne, par une autre session de connexion, inventé ou déjà utilisé : refusé ; cookie d'application faux ou venu d'une autre source : refusé ; aucun ticket dans les journaux ; chaîne d'audit vérifiée. Dans Chromium, coupure et reprise du terminal et d'un bureau VNC : message, contraste, focus et frappes.

**Limites.**

- **RDP** : la reprise passe par le même code que VNC, mais le driver est propre à l'agent Windows. Elle n'a été essayée ni sur une paire réelle, ni avec un vrai Windows.
- Recharger ou fermer la page termine la session (section 9, point 4).
- Quitter pendant la coupure ferme la page aussitôt, mais la session reste ouverte sur la cible jusqu'à la fin de la grâce.
- Pendant la grâce, une révocation n'atteint pas l'agent : comme pour les sessions natives.
- Le nom du portail doit mener au nœud actif avant la fin de la grâce (section 7) ; la page ne connaît qu'une adresse.

## Essais exigés

Avec de vrais processus, trois machines virtuelles ou espaces de noms, et un écrivain qui note ce qui lui est acquitté. Après chaque essai : zéro acquitté absent, zéro seq en double, `ostena core audit verify` sans erreur, têtes reçues par le SIEM de test cohérentes.

1. `kill -9` de l'actif, puis coupure de sa machine, sous charge ; répété, avec le temps maximal retenu comme seuil.
2. Partition : actif isolé de tous ; actif joignable des seuls agents ; lien entre nœuds coupé seul ; témoin isolé. L'ancien PostgreSQL doit s'arrêter **avant** la première écriture du nouveau.
3. Ancien actif relancé isolé, puis relancé avec la synchronisation levée à la main : aucun agent repris, aucune tête exportée.
4. Double panne : témoin puis passif, témoin puis actif. L'écriture s'arrête plutôt que de se dédoubler.
5. Core tué entre chaque écriture et son accusé : bilan, sceau, activation de clé, ouverture de session.
6. Session SSH, RDP et VNC native, puis portail, pendant la bascule : même session, enregistrement continu, comparé octet à octet à ce que la cible a envoyé.
7. Témoin et relais sans réseau extérieur ; captures réseau : aucun octet de PostgreSQL en clair, aucun port PostgreSQL hors de la boucle locale.
8. Nœud seul : suites, empreinte et bancs inchangés.

## Conséquences

- La perte d'un nœud ne perd plus d'enregistrement acquitté. Les sessions natives la traversent après la PR 13, le portail après la PR 14. Pendant 20 à 35 s, aucune nouvelle session ne s'ouvre et une session peut se figer.
- **Le client fournit trois machines pour une bascule automatique.** Avec deux, il gagne une copie à jour et une reprise par une commande, pas la continuité. Une paire sans témoin est même moins disponible qu'un nœud seul pour les nouveaux accès, puisque la perte de l'un ou de l'autre demande un opérateur : le guide le dit d'emblée.
- Chaque écriture attend un aller-retour entre nœuds. La chaîne n'ayant qu'un écrivain, son débit suit cette latence : la paire est prévue pour un même site ou des sites proches (objectif sous 2 ms). Le chemin des sessions n'est pas touché.
- Le produit dépend, pour la bascule automatique, d'un outil au suivi incertain, lié à PostgreSQL 16. La dépendance est isolée et réversible, pas supprimée.
- Un relais et un compte de plus par nœud, le port 8447 entre nœuds et témoin, un nouveau passage à la cérémonie.
- La destruction d'une clé d'enregistrement (ADR-0035) atteint la réplique comme toute écriture. L'ancienne valeur peut subsister dans les journaux WAL jusqu'à leur recyclage, et sur un nœud hors service : son disque se détruit ou se réintègre.
- **Non couvert** : panne des deux nœuds (sauvegarde, PR 21), corruption logique répliquée aussitôt, plus de deux nœuds, bascule entre sites éloignés, coffre-fort en paire, perte d'un agent passerelle. Une erreur d'administration en base se réplique : la paire ne remplace pas une sauvegarde.
