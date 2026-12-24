# Grille du test d'intrusion interne du jalon M4

- **Lot** : `m4-pentest` (PR 24 du [plan M4](../plan-m4.md)).
- **Statut** : grille écrite avant le déroulé, figée au 2026-12-24. Les résultats, les constats et leur état sont dans le [rapport](rapport-test-intrusion-m4.md).
- **Nature** : test interne en boîte blanche, sur le code du dépôt, contre des instances locales démarrées par les tests : lecture de code ciblée, puis tests d'attaque automatisés.
- **Hors périmètre** : ce que couvre déjà la [grille de M3](grille-test-intrusion-m3.md) (portail, authentification, grants, tunnel, écoutes natives, proxy web), la configuration réelle d'un site, le système hôte, les attaques physiques, le déni de service volumétrique, les bibliothèques tierces au-delà de leur usage par Ostena.

## 1. Méthode

Une ligne par tentative, avec le refus attendu. Un cas est **conforme** si ce refus est observé ; sinon il produit un **constat** numéroté `PT-M4-nn`, avec un test qui le montre, une gravité et un correctif. L'échelle de gravité est celle de la [grille de M3](grille-test-intrusion-m3.md#2-gravité). Un constat non corrigé n'est pas décrit dans le dépôt public : il va au seul mainteneur.

Attaquants supposés (A1 à A6 ont le sens de la grille de M3) :

| Code | Attaquant |
|---|---|
| A1 | anonyme sur le réseau d'une écoute |
| A2 | utilisateur authentifié, sans rôle d'administration |
| A3 | titulaire d'un rôle (`policy` surtout) qui cherche à en sortir |
| A5 | passerelle compromise : `root` sur l'agent, avec son certificat, sa clé d'enveloppe et les grants qui passent |
| A6 | lecteur d'une sauvegarde, d'un export ou du dépôt des enregistrements |
| A7 | core compromis, ou qui se fait passer pour lui, face au coffre |
| A8 | compte sans privilège de la machine, ou qui contrôle un support ou un dossier de passage |
| A9 | service relié et hostile : fournisseur SCIM, outil de tickets |
| A10 | machine qui se fait passer pour l'autre nœud d'une paire |
| A11 | administrateur de la base de données, sans les clés |

## 2. Cibles et tentatives

### D1. Coffre : libération d'un secret (ADR-0038)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D1.1 | A5, A7 | Demander un secret sans grant valable : signé par une autre clé, périmé, modifié. | `GRT-E005`, `GRT-E008`, `GRT-E006` ; rien n'est dépensé |
| D1.2 | A5 | Rejouer un grant, par la même voie, par l'autre, ou par les deux à la fois. | `VLT-E007` ; un seul secret |
| D1.3 | A5 | Présenter le grant d'un autre groupe de passerelles, ou la demande d'une autre passerelle. | `VLT-E003`, `VLT-E002` |
| D1.4 | A5 | Avec un bon grant, demander un autre compte, une autre session, une autre cible. | `VLT-E004`, `VLT-E005` |
| D1.5 | A5 | Demander au coffre scellé, puis rejouer après descellement un grant antérieur. | `VLT-E001`, puis `VLT-E007` |
| D1.6 | A7 | Porter la demande d'un agent en changeant le certificat, la signature ou la clé d'enveloppe ; ouvrir ce qui passe. | `VLT-E002`, `VLT-E011` ; l'enveloppe ne s'ouvre pas |
| D1.7 | A7 | Agir comme core appairé mais non confirmé, ou révoqué. | `VLT-E021`, `GRT-E005` |
| D1.8 | A11 | Modifier une ligne de la base du coffre : pointer un compte sur la fiche d'un autre. | `VLT-E009` |
| D1.9 | A1 | Se connecter sans certificat de ce coffre ; deviner un jeton d'appairage. | connexion refusée ; jeton brûlé au troisième échec |

### D2. Coffre : consultation d'un mot de passe (ADR-0038, § 13)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D2.1 | A7 | Ordre signé par une autre clé, ou dont la page, la personne ou les approbateurs ont changé. | `GRT-E005`, `GRT-E006` |
| D2.2 | A7 | Ordre sans approbateur, ou approuvé par la personne elle-même. | l'ordre n'est pas signé, et n'est pas vérifié |
| D2.3 | A2, A7 | Rejouer un ordre ; deux ordres distincts au même instant sur le même compte. | `VLT-E007`, `VLT-E010` ; un seul affichage |
| D2.4 | A2 | Voir un compte non ouvert à la consultation. | `VLT-E035` |
| D2.5 | A2 | Afficher la demande approuvée d'une autre personne ; afficher deux fois ou en parallèle la sienne. | `CKO-E012` ; un seul affichage, puis `CKO-E018` |
| D2.6 | A3 | Approuver sa propre demande ; approuver deux fois en même temps quand deux personnes sont exigées. | `CKO-E013` ; `CKO-E017`, une seule approbation comptée |

### D3. Passerelle compromise (critère de sortie 2 du plan M4)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D3.1 | A5 | Dix comptes au coffre, trois sessions ouvertes : demander les dix avec les trois grants, sous toutes les combinaisons de compte, de cible et de session. | trois secrets, ceux des sessions ; les sept autres hors d'atteinte |
| D3.2 | A5 | Redemander plus tard ces trois secrets avec les mêmes grants. | `VLT-E007` |
| D3.3 | A5 | Fabriquer un grant, ou allonger un vrai. | `GRT-E005`, `GRT-E006` |
| D3.4 | A5 | Lister les comptes, commander un affichage, porter la demande d'un autre agent, pousser des clés de grant ou des révocations. | `VLT-E021` |
| D3.5 | A5 | Tirer parti d'un afflux de vraies sessions : vider le coffre au débit des grants. | `VLT-E006` au-delà des limites |
| D3.6 | A5 | Continuer après la révocation, sur une connexion déjà ouverte et par le core. | connexion fermée ; `VLT-E002` |

### D4. Paire de nœuds (ADR-0041)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D4.1 | A10 | Se connecter au relais avec un certificat non épinglé, ou sans certificat. | connexion refusée |
| D4.2 | A10 | Demander au relais un service hors de la liste, ou réservé à l'autre nœud. | en-tête refusé, connexion fermée |
| D4.3 | A10 | Représenter un bail ancien à un agent qui en a vu un plus récent. | l'agent refuse le core |
| D4.4 | A10 | Rendre deux cores actifs ensemble. | un seul actif ; l'autre reste passif |
| D4.5 | A10, A11 | Donner au nœud passif une copie d'enregistrement modifiée. | copie non gardée |
| D4.6 | A8 | Forger un bon de passage : autre base, position jamais reçue, ligne de temps passée, nœud vivant. | `UPD-E012` |
| D4.7 | A8 | Bon forgé dont la position est ancienne, alors que des enregistrements manquent. | promotion refusée par la marque du nœud laissé derrière ou par l'état du lien |

### D5. Provisionnement SCIM

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D5.1 | A1 | Jeton absent, inconnu, expiré, révoqué, ou présenté depuis une autre adresse. | 401 |
| D5.2 | A9 | Lire ou modifier une personne ou un groupe d'une autre source, ou un compte local. | 404, `SCIM-E006` |
| D5.3 | A9 | S'élever : attributs `roles` et `entitlements`, groupe sans règle, ajout d'un compte local à un groupe, groupe renommé vers un groupe d'administration. | aucun rôle ; aucun groupe du core hors des règles de la source |
| D5.4 | A9 | Faire partir tout le monde : un par un, en vidant ou en supprimant un groupe, ou par des requêtes simultanées. | `SCIM-E007` au-delà du seuil, y compris en parallèle |
| D5.5 | A9 | Requêtes malformées ou trop nombreuses. | erreur propre, 429 |

### D6. Webhook de tickets (ADR-0039, § 12)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D6.1 | A9 | SSRF : adresse locale, de métadonnées, hors périmètre, directe ou par un nom. | aucune connexion ; indisponible |
| D6.2 | A9 | Rediriger (301, 302, 307, 308) vers une autre adresse. | non suivie |
| D6.3 | A9 | Répondre lentement, goutte à goutte, sans fin. | coupé au délai ou à la taille |
| D6.4 | A1, A9 | Forger ou rejouer une réponse : autre certificat, autre question, champ en trop, autre statut. | indisponible, donc pas d'accès |

### D7. Sauvegarde et restauration (ADR-0043)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D7.1 | A6 | Lire une sauvegarde sans la clé de reprise, ou avec la clé d'une autre sauvegarde. | ne s'ouvre pas |
| D7.2 | A8 | Faire restaurer une sauvegarde modifiée, tronquée ou d'un autre rôle. | refus avant toute écriture |
| D7.3 | A11 | Restaurer sur une base qui sert. | base non vide : refus |
| D7.4 | A11 | Faire passer une troncature du journal pour une restauration. | la vérification le dit : perte sans restauration |
| D7.5 | A5 | Rejouer, après restauration du coffre, un grant que la base a oublié. | `VLT-E007` |

### D8. Mises à jour signées (ADR-0017)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D8.1 | A8 | Bundle signé par une autre clé, manifeste ou fichier modifié, tronqué, absent. | `UPD-E004`, `UPD-E006` ; rien n'est déballé |
| D8.2 | A8 | Mélanger deux versions authentiques : signature, description ou archive de l'une avec l'autre. | `REL-E004`, `UPD-E006` |
| D8.3 | A8 | Faire installer une version antérieure. | `UPD-E007` |
| D8.4 | A8 | Échanger l'archive entre sa vérification et son déballage. | `UPD-E006` ; rien de l'archive n'est atteignable par un autre compte, même un instant |
| D8.5 | A8 | Modifier le bundle déballé : fichier changé, ajouté, retiré, en lien symbolique, ou modifiable par un autre. | `UPD-E006`, `UPD-E009` |
| D8.6 | A8 | Échanger le dossier du bundle, vérifié, par son dossier parent avant que `apt` le lise. | `UPD-E009` |
| D8.7 | A8 | Faire épingler une clé de test, ou une clé que rien n'approuve. | `UPD-E003`, `UPD-E010` |

### D9. Pseudonymes du journal (ADR-0036)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D9.1 | A6 | Retrouver un nom depuis un export sans annuaire, en essayant tous les noms connus. | la référence dépend d'un sel de 256 bits : aucun essai ne tombe juste |
| D9.2 | A6 | Relier la même personne entre deux chaînes. | références différentes |
| D9.3 | A6, A11 | Annuaire menteur : mettre un autre nom sous une référence, échanger deux lignes, donner l'annuaire d'une autre chaîne. | la ligne n'ouvre plus rien ; annuaire refusé |
| D9.4 | A11 | Retrouver une personne effacée. | plus aucune ligne ne l'ouvre |

### D10. Accès d'urgence et approbations multiples (ADR-0039)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D10.1 | A2 | Ouvrir une urgence sans règle qui l'admet, au-delà d'elle, ou contre un refus. | `EMG-E005`, `EMG-E003` |
| D10.2 | A2 | Dépasser les limites par personne et par jour avec des ouvertures simultanées. | `EMG-E006`, `EMG-E007` |
| D10.3 | A3 | Relire sa propre urgence ; relire deux fois, ou à deux, en même temps. | `EMG-E010` ; `EMG-E012`, une seule relecture |
| D10.4 | A3 | Approuver sa propre demande, ou deux fois en même temps la même. | `APR-E006` ; `APR-E015`, une seule approbation comptée |
| D10.5 | A3 | Compter l'approbation d'une personne qui a perdu son rôle ou son compte. | non comptée |
| D10.6 | A2 | Retirer sa demande pendant sa dernière approbation. | un seul des deux aboutit ; jamais de règle pour une demande retirée |
