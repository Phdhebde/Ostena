# Note d'information du comité social et économique

> Modèle de note pour l'information-consultation du CSE sur la mise en œuvre du bastion. Ce n'est pas un avis juridique (voir le [README](README.md)) : le calendrier, la forme de la consultation et le contenu sont à valider avec le service juridique et les ressources humaines.

Le comité social et économique est informé et consulté, préalablement à leur introduction, sur les moyens ou techniques permettant un contrôle de l'activité des salariés (Code du travail, L2312-38). Les restrictions aux libertés doivent être justifiées par la nature de la tâche et proportionnées au but recherché (L1121-1), et chaque salarié est informé préalablement (L1222-4). Un bastion qui enregistre les sessions d'administration entre dans ce champ.

---

**Objet** : mise en œuvre d'un bastion d'administration (Ostena) pour les accès privilégiés aux systèmes d'information

**Destinataires** : membres du CSE de `[[établissement]]`

**Date de mise en œuvre envisagée** : `[[date]]`

### 1. Contexte et objectif

Les comptes d'administration donnent accès aux systèmes les plus sensibles de `[[organisme]]`. Leur compromission est l'un des principaux vecteurs d'attaque. Le bastion devient le passage obligé des accès d'administration aux systèmes `[[périmètre]]` : il vérifie l'identité et les droits de l'administrateur, ouvre la session à sa place sans lui révéler les mots de passe des systèmes, et garde une trace vérifiable des opérations.

Objectifs : réduire le risque d'intrusion et d'abus de droits ; détecter et analyser les incidents ; prouver les opérations réalisées, y compris à la décharge des administrateurs.

### 2. Salariés concernés

`[[Nombre et fonctions : administrateurs systèmes, réseaux, bases de données ; équipes d'astreinte ; prestataires extérieurs (non salariés, informés par leur contrat)]]`. Les autres salariés ne sont pas concernés, sauf si leurs données apparaissent à l'écran d'un système administré.

### 3. Données collectées

- compte : identifiant, nom d'affichage, rôles, droits, éléments d'authentification (protégés, jamais lisibles) ;
- connexions et sessions : dates, durées, adresse IP du poste, systèmes et comptes utilisés, demandes d'accès et leur motif ;
- contenu des sessions : **image de l'écran** (accès RDP et VNC), **texte affiché par le terminal** (accès SSH), **adresses des pages** (applications web, sans leur contenu) ;
- journal d'audit scellé de ces événements.

**Ne sont pas collectés** : les frappes au clavier, les mouvements de souris et leurs instants ; le contenu des fichiers transférés ; le contenu des pages web ; aucune donnée de localisation autre que l'adresse IP du poste ; aucun courriel ni téléphone.

### 4. Usage et accès

- Le dispositif n'est pas un outil de mesure de la productivité ou d'évaluation individuelle `[[engagement à confirmer]]`.
- Les enregistrements sont consultés `[[uniquement en cas d'incident de sécurité, de contrôle de sécurité ou à la demande du salarié]]`.
- Seules les personnes habilitées au rôle « audit » `[[fonctions, nombre]]` peuvent consulter les sessions d'autrui ; chaque consultation exige un motif écrit, enregistré dans le journal scellé. Le rôle d'audit ne peut pas être cumulé avec les rôles qui accordent des droits, sauf dérogation justifiée et tracée.
- Les personnes habilitées au rôle « supervisor » `[[fonctions, nombre]]` peuvent observer une session en cours, avec un motif enregistré dans le journal scellé. **La personne en est avertie à l'écran tant que l'observation dure** ; l'observation à son insu n'est pas possible dans le produit.
- Chaque salarié peut revoir ses propres sessions depuis le portail et obtenir l'export des données qui le concernent.
- `[[Une copie pseudonymisée du journal est transmise à l'outil de supervision de sécurité.]]`

### 5. Durées de conservation

| Données | Durée |
|---|---|
| Enregistrements des sessions | `[[par exemple 6 mois]]` |
| Journal d'audit | `[[par exemple 1 an]]`, plus le temps de clore la période en cours (`[[30 jours]]`) |
| Sessions, connexions et demandes d'accès | `[[par exemple 1 an]]` |

La suppression est automatique à l'échéance ; un enregistrement supprimé devient illisible dans toutes ses copies (destruction de sa clé de chiffrement). Une session visée par un contentieux peut être conservée au-delà, sur décision motivée et tracée.

### 6. Sécurité

Enregistrements chiffrés, un par un ; disques et sauvegardes chiffrés ; authentification à deux facteurs ; droits limités dans le temps ; journal scellé et vérifiable ; aucune connexion du bastion vers l'extérieur de l'organisme.

### 7. Information des salariés

- mention affichée à chaque connexion au portail, aux accès SSH et aux accès RDP par la RD Gateway ;
- notice complète `[[charte d'administration, intranet]]`, remise avant le premier accès, notamment pour les accès natifs RDP directs et VNC, dont les clients n'affichent pas la mention ;
- interlocuteur : délégué à la protection des données `[[contact]]`.

### 8. Documents joints

- fiche du registre des traitements ;
- analyse d'impact relative à la protection des données (AIPD) `[[ou sa synthèse]]` ;
- texte de la mention et de la notice d'information ;
- `[[charte d'administration]]`.

**Avis du CSE sollicité le** : `[[date]]`
