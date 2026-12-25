# Grille du test d'intrusion interne du jalon M5

- **Lot** : `m5-pentest` (PR 20 du [plan M5](../plan-m5.md)).
- **Statut** : grille écrite avant le déroulé, figée au 2026-12-25. Les résultats, les constats et leur état sont dans le [rapport](rapport-test-intrusion-m5.md).
- **Nature** : test interne en boîte blanche, sur le code du dépôt, contre des instances locales démarrées par les tests : lecture de code ciblée, puis tests d'attaque automatisés.
- **Hors périmètre** : ce que couvrent déjà les grilles de [M3](grille-test-intrusion-m3.md) et de [M4](grille-test-intrusion-m4.md), la configuration réelle d'un site, les attaques physiques au-delà de la section D10, le déni de service volumétrique, les failles propres à Chromium et aux bibliothèques tierces.

## 1. Méthode

Une ligne par tentative, avec le refus attendu. Un cas est **conforme** si ce refus est observé ; sinon il produit un **constat** numéroté `PT-M5-nn`, avec un test qui le montre, une gravité et un correctif. L'échelle de gravité est celle de la [grille de M3](grille-test-intrusion-m3.md#2-gravité). Un constat non corrigé n'est pas décrit dans le dépôt public : il va au seul mainteneur.

Attaquants supposés (A1 à A11 ont le sens des grilles précédentes) :

| Code | Attaquant |
|---|---|
| A1 | anonyme sur le réseau d'une écoute |
| A2 | utilisateur authentifié, sans rôle d'administration |
| A3 | titulaire d'un rôle (`supervisor`, `audit`, `policy`) qui cherche à en sortir |
| A5 | passerelle compromise |
| A6 | lecteur d'une sauvegarde, d'un export ou du dépôt des enregistrements |
| A8 | compte sans privilège de la machine, ou qui contrôle un support |
| A12 | application web hostile, ouverte par une personne qui y a droit |
| A13 | application qui fait confiance à Ostena, ou qui se fait passer pour elle |
| A14 | service extérieur hostile ou intercepté : annuaire Entra ID, RD Gateway du client, contrôleur de domaine |

## 2. Cibles et tentatives

### D1. Supervision en direct (ADR-0045)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D1.1 | A2, A3 | Observer, geler ou couper sans le rôle `supervisor`, ou avec le seul rôle `audit`. | `WEB-E004` ; rien n'est envoyé à l'agent |
| D1.2 | A3 | Observer sa propre session, ou être son propre second regard. | refus |
| D1.3 | A3 | Taper dans une session observée : trames d'entrée sur le flux d'observation. | trames refusées, la cible ne reçoit rien |
| D1.4 | A3 | Observer à l'insu de la personne. | la personne le voit toujours ; aucune option ne l'empêche |
| D1.5 | A3 | Continuer d'observer après le retrait du rôle ou la fermeture de sa session. | flux coupé |
| D1.6 | A2 | Sous quatre yeux, agir sans superviseur : saisie avant son arrivée, après son départ, pendant un gel. | saisies jetées |
| D1.7 | A5 | Agent d'un autre groupe qui ouvre un flux d'observation pour une session qui n'est pas la sienne. | flux refusé |

### D2. Recherche dans les enregistrements (ADR-0046)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D2.1 | A2, A3 | Chercher sans le rôle `audit`. | `WEB-E004` |
| D2.2 | A6 | Lire l'index sur disque ou en base sans la clé. | aucun mot en clair |
| D2.3 | A3 | Injecter dans la requête : syntaxe SQL, expression régulière coûteuse, terme démesuré. | erreur propre ; temps borné |
| D2.4 | A2 | Injecter dans l'affichage des résultats par la sortie d'une session (balises, séquences d'échappement, caractères bidirectionnels). | affiché comme texte |
| D2.5 | A3 | Chercher sans laisser de trace. | chaque recherche est dans l'audit |

### D3. Ostena fournisseur OpenID Connect (ADR-0047)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D3.1 | A1, A13 | Adresse de retour voisine : préfixe, casse, port, chemin ajouté, paramètre ajouté. | `FED-E001`, sans redirection |
| D3.2 | A13 | Échanger un code volé : autre client, sans PKCE, mauvais vérificateur, autre adresse de retour. | `invalid_grant` |
| D3.3 | A13 | Rejouer un code, une fois après l'autre ou en parallèle. | un seul jeton ; `federation.code_replayed`, jeton révoqué |
| D3.4 | A13 | `private_key_jwt` rejoué, d'un autre public, d'un autre client, d'un autre algorithme (`none`, HS256, RS256). | `invalid_client` |
| D3.5 | A2 | Répondre à la demande d'une autre personne, ou deux fois à la sienne. | `FED-E003` |
| D3.6 | A2 | Entrer sous un compte non ouvert, hors fenêtre, ou avec une règle en lecture seule. | refus de la politique ; `ACC-E010` |
| D3.7 | A1 | Faire entrer quelqu'un sans son geste : page qui ouvre la demande dans un cadre, ou qui y répond d'une autre origine. | cadre refusé, `WEB-E003` |
| D3.8 | A1 | Épuiser les demandes en attente. | `FED-E008` ; les sessions ouvertes n'en souffrent pas |
| D3.9 | A13 | Adresse de déconnexion vers une adresse interne, de métadonnées, ou qui redirige. | aucune connexion hors de l'adresse déclarée ; redirection non suivie |

### D4. Ostena fournisseur SAML 2.0 (ADR-0047)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D4.1 | A1 | `AuthnRequest` forgée, non signée, ou signée puis modifiée, quand un certificat est déclaré. | `FED-E004` |
| D4.2 | A1 | Enveloppement de signature, entités externes, document démesuré, DEFLATE en bombe. | refus avant tout traitement ; mémoire bornée |
| D4.3 | A1 | Adresse de retour ou `Destination` autre que celle déclarée. | `FED-E001`, `FED-E002` |
| D4.4 | A2 | Lire la réponse d'une autre personne, ou deux fois la sienne. | 404 |
| D4.5 | A1 | Injection par `RelayState` ou l'`ID` de la demande dans la page qui pose la réponse. | échappé ; la politique de contenu n'exécute que le script connu |
| D4.6 | A2 | Modifier le compte dans une réponse. | signature fausse |

### D5. Assertion portée par l'agent (ADR-0047, section 11)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D5.1 | A5 | Demander une assertion pour la session d'un autre agent, close, coupée ou échue. | `FED-E001` |
| D5.2 | A5, A12 | Demander l'assertion d'une autre application que celle de la session. | `FED-E001` |
| D5.3 | A12 | Faire porter la réponse vers une origine hors de la session. | `WPX-E020`, rien n'est envoyé |
| D5.4 | A2 | Contourner l'agent : entrer directement dans une application ouverte par lui. | `FED-E009` |
| D5.5 | A2 | En mode proxy, lire le code ou l'assertion depuis le navigateur. | absents de tout ce qu'il reçoit |

### D6. Navigateur isolé (ADR-0013)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D6.1 | A12 | Joindre une adresse hors des origines : requête, WebSocket, WebRTC, DNS, redirection. | `web.connect_denied` ; rien ne sort |
| D6.2 | A12 | Lire un fichier de la machine, un autre processus, un secret de l'agent. | inaccessibles |
| D6.3 | A12 | Laisser quelque chose à la session suivante. | rien ne subsiste |
| D6.4 | A12 | Épuiser la machine : mémoire, processus, processeur. | la session s'arrête, pas les autres |
| D6.5 | A8 | Se connecter au service ou à la sortie d'une session depuis un autre compte. | refusé, journalisé |
| D6.6 | A12 | Faire sortir un fichier ou du texte sans la fonction. | `WPX-E013`, `WPX-E014`, presse-papiers refusé |
| D6.7 | A12 | Nom de fichier hostile : chemin, extension trompeuse, caractères de contrôle, marques bidirectionnelles. | réduit à un nom simple |

### D7. Parcs Windows existants (ADR-0049)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D7.1 | A2 | Entra ID : se connecter sous un autre compte que celui de la ressource ; rejouer un code ; présenter celui d'une autre session. | `RDP-E041` ; session refusée |
| D7.2 | A14 | Entra ID : jeton signé par une autre clé, d'un autre locataire, d'un autre public, périmé. | refusé |
| D7.3 | A14 | LAPS : annuaire qui répond un autre ordinateur, ou un mot de passe périmé ; canal non chiffré. | refusé |
| D7.4 | A14 | RD Gateway du client : certificat non épinglé, réponse hors protocole, authentification relayée. | session refusée |
| D7.5 | A2 | Cible fermée par Windows : reprendre la session d'une autre personne pendant l'attente. | `ACC-E014` |

### D8. Métriques et documentation embarquée (ADR-0051, ADR-0020)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D8.1 | A1 | Écouter ailleurs que sur la boucle locale. | configuration refusée |
| D8.2 | A8 | Trouver un nom de personne, de cible ou de compte dans les métriques. | aucun |
| D8.3 | A8 | Agir par ce point d'accès : méthode, chemin, requête démesurée. | lecture seule ; erreur propre |
| D8.4 | A1 | Exécuter du code par une page du guide, ou en lire une hors de la liste. | texte seulement ; 404 |

### D9. Signatures durables hybrides (ADR-0044)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D9.1 | A6 | Retirer une des deux signatures d'une tête de chaîne, d'un manifeste ou d'un grant. | refusé |
| D9.2 | A6 | Faire revenir une installation hybride à la seule signature classique. | refusé |
| D9.3 | A5 | Présenter un grant à une seule signature quand la clé hybride est réglée, hors des clients natifs admis. | `GRT-E…` |

### D10. Appliance (ADR-0050)

| Cas | Attaquant | Tentative | Refus attendu |
|---|---|---|---|
| D10.1 | A8 | Démarrer un noyau, une ligne de commande ou une image modifiés. | le micrologiciel refuse |
| D10.2 | A8 | Lire le disque hors de la machine. | chiffré |
| D10.3 | A1 | Joindre un service non prévu. | filtré |
| D10.4 | A8 | Sortir de la console limitée. | aucun interpréteur sans l'ouverture tracée |
| D10.5 | A5 | Depuis le service compromis, écrire hors de ses dossiers, lancer un programme, ouvrir un port. | refusé par le contrôle d'accès obligatoire |
| D10.6 | A8 | Support d'installation ou de mise à jour modifié. | `UPD-E…` ; rien n'est installé |
