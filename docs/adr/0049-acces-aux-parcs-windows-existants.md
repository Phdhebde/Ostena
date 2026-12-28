# ADR-0049 : Accès aux parcs Windows existants (LAPS, RD Gateway en amont, Entra ID)

- **Statut** : Proposé ; sections 1 (LAPS, ligne 15a), 2 (RD Gateway en amont, ligne 15b) et 3 (Entra ID, ligne 15c) mises en œuvre
- **Date** : 2026-12-25
- **Portée** : jalon M5, ligne 15 de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md) (driver RDP), [ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md) (fermeture des sessions Windows), [ADR-0038](0038-coffre-fort.md) section 10 (source du secret)

## Contexte

Beaucoup de parcs Windows confient déjà le mot de passe de l'administrateur local à **Windows LAPS** : chaque machine tire le sien, le change toute seule et l'écrit dans l'annuaire. Recopier ce mot de passe dans un fichier de l'agent ou dans le coffre ne marche pas : il est périmé au changement suivant.

Le bastion s'adapte à l'existant : il lit le mot de passe là où LAPS le range, au moment où il en a besoin.

## Décision

### 1. Lire le mot de passe de Windows LAPS

**Une troisième source.** Le secret d'un compte de ressource vient de l'agent (`local`), du coffre (`vault`) ou de LAPS (`laps`) :

```bash
ostena core account source administrateur laps --resource srv-01
```

**L'agent lit, le core ne voit rien.** Le core dit seulement « LAPS » dans les paramètres de la session. L'agent lit l'annuaire à **chaque** session, en LDAPS, et n'en garde aucune copie après elle. Le core ne choisit ni l'annuaire, ni le compte de lecture : tous deux sont dans `[agent.rdp.laps]`. Un core compromis ne peut donc pas envoyer le compte de lecture ailleurs.

**Aucun repli.** Un compte déclaré dans LAPS n'utilise jamais le fichier de l'agent, même si l'annuaire ne répond pas. Un repli automatique ferait revivre un ancien mot de passe oublié sur le disque.

**Pour qui.** LAPS garde le mot de passe d'**un compte local d'une machine**. La source est donc réservée à :

| Condition | Pourquoi |
|---|---|
| RDP | le seul protocole où l'agent joue un mot de passe Windows |
| mode Restricted Admin | le mot de passe ne quitte pas l'agent |
| nom DNS de la cible à l'inventaire | c'est lui qui trouve l'ordinateur dans l'annuaire |
| hors d'une ferme | la redirection mènerait à une autre machine, donc à un autre mot de passe |
| compte sans domaine (ni `\`, ni `@`) | un compte de domaine n'est pas géré par LAPS |

`ostena core account source` refuse un compte qui ne remplit pas ces conditions. Le core les vérifie de nouveau à chaque session (`INV-E011`), car les réglages de la ressource peuvent changer, et l'agent une troisième fois (`RDP-E017`).

**Quel ordinateur.** L'agent cherche l'ordinateur dont `dNSHostName` est le nom DNS de la cible. Zéro ou plusieurs réponses : la session est refusée. LAPS dit aussi quel compte il gère : si ce n'est pas celui de la session, elle est refusée.

**Quel attribut.** `msLAPS-EncryptedPassword` s'il est présent, sinon `msLAPS-Password` ([MS-ADA2]). Si l'attribut chiffré est là mais ne se déchiffre pas, la session est refusée : l'attribut en clair n'est pas essayé.

**Déchiffrement.** C'est Windows qui déchiffre (DPAPI-NG, `NCryptUnprotectSecret`), sous l'identité du service de l'agent. Cette identité doit être dans le groupe que la stratégie LAPS autorise à déchiffrer. Aucune cryptographie n'est ajoutée au produit. Pour obtenir la clé, Windows joint lui-même un contrôleur de domaine, comme pour tout service du domaine : cet échange ne passe pas par le contrôle de périmètre d'Ostena.

**Le compte de lecture.** Son mot de passe se dépose comme celui d'un compte de ressource (`ostena agent rdp-secret set`). Il n'a besoin que de lire ces attributs. L'agent refuse de l'employer pour ouvrir une session.

**Le réseau.** Les contrôleurs de domaine sont nommés dans la configuration, jamais découverts. Chacun est résolu et épinglé par le contrôle de périmètre à chaque lecture, puis prouve son nom par son certificat. Le profil TLS est celui des annuaires ([ADR-0009](0009-choix-cryptographiques.md)) : TLS 1.3, TLS 1.2 en option (`CFG-P021`).

**Audit.** `target_account.custody_set` et `access.session_opened` portent `custody` = `laps`.

**Écarté** :

- l'ancien LAPS (`ms-Mcs-AdmPwd`), que Microsoft ne fait plus évoluer ;
- l'historique des mots de passe et le mot de passe DSRM des contrôleurs de domaine, qui servent à la reprise après sinistre ;
- forcer un changement après la session : il demande un droit d'écriture dans l'annuaire. La stratégie LAPS sait déjà le faire elle-même après usage (*post-authentication actions*).

**Limite en production.** Un compte local n'a pas de Kerberos : il s'authentifie en NTLM, admis en Restricted Admin (`[rdp] ntlm_fallback`). Mais l'agent ferme aussi la session Windows par un canal de gestion où NTLM est refusé en production ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 7). **Une session par un compte LAPS y est donc refusée par défaut (`RDP-E022`)**, comme pour tout compte local. Elle s'ouvre quand la ressource est déclarée fermée par Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8).

### 2. Passer par la RD Gateway du client

Certains serveurs ne se joignent que par la **RD Gateway** que le client a déjà. L'agent peut l'emprunter : il en devient un client, au lieu d'ouvrir une connexion directe.

**Tout est dans la configuration de l'agent.** Chaque passerelle est une table `[[agent.rdp.gateways]]` : nom et port, compte de l'agent, autorités, et les **réseaux** qu'elle dessert. C'est une table de routage : l'adresse de la cible, une fois épinglée par le contrôle de périmètre, désigne la première passerelle qui la couvre. Une cible qu'aucune ne couvre est jointe directement. Le core ne sait rien des passerelles : aucune migration, aucun message nouveau, et un core compromis ne peut pas en désigner une.

**Aucun repli.** Une cible couverte n'est jamais essayée en direct si la passerelle ne répond pas ou refuse : `RDP-E039`, avec la cause.

**Ce que la passerelle voit.** Des octets chiffrés. TLS et CredSSP sont joués de bout en bout entre l'agent et la cible, comme sans passerelle : même épinglage du certificat, même Restricted Admin. La passerelle ne voit ni le mot de passe, ni l'écran.

| Sujet | Choix |
|---|---|
| Transport | HTTPS puis **WebSocket** seul ([MS-TSGU] section 3.3.5). Ni les deux connexions HTTP, ni RPC sur HTTP, ni UDP |
| Authentification | HTTP *Negotiate* avec **Kerberos seul**, service `HTTP/<nom>`, KDC configurés et épinglés de `[[agent.rdp.kerberos]]`. NTLM n'est jamais émis |
| Liaison au canal | le ticket est lié au certificat de la passerelle (`tls-server-end-point`, RFC 5929) : il ne sert pas ailleurs |
| TLS | le profil des annuaires, dont l'agent a déjà l'usage (LAPS) : TLS 1.3, certificats RSA admis, TLS 1.2 en option par passerelle (`CFG-P021`, journalisé). Windows Server 2016 et 2019 n'offrent pas TLS 1.3 |
| Périmètre | la passerelle est résolue et épinglée à chaque session, comme un KDC ; la cible l'est aussi, avant de choisir la route |
| Nom de la cible | son **adresse épinglée** (par défaut), pour que la passerelle joigne exactement ce que le périmètre a admis. `target_by = "name"` envoie le nom DNS, pour les stratégies RAP qui désignent des ordinateurs de l'annuaire : la passerelle résout alors elle-même, et c'est le certificat de la cible qui la prouve |
| Redirections d'une ferme | chaque hôte désigné suit la même table |
| Presse-papiers, lecteurs | ce que la stratégie de la passerelle interdit l'est aussi dans la session |

**Le compte.** Il est propre à l'agent, déposé par `ostena agent rdp-secret set`, et n'ouvre aucune session. Le journal de la passerelle montre donc ce compte, pas la personne : c'est l'audit d'Ostena qui la nomme.

**Défaut trouvé dans `sspi`.** La copie de `third_party/sspi` écrivait l'option de liaison au canal sur deux octets au lieu de quatre ([MS-KILE] section 3.2.5.8), et un accepteur MIT refusait le ticket. Elle est corrigée ([ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md), section 13).

**Écarté** :

- le message à accepter (*consent message*) : personne n'est là pour l'accepter au nom de l'agent. Une passerelle qui l'exige refuse, et l'erreur le dit ;
- la réauthentification en cours de session : l'agent ne l'annonce pas, et une passerelle qui la demande quand même coupe la session ;
- Windows Server 2012 R2, sans transport WebSocket et hors support.

**Limite en production.** L'agent ferme les sessions Windows par le port 445 de la cible ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md)), que la RD Gateway ne transporte pas. Une cible derrière une passerelle n'est donc admise en production que si le port 445 lui est ouvert depuis l'agent. Sinon elle est refusée, sauf si la ressource est déclarée fermée par Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8).

**Audit et journaux.** L'agent écrit `rdp.upstream_gateway_joined` (passerelle, compte, cible, ce qui est interdit), `rdp.upstream_gateway_lost` et `rdp.upstream_gateway_failed`. L'audit du core ne porte pas la passerelle, qu'il ne connaît pas.

### 3. Ouvrir un poste joint à Entra ID (RDS AAD Auth)

Un poste Windows joint à Entra ID, sans domaine, ne connaît ni Kerberos ni compte de domaine. Windows accepte alors un jeton d'Entra ID à la place d'un mot de passe ([MS-RDPBCGR], section 5.4.5.4). Exigences de Microsoft : Windows 10 20H2, Windows 11 ou Windows Server 2022, avec les mises à jour d'octobre 2022.

**La personne s'authentifie elle-même chez Microsoft.** À l'ouverture, le portail lui propose un bouton « Ouvrir la page de Microsoft », dans une fenêtre à part. Le second facteur et l'accès conditionnel du client s'appliquent donc à chaque session, et aucun mot de passe n'est confié à Ostena. Garder un jeton de rafraîchissement ou un mot de passe d'Entra ID dans l'agent a été écarté : ce serait un secret durable qui contourne le second facteur.

```text
agent      crée la clé RSA-2048 de la connexion, le vérificateur PKCE et l'état
agent   -> page       trame SignIn : l'adresse de la page de connexion de Microsoft
page    -> Microsoft  la personne se connecte (fenêtre à part)
Microsoft -> page     /signin.html#code=…&state=…  (dans le fragment : le core ne le voit pas)
page    -> agent      trame SignInAnswer : le code et l'état
agent   -> Microsoft  échange le code (PKCE) contre un jeton lié à la clé
agent   -> Microsoft  demande un nonce, à chaque connexion au poste
agent   -> poste      TLS épinglé, puis l'assertion signée (jeton, nonces, clé publique)
```

| Sujet | Choix |
|---|---|
| Activation | désactivée par défaut. Il faut `[agent.rdp.entra]` sur l'agent **et** `--rdp-mode entra` sur la ressource |
| Application | celle que le client inscrit dans son locataire, client public avec PKCE (S256). Aucun secret d'application |
| Ce qui passe par la page | un code à usage unique, inutilisable sans le vérificateur PKCE, qui ne quitte pas l'agent. Ni la page ni le core ne voient le jeton |
| Compte | l'inventaire le nomme (`prenom.nom@client.example`). L'agent compare le nom, le locataire et l'application du jeton d'identité reçu avec le jeton, en direct de Microsoft : une autre personne est refusée |
| Clé | RSA-2048, `RS256`, une par session, en mémoire, effacée après (écart accepté de l'[ADR-0009](0009-choix-cryptographiques.md)) |
| Poste | certificat épinglé ou vérifié par la PKI, comme ailleurs, **avant** l'envoi de l'assertion. Aucun repli vers NLA ni TLS seul |
| Nom | le nom DNS de la ressource, qui doit être celui du poste dans Entra ID. Une adresse IP est refusée |
| Fermeture des sessions | l'agent ne peut pas les fermer sans mot de passe : la ressource doit être déclarée fermée par Windows ([ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8), sinon elle est refusée |
| Réseau | l'agent joint `login.microsoftonline.com` (ou le nuage national configuré) en HTTPS : TLS 1.3, autorités données par `ca_bundle`, TLS 1.2 en option (`CFG-P021`). Aucune redirection suivie |
| Clients natifs | refusés (`ACC-E015`) : la connexion chez Microsoft se joue dans le portail |
| Délai | trois minutes pour se connecter chez Microsoft, puis le délai habituel |

**Erreurs.** `RDP-E041` couvre la connexion chez Microsoft, avec sa cause ; `RDP-E003` un poste qui n'offre pas RDS AAD Auth ; `RDP-E005` un poste qui refuse l'assertion.

**Audit et journaux.** Le mode `entra` est écrit dans l'audit avec la ressource. L'agent écrit `rdp.entra_signed_in` (compte, identifiant de l'objet de la personne, machine), et `rdp.entra_failed`. Ni le code, ni le jeton, ni l'adresse complète n'y figurent.

**Écarté** : le gestionnaire de comptes de Windows (WAM), qui utiliserait l'identité de la machine de l'agent ; le code d'appareil, que les stratégies d'accès conditionnel interdisent souvent parce qu'il se prête à l'hameçonnage.

## Conséquences

- Migration `0052_laps_source`, réversible tant qu'aucun compte n'est dans LAPS.
- Un agent antérieur refuse la session d'un compte LAPS (`RDP-E017`) : mettre les agents à jour avant de déclarer le premier compte.
- La disponibilité des contrôleurs de domaine devient nécessaire à ces sessions. La lecture est bornée (5 s par défaut), partagée entre les contrôleurs déclarés.
- **Non joué** : la lecture sur un vrai Active Directory avec Windows LAPS. Les essais emploient un annuaire de test en LDAPS et l'exemple de la documentation de Microsoft ; le déchiffrement DPAPI-NG est essayé sur Windows avec un secret chiffré pour le compte de l'essai, sans domaine.
- La RD Gateway en amont ajoute une connexion TLS et une demande de ticket à l'ouverture, et un relais par session : à compter dans le délai `connect_timeout_secs`.
- **Essayé** : le protocole contre la RD Gateway d'Ostena et contre des réponses forgées ; le ticket contre un contrôleur de domaine Samba et un accepteur MIT Kerberos (`tests/kerberos/gateway-ticket.sh`), accepté avec la bonne liaison au canal, refusé avec une autre. **Non joué** : une vraie RD Gateway de Windows Server.
- Migration `0056_rdp_entra` : la valeur `entra` du mode RDP, réversible tant qu'aucune ressource ne l'emploie. Version 5 des trames du portail (`SignIn`, `SignInAnswer`) ; une page plus ancienne est refusée avec un message clair.
- Une session Entra ID dépend de Microsoft en ligne : la panne ou l'absence d'Internet l'empêche. Un compte LAPS (section 1) reste alors possible sur le même poste, déclaré comme une autre ressource.
- **Non joué** : un vrai locataire Entra ID et un vrai poste joint. Les essais emploient un service de jetons et une cible de test, écrits d'après [MS-RDPBCGR].
