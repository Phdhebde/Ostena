# ADR-0049 : Accès aux parcs Windows existants (LAPS, RD Gateway en amont, Entra ID)

- **Statut** : Proposé ; section 1 (LAPS) mise en œuvre (ligne 15a). Les sections de la passerelle RD Gateway en amont (15b) et de l'authentification RDS AAD (15c) seront ajoutées avec leur PR
- **Date** : 2026-12-25
- **Portée** : jalon M5, ligne 15 de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md) (driver RDP), [ADR-0026](0026-fermeture-des-sessions-windows.md) (fermeture des sessions Windows), [ADR-0038](0038-coffre-fort.md) section 10 (source du secret)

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

**Limite en production.** Un compte local n'a pas de Kerberos : il s'authentifie en NTLM, admis en Restricted Admin (`[rdp] ntlm_fallback`). Mais l'agent ferme aussi la session Windows par un canal de gestion où NTLM est refusé en production ([ADR-0026](0026-fermeture-des-sessions-windows.md), section 7). **Une session par un compte LAPS y est donc refusée aujourd'hui (`RDP-E022`)**, comme pour tout compte local ; elle s'ouvre en mode `development`. Admettre NTLM sur ce canal pour ces seuls comptes est un écart soumis au responsable du projet.

## Conséquences

- Migration `0052_laps_source`, réversible tant qu'aucun compte n'est dans LAPS.
- Un agent antérieur refuse la session d'un compte LAPS (`RDP-E017`) : mettre les agents à jour avant de déclarer le premier compte.
- La disponibilité des contrôleurs de domaine devient nécessaire à ces sessions. La lecture est bornée (5 s par défaut), partagée entre les contrôleurs déclarés.
- **Non joué** : la lecture sur un vrai Active Directory avec Windows LAPS. Les essais emploient un annuaire de test en LDAPS et l'exemple de la documentation de Microsoft ; le déchiffrement DPAPI-NG est essayé sur Windows avec un secret chiffré pour le compte de l'essai, sans domaine.
