// Texts of the portal. French only until the i18n of PR 16, which adds the
// English catalogue with the same keys.

const REFUSALS: Record<string, string> = {
  "AUTH-E001": "Identifiant, mot de passe ou code à usage unique incorrect.",
  "AUTH-E002": "Trop de tentatives. Réessayez dans une minute.",
  "WEB-E001": "Votre session a expiré. Reconnectez-vous.",
  "WEB-E002": "Requête refusée : origine inattendue.",
  "WEB-E003": "Requête refusée : requête intersite.",
  "WEB-E005": "Code de poste inconnu, expiré ou déjà utilisé.",
  "WEB-E006": "Requête refusée : contenu invalide.",
  "WEB-E007": "Pour approuver un poste, reconnectez-vous : la connexion doit dater de moins de 5 minutes.",
  "WEB-E009": "Saisissez d'abord votre code à usage unique.",
  "SSO-E001": "Source d'identité inconnue.",
  "SSO-E002": "La connexion a expiré ou a été ouverte dans un autre navigateur. Recommencez.",
  "SSO-E003": "La source d'identité a refusé la connexion.",
  "SSO-E004": "La source d'identité est injoignable. Réessayez plus tard.",
  "SSO-E005": "Connexion refusée : réponse invalide de la source d'identité.",
  "SSO-E006": "Connexion refusée : signature de la source d'identité invalide.",
  "SSO-E007": "Connexion refusée : jeton de la source d'identité non valable.",
  "SSO-E008": "Connexion refusée : jeton déjà utilisé.",
  "SSO-E009": "Votre compte n'est pas autorisé sur ce bastion.",
  "SSO-E010": "Aucun code à usage unique n'est enrôlé pour votre compte. Contactez votre administrateur.",
  "PORTAL-E001": "Le bastion est injoignable. Réessayez plus tard.",
  "PORTAL-E002": "Le client de session n'a pas pu être chargé.",
  "PORTAL-E003": "Le terminal n'a pas pu être chargé.",
  "ACC-E005": "Votre compte est désactivé.",
  "ACC-E006": "Vous n'avez pas de droit valide sur ce compte de cette ressource.",
  "ACC-E007": "L'accès SSH n'est pas activé sur le bastion.",
  "ACC-E009": "Trop de demandes d'accès. Réessayez dans une minute.",
  "INV-E001": "Ressource inconnue.",
  "INV-E003": "Compte inconnu sur cette ressource.",
  "INV-E004": "La clé d'hôte de cette ressource n'est pas enregistrée.",
  "POL-E002": "La politique d'accès refuse cette demande.",
  "POL-E003": "La politique d'accès est indisponible. Réessayez plus tard.",
  "GTW-E001": "La passerelle a refusé l'autorisation de session.",
  "GTW-E003": "Aucune passerelle de ce groupe de ressources n'est connectée.",
  "GTW-E004": "La connexion est trop lente : la session a été coupée.",
  "GTW-E005": "La passerelle a refusé un message de la session.",
  "GTW-E006": "La passerelle ne sert pas ce protocole dans le navigateur.",
};

/** The message shown for a refusal code; the code is always shown too. */
export function refusalMessage(code: string): string {
  return REFUSALS[code] ?? "La demande a été refusée.";
}

/** Why a terminal session ended: the reason of the agent's Close frame
 *  (ADR-0006, v2), 0 when the connection was lost without one. */
const ENDINGS: Record<number, string> = {
  0: "La connexion avec la passerelle a été perdue.",
  1: "La session est terminée.",
  2: "La durée maximale de la session est atteinte.",
  3: "La session a été fermée après une période d'inactivité.",
  4: "L'accès a été révoqué.",
  5: "La passerelle s'est arrêtée.",
  6: "La session a été coupée par une erreur (enregistrement compris).",
  7: "La passerelle a refusé la session.",
  8: "La ressource est injoignable.",
};

/** The message shown at the end of a terminal session. */
export function endingMessage(reason: number): string {
  return ENDINGS[reason] ?? "La session est terminée.";
}
