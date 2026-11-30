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
};

/** The message shown for a refusal code; the code is always shown too. */
export function refusalMessage(code: string): string {
  return REFUSALS[code] ?? "La demande a été refusée.";
}
