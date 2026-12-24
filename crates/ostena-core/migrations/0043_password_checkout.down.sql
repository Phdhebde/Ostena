-- Back to the previous migration (ADR-0011, reversible migrations). The
-- requests go with their tables; the records of the audit chain stay, and
-- the vault changes by itself the passwords already shown.
DROP TABLE password_checkout_approval;
DROP TABLE password_checkout;
DROP FUNCTION password_checkout_approval_guard();
DROP FUNCTION password_checkout_guard();
