-- Back to the previous migration (ADR-0011, reversible migrations): the
-- pending device authorizations go; the login sessions they opened stay.

DROP TABLE device_authorization;
