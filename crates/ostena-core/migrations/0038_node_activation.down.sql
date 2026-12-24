-- Back to the previous migration (ADR-0011, reversible migrations): that
-- schema knows neither the active node nor « seul ».
DROP TABLE pair_mode;
DROP TABLE core_activation;
