# Copie corrigée de sspi 0.23.0

Copie de la crate `sspi` 0.23.0 (crates.io, licence MIT OR Apache-2.0, fichiers `LICENSE-MIT` et `LICENSE-APACHE` conservés), sans ses exemples ni ses tests, avec **un seul changement**, dans `src/kerberos/utils.rs` (`validate_mic_token`), marqué `OSTENA PATCH`.

**Défaut.** Dans CredSSP sur Kerberos (SPNEGO), le client vérifie le `mechListMIC` de la cible en exigeant le numéro de séquence annoncé dans l'AP-REP. Une cible Windows Server 2022 signe ce MIC avec le numéro 0 : `invalid MIC token sequence number: expected 1549677521 but got 0`, et l'agent refuse la session (`RDP-E005`). Constaté dans le laboratoire (démonstration M2, 2026-12-01), premier passage réel du chemin Kerberos.

**Changement.** Le numéro 0 est admis en plus du numéro attendu, pour un jeton de l'accepteur seulement. La somme de contrôle du jeton reste vérifiée avec la sous-clé de session ; seul le numéro de séquence, sans objet pour un jeton unique, est assoupli.

À retirer quand la correction existe en amont.
