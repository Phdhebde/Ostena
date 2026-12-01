# Copie corrigée de sspi 0.23.0

Copie de la crate `sspi` 0.23.0 publiée sur crates.io (somme de contrôle du paquet : `256b74a75c961d4eb11e0e302a4451cdc51d713d5f26b2ede8156ba61cca5d7e`), sous licence `MIT OR Apache-2.0` ; les fichiers `LICENSE-MIT` et `LICENSE-APACHE` sont conservés avec la copie. Elle remplace la crate du registre par `[patch.crates-io]` dans le `Cargo.toml` de la racine. Admise par décision du responsable du projet du 2026-12-01 (ADR-0019, section 13).

## Ce qui diffère du paquet publié

- **Un seul changement de code**, dans `src/kerberos/utils.rs` (`validate_mic_token`), marqué `OSTENA PATCH`, et ses tests de régression (module `ostena_patch_tests` du même fichier).
- Retirés : `examples/`, `tests/`, `test_assets/`, `tools/`, `proptest-regressions/`, `.github/`, et les fichiers de publication (`CHANGELOG.md`, `Cargo.toml.orig`, `.cargo_vcs_info.json`, `cliff.toml`, `clippy.toml`, `release-plz.toml`, `rust-toolchain.toml`, `Info.plist`, `.gitignore`).
- `Cargo.toml` : les sections `[[example]]` et `[[test]]` qui désignent ces fichiers sont retirées ; rien d'autre.

Vérification : `diff -r` entre le paquet publié (`cargo` le place dans `~/.cargo/registry/src/*/sspi-0.23.0`) et ce répertoire ne montre que ces différences.

## Défaut

Dans CredSSP sur Kerberos (SPNEGO), le client vérifie le `mechListMIC` de la cible en exigeant, comme numéro de séquence, celui que la cible a annoncé dans son AP-REP. Une cible Windows Server 2022 signe ce MIC avec le numéro 0 :

```text
invalid MIC token sequence number: expected 1549677521 but got 0
```

L'agent refuse alors la session (`RDP-E005`). Constaté dans le laboratoire (démonstration M2, 2026-12-01), au premier passage réel du chemin Kerberos contre un contrôleur de domaine Active Directory.

## Changement

Le numéro de séquence 0 est admis en plus du numéro attendu, pour un jeton de l'accepteur seulement (côté client). Le reste de la vérification est inchangé : drapeau `SentByAcceptor`, drapeau `Sealed` absent, et surtout la somme de contrôle du jeton, calculée avec la sous-clé de session. Un MIC au numéro 0 qui ne porte pas la bonne somme de contrôle reste refusé ; un jeton de l'initiateur au numéro 0 aussi.

Le `mechListMIC` est un jeton unique, qui protège la liste des mécanismes négociés contre un abaissement ; son numéro de séquence n'y sert pas à ordonner des messages. L'intégrité de la négociation reste garantie par la somme de contrôle.

Tests : `cargo test --locked --manifest-path third_party/sspi/Cargo.toml --lib ostena_patch`, joués par la CI (job `linux`).

## Référence amont

Signalement à déposer par le responsable du projet : **à compléter** (numéro du ticket ou de la demande de fusion dans le dépôt de `sspi`).

## Condition de retrait

Retirer cette copie, le bloc `[patch.crates-io]` et l'entrée `exclude` du `Cargo.toml` de la racine dès qu'une version publiée de `sspi` corrige le défaut **et** reste compatible avec la version d'`ironrdp-connector` épinglée (ADR-0019, section 1). Le test de régression passe alors dans `ostena-rdp` ou dans le laboratoire (`lab-agent`, cible Windows Server 2022).

## Points de vigilance

- `cargo deny` ne rapproche pas une crate locale des avis de sécurité publiés pour `sspi` : les avis visant `sspi` 0.23.0 sont à suivre à la main tant que la copie existe.
- La SBOM (`cargo xtask sbom`) déclare `sspi` 0.23.0 comme dépendance locale : `purl` `pkg:cargo/sspi@0.23.0?download_url=file://../../third_party/sspi` (vérifié), et non comme paquet du registre ; le lecteur de la SBOM est ainsi renvoyé à ce fichier. `xtask` n'ajoute pas de champ `pedigree` CycloneDX.
