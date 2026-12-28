# Contribuer à Ostena

Merci de votre intérêt. Ostena est distribué sous licence [AGPL-3.0-or-later](LICENSE) ; toute contribution est publiée sous cette licence. Les échanges suivent le [code de conduite](CODE_OF_CONDUCT.md). Une vulnérabilité se signale en privé, jamais dans un ticket : voir [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin (DCO)

Chaque commit doit être signé selon le [DCO 1.1](https://developercertificate.org/). En signant, vous certifiez avoir le droit de soumettre ce code sous la licence du projet :

```bash
git commit -s
```

La ligne `Signed-off-by: Prénom Nom <email>` doit correspondre à l'auteur du commit. La CI le vérifie sur chaque pull request.

N'introduisez aucun code, document, test ou capture provenant d'un produit tiers ou d'un employeur. Le code s'écrit à partir des spécifications publiques (RFC, documentation Microsoft [MS-*]) et des bibliothèques open source autorisées.

## Commits et branches

- [Conventional Commits](https://www.conventionalcommits.org/), **en anglais** : `feat(grant): verify kid before signature`, `fix(ssh): …`, `ci: …`, `docs: …`, `chore: …`. La portée est le nom de la crate sans le préfixe `ostena-`.
- Petits commits, un seul sujet par commit.
- La branche d'intégration est `dev` : ouvrez vos pull requests vers elle. `main` ne reçoit que `dev`, jamais de push direct.
- Toute pull request passe avec une CI verte. Une modification qui ne touche que la documentation ne lance pas la CI.

## Règles de code (résumé de CLAUDE.md)

- Rust édition 2024. `#![forbid(unsafe_code)]` dans toutes les crates, sauf `ostena-platform` et les intégrations matérielles ; chaque bloc `unsafe` y porte un commentaire `// SAFETY:` et un test.
- Les crates protocolaires (`ssh`, `rdp`, `tsgu`, `rfb`, `frame`) ne dépendent ni de la base ni de l'API.
- Toute la cryptographie passe par `ostena-crypto`. Pas de crypto maison, pas d'OpenSSL. Les algorithmes suivent les guides ANSSI et ne sont pas négociables.
- Les secrets vivent dans des types `Secret<…>` : jamais de `Debug`/`Display`, jamais de conversion en `String`, jamais journalisés.
- Lire un secret (`expose_secret`) est interdit par clippy ; chaque usage porte `#[expect(clippy::disallowed_methods)]` juste sous un commentaire `// SECRET-EXPOSURE: raison`, vérifié par `cargo xtask check-secrets`. Aucun secret dans le fichier de configuration : on y référence un chemin.
- Sécurité par défaut : toute option qui affaiblit la sécurité est journalisée et refusée en mode production.
- Pas de `unwrap()`/`expect()` hors tests et hors invariants documentés. Erreurs typées avec `thiserror` ; `anyhow` seulement dans les binaires et `xtask`.
- Dépendances : licences MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, MPL-2.0 uniquement (contrôlées par `cargo deny`). Seule exception : `Unicode-3.0`, pour `unicode-ident` et, par le seul chemin `sqlx-postgres` → `stringprep`, pour `unicode-normalization` et `unicode-properties` (ADR-0011). Toute nouvelle dépendance se justifie dans la PR. Les dépendances git sont refusées par défaut ; une exception doit être épinglée par `rev`.
- Code, identifiants et commits en anglais ; documentation et ADR en français.

## Définition de « terminé »

1. CI verte : fmt, clippy `-D warnings`, tests Linux et Windows, `cargo deny check`.
2. Tests unitaires et de propriétés (`proptest`) ; une cible `cargo-fuzz` pour tout analyseur de données réseau.
3. Pas de régression de plus de 10 % sur les bancs de performance et d'empreinte.
4. Les événements d'audit correspondants sont émis et documentés.
5. Fonctionne hors ligne.
6. Documentation à jour ; un choix structurant donne lieu à un ADR dans `docs/adr/`.

## Commandes

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check
cargo xtask ci        # tout ce qui précède, dans l'ordre de la CI
cargo xtask check-secrets  # justification de chaque exposition de secret
cargo xtask vendor    # vendorise les crates dans vendor/ et les paquets npm dans vendor/npm/
cargo xtask portal    # construit le portail dans portal/dist/ (Node épinglé, ADR-0020)
cargo xtask sbom      # SBOM CycloneDX dans target/sbom/
cargo xtask fuzz 60   # 60 s par cible de fuzz (Linux, cargo-fuzz)
cargo xtask footprint # mémoire au repos de l'agent (version optimisée)
cargo bench -p ostena-scope   # banc de la décision de périmètre (affiché, sans seuil)
cargo bench -p ostena-frame   # banc du décodage des trames (affiché, sans seuil)
lab/demo-m1.sh        # démonstration M1 de bout en bout (docs/demo-m1.md)
tests/portal/e2e.sh --project chromium   # E2E Playwright du portail (connecté : npm ci dans portal/e2e/)
cargo xtask bench native # latence ajoutée et établissement SSH, RDP, VNC, avec seuils (docs/bancs.md) ; `bench portal` : navigateur ; `bench load` : jusqu'à 64 sessions ; `bench rdp` : agent Windows, dans le laboratoire
cargo build -p ostena-frame -p ostena-web-client --target wasm32-unknown-unknown   # cœur protocolaire du client web
```

Livrables signés ([ADR-0017](docs/adr/0017-signature-des-livrables.md)) : `ostena release sign` et `ostena release verify`. En CI, le job `release-sign` signe les binaires et les SBOM avec une clé de test tirée pour l'exécution (artefact `ostena-test-signed`). Les jobs qui jouent les guides signent leur bundle avec une clé jetable (`tests/packaging/sign-bundle.sh`). La clé réelle n'est jamais en CI ([clé de publication](docs/exploitation/cle-de-publication.md)).

### Intégration continue

La suite complète tourne **une seule fois par contenu, sur `dev`** (`.github/ci-plan.sh` choisit les jobs, `tests/ci/plan.sh` le teste) :

| Événement | Jobs |
|---|---|
| PR vers `dev` | contrôles rapides, et tests des parties modifiées ; rien d'autre que les contrôles pour la documentation |
| Fusion dans `dev` | tout, un passage à la fois ; les fusions arrivées entre-temps sont testées ensemble par le passage suivant |
| PR de `dev` vers `main` | rien de plus si `dev` est vert sur exactement ce contenu ; sinon tout |
| Fusion dans `main` | construction et publication des images, dans la même condition ; sinon tout |
| PR d'une autre branche vers `main` | tout |
| Chaque nuit, chaque semaine | fuzzing long, laboratoire, bancs des accès ([docs/bancs.md](docs/bancs.md)), suite complète sur `main` |

- Une régression peut donc n'apparaître qu'après la fusion dans `dev`. **Si `dev` est rouge, on corrige ou on annule la PR en cause avant toute autre fusion.**
- Le compte fait tourner 20 jobs à la fois : pas plus de 2 ou 3 PR en CI en même temps, et des poussées regroupées.
- Pour lancer la suite complète sur une branche avant sa fusion : lancement manuel du workflow `CI` (il lance aussi les jobs du laboratoire).
- Exceptions à la documentation : `docs/guide-installation.md` est exécuté tel quel par les jobs `all-in-one` (installation) et `all-in-one-update` (mise à jour et retour arrière, depuis le commit nommé par `tests/packaging/previous-commit`) (ADR-0032) ; une PR qui le modifie les lance, comme une PR qui ajoute une migration. De même, `docs/exploitation/coffre-installation.md` est joué par le job `vault-add` (ADR-0038) et `docs/exploitation/sauvegarde.md` par le job `backup` (ADR-0043). L'ordre des commandes de « Mettre à jour la paire » (`docs/exploitation/paire-de-noeuds.md`) est tenu par un test du job `core-db`.
- Un nouveau job s'ajoute à la liste `ALL` de `.github/ci-plan.sh`, à la règle des fichiers qui le concernent et aux `needs` de `ci-ok` ; le test refuse un oubli.
- Le site public ([ADR-0065](docs/adr/0065-site-vitrine-et-documentation.md)) a son propre workflow, `site.yml` : il construit et contrôle le site quand une PR touche `site/` ou `docs/`. Un lien mort dans un guide le fait échouer. Pour l'essayer : [site/README.md](site/README.md).

Le contrôle à exiger pour fusionner dans `dev` et `main` est `ci-ok` : il réussit quand tous les jobs prévus ont réussi.

Outils : `cargo install --locked cargo-deny cargo-cyclonedx cargo-fuzz`.

Fuzzing : le dossier `fuzz/` est hors du workspace et utilise le nightly épinglé dans `fuzz/rust-toolchain.toml`. libFuzzer ne fonctionne de façon fiable que sous Linux. Tout fichier gardé dans `fuzz/corpus/` est rejoué par `cargo test` sur la toolchain stable. En CI, chaque cible tourne 30 s à chaque passage de `dev`, et sur les PR qui touchent `fuzz/` (en deux moitiés, job `fuzz-smoke`) et 1 h chaque nuit (workflow `fuzz-nightly.yml`, quatre cibles par machine, plantages publiés en artefact). Une nouvelle cible s'ajoute à `FUZZ_TARGETS` dans xtask : les deux workflows la prennent sans autre changement ; un test de xtask signale quand le passage de nuit a besoin d'un job de plus.

## Construction hors ligne

Sur une machine connectée :

```bash
cargo xtask vendor    # remplit vendor/ et vendor/npm/, et écrit .cargo/vendor.toml
```

Transférez le dépôt avec `vendor/` et `.cargo/vendor.toml`, puis sur la machine isolée :

```bash
cargo --offline --config .cargo/vendor.toml xtask portal --offline   # le portail, depuis vendor/ seulement
cargo build --release --offline --locked --config .cargo/vendor.toml --package ostena-cli --target x86_64-unknown-linux-musl
```

La première commande passe aussi `--offline` et la configuration à cargo : sans elles, il interroge le registre avant même de compiler `xtask`, et attend. La seconde donne le binaire Linux de livraison, statique, portail compris (il lui faut la cible musl de la toolchain et `musl-gcc`) ; sans `--release`, `--package` ni `--target`, elle construit tout le workspace pour le développement. Le job `offline-build` (`tests/offline/build.sh`) joue ces deux commandes dans un espace de noms réseau vide, sans aucun cache, compare l'empreinte du portail à celle d'une construction connectée, et vérifie qu'elles échouent s'il manque une crate ou un paquet npm. Il tourne à chaque passage de `dev` et sur les PR qui touchent `Cargo.lock`, `xtask/` ou les dépendances du portail. Le binaire Windows se construit avec la même commande et sa propre cible, mais aucun job ne le construit sans réseau.

Le portail se construit avec la version de Node épinglée dans `portal/.node-version`, à transférer comme la toolchain Rust (Linux x86-64). Node ne sert qu'à la construction : le binaire n'embarque que des fichiers statiques. Sans `portal/dist/`, le binaire se construit quand même, sans portail ([ADR-0020](docs/adr/0020-portail-web-et-passerelle-navigateur.md)).

La toolchain épinglée doit aussi être transférée (archive `rustup` ou installateur autonome de la même version). Pour `cargo deny check advisories`, copiez la base d'avis RustSec et lancez `cargo deny check --disable-fetch`.
