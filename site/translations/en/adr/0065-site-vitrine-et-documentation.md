<!-- source: 4d0d54c06651 -->
# ADR-0065: Showcase site and documentation

- **Status**: Accepted by the maintainer on 2026-12-28, licences (section 5) and publication included.
- **Date**: 2026-12-28
- **Complements**: ADR-0009 (licence of the fonts), ADR-0020 (charter of the portal)

## Context

The project has no site. A visitor finds only the repository, and the guides of `docs/` are hard to read outside the portal. A site is needed that shows the product, says honestly where it stands, and can be found by search engines and assistants. The budget is nil.

## Decision

### 1. A static site, in the repository

The site is in `site/`, built with Astro and Starlight, served by GitHub Pages at the address `https://phdhebde.github.io/Ostena/`. It is part neither of the binary, nor of the packages, nor of the offline build: the product does not depend on it, and the portal goes on embedding its own guides.

### 2. A single source for the guides

`site/scripts/docs.mjs` publishes the guides of `docs/` without any copying by hand: pages, table of contents, Markdown version of each page, `llms.txt`. The page "Project status" comes from the requirements table of `docs/demo-m5.md`. A link to a missing file stops the build.

### 3. The 3D scenes

Each page opens on a scene drawn with three.js: doors that carry the symbol. three.js (MIT) is the only library added to the browser besides the search. It loads after the text. A scene stops when it leaves the screen and lowers its resolution on a slow machine. Without WebGL, without JavaScript or with reduced motion, all the text remains readable.

### 4. Privacy and search engines

No cookie, no audience measurement, no resource from another domain: `site/scripts/check.mjs` refuses the third. Each page has its title, its description, its canonical address, its sharing image and its structured data. As the site is in a subfolder, it cannot have a `robots.txt` of its own: the sitemap is declared to the search engines by hand.

### 5. Licences

What the site serves: the fonts Inter and JetBrains Mono (OFL-1.1) and three.js (MIT), with their texts in `licences.txt`. ADR-0009 admitted OFL-1.1 only for the fonts of the portal; the maintainer extends it to these same fonts on the site (2026-12-28).

What serves only to build the site, and is neither served nor delivered: four packages under BlueOak-1.0.0, two under CC0-1.0, `lightningcss` under MPL-2.0. The first two licences, permissive, are accepted for this use alone (2026-12-28). `sharp`, which embeds LGPL libraries, is replaced by an empty package (`site/vendor/no-sharp`): the site does not need to transform images.

### 6. Publication

The workflow `site.yml` builds and checks the site on each PR that touches `site/` or `docs/`. It publishes it only from `main`, and only if GitHub Pages is enabled in the settings of the repository. This action by the maintainer is the approval to publish; afterwards, each merge into `main` updates the site.

### 7. Two languages

The site is in French and in English (request of the maintainer, 2026-12-28), English under `/en/`. French remains the language of the guides and is authoritative. A translation (`site/translations/en/`) carries the fingerprint of the French text it comes from: if the guide changes, the English page says so, without stopping the build, so that a correction of `docs/` never waits for its translation. A guide without a translation is shown in French under `/en/`, with a notice; its canonical address is then the French page, and the sitemap does not announce it.

Everything the site publishes is translated, ADRs and compliance documents included (request of the maintainer, 2026-12-28). The texts of the portal and the messages quoted in French are explained in parentheses. These translations have not been reviewed by an English speaker.

## Consequences

- A guide corrected in `docs/` is corrected on the site at the next merge into `main`.
- The online guides describe `main`, which may be ahead of an installed version: the guides embedded in the portal are authoritative for that version.
- The npm dependencies of the site are added to those of the portal, in their own `package-lock.json`. They do not touch the chain of trust of the product.
- The smoothness of the scenes has not been measured on real graphics cards.
