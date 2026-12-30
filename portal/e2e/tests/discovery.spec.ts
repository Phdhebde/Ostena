// The machines of a directory (ADR-0067): read, searched, chosen over
// several pages, then created. The directory is played here, as the core
// answers for it (crates/ostena-core/tests/discovery.rs reads a real LDAP);
// the destinations are created in the core. Axe on every page, in both
// themes.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const shots = process.env.OSTENA_E2E_SHOTS ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The page is right in both themes, and holds on a phone. */
async function everywhere(page: Page, name: string) {
  await page.emulateMedia({ colorScheme: "dark" });
  await axe(page);
  await page.emulateMedia({ colorScheme: "light" });
  await axe(page);
  if (shots !== "") {
    await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
  }
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.setViewportSize(size ?? { width: 1280, height: 800 });
}

const NOW = Math.floor(Date.now() / 1000);
const DAY = 86_400;

/** Plays a directory of 60 machines. */
async function directory(page: Page, prefix: string) {
  const machines = Array.from({ length: 60 }, (_, i) => {
    const name = `${prefix}-${String(i + 1).padStart(2, "0")}`;
    const linux = i % 3 === 2;
    return {
      name: name.toUpperCase(),
      host: `${name}.corp.example`,
      kind: i === 0 ? "controller" : linux ? "other" : "server",
      system: linux ? "Debian GNU/Linux 12" : "Windows Server 2022 Standard",
      place: linux ? "Serveurs / Linux" : "Serveurs / Windows",
      seen_at: NOW - i * DAY,
      ...(i === 1 ? { destination: "deja-la" } : {}),
    };
  });
  const account = { groups: ["Admins du domaine"], destinations: 0 };
  const reading = {
    read_at: NOW,
    machines: 60,
    known: 1,
    skipped: 2,
    accounts: [
      { ...account, account: "adm-paul@corp.example", display_name: "Paul (administration)", seen_at: NOW - DAY, password_changed_at: NOW - 30 * DAY, never_expires: false },
      { ...account, account: "svc-ancien@corp.example", display_name: "Ancien service", seen_at: NOW - 400 * DAY, password_changed_at: NOW - 900 * DAY, never_expires: true },
    ],
  };
  let read = false;
  await page.route("**/api/v1/admin/discovery", async (route) => {
    read ||= route.request().method() === "POST";
    await route.fulfill({ json: { sources: [{ name: "corp", readable: true, ...(read ? { reading } : {}) }] } });
  });
  await page.route("**/api/v1/admin/discovery/machines?*", async (route) => {
    const asked = new URL(route.request().url()).searchParams;
    const found = machines.filter(
      (m) =>
        m.name.toLowerCase().includes((asked.get("q") ?? "").toLowerCase()) &&
        (asked.get("kind") ?? m.kind) === m.kind &&
        (asked.get("known") === null || (asked.get("known") === "yes") === "destination" in m),
    );
    const offset = Number(asked.get("offset"));
    await route.fulfill({ json: { machines: found.slice(offset, offset + Number(asked.get("limit"))), total: found.length } });
  });
}

test("découverte : lire l'annuaire, choisir, ajouter", async ({ page }, info) => {
  const prefix = `ad-${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  await directory(page, prefix);
  await page.goto("/#admin");
  await login(page, userFor(info, 52));
  await page.getByRole("link", { name: "Trouver dans l'annuaire" }).click();
  await expect(heading("Trouver des machines dans l'annuaire")).toBeFocused();
  await page.getByRole("button", { name: "Lire l'annuaire" }).click();
  await expect(page.getByText("60 machine(s), dont 1 déjà dans Ostena")).toBeVisible();
  await expect(page.getByText("59 machines", { exact: true })).toBeVisible();
  await everywhere(page, "decouverte-machines");

  // The whole page, then all of them, then a few.
  await page.getByRole("checkbox", { name: "Choisir toute la page" }).check();
  await expect(page.getByText("25 machines choisies")).toBeVisible();
  await page.getByRole("button", { name: "Choisir les 59" }).click();
  await expect(page.getByText("59 machines choisies")).toBeVisible();
  await page.getByRole("button", { name: "Ne plus rien choisir" }).click();
  await page.getByRole("radio", { name: "Déjà dans Ostena" }).check();
  await expect(page.getByText("1 machine", { exact: true })).toBeVisible();
  await page.getByRole("radio", { name: "À ajouter" }).check();
  await page.getByLabel("Type", { exact: true }).selectOption("other");
  await expect(page.getByText("20 machines", { exact: true })).toBeVisible();
  await page.getByRole("checkbox", { name: `Choisir ${prefix.toUpperCase()}-03` }).check();
  await page.getByLabel("Chercher une machine").fill("-04");
  await expect(page.getByText("Aucune machine ne correspond.")).toBeVisible();
  await page.getByLabel("Chercher une machine").fill("");
  await page.getByRole("button", { name: "Ne plus rien choisir" }).click();
  await page.getByLabel("Type", { exact: true }).selectOption("server");
  await page.getByRole("checkbox", { name: `Choisir ${prefix.toUpperCase()}-04` }).check();
  await page.getByRole("checkbox", { name: `Choisir ${prefix.toUpperCase()}-05` }).check();
  await everywhere(page, "decouverte-choix");

  // The privileged accounts, with what is to look at.
  await page.getByRole("radio", { name: "Comptes à privilèges (2)" }).check();
  const old = page.getByRole("row", { name: /svc-ancien/ });
  await expect(old).toContainText("N'expire jamais");
  await expect(old).toContainText("Inutilisé depuis plus de 90 jours");
  await everywhere(page, "decouverte-comptes");
  await page.getByRole("radio", { name: "Machines", exact: true }).check();

  await page.getByRole("button", { name: "Préparer l'ajout" }).click();
  await expect(heading("Comment les ouvrir", 2)).toBeFocused();
  await page.getByLabel("Passerelle qui les ouvre").selectOption("e2e");
  await page.getByLabel("Reprendre un compte").selectOption("adm-paul@corp.example");
  await expect(page.getByLabel("Comptes sur ces machines")).toHaveValue("adm-paul@corp.example");
  await everywhere(page, "decouverte-preparer");
  await page.getByRole("button", { name: "Vérifier la liste" }).click();
  await expect(heading("2 destinations à créer", 2)).toBeFocused();
  await everywhere(page, "decouverte-liste");
  await page.getByRole("button", { name: "Ajouter 2 destinations" }).click();
  await expect(page.locator("#admin-result")).toHaveText("2 destinations créées.");
  await page.getByRole("link", { name: "Voir les destinations" }).click();
  await page.getByRole("link", { name: new RegExp(`${prefix}-04`) }).click();
  await expect(page.getByText("adm-paul@corp.example").first()).toBeVisible();
  await clean(page);
});
