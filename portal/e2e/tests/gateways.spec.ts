// The gateways end to end (ADR-0053): one created, a wide network advised
// against and saved, a machine that joins with the files and the addresses
// of the assistant, named, then removed. Axe on every page, in both themes.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, database, home, login, sql, userFor, watch } from "./common";

/** The binary, to run a gateway (tests/portal/e2e.sh). */
const bin = process.env.OSTENA_E2E_BIN ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** A signed update file (ADR-0063), its packages of no use: this machine
 *  will not install them. More than one piece of the deposit. */
function release(dir: string): string {
  const packages = ["ostena_9.0.0_amd64.deb", "ostena-agent_9.0.0_amd64.deb"].map((p) => join(dir, p));
  packages.forEach((p, i) => writeFileSync(p, Buffer.alloc(1_500_000, i + 1)));
  const key = join(dir, "release.key");
  const out = join(dir, "ostena-agents-9.0.0.ostena");
  const run = (...args: string[]) => execFileSync(bin, ["release", ...args], { stdio: "pipe" });
  run("key", "new", "--use", "test", "--key-out", key, "--public-out", join(dir, "release.pub"));
  run("agents", "--key", key, "--version", "9.0.0", "--serial", "4000000000", "--out", out, ...packages);
  return out;
}

/** The page is right in both themes. */
async function bothThemes(page: Page) {
  await page.emulateMedia({ colorScheme: "dark" });
  await axe(page);
  await page.emulateMedia({ colorScheme: "light" });
  await axe(page);
}

test("passerelles : créer, installer une machine, la nommer, la retirer", async ({ page }, info) => {
  test.skip(bin === "", "aucun binaire pour la passerelle");
  test.setTimeout(120_000);
  const name = `site-${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  const dir = mkdtempSync(join(tmpdir(), "ostena-gw-"));
  await page.goto("/");
  await login(page, userFor(info, 50));
  await expect(home(page)).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await expect(page.locator("#titre-overview")).toBeFocused();
  await page.getByRole("navigation").getByRole("link", { name: "Passerelles" }).click();
  await expect(heading("Passerelles")).toBeFocused();
  await bothThemes(page);

  // Its name as people say it, its network.
  await page.getByRole("link", { name: "Nouvelle passerelle" }).click();
  await expect(heading("Nouvelle passerelle")).toBeFocused();
  await page.getByLabel("Nom de la passerelle").fill(`Site ${info.project.name}`);
  await page.getByLabel("Réseaux ou adresses").fill("serveur");
  await page.getByRole("button", { name: "Continuer" }).click();
  await expect(page.getByRole("alert")).toContainText("Écrivez une adresse");
  await expect(page.getByLabel("Réseaux ou adresses")).toBeFocused();
  await bothThemes(page);
  await page.getByLabel("Réseaux ou adresses").fill("10.0.0.0/8");
  await expect(page.getByText("Réseau très large : 10.0.0.0/8.")).toBeVisible();
  // Its own machine (ADR-0062): the risk is told, not a refusal.
  await page.getByRole("checkbox", { name: "Permettre d'ouvrir aussi la machine" }).check();
  await expect(page.getByText("qui l'ouvre en administrateur peut les lire")).toBeVisible();
  await bothThemes(page);
  await page.getByRole("button", { name: "Continuer" }).click();

  // The assistant: Windows, then Linux.
  await expect(heading("Ajouter une machine")).toBeFocused();
  await expect(page.locator("#commande")).toContainText("sudo ostena agent setup");
  await page.getByRole("radio", { name: "Windows" }).check();
  await expect(page.locator("#commande")).toBeHidden();
  await page.getByText("Installer sans fenêtre").click();
  await expect(page.locator("#commande")).toContainText(/INVITATIONFILE=C:\\ostena-install\\site-[a-z0-9-]+\.ostena$/);
  await expect(page.getByRole("checkbox", { name: "Accepter qu'on ouvre cette machine" })).toBeChecked();
  await bothThemes(page);
  await page.getByRole("radio", { name: "Linux" }).check();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await axe(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  const saving = page.waitForEvent("download");
  await page.getByRole("button", { name: "Enregistrer l'invitation" }).click();
  const download = await saving;
  expect(download.suggestedFilename()).toBe(`site-${info.project.name}.ostena`);
  await download.saveAs(join(dir, "site.ostena"));
  await expect(page.getByText("Il ne sert qu'une fois.")).toBeVisible();
  const invitation = JSON.parse(readFileSync(join(dir, "site.ostena"), "utf8"));
  expect(await page.content()).not.toContain(invitation.token);
  // The agent reads it, and shows the fingerprint of the page.
  const said = JSON.parse(execFileSync(bin, ["agent", "invitation", join(dir, "site.ostena")], { encoding: "utf8" }));
  expect(said.serve).toEqual(["ssh", "vnc", "web"]);
  expect(said.own_host).toBe(true);
  expect(((await page.locator("#empreinte").textContent()) ?? "").replaceAll(" ", "")).toBe(said.root_fingerprint);
  // Another choice: the file no longer says it.
  await page.getByRole("checkbox", { name: "VNC" }).uncheck();
  await expect(page.getByText("enregistrez une nouvelle invitation")).toBeVisible();
  await axe(page);
  writeFileSync(join(dir, "root.pem"), invitation.root_certificate);
  writeFileSync(join(dir, "jeton.txt"), invitation.token);

  // The machine: what `agent setup` would write, without its service.
  const config = join(dir, "ostena.toml");
  writeFileSync(
    config,
    `mode = "development"
[agent]
gateway_group = "${invitation.gateway_group}"
core_address = "${invitation.core_address}"
enrollment_address = "${invitation.enrollment_address}"
tls_certificate = "${dir}/agent.crt"
tls_private_key = "${dir}/agent.key"
tls_core_ca = "${dir}/root.pem"
replay_journal = "${dir}/replay.journal"
control_endpoint = "${dir}/run/agent.sock"
[agent.vnc]
`,
  );
  execFileSync(bin, ["agent", "enroll", "--config", config, "--token-file", join(dir, "jeton.txt")], { stdio: "pipe" });
  const machine = spawn(bin, ["agent", "run", "--config", config], { stdio: "ignore" });
  try {
    await expect(heading("La machine est reliée", 2)).toBeVisible({ timeout: 30_000 });
    await bothThemes(page);
    await page.getByLabel("Nom de la machine").fill("Baie 4");
    await page.getByRole("button", { name: "Terminer" }).click();
    await expect(heading(name)).toBeFocused();
    const row = page.getByRole("listitem").filter({ hasText: "Baie 4" });
    await expect(row).toContainText("Reliée");
    await expect(row).toContainText("127.0.0.1");
    await bothThemes(page);

    // Its networks, corrected.
    await page.getByLabel("Réseaux ou adresses").fill("10.1.0.0/24");
    await page.getByRole("button", { name: "Ajouter une interdiction" }).click();
    await page.getByLabel("Réseaux ou adresses").nth(1).fill("10.1.0.9");
    const own = page.getByRole("checkbox", { name: "Permettre d'ouvrir aussi la machine" });
    await expect(own).toBeChecked();
    await expect(page.getByText("own_host = true")).toBeVisible();
    await bothThemes(page);
    await own.uncheck();
    await page.getByRole("button", { name: "Enregistrer les réseaux" }).click();
    await expect(page.locator("#gateways-result")).toHaveText(/^Réseaux enregistrés/);
    await expect(own).not.toBeChecked();
    await bothThemes(page);
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("link", { name: "Passerelles" }).first().click();
    await expect(page.getByRole("link", { name: new RegExp(name) })).toContainText("1 machine reliée");
    await page.getByRole("link", { name: new RegExp(name) }).click();

    if (database && info.project.name === "chromium") {
      await updates(page, dir, name);
    }

    // Removed: it can no longer connect.
    await page.getByRole("button", { name: "Retirer Baie 4" }).click();
    await expect(page.getByRole("dialog")).toContainText("C'est la seule machine");
    await axe(page);
    await page.getByRole("dialog").getByRole("button", { name: "Retirer" }).click();
    await expect(page.locator("#gateways-result")).toHaveText("Machine retirée.");
    await expect(page.getByText("Aucune machine : cette passerelle n'ouvre encore rien.")).toBeVisible();
  } finally {
    machine.kill();
    rmSync(dir, { recursive: true, force: true });
  }
  await clean(page, [/400/]);
});

/** The updates (ADR-0063), from the page of the gateway `name` and back to
 *  it. One browser only: there is one update file for all. */
async function updates(page: Page, dir: string, name: string) {
  const card = page.getByRole("region", { name: "Mises à jour" });
  await page.getByRole("link", { name: "Passerelles" }).first().click();
  await expect(card).toContainText("Déposez le fichier de mise à jour");
  const junk = join(dir, "autre.ostena");
  writeFileSync(junk, "autre chose");
  await page.getByTestId("release-file").setInputFiles(junk);
  await expect(card.getByRole("alert")).toContainText("Ce n'est pas un fichier de mise à jour d'Ostena");
  await page.getByTestId("release-file").setInputFiles(release(dir));
  await expect(page.locator("#updates-result")).toContainText("Fichier déposé et vérifié");
  await expect(card).toContainText("Version 9.0.0");
  await expect(card).toContainText("Ostena ne connaît pas la clé");
  await bothThemes(page);

  // Installed without its package, it says why it cannot be updated.
  await page.getByRole("link", { name: new RegExp(name) }).click();
  const row = page.getByRole("listitem").filter({ hasText: "Baie 4" });
  await expect(row).toContainText("Elle ne peut pas être mise à jour d'ici.");
  await expect(row).toContainText("AGU-E0");
  await expect(row.getByRole("button", { name: "Mettre à jour" })).toHaveCount(0);
  await bothThemes(page);

  // Had it said it could: the order goes to it, and it refuses again.
  sql("UPDATE agent SET release_platform = 'debian-amd64', release_serial = 1, update_code = NULL, update_detail = NULL");
  await row.getByRole("button", { name: "Mettre à jour Baie 4" }).click({ timeout: 15_000 });
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Mettre Baie 4 en version 9.0.0 ?");
  await expect(dialog.getByLabel("Attendre que la machine n'ait plus de session ouverte")).toBeChecked();
  await axe(page);
  await dialog.getByRole("button", { name: "Mettre à jour" }).click();
  await expect(page.locator("#gateways-result")).toHaveText("Mise à jour demandée.");
  await expect(row).toContainText("La mise à jour en 9.0.0 a échoué.", { timeout: 30_000 });
  await bothThemes(page);
}
