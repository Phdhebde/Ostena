// The administration of the inventory end to end (ADR-0020, PR 16b): an
// administrator creates a group of accounts, is asked the two factors again
// once the authentication is older than five minutes (WEB-E007), then adds
// and removes a member. Zero request elsewhere, zero CSP violation, axe.
import { generateKeyPairSync } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, database, home, login, sql, userFor, watch } from "./common";
import { totp } from "./totp.mjs";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The login session of the page, as the core gives it. */
async function loginSession(page: Page): Promise<string> {
  const id = await page.evaluate(async () => {
    const response = await fetch("/api/v1/session", { headers: { Accept: "application/json" } });
    return ((await response.json()) as { login_session: string }).login_session;
  });
  if (!/^[0-9a-f-]{36}$/.test(id)) {
    throw new Error(`session de connexion inattendue : ${id}`);
  }
  return id;
}

test("administration : groupe de comptes, authentification récente, membres", async ({ page }, info) => {
  test.skip(!database, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 12);
  const group = `e2e-${info.project.name}`;
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await expect(page.getByRole("heading", { name: "Utilisateurs", level: 1 })).toBeFocused();
  await page.getByRole("link", { name: "Destinations", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Destinations", level: 1 })).toBeFocused();
  await axe(page);
  await page.getByRole("link", { name: "Groupes de comptes" }).click();
  await expect(page.getByRole("heading", { name: "Groupes de comptes", level: 1 })).toBeFocused();
  await expect(page.getByRole("link", { name: "Groupes de comptes" })).toHaveAttribute("aria-current", "page");
  await axe(page);

  // Just signed in: the creation applies at once.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeVisible();
  await expect(page.getByText("Aucun compte dans ce groupe.")).toBeVisible();

  // Ten minutes later, for the core: a change that grants asks the two
  // factors again, then applies.
  const id = await loginSession(page);
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 600 WHERE login_session_id = '${id}'`);
  // The code of the login is accepted again (a step is accepted once).
  sql(`UPDATE user_credential SET totp_last_step = 0
         WHERE user_id = (SELECT user_id FROM login_session WHERE id = '${id}')`);
  await page.locator("#group-name").fill(`${group}-b`);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("heading", { name: "C'est bien vous ?" })).toBeVisible();
  const password = page.locator("#reauth-password");
  await expect(password).toBeFocused();
  await axe(page);
  await password.fill(user.password);
  await page.locator("#reauth-totp").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Confirmer", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeFocused();
  await expect(page.getByRole("button", { name: new RegExp(`^${group}-b`) })).toBeVisible();
  await expect(page.getByRole("heading", { name: "C'est bien vous ?" })).toHaveCount(0);

  if (resource !== "" && account !== "") {
    // A member, then its removal (which needs no recent authentication).
    await page.getByRole("button", { name: new RegExp(`^${group} `) }).click();
    await page.locator("#member-account").selectOption(`${account}@${resource}`);
    await page.getByRole("form", { name: "Ajouter un compte" }).getByRole("button").click();
    await expect(page.getByRole("status").filter({ hasText: "Compte ajouté au groupe." })).toBeVisible();
    const remove = page.getByRole("button", { name: `Retirer ${account}@${resource} du groupe ${group}` });
    await expect(remove).toBeVisible();
    await page.emulateMedia({ colorScheme: "dark" });
    await axe(page);
    await remove.click();
    await expect(page.getByRole("status").filter({ hasText: "Compte retiré du groupe." })).toBeFocused();
    await expect(remove).toHaveCount(0);
  }

  // A name already taken: the code of the inventory, translated.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("alert")).toContainText("Ce nom est déjà pris");
  await expect(page.getByRole("alert")).toContainText("(CORE-E012)");
  await expect(page.locator("#group-name")).toBeFocused();
  await expect(page.locator("#group-name")).toHaveAttribute("aria-invalid", "true");
  await page.locator("#group-name").fill("Équipe Web");
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("alert")).toContainText("minuscules sans accent");
  await axe(page);
  // The refused calls (401 for WEB-E007, 409) are reported by the browser
  // in the console.
  await clean(page, [/400/, /401/, /409/]);
});

/** A new SSH host key (ecdsa-sha2-nistp256), as `ssh_host_ecdsa_key.pub`. */
function hostKey(): string {
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
  const point = [jwk.x ?? "", jwk.y ?? ""].map((c) => Buffer.from(c, "base64url"));
  const fields = [
    Buffer.from("ecdsa-sha2-nistp256"),
    Buffer.from("nistp256"),
    Buffer.concat([Buffer.from([4]), ...point]),
  ];
  const blob = fields.flatMap((f) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(f.length);
    return [length, f];
  });
  return `ecdsa-sha2-nistp256 ${Buffer.concat(blob).toString("base64")}`;
}

test("administration : une destination, son nom affiché, puis un autre", async ({ page }, info) => {
  test.skip(resource === "", "pas de groupe de passerelles");
  const name = `nom-${info.project.name}`;
  await page.goto("/#admin");
  await login(page, userFor(info, 20));
  await expect(page.getByRole("heading", { name: "Destinations", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Ajouter" }).click();
  await expect(page.getByRole("heading", { name: "Nouvelle destination" })).toBeFocused();
  await axe(page);
  await page.getByLabel("Nom affiché").fill(`Serveur de la compta ${info.project.name}`);
  await page.getByLabel("Machine", { exact: true }).fill(name);
  await page.getByLabel("Adresse").fill("10.79.3.4");
  await page.getByLabel("Groupe de passerelles").selectOption("e2e-off");
  // Another kind of key: the form says which one it needs.
  await page.getByLabel("Clé d'hôte SSH").fill("ssh-ed25519 AAAA root@srv");
  await page.locator("form.panel").getByRole("button", { name: "Ajouter" }).click();
  await expect(page.locator("form.panel").getByRole("alert")).toContainText("ecdsa-sha2-nistp256");
  await expect(page.getByLabel("Clé d'hôte SSH")).toBeFocused();
  await axe(page);
  // Pasted from the file, with its line ending.
  await page.getByLabel("Clé d'hôte SSH").fill(`${hostKey()}\n`);
  await page.locator("form.panel").getByRole("button", { name: "Ajouter" }).click();
  await expect(page.locator("#admin-result")).toHaveText("Destination ajoutée.");
  const line = page.getByRole("button", { name: new RegExp(name) });
  await expect(line).toContainText(`Serveur de la compta ${info.project.name}`);

  // Another name, then none: the name of the machine.
  const field = page.getByLabel("Nom affiché");
  await field.fill("Compta, nouvelle machine");
  await page.getByRole("button", { name: "Changer le nom affiché" }).click();
  await expect(line).toContainText("Compta, nouvelle machine");
  await axe(page);
  await field.fill("");
  await page.getByRole("button", { name: "Changer le nom affiché" }).click();
  await expect(line).not.toContainText("Compta, nouvelle machine");
  await expect(page.getByRole("heading", { name, level: 2 })).toBeVisible();
  // The key refused (400) is reported by the browser in the console.
  await clean(page, [/400/]);
});
