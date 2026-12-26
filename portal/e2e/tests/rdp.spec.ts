// An RDP desktop from the home page (ADR-0019, section 12): the tile of
// an RDP access, the request of the portal (protocol and size of the
// desktop) and the grant of the core. The agent of the test group is a
// Debian agent, which does not serve RDP: the gateway refuses the stream
// (GTW-E006, in the close of the WebSocket) and the passage says so. The desktop
// itself is tested against a Windows target with the Windows agent.
import { expect, test } from "@playwright/test";
import { axe, clean, enter, home, login, tile, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_RDP_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("catalogue : un bureau RDP se demande avec sa taille", async ({ page }, info) => {
  test.skip(resource === "", "pas de ressource RDP");
  const user = userFor(info, 14);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  await expect(tile(page, resource)).toContainText("Bureau Windows");
  await axe(page);

  const asked = page.waitForRequest((r) => r.url().endsWith("/api/v1/access") && r.method() === "POST");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await enter(page, resource);
  const body = (await asked).postDataJSON() as {
    protocol: string;
    desktop: { width: number; height: number } | null;
  };
  expect(body.protocol).toBe("rdp");
  expect(body.desktop).not.toBeNull();
  expect(body.desktop?.width).toBeGreaterThanOrEqual(200);
  expect(body.desktop?.height).toBeGreaterThanOrEqual(200);
  expect((body.desktop?.width ?? 1) % 2).toBe(0);
  const response = await granted;
  expect(response.status()).toBe(200);
  expect(((await response.json()) as { protocol: string }).protocol).toBe("rdp");

  // The passage, then the refusal of the Debian agent.
  const passage = page.getByRole("group", { name: resource });
  await expect(passage).toBeVisible();
  await expect(passage.getByText(`E2E\\adm@${resource}`)).toBeVisible();
  await expect(passage.getByRole("alert")).toContainText("La passerelle ne sert pas ce protocole dans le navigateur.", { timeout: 10_000 });
  await axe(page);
  await page.getByRole("button", { name: "Revenir à l'accueil" }).click();
  await expect(home(page)).toBeVisible();
  // The browser may report the WebSocket closed at its opening: Chromium
  // names the WebSocket, Firefox the connection to the server.
  await clean(page, [/WebSocket/, /403/, /establish a connection to the server at wss:/]);
});

test("client natif : la mention d'information se lit avant le grant, au clavier", async ({ page }, info) => {
  test.skip(resource === "", "pas de ressource RDP");
  await page.goto("/");
  await login(page, userFor(info, 21));
  await expect(home(page)).toBeVisible();
  let grants = 0;
  page.on("request", (r) => {
    grants += r.url().endsWith("/api/v1/access") && r.method() === "POST" ? 1 : 0;
  });
  await tile(page, resource).getByRole("button", { name: /^Détails de / }).click();
  const details = page.getByRole("dialog", { name: resource });
  const direct = details.getByRole("button", { name: "Mot de passe unique" });
  const notice = details.getByRole("region", { name: "Information sur l'enregistrement des sessions" });

  // The notice cannot be read: no grant is asked for, and it can be retried.
  await page.route("**/api/v1/notice", (route) => route.abort());
  await direct.click();
  await expect(details.getByRole("alert")).toContainText("(PORTAL-E001)");
  await expect(notice).toHaveCount(0);
  await page.unroute("**/api/v1/notice");

  await direct.focus();
  await page.keyboard.press("Enter");
  await expect(notice).toBeFocused();
  await expect(notice).toContainText("Mention d'information du laboratoire E2E.");
  await axe(page);
  // Left: back on the button, nothing asked for, shown again next time.
  await page.keyboard.press("Tab");
  await expect(details.getByRole("button", { name: "Continuer" })).toBeFocused();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(notice).toHaveCount(0);
  await expect(direct).toBeFocused();
  expect(grants).toBe(0);

  await page.keyboard.press("Enter");
  await expect(notice).toBeFocused();
  await page.keyboard.press("Tab");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await page.keyboard.press("Enter");
  expect((await granted).request().postDataJSON()).toMatchObject({ protocol: "rdp", channel: "rdp-direct" });
  expect((await granted).status()).toBe(200);
  await expect(details.getByText(`E2E\\adm#${resource}`)).toBeVisible();
  await expect(direct).toBeFocused();
  await axe(page);

  // Read once: no more step in this session of the portal.
  await direct.click();
  await expect.poll(() => grants).toBe(2);
  await expect(notice).toHaveCount(0);
  await clean(page, [/Failed to load resource/, /NetworkError/]);
});

test("compte : le clavier des bureaux Windows se choisit et se garde", async ({ page }, info) => {
  await page.goto("/");
  await login(page, userFor(info, 22));
  await expect(home(page)).toBeVisible();
  await page.getByRole("link", { name: /^Compte de / }).click();
  const keyboard = page.getByLabel("Clavier des bureaux Windows");
  // Found by the portal at first, and said (a no-break space before « : »).
  await expect(keyboard).toHaveValue("");
  await expect(keyboard.locator("option:checked")).toHaveText(/^Automatique\s: \S/);
  await keyboard.selectOption({ label: "Belge (AZERTY)" });
  await axe(page);
  await page.reload();
  await expect(keyboard).toHaveValue(String(0x080c));
  await keyboard.selectOption("");
  expect(await page.evaluate(() => window.localStorage.getItem("ostena.keyboard"))).toBeNull();
  await clean(page);
});
