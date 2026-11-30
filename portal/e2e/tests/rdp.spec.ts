// An RDP desktop from the catalogue (ADR-0019, section 12): the button of
// an RDP access, the request of the portal (protocol and size of the
// desktop) and the grant of the core. The agent of the test group is a
// Debian agent, which does not serve RDP: the gateway refuses the stream
// (GTW-E006, before the WebSocket opens) and the view says so. The desktop
// itself is tested against a Windows target with the Windows agent.
import { expect, test } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_RDP_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("catalogue : un bureau RDP se demande avec sa taille", async ({ page }, info) => {
  test.skip(resource === "", "pas de ressource RDP");
  const user = userFor(info, 13);
  await page.goto("/");
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  const row = page.getByRole("row", { name: new RegExp(resource) });
  await expect(row).toContainText("E2E\\adm");
  await expect(row).toContainText("Bureau RDP");
  await axe(page);

  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();
  const asked = page.waitForRequest((r) => r.url().endsWith("/api/v1/access") && r.method() === "POST");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await page.getByRole("button", { name: `Ouvrir un bureau RDP sur E2E\\adm@${resource}` }).click();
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

  // The view of the desktop, then the refusal of the Debian agent.
  await expect(page.getByRole("heading", { name: /Bureau RDP/ })).toBeVisible();
  const ended = page.locator("p.status[data-state='ended']");
  await expect(ended).toContainText("La connexion avec la passerelle a été perdue.", { timeout: 10_000 });
  await axe(page);
  await page.getByRole("button", { name: "Retour" }).click();
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  // The browser reports the WebSocket refused before it opened (403):
  // Chromium names the WebSocket, Firefox the connection to the server.
  await clean(page, [/WebSocket/, /403/, /establish a connection to the server at wss:/]);
});
