// The M3 demonstration (lab/demo-m3.sh), native RDP (ADR-0028): the user
// takes a one-time password or a signed .rdp file from the details of the
// destination, after the information notice, then opens the desktop with a client of their own: FreeRDP
// here (lab/tools/native-rdp.sh), never mstsc, absent from Server Core.
//
// Environment (set by lab/demo-m3.sh):
//   OSTENA_DEMO_DOOR         rdp-direct (password), rdp-file (file and
//                            password), gateway (file alone, RD Gateway)
//   OSTENA_DEMO_NATIVE       lab/tools/native-rdp.sh
//   OSTENA_DEMO_NATIVE_HOST  host:port of the direct door
//                            (the clipboard and a folder of the
//                            workstation are shared, as the rule allows)
//   OSTENA_DEMO_TYPED        file the session writes on the target
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { Measures, login, output, shot, tile, userOf } from "./common";

const door = process.env.OSTENA_DEMO_DOOR ?? "rdp-direct";
const rdp = process.env.OSTENA_DEMO_RDP ?? "";
const resource = rdp.slice(0, rdp.indexOf("="));
const m = new Measures(`native-${door}`);

test(`RDP natif : ${door}`, async ({ page }) => {
  test.setTimeout(5 * 60_000);
  await login(page, userOf("OSTENA_DEMO_USER"));
  await expect(tile(page, resource)).toBeVisible();
  await page.getByRole("button", { name: new RegExp(`^Détails de ${resource}`) }).click();
  const sheet = page.getByRole("dialog");
  await expect(sheet.getByRole("heading", { name: "Avec Bureau à distance" })).toBeVisible();

  const name = `native-${door}`;
  const saved = join(output, `${name}.rdp`);
  const args = ["/size:1024x700", "/log-level:INFO"];
  // The first grant of a session of the portal comes after the notice.
  const agree = async () => {
    await expect(sheet.getByRole("region", { name: "Information sur l'enregistrement des sessions" })).toBeVisible();
    await expect(sheet.locator(".native-grant")).toHaveCount(0);
    await shot(page, `${name}-0-mention`);
    await sheet.getByRole("button", { name: "Continuer" }).click();
  };
  if (door === "rdp-direct") {
    await sheet.getByRole("button", { name: "Mot de passe unique" }).click();
    await agree();
  } else {
    const download = page.waitForEvent("download");
    await sheet.getByRole("button", { name: "Fichier .rdp" }).click();
    await agree();
    await (await download).saveAs(saved);
    args.unshift(saved);
    const file = readFileSync(saved, "utf8");
    expect(file, "fichier signé").toMatch(/^signature:s:/m);
    m.set("file_mode", /^gatewayaccesstoken:/m.test(file) ? "gateway" : "direct");
    expect(/^gatewayaccesstoken:/m.test(file)).toBe(door === "gateway");
  }
  const grant = sheet.locator(".native-grant");
  await expect(grant).toBeVisible();
  if (door === "gateway") {
    await expect(grant).toContainText("sans mot de passe à saisir");
    // FreeRDP asks for a name and a password on its terminal, even when
    // the server asks for none: these reach nobody.
    args.push("/u:unused", "/p:unused");
  } else {
    const values = grant.locator("code");
    const login = (await values.nth(0).textContent()) ?? "";
    args.push(`/p:${(await values.nth(1).textContent()) ?? ""}`);
    // The file names the user already.
    if (door === "rdp-direct") {
      args.push(`/u:${login}`, `/v:${process.env.OSTENA_DEMO_NATIVE_HOST ?? ""}`);
    }
  }
  // The password shown is used once, within a minute: it is still masked
  // in the picture.
  await grant.locator("code").evaluateAll((values) => {
    for (const value of values) (value as HTMLElement).style.filter = "blur(6px)";
  });
  await shot(page, `${name}-0-portail`);
  try {
    const printed = execFileSync(process.env.OSTENA_DEMO_NATIVE ?? "", [name, join(output, "screenshots")], {
      input: `${args.join("\n")}\n`,
      stdio: ["pipe", "pipe", "inherit"],
      timeout: 180_000,
    }).toString();
    const content = (process.env.OSTENA_DEMO_TYPED ?? "").replace(/^.*\\|\.txt$/g, "");
    expect.soft(printed, "fichier de la cible copié sur le poste").toContain(`from_drive ${content}\n`);
    expect.soft(printed, "texte de la cible copié sur le poste").toContain(`from_clipboard copie-${content}\n`);
    m.set("first_image_ms", Number(/first_image_ms (\d+)/.exec(printed)?.[1]));
  } finally {
    // The file may carry a grant: used or expired, still never published.
    rmSync(saved, { force: true });
  }
});
