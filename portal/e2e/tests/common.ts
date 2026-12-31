// What the end-to-end tests share (ADR-0020, § 6): the users made by
// tests/portal/e2e.sh, the watch of every page (zero request to another
// origin, zero CSP violation, no console error) and axe.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, type BrowserContext, type Page, type TestInfo } from "@playwright/test";
import { totp } from "./totp.mjs";

export interface User {
  name: string;
  password: string;
  secret: string;
}

export const origin = process.env.OSTENA_E2E_ORIGIN ?? "";
/** psql and its arguments for the database of the core (tests/portal/e2e.sh). */
const psql = JSON.parse(process.env.OSTENA_E2E_PSQL ?? "[]") as string[];
/** The database of the core can be changed by a test. */
export const database = psql.length > 0;

/** Runs `statement` in the database of the core, as the owner of its
 *  tables (ADR-0011): the test role is a member of it, not a superuser. */
export function sql(statement: string) {
  const [command = "psql", ...args] = psql;
  execFileSync(command, [...args, "-q", "-v", "ON_ERROR_STOP=1", "-c", `SET ROLE ostena_owner; ${statement}`]);
}
const users: User[] = JSON.parse(readFileSync(process.env.OSTENA_E2E_USERS ?? "", "utf8"));

/** A user of its own for each test and browser: a TOTP step is accepted
 *  once per user. */
export function userFor(info: TestInfo, slot: number): User {
  const name = `e2e-${info.project.name}-${slot}`;
  const user = users.find((u) => u.name === name);
  if (user === undefined) {
    throw new Error(`utilisateur ${name} absent`);
  }
  return user;
}

interface Watch {
  external: string[];
  console: string[];
}

const watched = new WeakMap<Page, Watch>();

/** Watches `page`: requests elsewhere are refused and recorded, CSP
 *  violations and console errors are recorded. With `routeSockets`, the
 *  WebSockets go through Playwright too; without, the page records the
 *  WebSocket URLs itself (a routed WebSocket is relayed by Playwright,
 *  which would add to a measured latency). */
export async function watch(context: BrowserContext, page: Page, routeSockets = true) {
  const w: Watch = { external: [], console: [] };
  watched.set(page, w);
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if (new URL(url).origin === origin) {
      return route.continue();
    }
    w.external.push(url);
    return route.abort("blockedbyclient");
  });
  if (routeSockets) {
    await context.routeWebSocket(/.*/, (ws) => {
      if (new URL(ws.url()).origin.replace(/^wss:/, "https:") === origin) {
        ws.connectToServer();
      } else {
        w.external.push(ws.url());
        void ws.close();
      }
    });
  }
  await context.addInitScript(() => {
    const violations: string[] = [];
    (window as unknown as { __csp: string[] }).__csp = violations;
    document.addEventListener("securitypolicyviolation", (e) => {
      violations.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  page.on("console", (message) => {
    if (message.type() === "error") {
      w.console.push(message.text());
    }
  });
  page.on("pageerror", (error) => w.console.push(error.message));
}

async function cspViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __csp: string[] }).__csp ?? []);
}

/** No request elsewhere, no CSP violation, no console error but the
 *  expected ones. */
export async function clean(page: Page, expectedConsole: RegExp[] = [], extraExternal: string[] = []) {
  const w = watched.get(page);
  expect([...(w?.external ?? []), ...extraExternal]).toEqual([]);
  expect(await cspViolations(page)).toEqual([]);
  expect(w?.console.filter((m) => !expectedConsole.some((e) => e.test(m)))).toEqual([]);
}

export async function axe(page: Page, exclude: string[] = []) {
  await still(page);
  let builder = new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]);
  for (const selector of exclude) {
    builder = builder.exclude(selector);
  }
  const results = await builder.analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(", ")}`)).toEqual([]);
}

export async function login(page: Page, user: User, password = user.password) {
  await page.getByLabel("Identifiant").fill(user.name);
  await page.getByLabel("Mot de passe").fill(password);
  // The confirmation of the enrolment used the current step.
  await page.getByLabel("Code à six chiffres").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Entrer", exact: true }).click();
}

/** The home page: its title greets the user (ADR-0037). */
export function home(page: Page) {
  return page.locator("#titre-home");
}

/** The login page. */
export function gate(page: Page) {
  return page.getByRole("heading", { name: "Bonjour", exact: true });
}

/** The tile of a destination of the home page, by its name. */
export function tile(page: Page, name: string) {
  return page.locator("#destinations li").filter({ hasText: name });
}

/** Opens the destination `name` from its tile. */
export async function enter(page: Page, name: string) {
  await tile(page, name).locator("[data-go]").click();
}

/** What the session says of itself, for a screen reader first. */
export function sessionStatus(page: Page) {
  return page.locator(".session .status");
}

/** The session open and in front, once its animation is over: a page is
 *  checked as it stays. */
export async function sessionOpen(page: Page) {
  await expect(sessionStatus(page)).toContainText("Session ouverte", { timeout: 15_000 });
  await still(page);
}

/** Waits for the end of the animations of the page. */
export async function still(page: Page) {
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState !== "running" || a.effect?.getTiming().iterations === Infinity),
  );
}

/** Leaves the session `name` by its pill, back to the home page. */
export async function quit(page: Page, name: string) {
  await page.getByRole("button", { name: `Quitter ${name}` }).click();
  await expect(home(page)).toBeFocused();
  await expect(page.getByText(`Session fermée : ${name}`)).toBeVisible();
}

/** What waits, as the bell says it: opened, then its entry. */
export async function belled(page: Page, entry: RegExp) {
  await page.getByRole("button", { name: /^Notifications, \d+ chose/ }).click();
  return page.getByRole("region", { name: "Ce qui vous attend" }).getByRole("link", { name: entry });
}

/** A page of the administration, by its menu. */
export async function administer(page: Page, entry: string | RegExp) {
  const menu = page.getByRole("navigation", { name: "Administration" });
  if ((await menu.count()) === 0) {
    await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  }
  const named = typeof entry === "string" ? { name: entry, exact: true } : { name: entry };
  // In a part of the menu that may be folded.
  const kept = menu.getByRole("link", { ...named, includeHidden: true });
  await expect(kept).toHaveCount(1);
  if (!(await kept.isVisible())) {
    await menu.locator(".side-part", { has: page.getByRole("link", { ...named, includeHidden: true }) }).getByRole("button").click();
  }
  const link = menu.getByRole("link", named);
  // The administration opens on the first page of the person: maybe this one.
  if ((await link.getAttribute("aria-current")) === null) {
    await link.click();
  }
}

/** Forces a theme, from the page of the account. */
export async function setTheme(page: Page, theme: "Auto" | "Clair" | "Sombre") {
  await page.getByRole("link", { name: /^Compte de / }).click();
  await page.getByRole("radio", { name: theme }).check();
}

/** Lets a test cut the WebSockets of the pages of `context`: see [`cut`]. */
export async function cuttable(context: BrowserContext) {
  await context.addInitScript(() => {
    const record = { last: null as WebSocket | null, away: false };
    (window as unknown as { __cut: typeof record }).__cut = record;
    const Native = window.WebSocket;
    window.WebSocket = class extends Native {
      constructor(url: string | URL, protocols?: string | string[]) {
        // No gateway there: as a core that does not answer yet.
        super(record.away ? new URL("/absent", url) : url, protocols);
        record.last = this;
      }
    };
  });
}

/** Cuts the session of `page` as a lost network does, for the core, the
 *  agent and the page; none is found until [`restore`]. */
export async function cut(page: Page) {
  await page.evaluate(() => {
    const record = (window as unknown as { __cut: { last: WebSocket; away: boolean } }).__cut;
    record.away = true;
    record.last.close(4001);
  });
}

export async function restore(page: Page) {
  await page.evaluate(() => {
    (window as unknown as { __cut: { away: boolean } }).__cut.away = false;
  });
}

/** The session cut then found again by itself: the user is told, and has
 *  nothing to do. `during` runs while it is away. */
export async function cutAndBack(page: Page, screen: string, during: () => Promise<void> = async () => {}) {
  await cut(page);
  await expect(sessionStatus(page)).toContainText("Reconnexion… Votre session continue.");
  await expect(page.locator(".session .away")).toBeVisible();
  await expect(page.locator(screen)).toHaveAttribute("inert", "");
  await axe(page, [screen]);
  await during();
  await restore(page);
  await expect(sessionStatus(page)).toContainText("Session ouverte", { timeout: 10_000 });
  await expect(page.locator(".session .away")).toHaveCount(0);
}

/** Chooses in a field that searches: what is typed, then the first answer
 *  that shows `shown`; the choice takes the place of the search. */
export async function choose(page: Page, label: string, search: string, shown = search) {
  const field = page.getByRole("group", { name: label, exact: true });
  await field.getByRole("searchbox").fill(search);
  await field.getByRole("listitem").getByRole("button").filter({ hasText: shown }).first().click();
  await expect(field.getByRole("button", { name: /^Changer/ })).toBeFocused();
}
