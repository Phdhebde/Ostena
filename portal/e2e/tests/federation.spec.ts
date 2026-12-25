// The applications that trust Ostena (ADR-0047): the person comes from the
// application, signs in to the portal, and goes back with a code; the
// servers of the applications are played by the test, which exchanges the
// code for the assertion. tests/portal/e2e.sh declares wiki-e2e (one
// account), forge-e2e (two) and, by SAML 2.0, gallery-e2e.
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { axe, clean, enter, home, login, origin, tile, userFor, watch } from "./common";

const dir = process.env.OSTENA_E2E_FEDERATED ?? "";
const words = () => randomBytes(32).toString("base64url");

/** The page of the application, whatever its address. */
async function serve(context: BrowserContext, host: string) {
  await context.route(
    (url) => url.hostname === host,
    (route) => route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Application</title><h1>Application</h1>" }),
  );
}

/** What the application sends the browser to. */
function authorization(id: string, host: string, more: Record<string, string> = {}) {
  const verifier = words();
  const state = words();
  const nonce = words();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: id,
    redirect_uri: `https://${host}/cb`,
    scope: "openid",
    state,
    nonce,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    ...more,
  });
  return { url: `/api/v1/federation/oidc/authorize?${query.toString()}`, verifier, state, nonce };
}

async function returned(page: Page, host: string): Promise<URLSearchParams> {
  await page.waitForURL((url) => url.hostname === host && url.pathname === "/cb");
  return new URL(page.url()).searchParams;
}

test("fédération : entrer dans une application, puis choisir son compte", async ({ context, page, request }, info) => {
  test.skip(dir === "", "pas d'application déclarée");
  await watch(context, page);
  await serve(context, "wiki.example");
  await serve(context, "forge.example");
  const client = (name: string) =>
    JSON.parse(readFileSync(`${dir}/${name}.json`, "utf8")) as { id: string; secret: string };
  const wiki = client("wiki");
  const user = userFor(info, 42);

  // From the application, nobody signed in: the portal asks who it is,
  // then goes back by itself, since there is one account.
  const first = authorization(wiki.id, "wiki.example");
  await page.goto(first.url);
  await login(page, user);
  const answer = await returned(page, "wiki.example");
  expect(answer.get("state")).toBe(first.state);
  const exchange = () =>
    request.post(`${origin}/api/v1/federation/oidc/token`, {
      headers: { authorization: `Basic ${Buffer.from(`${wiki.id}:${wiki.secret}`).toString("base64")}` },
      form: {
        grant_type: "authorization_code",
        code: answer.get("code") ?? "",
        redirect_uri: "https://wiki.example/cb",
        code_verifier: first.verifier,
      },
    });
  const token = await exchange();
  expect(token.status()).toBe(200);
  const { id_token: assertion } = (await token.json()) as { id_token: string };
  const claims = JSON.parse(Buffer.from(assertion.split(".")[1] ?? "", "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  expect(claims).toMatchObject({ iss: origin, aud: wiki.id, nonce: first.nonce });
  // Once only.
  expect((await exchange()).status()).toBe(400);

  // Two accounts: the person chooses.
  const forge = client("forge");
  const second = authorization(forge.id, "forge.example");
  await page.goto(second.url);
  await expect(page.getByRole("heading", { name: "Entrer dans forge-e2e" })).toBeVisible();
  await axe(page);
  await page.getByRole("button", { name: "auteur", exact: true }).click();
  expect((await returned(page, "forge.example")).get("code")).not.toBeNull();

  // Or goes back without entering.
  await page.goto(authorization(forge.id, "forge.example").url);
  await page.getByRole("button", { name: "Revenir sans entrer" }).click();
  expect((await returned(page, "forge.example")).get("error")).toBe("access_denied");

  // An address the application never declared: refused in the portal.
  await page.goto(authorization(wiki.id, "wiki.example", { redirect_uri: "https://ailleurs.example/cb" }).url);
  await expect(page.getByRole("heading", { name: "Entrée refusée" })).toBeVisible();
  await axe(page);

  // From the catalogue: the application itself opens, in a new tab.
  await page.goto("/");
  await expect(home(page)).toBeVisible();
  const opened = context.waitForEvent("page");
  await enter(page, "wiki-e2e");
  const app = await opened;
  await app.waitForURL("https://wiki.example/");
  expect(await app.evaluate(() => window.opener === null && document.referrer === "")).toBe(true);
  await expect(tile(page, "wiki-e2e")).toBeVisible();
  // Whether a session is open is asked first: nobody was signed in (401).
  await clean(page, [/401/]);
});

test("fédération : entrer dans une application par SAML 2.0", async ({ context, page }, info) => {
  test.skip(dir === "", "pas d'application déclarée");
  await watch(context, page);
  await serve(context, "gallery.example");
  const entity = "https://gallery.example/saml";
  const acs = "https://gallery.example/acs";
  const ask = (id: string) => {
    const xml =
      `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"` +
      ` xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0"` +
      ` IssueInstant="${new Date().toISOString()}" Destination="${origin}/api/v1/federation/saml/sso"` +
      ` AssertionConsumerServiceURL="${acs}"><saml:Issuer>${entity}</saml:Issuer></samlp:AuthnRequest>`;
    const query = new URLSearchParams({
      SAMLRequest: deflateRawSync(Buffer.from(xml)).toString("base64"),
      RelayState: "/album?a=1&b=2",
    });
    return `/api/v1/federation/saml/sso?${query.toString()}`;
  };
  const posted = async (go: () => Promise<unknown>) => {
    const answer = page.waitForRequest((r) => r.url() === acs && r.method() === "POST");
    await go();
    const fields = new URLSearchParams((await answer).postData() ?? "");
    await page.waitForURL(acs);
    expect(fields.get("RelayState")).toBe("/album?a=1&b=2");
    return Buffer.from(fields.get("SAMLResponse") ?? "", "base64").toString("utf8");
  };

  // Nobody signed in: the portal asks, then the page of the answer posts
  // itself to the application.
  await page.goto(ask("_e2e1"));
  const response = await posted(() => login(page, userFor(info, 43)));
  expect(response).toContain('InResponseTo="_e2e1"');
  expect(response).toContain(">lecteur</saml:NameID>");
  expect(response).toContain(`<saml:Audience>${entity}</saml:Audience>`);
  expect(response).toContain("<ds:SignatureValue>");
  // Signed in already: straight there.
  const again = await posted(() => page.goto(ask("_e2e2")));
  expect(again).toContain('InResponseTo="_e2e2"');
  await clean(page, [/401/]);
});
