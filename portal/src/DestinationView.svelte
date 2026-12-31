<script lang="ts">
  // One destination (ADR-0054): what it is, its accounts, its end. A change
  // applies to the next sessions; disabling it ends the open ones.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { admin, destinations } from "./api";
  import type { Destination, DestinationAccount, DestinationDetail, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import CustodyDialog from "./CustodyDialog.svelte";
  import DestinationForm from "./DestinationForm.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import FarmCard from "./FarmCard.svelte";
  import Here from "./Here.svelte";
  import Icon from "./Icon.svelte";
  import { draftOf, emptyDraft, settingsOf } from "./destinations";
  import { keepTitle } from "./focus";
  import { formatDate, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    id: string;
    session: SessionInfo;
    /** What was just done, told once. */
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, said, onSaid, onFailure }: Props = $props();
  const changing = $derived(may(session, "machines.change"));
  const keeps = $derived(may(session, "machines.accounts"));
  const changes = new Changes((e) => onFailure(e));

  let one = $state.raw<Destination | null>(null);
  let gateways = $state.raw<string[]>([]);
  let memberships = $state.raw<DestinationDetail["memberships"]>([]);
  let error = $state<string | null>(null);
  let draft = $state(emptyDraft());
  let account = $state("");
  /** The account whose keeper is being chosen. */
  let keeping = $state.raw<DestinationAccount | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  let asked = $state<"disable" | "delete">("disable");
  type Place = "settings" | "accounts" | "state" | "end";
  let place = $state<Place>("settings");

  const label = $derived(one === null ? "" : (one.settings.display_name ?? one.name));
  /** The key of the gateways opens the accounts whose secret they keep. */
  const tested = $derived(one?.accounts.find((a) => a.custody === "local" && a.disabled !== true)?.name);

  /** Reads the destination, and fills its form again if it was the one
   *  saved: what is being typed there stays otherwise. */
  async function load(form: boolean) {
    const read = await destinations.page(id);
    await keepTitle("titre-admin", () => {
      one = read.destination;
      gateways = read.groups;
      memberships = read.memberships;
      error = null;
      if (form) {
        draft = draftOf(read.destination.settings);
      }
    });
  }
  onMount(() => {
    changes.done = said;
    onSaid("");
    load(true).catch((e: unknown) => (error = onFailure(e)));
  });

  async function run(at: Place, change: () => Promise<void>, message: Key) {
    place = at;
    await changes.run(async () => {
      await change();
      await load(at === "settings");
      changes.done = t(message);
      await tick();
      document.getElementById("admin-result")?.focus();
    });
  }
  function save(event: SubmitEvent) {
    event.preventDefault();
    if (one === null) {
      return;
    }
    const { display_name: _, ...rest } = one.settings;
    const typed = draft.label.trim();
    // An application that trusts Ostena: only its name changes here.
    const settings = one.federated ? { ...rest, ...(typed === "" ? {} : { display_name: typed }) } : settingsOf(draft);
    void run("settings", () => destinations.change(id, settings), "destinations.saved");
  }
  function addAccount(event: SubmitEvent) {
    event.preventDefault();
    const resource = one?.name ?? "";
    const typed = account.trim();
    void run(
      "accounts",
      async () => {
        await admin.addAccount({ resource, account: typed });
        account = "";
      },
      "admin.done.account",
    );
  }
  function toggle(a: DestinationAccount) {
    const on = a.disabled === true;
    void run("accounts", () => destinations.setAccount(id, a.name, on), on ? "destinations.accountOn" : "destinations.accountOff");
  }
  const enable = () => void run("state", () => destinations.enable(id), "destinations.enabled");
  async function ask(what: "disable" | "delete") {
    asked = what;
    await tick();
    dialog?.showModal();
  }
  function confirmed(event: SubmitEvent) {
    event.preventDefault();
    dialog?.close();
    if (asked === "disable") {
      void run("end", () => destinations.disable(id), "destinations.disabled");
      return;
    }
    place = "end";
    void changes.run(async () => {
      await destinations.remove(id);
      onSaid(t("destinations.deleted", { name: label }));
      window.location.hash = "#admin";
    });
  }
  const groupsOf = (name: string) => memberships.filter((g) => g.accounts.includes(name)).map((g) => g.name);
</script>

{#snippet notes(at: Place)}
  {#if place === at}<ChangeNotes {changes} {session} {onFailure} />{/if}
{/snippet}

<section class="stack" aria-labelledby="titre-admin">
  <Here name={one === null ? null : label} />
  <div class="heading">
    <h1 id="titre-admin" tabindex="-1">{one === null ? t("admin.resources") : label}</h1>
    {#if one !== null}
      <div class="actions">
        {#if may(session, "journal.read")}
          <a class="button secondary" href={`#journal/${encodeURIComponent(one.name)}`}>{t("journal.history")}</a>
        {/if}
        {#if one.disabled_at === undefined && may(session, "accesses.give")}
          <a class="button" href={`#rights/new:::${one.name}`}><Icon name="plus" />{t("rights.give")}</a>
        {/if}
      </div>
    {/if}
  </div>
  <p id="admin-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if one === null}
    {#if error === null}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    {@const d = one}
    <p class="mono muted">{d.name}</p>
    {#if d.disabled_at !== undefined}
      <div class="advice">
        <Icon name="pause" />
        <div>
          <p>{t("destinations.offSince", { date: formatDate(d.disabled_at) })}</p>
          <div><button type="button" class="secondary" disabled={changes.busy || !may(session, "machines.change")} onclick={enable}>{t("destinations.enable")}</button></div>
        </div>
      </div>
    {/if}
    {@render notes("state")}

    <section class="card" aria-labelledby="titre-comptes">
      <div>
        <h2 id="titre-comptes">{t("admin.accounts")}</h2>
        <p class="muted">{t("destinations.accountsIntro")}</p>
      </div>
      {#if d.accounts.length === 0}
        <p>{t("destinations.accountsNone")}</p>
      {:else}
        <ul class="rows">
          {#each d.accounts as a (a.name)}
            <li>
              <span class="row-text">
                <strong class="mono">{a.name}</strong>
                <span class="muted small"
                  >{t(`destinations.custody.${a.custody}`)}{#if groupsOf(a.name).length > 0}. {t("destinations.inGroups", {
                      names: groupsOf(a.name).join(", "),
                    })}{/if}</span
                >
              </span>
              {#if a.disabled}<span class="chip bad">{t("destinations.accountIsOff")}</span>{/if}
              {#if keeps}<button
                type="button"
                class="secondary"
                disabled={changes.busy}
                aria-label={t("custody.openLabel", { name: a.name })}
                onclick={() => (keeping = a)}>{t("custody.open")}</button
              >
              <button
                type="button"
                class="secondary"
                disabled={changes.busy}
                aria-label={t(a.disabled ? "destinations.enableLabel" : "destinations.disableLabel", { name: a.name })}
                onclick={() => toggle(a)}>{t(a.disabled ? "destinations.enable" : "destinations.disable")}</button
              >{/if}
            </li>
          {/each}
        </ul>
      {/if}
      {#if keeps}<form class="inline" onsubmit={addAccount}>
        <div class="field">
          <label for="account-name">{t("admin.addAccount")}</label>
          <input
            id="account-name"
            class="mono"
            required
            maxlength="256"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            bind:value={account}
            aria-invalid={changes.wrong("account")}
          />
        </div>
        <button type="submit" class="secondary" disabled={changes.busy}><Icon name="plus" />{t("admin.addAccountAction")}</button>
      </form>{/if}
      {@render notes("accounts")}
    </section>

    <form class="card" aria-labelledby="titre-reglages" onsubmit={save}>
      <div>
        <h2 id="titre-reglages">{t("destinations.settings")}</h2>
        <p class="muted">{t(d.federated ? "destinations.federatedHint" : "destinations.settingsHint")}</p>
      </div>
      <div class="field">
        <label for="destination-label">{t("admin.display")}</label>
        <input
          id="destination-label"
          maxlength="64"
          autocomplete="off"
          placeholder={d.name}
          bind:value={draft.label}
          disabled={!changing}
          aria-invalid={changes.wrong("display_name")}
          aria-describedby="destination-label-aide"
        />
        <p id="destination-label-aide" class="hint">{t("admin.displayHint")}</p>
      </div>
      {#if !d.federated}
        <fieldset class="as-is" disabled={!changing}>
          <DestinationForm bind:draft {gateways} {changes} account={tested} {onFailure} />
        </fieldset>
      {/if}
      {@render notes("settings")}
      <div class="actions" hidden={!changing}>
        <button type="submit" disabled={changes.busy || (!d.federated && draft.serves.length === 0)}>{t("destinations.save")}</button>
      </div>
    </form>

    {#if d.disabled_at === undefined && d.settings.rdp !== undefined && d.settings.rdp.mode !== "entra" && (changing || d.farm_hosts)}
      <!-- The rules of its hosts follow the settings: read again with them. -->
      {#key d.settings}<FarmCard {id} settings={d.settings} {changing} {session} {onFailure} />{/key}
    {/if}

    <section class="card" aria-labelledby="titre-fin" hidden={!changing}>
      <h2 id="titre-fin">{t("destinations.end")}</h2>
      <p class="muted">{t("destinations.endHint")}</p>
      {@render notes("end")}
      <div class="actions">
        {#if d.disabled_at === undefined}
          <button type="button" class="secondary" disabled={changes.busy} onclick={() => void ask("disable")}>{t("destinations.disable")}</button>
        {/if}
        <button type="button" class="link" disabled={changes.busy} onclick={() => void ask("delete")}>{t("destinations.delete")}</button>
      </div>
    </section>
  {/if}
</section>

{#if one !== null && keeping !== null}
  {@const a = keeping}
  <CustodyDialog
    destination={one}
    account={a}
    onChoose={(custody) => void run("accounts", () => destinations.setCustody(id, a.name, custody), `custody.done.${custody}`)}
    onClose={() => (keeping = null)}
    {onFailure}
  />
{/if}

<dialog class="confirm" bind:this={dialog} aria-labelledby="titre-confirmer">
  <form onsubmit={confirmed}>
    <h2 id="titre-confirmer">{t(`destinations.${asked}Title`, { name: label })}</h2>
    <p>{t(`destinations.${asked}Why`)}</p>
    <button type="submit" class="wide">{t(`destinations.${asked}`)}</button>
    <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
  </form>
</dialog>
