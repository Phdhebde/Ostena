<script lang="ts">
  // One destination of the alerts (ADR-0066): new or in place. An address
  // that is a secret, a password and a key are never shown again.
  import { onMount, tick } from "svelte";
  import { changeOf, draftOf, KINDS, newKey, secretAgain, TOPICS } from "./alerts";
  import type { Draft } from "./alerts";
  import { alerts } from "./api";
  import type { AlertDestination, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";
  import { keepTitle } from "./focus";
  import { lang, t } from "./i18n.svelte";

  interface Props {
    /** The destination, `new` for one more. */
    id: string;
    session: SessionInfo;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let old = $state.raw<AlertDestination | null>(null);
  let draft = $state<Draft>(draftOf(null, lang()));
  let system = $state(true);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  let deleting = $state(false);
  const fresh = $derived(id === "new");
  const gone = $derived(!fresh && old === null);
  const again = $derived(secretAgain(draft, old));
  const change = $derived(changeOf(draft, old));

  onMount(async () => {
    try {
      const list = await alerts.list();
      await keepTitle("titre-alerts", () => {
        system = list.system_authorities;
        old = list.destinations.find((d) => d.id === id) ?? null;
        draft = draftOf(old, lang());
        draft.own = draft.own || !system;
        loaded = true;
      });
    } catch (e) {
      error = onFailure(e);
    }
  });

  function leave(text: string) {
    onSaid(text);
    window.location.hash = "#alerts";
  }
  function save(event: SubmitEvent) {
    event.preventDefault();
    const [kind, sent] = [draft.kind, change];
    void changes.run(async () => {
      if (old === null) {
        await alerts.add(kind, sent);
      } else {
        await alerts.set(old.id, sent);
      }
      leave(t(old === null ? "alerts.added" : "alerts.changed", { name: sent.settings.name }));
    });
  }
  async function askDelete() {
    deleting = true;
    await tick();
    dialog?.showModal();
  }
  function remove() {
    dialog?.close();
    const one = old;
    if (one !== null) {
      void changes.run(async () => {
        await alerts.remove(one.id);
        leave(t("alerts.deleted", { name: one.settings.name }));
      });
    }
  }
</script>

{#snippet text(name: "sender" | "login" | "name", key: "alerts.sender" | "alerts.login" | "alerts.name", most: number, required: boolean, hint: string)}
  <div class="field">
    <label for={`alert-${name}`}>{t(key)}</label>
    <input
      id={`alert-${name}`}
      type={name === "sender" ? "email" : "text"}
      {required}
      maxlength={most}
      autocomplete="off"
      autocapitalize="none"
      spellcheck="false"
      bind:value={draft[name]}
      aria-invalid={changes.wrong(name)}
      aria-describedby={hint === "" ? undefined : `alert-${name}-aide`}
    />
    {#if hint !== ""}<p id={`alert-${name}-aide`} class="hint">{hint}</p>{/if}
  </div>
{/snippet}

<section class="stack" aria-labelledby="titre-alerts">
  <a class="back" href="#alerts"><Icon name="back" />{t("title.alerts")}</a>
  <h1 id="titre-alerts" tabindex="-1">{fresh ? t("alerts.new") : (old?.settings.name ?? t("title.alerts"))}</h1>
  {#if error}<ErrorNote code={error} />{/if}
  {#if !loaded}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if gone}
    <p class="lead">{t("alerts.gone")}</p>
  {:else}
    <form class="stack alert-form" onsubmit={save}>
      <div class="give-columns">
        <section class="card" aria-labelledby="titre-alert-where">
          <h2 id="titre-alert-where">{t("alerts.where")}</h2>
          {#if fresh}
            <Segmented
              legend={t("alerts.kind")}
              name="alert-kind"
              value={draft.kind}
              options={KINDS.map((value) => ({ value, label: t(`alerts.kind.${value}`) }))}
              onChange={(kind) => (draft.kind = kind)}
            />
          {/if}
          <p class="hint">{t(`alerts.kind.${draft.kind}.how`)}</p>
          {@render text("name", "alerts.name", 128, true, "")}
          <div class="field">
            <label for="alert-address">{t(draft.kind === "email" ? "alerts.server" : "alerts.url")}</label>
            <input
              id="alert-address"
              class="mono"
              required={fresh || draft.kind === "email"}
              maxlength="2048"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              placeholder={draft.kind === "email" ? "smtp.exemple.fr:587" : fresh ? "https://" : t("alerts.kept")}
              bind:value={draft.address}
              aria-invalid={changes.wrong("address")}
              aria-describedby={draft.kind === "email" ? undefined : "alert-address-aide"}
            />
            {#if draft.kind !== "email"}<p id="alert-address-aide" class="hint">{t("alerts.urlHint")}</p>{/if}
          </div>
          {#if draft.kind === "email"}
            <Segmented
              legend={t("alerts.security")}
              name="alert-security"
              value={draft.security}
              options={[
                { value: "starttls", label: "STARTTLS (587, 25)" },
                { value: "tls", label: "TLS (465)" },
              ]}
              onChange={(security) => (draft.security = security)}
            />
            {@render text("sender", "alerts.sender", 254, true, "")}
            <div class="field">
              <label for="alert-recipients">{t("alerts.recipients")}</label>
              <textarea
                id="alert-recipients"
                required
                rows="3"
                maxlength="6000"
                spellcheck="false"
                bind:value={draft.recipients}
                aria-invalid={changes.wrong("recipients")}
                aria-describedby="alert-recipients-aide"
              ></textarea>
              <p id="alert-recipients-aide" class="hint">{t("alerts.recipientsHint")}</p>
            </div>
            {@render text("login", "alerts.login", 256, false, t("alerts.loginHint"))}
            {#if draft.login.trim() !== ""}
              <div class="field">
                <label for="alert-secret">{t("alerts.password")}</label>
                <input
                  id="alert-secret"
                  type="password"
                  required={again}
                  maxlength="512"
                  autocomplete="new-password"
                  placeholder={again ? "" : t("alerts.kept")}
                  bind:value={draft.secret}
                  aria-invalid={changes.wrong("secret")}
                />
                {#if again && old?.has_secret}<p class="hint">{t("alerts.passwordAgain")}</p>{/if}
              </div>
            {/if}
          {:else if draft.kind === "webhook"}
            <div class="roles">
              <label
                ><input type="checkbox" bind:checked={draft.signed} onchange={() => (draft.secret = draft.signed && !old?.has_secret ? newKey() : "")} /><span
                  >{t("alerts.sign")}<br /><span class="hint">{t("alerts.signHint")}</span></span
                ></label
              >
            </div>
            {#if draft.signed}
              <div class="field">
                <label for="alert-secret">{t("alerts.key")}</label>
                <input
                  id="alert-secret"
                  class="mono"
                  required={old?.has_secret !== true}
                  maxlength="64"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder={old?.has_secret ? t("alerts.kept") : ""}
                  bind:value={draft.secret}
                  aria-invalid={changes.wrong("secret")}
                  aria-describedby="alert-secret-aide"
                />
                <p id="alert-secret-aide" class="hint">{t("alerts.keyHint")}</p>
              </div>
            {/if}
          {/if}
          <details class="more" open={draft.classicTls || (draft.own && !system) || changes.field === "authority"}>
            <summary>{t("alerts.trust")}</summary>
            <div class="roles">
              <label
                ><input type="checkbox" bind:checked={draft.classicTls} /><span
                  >{t("alerts.classic")}<br /><span class="hint">{t("alerts.classicHint")}</span></span
                ></label
              >
              <label
                ><input type="checkbox" bind:checked={draft.own} disabled={!system} /><span
                  >{t("alerts.own")}<br /><span class="hint">{t(system ? "alerts.ownHint" : "alerts.ownNeeded")}</span></span
                ></label
              >
            </div>
            {#if draft.own}
              <div class="field">
                <label for="alert-authority">{t("alerts.authority")}</label>
                <textarea
                  id="alert-authority"
                  class="mono"
                  rows="4"
                  maxlength="32768"
                  required={old?.has_authority !== true}
                  spellcheck="false"
                  placeholder={old?.has_authority ? t("alerts.kept") : "-----BEGIN CERTIFICATE-----"}
                  bind:value={draft.authority}
                  aria-invalid={changes.wrong("authority")}
                ></textarea>
              </div>
            {/if}
          </details>
        </section>
        <section class="card" aria-labelledby="titre-alert-what">
          <h2 id="titre-alert-what">{t("alerts.what")}</h2>
          <fieldset class="roles">
            <legend class="visually-hidden">{t("alerts.what")}</legend>
            {#each TOPICS as topic (topic)}
              <label
                ><input type="checkbox" value={topic} bind:group={draft.topics} /><span
                  >{t(`alerts.topic.${topic}`)}<br /><span class="hint">{t(`alerts.topic.${topic}.when`)}</span></span
                ></label
              >
            {/each}
          </fieldset>
          <label class="switch"
            ><span>{t("alerts.names")}<br /><span class="hint">{t("alerts.namesHint")}</span></span><input
              type="checkbox"
              role="switch"
              bind:checked={draft.withNames}
            /></label
          >
          <Segmented
            legend={t("alerts.language")}
            name="alert-language"
            value={draft.language}
            options={[
              { value: "fr", label: "Français", lang: "fr" },
              { value: "en", label: "English", lang: "en" },
            ]}
            onChange={(value) => (draft.language = value)}
          />
          <label class="switch"
            ><span>{t("alerts.enabled")}<br /><span class="hint">{t("alerts.enabledHint")}</span></span><input
              type="checkbox"
              role="switch"
              bind:checked={draft.enabled}
            /></label
          >
        </section>
      </div>
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy || draft.topics.length === 0}>{t(fresh ? "alerts.add" : "alerts.save")}</button>
        <a class="button secondary" href="#alerts">{t("common.cancel")}</a>
        {#if !fresh}
          <button type="button" class="secondary risky" disabled={changes.busy} onclick={() => void askDelete()}>{t("alerts.delete")}</button>
        {/if}
      </div>
    </form>
  {/if}
</section>

{#if deleting && old !== null}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-supprimer" onclose={() => (deleting = false)}>
    <h2 id="titre-supprimer">{t("alerts.deleteTitle", { name: old.settings.name })}</h2>
    <p>{t("alerts.deleteIntro")}</p>
    <button type="button" class="wide" onclick={remove}>{t("alerts.delete")}</button>
    <button type="button" class="link" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}
