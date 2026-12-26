<script lang="ts">
  // The account of the user (ADR-0037): the security keys (WebAuthn,
  // ADR-0021), the display, the authorisation of a computer, and the doors
  // of the roles admin and audit. Adding or removing a key needs an
  // authentication of less than five minutes (WEB-E007, WEB-E011): asked
  // again (Reauth), then the change is retried once.
  import { onMount, tick } from "svelte";
  import { addKey, keys, needsFreshAuthentication, removeKey } from "./api";
  import type { KeyItem, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Segmented from "./Segmented.svelte";
  import { formatWhen, lang, setLang, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { keyboardChoice, screenReader, setKeyboardChoice, setScreenReader, setTheme, theme } from "./prefs.svelte";
  import { LAYOUTS, detectLayout } from "./rdp/layouts";
  import { supported } from "./webauthn";

  interface Props {
    session: SessionInfo;
    admin: boolean;
    audit: boolean;
    onSignOut: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, admin, audit, onSignOut, onFailure }: Props = $props();

  let list = $state<KeyItem[] | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  let name = $state("");
  let pending = $state<{ action: () => Promise<void>; done: Key } | null>(null);
  const available = supported();

  async function load() {
    try {
      list = await keys();
    } catch (e) {
      error = onFailure(e);
    }
  }

  // What « automatic » gives in this browser, said in the list.
  let detected = $state<number | null>(null);
  const layoutName = (layout: number) => t(`layout.${layout.toString(16)}` as Key);

  onMount(() => {
    void load();
    void detectLayout().then((layout) => {
      detected = layout;
    });
  });

  async function run(action: () => Promise<void>, message: Key) {
    busy = true;
    error = null;
    try {
      await action();
      done = t(message);
      name = "";
      await load();
      await tick();
      document.getElementById("keys-result")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { action, done: message };
        return;
      }
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  async function confirmed() {
    if (pending !== null) {
      const { action, done: message } = pending;
      pending = null;
      await run(action, message);
    }
  }

  function add(event: SubmitEvent) {
    event.preventDefault();
    const label = name.trim();
    void run(() => addKey(label), "keys.done.added");
  }
</script>

{#if pending}
  <ReauthDialog {session} onDone={confirmed} onCancel={() => (pending = null)} {onFailure} />
{/if}

<div class="heading">
  <div>
    <h1 id="titre-account" tabindex="-1">{session.display_name}</h1>
    <p class="lead">
      {t("account.intro", { username: session.username, until: formatWhen(session.expires_at) })}
    </p>
  </div>
  <button type="button" class="secondary" onclick={onSignOut}>{t("app.signOut")}</button>
</div>

{#if admin || audit}
  <div class="doors">
    {#if admin}
      <a class="door" href="#people">
        <span><strong>{t("title.admin")}</strong><span>{t("account.admin")}</span></span><Icon name="out" />
      </a>
    {/if}
    {#if audit}
      <a class="door" href="#audit">
        <span><strong>{t("title.audit")}</strong><span>{t("account.audit")}</span></span><Icon name="out" />
      </a>
    {/if}
  </div>
{/if}

<div class="cards">
  <section class="card" aria-labelledby="titre-keys">
    <h2 id="titre-keys">{t("keys.title")}</h2>
    <p class="muted">{t("keys.intro")}</p>
    <p id="keys-result" class={done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{done}</p>
    {#if error}<ErrorNote code={error} />{/if}
    {#if list === null}
      <p class="muted">{error === null ? t("keys.loading") : ""}</p>
    {:else if list.length === 0}
      <p>{t("keys.empty")}</p>
    {:else}
      <ul class="rows">
        {#each list as key (key.id)}
          <li>
            <Icon name="key" />
            <span class="row-text">
              <strong>{key.name}</strong>
              <span class="muted">
                {key.last_used_at === null
                  ? t("keys.never")
                  : t("keys.lastUsed", { when: formatWhen(key.last_used_at) })}
              </span>
            </span>
            <button
              type="button"
              class="secondary"
              onclick={() => run(() => removeKey(key.id), "keys.done.removed")}
              disabled={busy}
              aria-label={t("keys.removeOne", { name: key.name })}>{t("keys.remove")}</button
            >
          </li>
        {/each}
      </ul>
    {/if}
    {#if available}
      <form onsubmit={add}>
        <div class="field">
          <label for="key-name">{t("keys.name")}</label>
          <input id="key-name" required maxlength="64" autocomplete="off" placeholder={t("keys.nameHint")} bind:value={name} />
        </div>
        <button type="submit" disabled={busy}><Icon name="key" />{t("keys.register")}</button>
      </form>
    {:else}
      <p class="hint">{t("keys.unsupported")}</p>
    {/if}
  </section>

  <div class="stack">
    <section class="card" aria-labelledby="titre-display">
      <h2 id="titre-display">{t("app.preferences")}</h2>
      <Segmented
        legend={t("app.theme")}
        name="theme"
        value={theme()}
        options={[
          { value: "system", label: t("app.theme.system") },
          { value: "light", label: t("app.theme.light") },
          { value: "dark", label: t("app.theme.dark") },
        ]}
        onChange={setTheme}
      />
      <Segmented
        legend={t("app.language")}
        name="lang"
        value={lang()}
        options={[
          { value: "fr", label: "Français", lang: "fr" },
          { value: "en", label: "English", lang: "en" },
        ]}
        onChange={setLang}
      />
      <label class="switch">
        <span>{t("account.screenReader")}</span>
        <input type="checkbox" checked={screenReader()} onchange={(e) => setScreenReader(e.currentTarget.checked)} />
      </label>
      <div class="field">
        <label for="keyboard">{t("account.keyboard")}</label>
        <select
          id="keyboard"
          aria-describedby="keyboard-hint"
          value={keyboardChoice() === null ? "" : String(keyboardChoice())}
          onchange={(e) => setKeyboardChoice(e.currentTarget.value === "" ? null : Number(e.currentTarget.value))}
        >
          <option value="">
            {detected === null
              ? t("account.keyboardAuto")
              : t("account.keyboardFound", { layout: layoutName(detected) })}
          </option>
          {#each LAYOUTS as layout (layout)}
            <option value={String(layout)}>{layoutName(layout)}</option>
          {/each}
          <option value="0">{layoutName(0)}</option>
        </select>
        <p id="keyboard-hint" class="hint">{t("account.keyboardHint")}</p>
      </div>
    </section>
    <section class="card" aria-labelledby="titre-own">
      <h2 id="titre-own">{t("account.own")}</h2>
      <p class="muted">{t("account.ownIntro")}</p>
      <div class="actions"><a class="button secondary" href="#device">{t("account.device")}</a></div>
    </section>
  </div>
</div>
