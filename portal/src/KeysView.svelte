<script lang="ts">
  // The security keys of the user (WebAuthn, ADR-0021): list, registration
  // and removal. Adding or removing a key needs an authentication of less
  // than five minutes (WEB-E007, WEB-E011): asked again (Reauth), then the
  // change is retried once. A key adds to the TOTP code, never replaces it.
  import { onMount, tick } from "svelte";
  import { addKey, keys, needsFreshAuthentication, removeKey } from "./api";
  import type { KeyItem, SessionInfo } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import Reauth from "./Reauth.svelte";
  import { supported } from "./webauthn";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  let list = $state<KeyItem[] | null>(null);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<string | null>(null);
  let name = $state("");
  let pending = $state<{ action: () => Promise<void>; done: Key } | null>(null);
  const available = supported();

  async function load() {
    loading = true;
    try {
      list = await keys();
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(load);

  async function run(action: () => Promise<void>, message: Key): Promise<boolean> {
    busy = true;
    error = null;
    done = null;
    try {
      await action();
      done = t(message);
      await load();
      return true;
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { action, done: message };
        return false;
      }
      error = onFailure(e);
      return false;
    } finally {
      busy = false;
    }
  }

  async function confirmed() {
    if (pending === null) {
      return;
    }
    const { action, done: message } = pending;
    pending = null;
    if (await run(action, message)) {
      name = "";
    }
    await tick();
    document.getElementById("keys-result")?.focus();
  }

  async function add(event: SubmitEvent) {
    event.preventDefault();
    const label = name.trim();
    if (await run(() => addKey(label), "keys.done.added")) {
      name = "";
    }
  }

  async function remove(key: KeyItem) {
    // Focus on the result, unless a recent authentication is asked first.
    if (await run(() => removeKey(key.id), "keys.done.removed")) {
      await tick();
      document.getElementById("keys-result")?.focus();
    }
  }
</script>

<section class="page keys" aria-labelledby="titre-keys">
  <h1 id="titre-keys" tabindex="-1">{t("keys.title")}</h1>
  <p>{t("keys.intro")}</p>

  <p id="keys-result" class="status" role="status" tabindex="-1">{done ?? ""}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}

  {#if pending}
    <Reauth
      {session}
      onDone={confirmed}
      onCancel={() => {
        pending = null;
      }}
      {onFailure}
    />
  {/if}

  {#if list === null}
    <p class="status">{loading ? t("keys.loading") : ""}</p>
  {:else if list.length === 0}
    <p class="empty">{t("keys.empty")}</p>
  {:else}
    <div class="table-wrap">
      <table>
        <caption>{t("keys.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("keys.name")}</th>
            <th scope="col">{t("keys.algorithm")}</th>
            <th scope="col">{t("keys.created")}</th>
            <th scope="col">{t("keys.lastUsed")}</th>
            <th scope="col"><span class="visually-hidden">{t("keys.actions")}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each list as key (key.id)}
            <tr>
              <th scope="row">{key.name}</th>
              <td class="mono">{key.algorithm}</td>
              <td>{formatDate(key.created_at)}</td>
              <td>{key.last_used_at === null ? t("keys.never") : formatDate(key.last_used_at)}</td>
              <td>
                <button
                  type="button"
                  class="secondary inline"
                  onclick={() => remove(key)}
                  disabled={busy}
                  aria-label={t("keys.removeOne", { name: key.name })}
                >
                  {t("keys.remove")}
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if available}
    <form class="card" aria-labelledby="titre-key-add" onsubmit={add}>
      <h2 id="titre-key-add">{t("keys.add")}</h2>
      <div class="field">
        <label for="key-name">{t("keys.name")}</label>
        <input
          id="key-name"
          required
          maxlength="64"
          autocomplete="off"
          bind:value={name}
          aria-describedby="key-name-aide"
        />
        <p id="key-name-aide" class="hint">{t("keys.nameHint")}</p>
      </div>
      <div class="actions">
        <button type="submit" class="inline" disabled={busy}>{t("keys.register")}</button>
      </div>
    </form>
  {:else}
    <p class="hint">{t("keys.unsupported")}</p>
  {/if}
</section>
