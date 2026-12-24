<script lang="ts">
  // The accounts kept at the vault and where they stand (ADR-0038), for the
  // role admin: what needs someone first. The page changes nothing: a
  // rotation or an incident is handled on the vault, by its own
  // administrator. Nothing here says anything of a value.
  import { onMount } from "svelte";
  import { vault } from "./api";
  import type { VaultAccountList } from "./api";
  import { TONES, byNeed, standingOf, toHandle } from "./checkouts";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { nameOf, plain, techOf } from "./targets";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  let list = $state<VaultAccountList | null>(null);
  let error = $state<string | null>(null);
  let query = $state("");
  let found = $derived(
    byNeed(list?.accounts ?? []).filter((a) => plain(`${nameOf(a)} ${techOf(a)}`).includes(plain(query.trim()))),
  );
  let waiting = $derived(toHandle(list?.accounts ?? []));

  async function load() {
    error = null;
    try {
      list = await vault.accounts();
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(load);
</script>

<div class="admin">
  <section class="admin-list" aria-labelledby="titre-vault">
    <div class="heading">
      <h1 id="titre-vault" tabindex="-1">{t("title.vault")}</h1>
      <button type="button" class="secondary" onclick={() => void load()}>{t("vault.refresh")}</button>
    </div>
    {#if error}<ErrorNote code={error} />{/if}
    {#if list === null}
      <p class="muted">{error === null ? t("vault.loading") : ""}</p>
    {:else if !list.configured}
      <p class="lead">{t("vault.notConfigured")}</p>
    {:else}
      {#if list.unavailable !== undefined}
        <div class="flash bad" role="alert"><p>{t("vault.unavailable")} <span class="code">({list.unavailable})</span></p></div>
      {:else if list.accounts.length > 0}
        <p class="lead" role="status">
          {waiting === 0 ? t("vault.allWell") : t("vault.toHandle", { count: waiting })}
        </p>
      {/if}
      {#if list.accounts.length === 0}
        <p>{t("vault.empty")}</p>
      {:else}
        <div class="search">
          <label for="vault-search" class="visually-hidden">{t("vault.search")}</label>
          <Icon name="search" />
          <input id="vault-search" type="search" maxlength="64" placeholder={t("vault.search")} bind:value={query} />
        </div>
        {#if found.length === 0}<p>{t("admin.noMatch")}</p>{/if}
        <ul class="lines">
          {#each found as a (techOf(a))}
            {@const standing = standingOf(a)}
            {@const s = a.state}
            <li class="line">
              <div class="line-text">
                <h2 class="line-name">{nameOf(a)}</h2>
                <p class="mono muted">{techOf(a)}</p>
                {#if standing !== "ready" && standing !== "unknown"}
                  <p>{t(`vault.why.${standing}` as Key, { count: s?.failures ?? 0 })}</p>
                {/if}
                {#if s !== undefined && s.status !== "absent" && s.status !== "altered"}
                  <p class="muted">
                    {#if s.certificate}
                      {t("vault.certificate")}
                    {:else if !s.rotation}
                      {t("vault.noRotation")}
                    {:else}
                      {s.every_days === undefined
                        ? t("vault.rotation")
                        : t("vault.everyDays", { count: s.every_days })}
                      {#if s.changed_at !== undefined}{t("vault.changed", { when: formatWhen(s.changed_at) })}{/if}
                    {/if}
                    {#if s.shown_for_mins !== undefined}
                      {t("vault.showable", { duration: formatDuration(s.shown_for_mins * 60) })}
                    {/if}
                  </p>
                  {#if s.rotates_at !== undefined}
                    <p class="muted">{t("passwords.changedAt", { when: formatWhen(s.rotates_at) })}</p>
                  {/if}
                {/if}
              </div>
              <span class={`chip ${TONES[standing]}`}>
                {#if TONES[standing] === "good"}<Icon name="check" />{:else if TONES[standing] === "wait"}<Icon
                    name="clock"
                  />{:else if TONES[standing] === "bad"}<Icon name="close" />{/if}
                {t(`vaultState.${standing}` as Key)}
              </span>
            </li>
          {/each}
        </ul>
        {#if list.truncated}<p class="hint">{t("vault.truncated")}</p>{/if}
      {/if}
    {/if}
  </section>
</div>
