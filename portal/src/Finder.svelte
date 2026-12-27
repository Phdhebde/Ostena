<script lang="ts" generics="T extends Choice">
  // One to choose among many (ADR-0058): a search, what it finds, then the
  // one chosen in its place.
  import { onMount, tick } from "svelte";
  import type { Choice, Find } from "./choices";
  import ChoiceFace from "./ChoiceFace.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import { Finding } from "./finding.svelte";
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";

  interface Props {
    label: string;
    placeholder?: string;
    hint?: string;
    find: Find<T>;
    chosen: T | null;
    onChange: (chosen: T | null) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { label, placeholder, hint, find, chosen, onChange, onFailure }: Props = $props();
  const uid = $props.id();
  const finding = new Finding<T>(() => find, (e) => onFailure(e));

  onMount(() => {
    void finding.load();
    return () => finding.stop();
  });

  async function pick(one: T | null) {
    onChange(one);
    if (one === null) {
      finding.search = "";
      void finding.load();
    }
    await tick();
    document.getElementById(one === null ? `${uid}-search` : `${uid}-change`)?.focus();
  }
</script>

<div class="field finder" role="group" aria-labelledby={`${uid}-label`}>
  {#if chosen !== null}
    <span id={`${uid}-label`} class="field-label">{label}</span>
    <div class="found-one">
      <ChoiceFace choice={chosen} />
      <button id={`${uid}-change`} type="button" class="secondary" aria-label={t("finder.changeLabel", { name: chosen.name })} onclick={() => void pick(null)}
        >{t("finder.change")}</button
      >
    </div>
  {:else}
    <label id={`${uid}-label`} for={`${uid}-search`}>{label}</label>
    <div class="picker-search">
      <Icon name="search" />
      <input
        id={`${uid}-search`}
        type="search"
        maxlength="64"
        autocomplete="off"
        placeholder={placeholder ?? t("finder.search")}
        bind:value={finding.search}
        oninput={() => finding.typed()}
        aria-describedby={hint === undefined ? undefined : `${uid}-hint`}
      />
    </div>
    {#if hint !== undefined}<p id={`${uid}-hint`} class="hint">{hint}</p>{/if}
    {#if finding.error}<ErrorNote code={finding.error} />{/if}
    {#if finding.found !== null}
      {#if finding.found.length === 0}
        <p class="muted" role="status">{t("admin.noMatch")}</p>
      {:else}
        <ul class="picks short">
          {#each finding.found as c (c.id)}
            <li><button type="button" class="pick-one" onclick={() => void pick(c)}><ChoiceFace choice={c} /></button></li>
          {/each}
        </ul>
        {#if finding.more}<p class="hint">{t("finder.more")}</p>{/if}
      {/if}
    {/if}
  {/if}
</div>
