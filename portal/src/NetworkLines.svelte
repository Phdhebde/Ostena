<script lang="ts">
  // Networks to type, line by line: those a gateway may reach, with their
  // ports, or those it never reaches (ADR-0053).
  import Icon from "./Icon.svelte";
  import { emptyLine, isWide, itemsOf } from "./gateways";
  import type { Line } from "./gateways";
  import { t } from "./i18n.svelte";

  interface Props {
    kind: "allow" | "deny";
    lines: Line[];
    /** The field at fault, when the core names it. */
    fault: string | null;
  }
  let { kind, lines = $bindable(), fault }: Props = $props();
  const allow = $derived(kind === "allow");
  /** The wide networks being typed: told, never refused. */
  const wide = $derived(allow ? lines.flatMap((l) => itemsOf(l.networks)).filter(isWide) : []);
</script>

{#each lines as line, i (line)}
  <div class={`network-line ${allow ? "" : "deny"}`} role="group" aria-label={t(`gateways.${kind}Line`, { count: i + 1 })}>
    <div class="field">
      <label for={`${kind}-label-${i}`}>{t("gateways.lineName")}</label>
      <input id={`${kind}-label-${i}`} maxlength="128" autocomplete="off" bind:value={line.label} />
    </div>
    <div class="field">
      <label for={`${kind}-networks-${i}`}>{t("gateways.networks")}</label>
      <input
        id={`${kind}-networks-${i}`}
        class="mono"
        autocomplete="off"
        spellcheck="false"
        placeholder={allow ? "10.1.0.0/24" : "10.1.0.9"}
        bind:value={line.networks}
        aria-invalid={fault === kind ? "true" : undefined}
      />
    </div>
    {#if allow}
      <div class="field">
        <label for={`${kind}-ports-${i}`}>{t("gateways.ports")}</label>
        <input
          id={`${kind}-ports-${i}`}
          class="mono"
          autocomplete="off"
          spellcheck="false"
          placeholder="22, 3389"
          bind:value={line.ports}
          aria-invalid={fault === "ports" ? "true" : undefined}
        />
      </div>
    {/if}
    <button
      type="button"
      class="round"
      aria-label={t("gateways.removeLine", { count: i + 1 })}
      onclick={() => (lines = lines.filter((l) => l !== line))}><Icon name="close" /></button
    >
  </div>
{/each}
{#if wide.length > 0}
  <p class="advice" role="status">
    <Icon name="help" /><span>{t("gateways.wide", { networks: wide.join(", ") })}</span>
  </p>
{/if}
<div>
  <button type="button" class="secondary" onclick={() => (lines = [...lines, emptyLine()])}
    ><Icon name="plus" />{t(`gateways.${kind}Add`)}</button
  >
</div>
