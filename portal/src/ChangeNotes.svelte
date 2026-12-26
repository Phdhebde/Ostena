<script lang="ts">
  // What follows a change of an administration page: the refusal, the advice
  // to accept or not, the identity to confirm (ADR-0052).
  import { tick } from "svelte";
  import type { SessionInfo } from "./api";
  import type { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    changes: Changes;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { changes, session, onFailure }: Props = $props();

  let title = $state<HTMLElement | null>(null);
  $effect(() => {
    if (changes.advice !== null) {
      void tick().then(() => title?.focus());
    }
  });
</script>

{#if changes.pending}
  <ReauthDialog
    {session}
    onDone={() => changes.confirmed()}
    onCancel={() => (changes.pending = null)}
    {onFailure}
  />
{/if}
{#if changes.error}<ErrorNote code={changes.error} field={changes.field} />{/if}
{#if changes.advice}
  {@const code = changes.advice.code}
  <section class="advice" aria-labelledby="titre-conseil">
    <Icon name="help" />
    <div>
      <h3 id="titre-conseil" tabindex="-1" bind:this={title}>{t(`advice.${code}` as Key)}</h3>
      <p>{t(`advice.${code}.why` as Key)}</p>
      <div class="actions">
        <button type="button" class="secondary" disabled={changes.busy} onclick={() => void changes.goOn()}
          >{t("advice.goOn")}</button
        >
        <button type="button" class="link" onclick={() => (changes.advice = null)}>{t("common.cancel")}</button>
      </div>
    </div>
  </section>
{/if}
