<script lang="ts">
  // The sessions in progress, drawn (ADR-0056): people on the left, the
  // bastion in the middle, where they are on the right. The lines say
  // nothing that the list does not say in words.
  import { onMount } from "svelte";
  import { supervision } from "./api";
  import type { LiveSession, Protocol } from "./api";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { counted, formatDuration, t } from "./i18n.svelte";
  import Ring from "./Ring.svelte";
  import { nameOf } from "./targets";

  let { onFailure }: { onFailure: (e: unknown) => string | null } = $props();

  const REFRESH_MS = 5000;
  const ROWS = 5;
  const ROW = 72;
  const ICONS: Readonly<Record<Protocol, IconName>> = { ssh: "terminal", rdp: "screen", vnc: "screen", web: "globe" };

  let sessions = $state.raw<LiveSession[] | null>(null);
  let now = $state(0);
  /** The last ones to come in. */
  const shown = $derived([...(sessions ?? [])].sort((a, b) => b.opened_at - a.opened_at).slice(0, ROWS));
  const height = $derived(shown.length * ROW);
  const at = (row: number) => row * ROW + ROW / 2;
  const lineOf = (row: number, mid: number) => `M0 ${at(row)} C28 ${at(row)} 30 ${mid} 50 ${mid} C70 ${mid} 72 ${at(row)} 100 ${at(row)}`;

  async function load(background: boolean) {
    try {
      const list = await supervision.live("", background);
      now = Math.floor(Date.now() / 1000);
      sessions = list.sessions;
    } catch (e) {
      // The page around it says what could not be read.
      onFailure(e);
    }
  }
  onMount(() => {
    void load(false);
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void load(true);
      }
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  });
</script>

{#if sessions !== null}
  <section class="band scene" aria-labelledby="titre-scene">
    {#if sessions.length === 0}
      <Ring kind="big" waves />
      <div class="band-words">
        <h2 id="titre-scene">{t("scene.none")}</h2>
        <p class="lead">{t("scene.noneWhy")}</p>
      </div>
    {:else}
      <div class="scene-head">
        <h2 id="titre-scene">{counted("scene.title", sessions.length)}</h2>
        <a class="button" href="#live">{t("scene.look")}</a>
      </div>
      <div class="scene-rows">
        <ul>
          {#each shown as s (s.id)}
            <li>
              <span class="scene-who">
                <span class="scene-sign"><Icon name="user" /></span>
                <span><strong>{s.user}</strong><small>{formatDuration(now - s.opened_at)}</small></span>
              </span>
              <span class="visually-hidden">{t("scene.goes")}</span>
              <span class="scene-where">
                <span class="scene-sign"><Icon name={ICONS[s.protocol]} /></span>
                <span><strong>{nameOf(s)}</strong><small>{s.account}</small></span>
              </span>
            </li>
          {/each}
        </ul>
        <svg class="scene-lines" viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" aria-hidden="true">
          {#each shown as s, row (s.id)}
            <path class="bed" d={lineOf(row, height / 2)} />
            <path class="flow" d={lineOf(row, height / 2)} />
          {/each}
        </svg>
        <span class="scene-heart"><Ring /></span>
      </div>
      {#if sessions.length > shown.length}<p class="scene-more">{counted("scene.more", sessions.length - shown.length)}</p>{/if}
    {/if}
  </section>
{/if}
