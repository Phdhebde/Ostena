<script lang="ts">
  // The alerts outside the portal (ADR-0066): where they go, whether they
  // arrive, and a trial in one click.
  import { onMount, tick } from "svelte";
  import AlertReason from "./AlertReason.svelte";
  import { stateOf } from "./alerts";
  import type { State } from "./alerts";
  import { alerts } from "./api";
  import type { AlertDestination, AlertKind, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { formatWhen, t } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    /** What was just done, on the page of a destination. */
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, said, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let list = $state.raw<AlertDestination[] | null>(null);
  let error = $state<string | null>(null);
  /** The trial that did not arrive, and why. */
  let refused = $state.raw<{ id: string; error: string } | null>(null);

  const ICONS: Record<AlertKind, IconName> = { email: "mail", teams: "users", webhook: "globe" };
  const CHIPS: Record<State, string> = { off: "", failing: "bad", working: "good", ready: "" };

  async function load() {
    try {
      list = (await alerts.list()).destinations;
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    void load();
    return () => onSaid("");
  });

  async function test(d: AlertDestination) {
    refused = null;
    onSaid("");
    await changes.run(async () => {
      const answer = await alerts.test(d.id);
      if (answer.sent) {
        changes.done = t("alerts.tested", { name: d.settings.name });
      } else {
        refused = { id: d.id, error: answer.error ?? "" };
      }
      await load();
      await tick();
      document.getElementById("alerts-result")?.focus();
    });
  }
  const done = $derived(changes.done === "" ? said : changes.done);
</script>

<section class="stack" aria-labelledby="titre-alerts">
  <div class="heading">
    <h1 id="titre-alerts" tabindex="-1">{t("title.alerts")}</h1>
    <a class="button" href="#alerts/new"><Icon name="plus" />{t("alerts.new")}</a>
  </div>
  <p class="lead">{t("alerts.intro")}</p>
  <p id="alerts-result" class={done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{done}</p>
  {#if error}<ErrorNote code={error} />{/if}
  <ChangeNotes {changes} {session} {onFailure} />
  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.length === 0}
    <p class="card soft">{t("alerts.none")}</p>
  {:else}
    <ul class="cards alert-cards">
      {#each list as d (d.id)}
        {@const state = stateOf(d)}
        <li class="card">
          <div class="alert-head">
            <span class="face small thing"><Icon name={ICONS[d.kind]} /></span>
            <span class="line-text">
              <a class="line-name" href={`#alerts/${d.id}`}>{d.settings.name}</a>
              <span class="muted small">{t(`alerts.kind.${d.kind}`)} · <span class="mono">{d.server}</span></span>
            </span>
            <span class={`chip ${CHIPS[state]}`}
              >{#if state === "working"}<Icon name="check" />{/if}{t(`alerts.state.${state}`)}</span
            >
          </div>
          <p class="muted">{d.settings.topics.map((topic) => t(`alerts.topic.${topic}`)).join(", ")}</p>
          {#if refused?.id === d.id}
            <AlertReason error={refused.error} />
          {:else if d.failing_since !== undefined && d.settings.enabled}
            <p>{t("alerts.failingSince", { when: formatWhen(d.failing_since) })}</p>
            <AlertReason error={d.error ?? ""} />
          {/if}
          <div class="actions">
            <button type="button" class="secondary" disabled={changes.busy} aria-label={t("alerts.testLabel", { name: d.settings.name })} onclick={() => void test(d)}
              >{t("alerts.test")}</button
            >
            {#if d.sent_at !== undefined}<span class="muted small">{t("alerts.lastSent", { when: formatWhen(d.sent_at) })}</span>{/if}
          </div>
        </li>
      {/each}
    </ul>
  {/if}
</section>
