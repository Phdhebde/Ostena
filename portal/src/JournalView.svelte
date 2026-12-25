<script lang="ts">
  // The journal of a web application session (ADR-0030): the requests the
  // bastion relayed or refused, without any body, header value, query or
  // fragment (format `web-jsonl-v1`). The file is fetched window after
  // window (one consultation in the audit chain), then read here as text.
  import { onMount, tick } from "svelte";
  import { ApiError, UNREACHABLE, recording } from "./api";
  import type { AccessSession } from "./api";
  import Icon from "./Icon.svelte";
  import { formatWhen, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { readJournal } from "./journal";
  import type { Journal } from "./journal";
  import { nameOf, techOf } from "./targets";

  interface Props {
    session: AccessSession;
    /** The reason given by the audit role for the session of another
     *  user (plan M3, R8); `undefined` for the user's own. */
    reason?: string | undefined;
    /** The request to show first, Unix seconds: a result of the search
     *  (ADR-0046). */
    at?: number | undefined;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, reason, at, onLeave, onFailure }: Props = $props();

  let backButton: HTMLButtonElement;
  let journal = $state<Journal | null>(null);
  /** The request looked for; -1 without one. */
  const wanted = $derived(
    at === undefined ? -1 : (journal?.requests.findIndex((r) => Math.floor(r.tsMs / 1000) === at) ?? -1),
  );
  let failure = $state<string | null>(null);

  onMount(async () => {
    try {
      journal = readJournal(await recording(session.id, reason));
      await tick();
      document.getElementById("demande-cherchee")?.scrollIntoView({ block: "center" });
    } catch (e) {
      failure = e instanceof ApiError ? (onFailure(e) ?? e.code) : UNREACHABLE;
      backButton?.focus();
    }
  });

  function failureMessage(code: string): string {
    return code === "WEB-E005" ? t("replay.unavailable") : refusalMessage(code);
  }

  const time = (ms: number) =>
    new Intl.DateTimeFormat(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(new Date(ms));

  const kindName = (kind: string) => t(`journal.kind.${kind}` as Key);
  const ENDS = ["closed", "expired", "revoked", "shutdown", "error"];
  const endName = (end: string) => t(`end.${ENDS.includes(end) ? end : "other"}` as Key);
</script>

<button type="button" class="back" bind:this={backButton} onclick={onLeave}><Icon name="back" />{t("replay.back")}</button>
<h1 id="titre-journal" tabindex="-1">{nameOf(session)}</h1>
<p class="lead">{t("journal.intro")}</p>
<p class="muted">
  {session.user === undefined ? "" : `${session.user}, `}{formatWhen(session.opened_at)}.
  <span class="mono">{techOf(session)}</span>.
  {session.emergency === true ? t("emergency.opened") : ""}
  {t(session.recording === null ? "recording.none" : (`recording.${session.recording}` as Key))}
</p>
{#if failure !== null}
  <p class="error" role="alert">{failureMessage(failure)} <span class="code">({failure})</span></p>
{:else if journal === null}
  <p class="muted" role="status">{t("replay.loading")}</p>
{:else}
  {#if journal.requests.length === 0}
    <p class="lead">{t("journal.empty")}</p>
  {:else}
    <div class="table-wrap card">
      <table>
        <caption>{t("journal.caption", { count: journal.requests.length })}</caption>
        <thead>
          <tr>
            <th scope="col">{t("journal.time")}</th>
            <th scope="col">{t("journal.kind")}</th>
            <th scope="col">{t("journal.method")}</th>
            <th scope="col">{t("journal.origin")}</th>
            <th scope="col">{t("journal.path")}</th>
            <th scope="col">{t("journal.status")}</th>
            <th scope="col">{t("journal.bytes")}</th>
            <th scope="col">{t("journal.duration")}</th>
            <th scope="col">{t("journal.code")}</th>
          </tr>
        </thead>
        <tbody>
          {#each journal.requests as r, i (i)}
            <tr id={i === wanted ? "demande-cherchee" : undefined} class:found={i === wanted}>
              <td class="mono">{time(r.tsMs)}</td>
              <td>{kindName(r.kind)}</td>
              <td class="mono">{r.method}</td>
              <td class="mono">{r.origin}</td>
              <th scope="row" class="mono">{r.path}</th>
              <td>{r.status}</td>
              <td>{r.bytesIn} / {r.bytesOut}</td>
              <td>{r.durationMs} ms</td>
              <td class="code">{r.code ?? ""}{r.scopeCode === null ? "" : ` (${r.scopeCode})`}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  {#if journal.dropped > 0}
    <p class="hint">{t("journal.dropped", { count: journal.dropped })}</p>
  {/if}
  {#if journal.unreadable > 0}
    <p class="error">{t("journal.unreadable", { count: journal.unreadable })}</p>
  {/if}
  <p class="muted" role="status">
    {journal.end === null ? t("journal.cut") : t("journal.ended", { reason: endName(journal.end) })}
  </p>
{/if}
