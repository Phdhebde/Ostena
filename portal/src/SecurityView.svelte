<script lang="ts">
  // Where security stands (ADR-0060), for who may read the journal: the
  // questions that one asks, their answers and where to see more; then who
  // had access to what on a past date. It prints as a report.
  import { onMount } from "svelte";
  import { opens } from "./admin-nav";
  import { security } from "./api";
  import type { SecurityState, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { counted, formatCount, formatDate, formatTime, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import PastView from "./PastView.svelte";
  import Ring from "./Ring.svelte";
  import { questionsOf } from "./security";
  import type { Question, Tone } from "./security";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  let stands = $state.raw<SecurityState | null>(null);
  let error = $state<string | null>(null);
  const questions = $derived(stands === null ? [] : questionsOf(stands));
  const waiting = $derived(questions.filter((q) => q.tone === "wait").length);

  const SIGNS: Readonly<Record<Tone, IconName>> = { good: "check", wait: "eye", none: "minus" };
  const CHIPS: Readonly<Record<Tone, string>> = { good: "good", wait: "wait", none: "" };
  const whenOf = (at: number) => t("past.moment", { day: formatDate(at), time: formatTime(at) });
  const answerOf = (q: Question) =>
    counted(`security.${q.kind}.${q.answer}`, q.count, {
      ...Object.fromEntries(Object.entries(q.numbers).map(([name, n]) => [name, formatCount(n)])),
      ...(q.when === undefined ? {} : { when: q.kind === "journal" ? whenOf(q.when) : formatDate(q.when) }),
    });

  onMount(async () => {
    try {
      stands = await security.state();
    } catch (e) {
      error = onFailure(e);
    }
  });
</script>

<section class="stack report" aria-labelledby="titre-security">
  <div class="band">
    <Ring kind="big" waves />
    <div class="band-words">
      <h1 id="titre-security" tabindex="-1">{t("security.title")}</h1>
      {#if stands !== null}
        <p class="lead">
          <strong>{waiting === 0 ? t("security.sceneWell") : counted("security.scene", waiting)}.</strong>
          {t("security.sceneWhy")}
        </p>
        <p class="print-only">{t("security.printed", { when: whenOf(stands.at), name: session.display_name })}</p>
        <button type="button" class="button" aria-describedby="security-print" onclick={() => window.print()}
          ><Icon name="down" />{t("security.print")}</button
        >
        <p id="security-print" class="small no-print">{t("security.printHint")}</p>
      {/if}
    </div>
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  {#if stands === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else}
    <div class="card list-card">
      <table class="list-table questions">
        <thead>
          <tr>
            <th scope="col">{t("security.question")}</th>
            <th scope="col">{t("security.answer")}</th>
            <th scope="col" class="no-print"><span class="visually-hidden">{t("security.see")}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each questions as q (q.kind)}
            {@const question = t(`security.${q.kind}` as Key)}
            <tr>
              <th scope="row"><span class="list-name"><strong>{question}</strong><span class="muted">{answerOf(q)}</span></span></th>
              <td><span class={`chip ${CHIPS[q.tone]}`}><Icon name={SIGNS[q.tone]} />{t(`security.tone.${q.tone}`)}</span></td>
              <td class="no-print">
                {#if opens(session, q.view)}
                  <a class="button secondary" href={q.href} aria-label={t("security.seeOf", { question })}>{t("security.see")}</a>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <PastView {onFailure} />
  {/if}
</section>
