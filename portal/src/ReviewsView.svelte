<script lang="ts">
  // The accesses to check, for the role policy (ADR-0040, section 10;
  // ADR-0056, section 10): is each one still of use? One answers line by
  // line, changes their mind, then saves. The person's own accesses are
  // never here, unless nobody else can answer.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { SvelteMap } from "svelte/reactivity";
  import { REVIEW_RIGHTS_MAX, decideRights, needsFreshAuthentication, reviews, rightsToReview } from "./api";
  import type { ReviewItem, ReviewedRight, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Ring from "./Ring.svelte";
  import Segmented from "./Segmented.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatDate, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { initialsOf } from "./people";
  import { batches, inOrder, keyOf, refOf, usedLately } from "./reviews";
  import type { Answer } from "./reviews";
  import { scopeOf } from "./reviews-words";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    /** Accesses were decided on. */
    onChange: () => void;
  }
  let { session, onFailure, onChange }: Props = $props();

  const SHOWN = ["all", "unused"] as const;
  const now = Date.now() / 1000;
  let campaigns = $state<ReviewItem[] | null>(null);
  let current = $state<string | null>(null);
  let rights = $state.raw<ReviewedRight[]>([]);
  let next = $state<string | null>(null);
  let filter = $state<(typeof SHOWN)[number]>("all");
  const answers = new SvelteMap<string, Answer>();
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  /** The answers wait for a recent authentication. */
  let pending = $state(false);

  const campaign = $derived(campaigns?.find((c) => c.id === current) ?? campaigns?.[0] ?? null);
  const lately = $derived(rights.filter((r) => usedLately(r, now)));
  const listed = $derived(inOrder(rights).filter((r) => filter === "all" || !usedLately(r, now)));
  const keeping = $derived(rights.filter((r) => answers.get(keyOf(r)) === "keep"));
  const taking = $derived(rights.filter((r) => answers.get(keyOf(r)) === "take"));

  /** What an access allows beyond the session, and its window. */
  function detailsOf(r: ReviewedRight): string {
    return [
      r.protocols.map((p) => t(`protocol.${p}` as Key)).join(", "),
      ...r.functions.map((f) => t(`function.${f}` as Key)),
      ...(r.schedule === null ? [] : [t("reviews.window", { name: r.schedule })]),
      ...(r.network === null ? [] : [t("rights.from", { network: r.network })]),
      r.user_group === null ? t("reviews.direct") : t("reviews.through", { name: r.user_group }),
    ].join(", ");
  }
  const targetOf = (r: ReviewedRight) => (r.target_group ? t("reviews.group", { name: r.target }) : r.target);

  async function load() {
    try {
      const all = (await reviews()).filter((c) => c.undecided > 0);
      const first = all.find((c) => c.id === current) ?? all[0];
      const page = first === undefined ? null : await rightsToReview(first.id);
      await keepTitle("titre-reviews", () => {
        campaigns = all;
        current = first?.id ?? null;
        rights = page?.rights ?? [];
        next = page?.next ?? null;
        answers.clear();
      });
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(load);

  async function choose(id: string) {
    current = id;
    done = "";
    error = null;
    await load();
  }

  async function more() {
    if (campaign === null || next === null || busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const page = await rightsToReview(campaign.id, next);
      rights = [...rights, ...page.rights];
      next = page.next;
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  function answer(some: readonly ReviewedRight[], what: Answer) {
    done = "";
    for (const r of some) {
      answers.set(keyOf(r), what);
    }
  }
  /** Pressed again: no answer any more. */
  function toggle(r: ReviewedRight, what: Answer) {
    if (answers.get(keyOf(r)) === what) {
      answers.delete(keyOf(r));
    } else {
      answer([r], what);
    }
  }

  async function save() {
    if (campaign === null || busy) {
      return;
    }
    busy = true;
    error = null;
    const parts = [
      ["confirm", keeping],
      ["withdraw", taking],
    ] as const;
    let saved = 0;
    try {
      // To keep first: it is what asks for a recent authentication, and
      // nothing is done yet when it does.
      for (const [decision, some] of parts) {
        for (const batch of batches(some, REVIEW_RIGHTS_MAX)) {
          await decideRights(campaign.id, decision, batch.map(refOf));
          saved += batch.length;
          for (const r of batch) {
            answers.delete(keyOf(r));
          }
          const gone = new Set(batch.map(keyOf));
          rights = rights.filter((r) => !gone.has(keyOf(r)));
        }
      }
      done = counted("reviews.saved", saved);
      await load();
      onChange();
      await tick();
      document.getElementById("titre-reviews")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = true;
        return;
      }
      const code = onFailure(e);
      // Someone else decided meanwhile, or the review ended: read again.
      await load();
      onChange();
      error = code;
    } finally {
      busy = false;
    }
  }

  async function authenticated() {
    pending = false;
    await save();
  }
</script>

<p id="reviews-result" class="visually-hidden" role="status">{done}</p>
{#if pending}
  <ReauthDialog {session} onDone={authenticated} onCancel={() => (pending = false)} {onFailure} />
{/if}

{#if campaigns === null}
  <h1 id="titre-reviews" tabindex="-1">{t("title.reviews")}</h1>
  {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("app.loading")}</p>{/if}
{:else if campaign === null}
  <div class="centre">
    <Ring kind="drawn" />
    <h1 id="titre-reviews" tabindex="-1">{t("reviews.empty")}</h1>
    <p class="lead">{done === "" ? t("reviews.emptyHint") : done}</p>
    {#if error}<ErrorNote code={error} />{/if}
    <div class="actions">
      {#if may(session, "reviews.launch")}<a class="button" href="#campaigns/new">{t("campaigns.start")}</a>{/if}
      <a class="button secondary" href="#rights">{t("title.rights")}</a>
    </div>
  </div>
{:else}
  {@const c = campaign}
  {@const day = formatDate(c.deadline_at)}
  <section class="stack" aria-labelledby="titre-reviews">
    <div class="heading">
      <div>
        <h1 id="titre-reviews" tabindex="-1">{t("reviews.title")}</h1>
        <p class="lead">{counted("reviews.left", c.undecided, { when: day })}</p>
      </div>
      {#if may(session, "reviews.launch")}<a class="button secondary" href="#campaigns">{t("campaigns.manage")}</a>{/if}
    </div>
    {#if campaigns.length > 1}
      <div class="people" role="group" aria-label={t("reviews.campaigns")}>
        {#each campaigns as x (x.id)}
          <button type="button" class="person" aria-pressed={x.id === c.id} onclick={() => void choose(x.id)}>
            {scopeOf(x)}
          </button>
        {/each}
      </div>
    {/if}
    {#if done !== ""}<p class="outcome" aria-hidden="true">{done}</p>{/if}
    {#if error}<ErrorNote code={error} />{/if}
    <dl class="why">
      <div>
        <dt>{t("reviews.why")}</dt>
        <dd>{t("reviews.whyText")}</dd>
      </div>
      <div>
        <dt>{t("reviews.what")}</dt>
        <dd>{t("reviews.whatText")}</dd>
      </div>
      <div>
        <dt>{t("reviews.silence")}</dt>
        <dd>{t(c.keep_unanswered === true ? "reviews.silenceKept" : "reviews.silencePaused", { when: day })}</dd>
      </div>
    </dl>
    <div class="list-bar">
      <Segmented
        legend={t("people.show")}
        name="reviews-filter"
        value={filter}
        options={SHOWN.map((f) => ({ value: f, label: t(`reviews.filter.${f}`) }))}
        onChange={(f) => (filter = f)}
      />
      {#if lately.length > 0}
        <button type="button" class="secondary" disabled={busy} onclick={() => answer(lately, "keep")}>
          <Icon name="check" />{counted("reviews.keepUsed", lately.length)}
        </button>
      {/if}
    </div>
    {#if listed.length === 0}
      <p class="lead">{t("reviews.allUsed")}</p>
    {:else}
      <Paged items={listed} label={t("reviews.pages")}>
        {#snippet children(part)}
          <ul class="card asks">
            {#each part as r (keyOf(r))}
              {@const what = answers.get(keyOf(r))}
              {@const names = { name: r.display_name, target: targetOf(r) }}
              <li>
                <span class="face" aria-hidden="true">{initialsOf(r.display_name)}</span>
                <span class="ask-text">
                  <span class="ask-line"><strong>{r.display_name}</strong> {t("reviews.goesTo")} <strong>{targetOf(r)}</strong></span>
                  <span class="muted">{detailsOf(r)}.</span>
                  <span class={usedLately(r, now) ? "good" : "review-unused"}>
                    {r.last_used_at === null ? t("reviews.neverUsed") : t("reviews.lastUsed", { when: formatDate(r.last_used_at) })}
                  </span>
                </span>
                <span class="actions" role="group" aria-label={t("reviews.answerFor", names)}>
                  <button type="button" class="secondary answer" aria-pressed={what === "keep"} disabled={busy} onclick={() => toggle(r, "keep")}
                    ><Icon name="check" />{t("reviews.keep")}</button
                  >
                  <button type="button" class="secondary answer" aria-pressed={what === "take"} disabled={busy} onclick={() => toggle(r, "take")}
                    ><Icon name="close" />{t("reviews.take")}</button
                  >
                </span>
              </li>
            {/each}
          </ul>
        {/snippet}
      </Paged>
    {/if}
    {#if next !== null}
      <button type="button" class="secondary" disabled={busy} onclick={() => void more()}>{t("reviews.more")}</button>
    {/if}
    {#if answers.size > 0}
      <div class="sum" role="group" aria-label={t("reviews.answers")}>
        <div class="sum-words">
          <p class="sum-line" role="status">
            {counted("reviews.keeping", keeping.length)}, {counted("reviews.taking", taking.length)}
          </p>
          <p>{t(taking.length > 0 ? "reviews.takingHint" : "reviews.laterHint")}</p>
        </div>
        <button type="button" disabled={busy} onclick={() => void save()}>{counted("reviews.save", answers.size)}</button>
      </div>
    {/if}
  </section>
{/if}
