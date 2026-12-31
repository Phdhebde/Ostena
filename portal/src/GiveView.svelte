<script lang="ts">
  // Giving accesses (ADR-0056, section 8): who, where, on which terms, and
  // one action for all of them. One request each: the core decides and
  // audits every one.
  import { onMount, tick } from "svelte";
  import { rights } from "./api";
  import type { NewRight, RightItem, SessionInfo } from "./api";
  import { Batch } from "./batch.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Picker from "./Picker.svelte";
  import { findWhere, findWho, whereOf, whoOf } from "./choices";
  import type { Where, Who } from "./choices";
  import ReauthDialog from "./ReauthDialog.svelte";
  import TermsFields from "./TermsFields.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatCount, refusalMessage, t } from "./i18n.svelte";
  import { PROTOCOLS, chosenPeople, inPlace } from "./rights";
  import type { Page } from "./rights";
  import { Terms } from "./terms.svelte";

  interface Props {
    asked: Extract<Page, { kind: "new" }>;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { asked, session, onFailure }: Props = $props();

  /** An access to give, by the names of its two ends. */
  interface Wanted {
    who: string;
    where: string;
    right: NewRight;
    /** Its identifier, once it is given. */
    id?: string;
  }
  /** Beyond, groups serve better than one line for each. */
  const MOST = 2000;

  const terms = new Terms();
  const batch = new Batch<Wanted>((e) => onFailure(e));
  let ready = $state(false);
  /** Those already given between the ones chosen, for these ones. */
  let placed = $state.raw<{ of: string; rights: RightItem[] }>({ of: "", rights: [] });
  let error = $state<string | null>(null);
  let preparing = $state(false);
  let who = $state.raw<Who[]>([]);
  let where = $state.raw<Where[]>([]);
  /** Those in place take these terms too. */
  let replacing = $state(false);
  /** Those just given, to take them back. */
  let given = $state.raw<Wanted[]>([]);
  let outcome = $state<"given" | "undone" | null>(null);

  const protocolsOf = (x: Where) => x.protocols ?? PROTOCOLS;
  const offered = $derived(PROTOCOLS.filter((p) => where.some((x) => protocolsOf(x).includes(p))));
  const privileged = $derived([...new Set(where.flatMap((x) => x.privileged ?? []))]);

  /** Every pair, but where no way in is left. */
  const pairs = $derived(
    who.length * where.length > MOST
      ? []
      : who.flatMap((a) =>
          where.flatMap((x) => {
            const right: NewRight = { ...a.part, ...x.part, ...terms.toRight(protocolsOf(x)) };
            return right.protocols.length === 0 ? [] : [{ who: a.name, where: x.name, right, old: inPlace(placed.rights, right) }];
          }),
        ),
  );
  const ends = $derived(`${who.map((x) => x.id).join()} ${where.map((x) => x.id).join()}`);
  const tooMany = $derived(who.length * where.length > MOST);
  /** What is in place is known for the ones chosen now. */
  const known = $derived(placed.of === ends);

  async function readPlaced(of: string) {
    const rightsThere =
      who.length === 0 || where.length === 0 || tooMany
        ? []
        : (await rights.between(who.map((x) => x.id), where.map((x) => x.id))).rights;
    if (of === ends) {
      placed = { of, rights: rightsThere };
    }
  }
  $effect(() => {
    const of = ends;
    // Several are chosen in a row: asked once.
    const timer = window.setTimeout(() => {
      readPlaced(of).catch((e: unknown) => (error = onFailure(e)));
    }, 150);
    return () => window.clearTimeout(timer);
  });
  const there = $derived(pairs.filter((p) => p.old !== undefined).length);
  const wanted = $derived<Wanted[]>(
    pairs
      .filter((p) => replacing || p.old === undefined)
      .map(({ who: a, where: b, right, old }) => ({ who: a, where: b, right: old === undefined ? right : { ...right, replaces: old.id } })),
  );

  onMount(async () => {
    try {
      const [hours, networks, from, to] = await Promise.all([
        rights.schedules(),
        rights.networks(),
        asked.subject === undefined ? null : rights.choices("who", {}, asked.subject.id),
        asked.resource === undefined ? null : rights.choices("where", { search: asked.resource, limit: 40 }),
      ]);
      await keepTitle("titre-rights", () => {
        terms.schedules = hours;
        terms.networks = networks;
        who = from === null ? chosenPeople().map((p) => ({ ...p, part: { user: p.id } })) : whoOf(from);
        const first = to?.accounts.find((a) => a.resource === asked.resource);
        where = to === null || first === undefined ? [] : whereOf({ ...to, accounts: [first], account_groups: [] });
        ready = true;
      });
    } catch (e) {
      error = onFailure(e);
    }
  });

  /** Anything changed: what was said is no longer about this. */
  function touched() {
    outcome = null;
    given = [];
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    touched();
    error = null;
    preparing = true;
    try {
      await terms.prepare();
    } catch (e) {
      error = onFailure(e);
      return;
    } finally {
      preparing = false;
    }
    // What replaced another cannot be undone by taking it back.
    const undoable = !wanted.some((w) => w.right.replaces !== undefined);
    void batch.run(
      wanted,
      async (w) => {
        w.id = (await rights.give(w.right)).id;
      },
      () => void finished("given", undoable ? batch.done : []),
    );
  }

  function undo() {
    void batch.run(
      given,
      (one) => rights.takeBack(one.id ?? ""),
      () => void finished("undone", []),
    );
  }

  async function finished(what: "given" | "undone", undoable: Wanted[]) {
    outcome = what;
    given = undoable;
    try {
      await readPlaced(ends);
    } catch (e) {
      error = onFailure(e);
    }
    await tick();
    document.getElementById("give-result")?.focus();
  }

  const users = $derived(who.filter((x) => "user" in x.part).length);
  const whoWords = $derived(
    [users > 0 ? counted("people.found", users) : "", who.length > users ? counted("give.groups", who.length - users) : ""]
      .filter((x) => x !== "")
      .join(" + "),
  );
</script>

<section class="stack" aria-labelledby="titre-rights">
  <a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>
  <div>
    <h1 id="titre-rights" tabindex="-1">{t("give.title")}</h1>
    <p class="lead">{t("give.intro")}</p>
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  {#if !ready}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else}
    <form class="stack" onsubmit={(e) => void submit(e)} oninput={touched}>
      <div class="give-columns">
        <Picker texts="give.who" find={findWho} chosen={who} onChange={(x) => (who = x)} {onFailure} />
        <Picker texts="give.where" find={findWhere} chosen={where} onChange={(x) => (where = x)} {onFailure} />
        <section class="card terms" aria-labelledby="titre-comment">
          <h2 id="titre-comment">{t("give.how")}</h2>
          <TermsFields {terms} {offered} {privileged} wrongEnd={undefined} onTouch={touched} />
        </section>
      </div>
      <div class="sum">
        <div id="give-result" class="sum-words" role="status" tabindex="-1">
          {#if batch.running}
            <p class="sum-line">{t("people.many.running", { done: batch.tried, total: batch.total })}</p>
            <progress value={batch.tried} max={batch.total} aria-label={t("give.progress")}></progress>
          {:else if outcome !== null}
            <p class="sum-line">{counted(outcome === "given" ? "give.given" : "give.undone", batch.done.length)}</p>
            {#if batch.refused.length > 0}
              <p>{counted("give.refused", batch.refused.length)}</p>
              <ul>
                {#each batch.refused as { item, code }, i (i)}
                  <li>{item.who}, {item.where} : {refusalMessage(code)} ({code})</li>
                {/each}
              </ul>
            {/if}
          {:else if who.length === 0 || where.length === 0}
            <p class="sum-line">{t(who.length === 0 ? "give.chooseWho" : "give.chooseWhere")}</p>
          {:else if tooMany}
            <p class="sum-line">{t("give.tooMany", { most: formatCount(MOST) })}</p>
          {:else}
            <p class="sum-line">
              {whoWords} <span class="sign">×</span> {counted("people.destinations", where.length)}
              <span class="sign">=</span> {counted("teams.accesses", pairs.length)}
            </p>
            {#if there > 0}
              <label class="sum-there">
                <input type="checkbox" bind:checked={replacing} />
                <span>{counted("give.there", there)}</span>
              </label>
            {/if}
          {/if}
        </div>
        {#if batch.running}
          <button type="button" onclick={() => batch.stop()}>{t("people.many.stop")}</button>
        {:else if outcome !== null}
          <div class="actions">
            {#if given.length > 0}<button type="button" class="ghost" onclick={undo}>{t("give.undo")}</button>{/if}
            <a class="button" href="#rights">{t("give.see")}</a>
          </div>
        {:else}
          <button type="submit" disabled={wanted.length === 0 || !known || preparing || terms.incomplete}>
            {terms.allow ? counted("give.do", wanted.length) : counted("give.forbid", wanted.length)}
          </button>
        {/if}
      </div>
    </form>
  {/if}
</section>

{#if batch.pending}
  <ReauthDialog {session} onDone={() => batch.confirmed()} onCancel={() => batch.stop()} {onFailure} />
{/if}
