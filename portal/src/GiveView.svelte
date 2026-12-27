<script lang="ts">
  // Giving accesses (ADR-0056, section 8): who, where, on which terms, and
  // one action for all of them. One request each: the core decides and
  // audits every one.
  import { onMount, tick } from "svelte";
  import { rights } from "./api";
  import type { NewRight, Protocol, RightChoices, RightItem, SessionInfo } from "./api";
  import { Batch } from "./batch.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import Picker from "./Picker.svelte";
  import type { Choice } from "./Picker.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import TermsFields from "./TermsFields.svelte";
  import { keepTitle } from "./focus";
  import { counted, refusalMessage, t } from "./i18n.svelte";
  import { PROTOCOLS, chosenPeople, inPlace } from "./rights";
  import type { Page } from "./rights";
  import { wayOf } from "./rights-words";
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
  interface Target {
    part: Pick<NewRight, "account" | "account_group">;
    name: string;
    protocols: readonly Protocol[];
    privileged: string | null;
  }
  const ICONS: Readonly<Record<Protocol, IconName>> = { ssh: "terminal", rdp: "screen", vnc: "screen", web: "globe" };

  const terms = new Terms();
  const batch = new Batch<Wanted>((e) => onFailure(e));
  let choices = $state.raw<RightChoices | null>(null);
  let placed = $state.raw<RightItem[]>([]);
  let error = $state<string | null>(null);
  let preparing = $state(false);
  /** `user:<id>` or `group:<id>`. */
  let who = $state.raw<string[]>([]);
  /** `account:<id>` or `group:<id>`. */
  let where = $state.raw<string[]>([]);
  /** Those in place take these terms too. */
  let replacing = $state(false);
  /** Those just given, to take them back. */
  let given = $state.raw<Wanted[]>([]);
  let outcome = $state<"given" | "undone" | null>(null);

  const people = $derived<Choice[]>([
    ...(choices?.groups ?? []).map((g) => ({ id: `group:${g.id}`, name: g.display_name, hint: t("give.group"), icon: "users" as const })),
    ...(choices?.people ?? []).map((p) => ({ id: `user:${p.id}`, name: p.display_name, hint: p.name, icon: null })),
  ]);
  const places = $derived<Choice[]>([
    ...(choices?.account_groups ?? []).map((g) => ({ id: `group:${g.id}`, name: g.name, hint: t("give.accountGroup"), icon: "server" as const })),
    ...(choices?.accounts ?? []).map((a) => ({
      id: `account:${a.id}`,
      name: a.display_name ?? a.resource,
      hint: t("give.account", { way: a.protocols.map(wayOf).join(", "), account: a.account }),
      icon: ICONS[a.protocols[0] ?? "ssh"],
    })),
  ]);

  /** What each of the chosen destinations answers. */
  const targets = $derived(
    where.flatMap((key): Target[] => {
      const id = key.slice(key.indexOf(":") + 1);
      if (key.startsWith("group:")) {
        const g = choices?.account_groups.find((x) => x.id === id);
        return g === undefined
          ? []
          : [{ part: { account_group: id }, name: g.name, protocols: PROTOCOLS, privileged: g.privileged ? g.name : null }];
      }
      const a = choices?.accounts.find((x) => x.id === id);
      return a === undefined
        ? []
        : [{ part: { account: id }, name: a.display_name ?? a.resource, protocols: a.protocols, privileged: a.privileged ? a.account : null }];
    }),
  );
  const offered = $derived(PROTOCOLS.filter((p) => targets.some((x) => x.protocols.includes(p))));
  const privileged = $derived([...new Set(targets.flatMap((x) => x.privileged ?? []))]);

  /** Every pair, but where no way in is left. */
  const pairs = $derived(
    who.flatMap((key) => {
      const id = key.slice(key.indexOf(":") + 1);
      const name = people.find((p) => p.id === key)?.name ?? "";
      const part = key.startsWith("group:") ? { user_group: id } : { user: id };
      return targets.flatMap((x) => {
        const right: NewRight = { ...part, ...x.part, ...terms.toRight(x.protocols) };
        return right.protocols.length === 0 ? [] : [{ who: name, where: x.name, right, old: inPlace(placed, right) }];
      });
    }),
  );
  const there = $derived(pairs.filter((p) => p.old !== undefined).length);
  const wanted = $derived<Wanted[]>(
    pairs
      .filter((p) => replacing || p.old === undefined)
      .map(({ who: a, where: b, right, old }) => ({ who: a, where: b, right: old === undefined ? right : { ...right, replaces: old.id } })),
  );

  onMount(async () => {
    try {
      const [all, hours, list] = await Promise.all([rights.choices(), rights.schedules(), rights.list()]);
      await keepTitle("titre-rights", () => {
        terms.schedules = hours;
        placed = list.rights;
        choices = all;
        const from = chosenPeople().map((id) => `user:${id}`);
        who = (asked.subject === undefined ? from : [`${asked.subject.kind}:${asked.subject.id}`]).filter((key) =>
          people.some((p) => p.id === key),
        );
        const first = all.accounts.find((a) => a.resource === asked.resource);
        where = first === undefined ? [] : [`account:${first.id}`];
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
      placed = (await rights.list()).rights;
    } catch (e) {
      error = onFailure(e);
    }
    await tick();
    document.getElementById("give-result")?.focus();
  }

  const users = $derived(who.filter((k) => k.startsWith("user:")).length);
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
  {#if choices === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if places.length === 0}
    <p class="lead">{t("rights.nowhere")}</p>
  {:else}
    <form class="stack" onsubmit={(e) => void submit(e)} oninput={touched}>
      <div class="give-columns">
        <Picker texts="give.who" choices={people} chosen={who} onChange={(x) => (who = x)} />
        <Picker texts="give.where" choices={places} chosen={where} onChange={(x) => (where = x)} />
        <section class="card terms" aria-labelledby="titre-comment">
          <h2 id="titre-comment">{t("give.how")}</h2>
          <TermsFields {terms} {offered} {privileged} wrongEnd={undefined} />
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
          <button type="submit" disabled={wanted.length === 0 || preparing || terms.incomplete}>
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
