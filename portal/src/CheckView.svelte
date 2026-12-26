<script lang="ts">
  // "May this person go there?" (ADR-0052, section 5): the decision point
  // that opens the sessions answers, and the page says why.
  import { onMount, tick } from "svelte";
  import { rights } from "./api";
  import type { AccessAnswer, CheckedAccess, RightChoices, ScheduleItem } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { best } from "./rights";
  import type { Page } from "./rights";
  import { endOf, hoursOf, placeOf, wayOf } from "./rights-words";

  interface Props {
    asked: Extract<Page, { kind: "check" }>;
    onFailure: (e: unknown) => string | null;
  }
  let { asked, onFailure }: Props = $props();

  let choices = $state.raw<RightChoices | null>(null);
  let schedules = $state.raw<ScheduleItem[]>([]);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let user = $state("");
  let resource = $state("");
  let later = $state(false);
  let at = $state("");
  let answer = $state.raw<{ of: AccessAnswer; name: string; user: string; place: string; resource: string } | null>(null);

  let places = $derived([...new Map((choices?.accounts ?? []).map((a) => [a.resource, a.display_name ?? a.resource]))]);
  let main = $derived(answer === null ? null : best(answer.of.accesses));

  onMount(async () => {
    try {
      [choices, schedules] = await Promise.all([rights.choices(), rights.schedules()]);
      user = asked.user ?? "";
      resource = asked.resource ?? "";
      if (user !== "" && resource !== "") {
        await ask();
      }
    } catch (e) {
      error = onFailure(e);
    }
  });

  async function ask() {
    busy = true;
    error = null;
    answer = null;
    try {
      const of = await rights.check(user, resource, later && at !== "" ? Math.floor(new Date(at).getTime() / 1000) : undefined);
      answer = {
        of,
        user,
        resource,
        name: choices?.people.find((p) => p.id === user)?.display_name ?? "",
        place: places.find(([r]) => r === resource)?.[1] ?? resource,
      };
      await tick();
      document.getElementById("titre-reponse")?.focus();
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  interface Step {
    icon: IconName;
    tone: "good" | "wait" | "bad";
    text: string;
  }
  /** Why, in the order a person would tell it. */
  function steps(a: NonNullable<typeof answer>, c: CheckedAccess): Step[] {
    const out: Step[] = [];
    const add = (tone: Step["tone"], text: string) =>
      out.push({ tone, text, icon: tone === "good" ? "check" : tone === "wait" ? "clock" : "close" });
    if (!a.of.active) {
      add("bad", t("check.inactive", { name: a.name }));
    }
    const r = c.right;
    const what = { name: a.name, target: a.place, account: c.account, way: wayOf(c.protocol) };
    if (r === undefined) {
      add(c.verdict === "allowed" ? "good" : "bad", t(c.verdict === "allowed" ? "check.passing" : "check.noRight", what));
    } else {
      if (r.subject.kind === "group") {
        add("good", t("check.member", { name: a.name, group: r.subject.display_name }));
      }
      const given = { ...what, name: r.subject.display_name, target: placeOf(r) };
      if (c.verdict === "denied") {
        add("bad", t("check.denied", given));
      } else {
        add("good", t(r.target.kind === "group" ? "check.mayGroup" : "check.may", given));
        if (c.verdict === "suspended") {
          add("bad", t("check.suspended", { name: a.name }));
        }
        if (r.on_request) {
          add("wait", t("check.onRequest"));
        }
        if (r.schedule !== undefined) {
          add(c.verdict === "outside_window" ? "wait" : "good", t("check.hours", { hours: hoursOf(r.schedule, schedules) }));
        }
        add("good", `${endOf(r.valid_until)}.`);
      }
    }
    add(a.of.gateway ? "good" : "bad", t(a.of.gateway ? "check.gateway" : "check.noGateway"));
    return out;
  }
</script>

<section class="give" aria-labelledby="titre-rights">
  <a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>
  <h1 id="titre-rights" tabindex="-1">{t("rights.check")}</h1>
  {#if choices === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else}
    <form
      onsubmit={(e) => {
        e.preventDefault();
        void ask();
      }}
    >
      <p class="sentence">
        <select aria-label={t("rights.who")} required bind:value={user}>
          <option value="" disabled>{t("rights.someone")}</option>
          {#each choices.people as p (p.id)}<option value={p.id}>{p.display_name}</option>{/each}
        </select>
        {t("check.mayGo")}
        <select aria-label={t("rights.where")} required bind:value={resource}>
          <option value="" disabled>{t("rights.somewhere")}</option>
          {#each places as [r, label] (r)}<option value={r}>{label}</option>{/each}
        </select>
        <select aria-label={t("rights.when")} bind:value={later}>
          <option value={false}>{t("check.now")}</option>
          <option value={true}>{t("check.at")}</option>
        </select>
        {t("check.mark")}
      </p>
      {#if later}
        <div class="field">
          <label for="check-at">{t("rights.when")}</label>
          <input id="check-at" type="datetime-local" required bind:value={at} />
        </div>
      {/if}
      <button type="submit" disabled={busy}>{t("check.ask")}</button>
    </form>
  {/if}
  {#if error}<ErrorNote code={error} />{/if}
  {#if answer !== null}
    {@const a = answer}
    {@const verdict = a.of.active ? (main?.verdict ?? "none") : "inactive"}
    <section class="card" aria-labelledby="titre-reponse">
      <h2 id="titre-reponse" tabindex="-1">{t(`check.verdict.${verdict}` as Key)}</h2>
      {#if main !== null}
        <ol class="rows">
          {#each steps(a, main) as s, i (i)}
            <li class={`step-${s.tone}`}><Icon name={s.icon} /><span class="row-text">{s.text}</span></li>
          {/each}
        </ol>
      {/if}
      {#if a.of.accesses.length > 1}
        <h3>{t("check.others", { target: a.place })}</h3>
        <ul class="rows">
          {#each a.of.accesses.filter((x) => x !== main) as x (`${x.account} ${x.protocol}`)}
            <li>
              <span class="row-text">{x.account}, {wayOf(x.protocol)}</span>
              <span class={`chip ${x.verdict === "allowed" ? "good" : x.verdict === "on_request" || x.verdict === "outside_window" ? "wait" : ""}`}
                >{t(`check.short.${x.verdict}` as Key)}</span
              >
            </li>
          {/each}
        </ul>
      {/if}
      <div class="actions">
        {#if main?.right !== undefined}
          <a class="button secondary" href={`#rights/edit:${main.right.id}`}>{t("check.edit")}</a>
        {/if}
        <a class={`button ${main?.right === undefined ? "secondary" : "link"}`} href={`#rights/new:user:${a.user}:${a.resource}`}>{t("check.give", { name: a.name })}</a>
      </div>
    </section>
  {/if}
</section>
