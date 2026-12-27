<script lang="ts">
  // The home page of the administration (ADR-0055): the first steps while
  // some are left, then what asks for someone. It reads the lists of the
  // other pages, and says when one of them could not be read.
  import { may } from "./admin-nav";
  import { onMount } from "svelte";
  import { adminReviews, destinations, gateways, people, rights, vault } from "./api";
  import type { SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import LiveScene from "./LiveScene.svelte";
  import { counted, formatCount, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { stepsOf, tasksOf } from "./overview";
  import type { Known, Step } from "./overview";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  let known = $state.raw<Known | null>(null);
  let error = $state<string | null>(null);
  let now = $state(0);

  const HREF: Readonly<Record<Step, string>> = {
    gateway: "#gateways/new",
    destination: "#admin/new",
    person: "#people/new",
    right: "#rights/new",
  };

  // The core counts, whatever there is (ADR-0058): the first ones, by name.
  const FEW = { limit: 3 };
  async function machinesKnown() {
    const [all, bare, kept] = await Promise.all([destinations.list({ limit: 1 }), destinations.list(FEW, "bare"), destinations.list(FEW, "vault")]);
    return {
      total: all.total,
      bare: { total: bare.total, first: bare.destinations },
      vault: { total: kept.total, first: kept.destinations },
    };
  }
  async function peopleKnown() {
    const [all, expired, roles] = await Promise.all([people.list("", "all", 0, 1), people.list("", "expired", 0, 3), people.list("", "roles")]);
    return { total: all.total, expired: { total: expired.total, first: expired.people }, roles: roles.people };
  }
  async function rightsKnown() {
    const [all, soon] = await Promise.all([rights.list({ limit: 1 }), rights.list(FEW, { filter: "soon" })]);
    return { total: all.total, soon: { total: soon.total, first: soon.rights } };
  }

  async function load() {
    error = null;
    /** One list that fails hides its own tasks only, and is told. */
    async function list<T>(reading: Promise<T>): Promise<T | null> {
      try {
        return await reading;
      } catch (e) {
        error ??= onFailure(e);
        return null;
      }
    }
    const [g, d, p, r, v, c, s] = await Promise.all([
      may(session, "gateways.manage") ? list(gateways.list()) : null,
      may(session, "machines.view") ? list(machinesKnown()) : null,
      may(session, "people.view") ? list(peopleKnown()) : null,
      may(session, "accesses.view") ? list(rightsKnown()) : null,
      may(session, "vault.view") ? list(vault.summary()) : null,
      may(session, "reviews.launch") ? list(adminReviews.list()) : null,
      may(session, "reviews.launch") ? list(adminReviews.suspended()) : null,
    ]);
    now = Math.floor(Date.now() / 1000);
    known = {
      gateways: g,
      destinations: d,
      gives: may(session, "roles.give"),
      people: p,
      rights: r,
      vault: v,
      reviews: c,
      suspended: s,
    };
  }
  onMount(load);

  const steps = $derived(known === null ? [] : stepsOf(known));
  const tasks = $derived(known === null ? [] : tasksOf(known, now));
  /** The first one left to do. */
  const next = $derived(steps.find((s) => !s.done)?.step);
  const up = $derived(known?.gateways?.groups.filter((g) => g.machines.some((m) => m.link !== undefined)).length ?? 0);
</script>

<section class="stack overview" aria-labelledby="titre-overview">
  <div class="heading">
    <h1 id="titre-overview" tabindex="-1">
      {known === null || error !== null ? t("title.overview") : tasks.length > 0 ? counted("overview.count", tasks.length) : steps.length > 0 ? t("overview.start") : t("overview.calm")}
    </h1>
    <button type="button" class="secondary" onclick={() => void load()}>{t("vault.refresh")}</button>
  </div>
  {#if error}<ErrorNote code={error} /><p class="muted">{t("overview.partial")}</p>{/if}
  {#if known === null}
    <p class="muted">{t("app.loading")}</p>
  {:else}
    {#if steps.length > 0}
      <section class="card" aria-labelledby="titre-debuts">
        <div>
          <h2 id="titre-debuts">{t("overview.start")}</h2>
          <p class="muted">{t("overview.startHint")}</p>
        </div>
        <ol class="rows">
          {#each steps as s (s.step)}
            <li>
              <span class="row-text">
                <strong>{t(`overview.step.${s.step}`)}</strong>
                <span class="muted small">{t(`overview.stepWhy.${s.step}`)}</span>
              </span>
              {#if s.done}
                <span class="chip good"><Icon name="check" />{t("overview.done")}</span>
              {:else}
                <a class={s.step === next ? "button" : "button secondary"} href={HREF[s.step]}>{t(`overview.go.${s.step}`)}</a>
              {/if}
            </li>
          {/each}
        </ol>
      </section>
    {/if}

    <div class="overview-day">
    <section aria-labelledby="titre-afaire">
      <h2 id="titre-afaire">{t("overview.tasks")}</h2>
      {#if tasks.length === 0}
        <p class="card soft">{t(error === null ? "overview.allWell" : "overview.nothingSeen")}</p>
      {:else}
        <ul class="lines">
          {#each tasks as task (task.kind)}
            <li>
              <a class="line line-go" href={task.href}>
                <span class="line-text">
                  <span class="line-name">{counted(`overview.${task.kind}`, task.count)}</span>
                  <span class="muted small">
                    {#if task.names.length > 0}{task.names.join(", ")}{task.count > task.names.length ? "…" : "."}{/if}
                    {t(`overview.${task.kind}.why` as Key)}
                  </span>
                </span>
                <span class={`chip ${task.tone}`}>{t(`overview.tone.${task.tone}`)}</span>
              </a>
            </li>
          {/each}
        </ul>
      {/if}
    </section>

    <section aria-labelledby="titre-raccourcis">
      <h2 id="titre-raccourcis">{t("overview.quick")}</h2>
      <ul class="quick">
        <li><a href="#people/new"><Icon name="user" />{t("people.invite")}</a></li>
        <li><a href="#rights/new"><Icon name="path" />{t("rights.give")}</a></li>
        <li><a href="#admin/new"><Icon name="server" />{t("overview.addMachine")}</a></li>
        <li><a href="#gateways/new"><Icon name="gate" />{t("overview.addGateway")}</a></li>
      </ul>
    </section>
    </div>

    {#if may(session, "sessions.view")}<LiveScene {onFailure} />{/if}

    <section aria-labelledby="titre-etat">
      <h2 id="titre-etat">{t("overview.state")}</h2>
      <ul class="tallies">
        {#if known.people !== null}
          <li><a href="#people"><strong>{formatCount(known.people.total)}</strong>{t("title.people")}</a></li>
        {/if}
        {#if known.rights !== null}
          <li><a href="#rights"><strong>{formatCount(known.rights.total)}</strong>{t("overview.accesses")}</a></li>
        {/if}
        {#if known.destinations !== null}
          <li><a href="#admin"><strong>{formatCount(known.destinations.total)}</strong>{t("admin.resources")}</a></li>
        {/if}
        {#if known.gateways !== null}
          <li>
            <a href="#gateways"
              ><strong>{t("overview.outOf", { up, all: known.gateways.groups.length })}</strong>{t("overview.gatewaysUp")}</a
            >
          </li>
        {/if}
      </ul>
    </section>
  {/if}
</section>
