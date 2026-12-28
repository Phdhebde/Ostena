<script lang="ts">
  // Asks whether the accesses are still of use (ADR-0040, section 10;
  // ADR-0056, section 10): which ones, who answers, by when, and what
  // becomes of those nobody answers about.
  import { choiceOf } from "./administration";
  import { onMount } from "svelte";
  import { adminReviews, people } from "./api";
  import type { Choice } from "./choices";
  import { findAccountGroups, findTeams } from "./choices";
  import Finder from "./Finder.svelte";
  import type { NewReview, PersonItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import Icon from "./Icon.svelte";
  import { formatDate, t } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    /** What the next page says first. */
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  const SCOPES = ["all", "accounts", "users"] as const;
  const DAYS = [14, 30, 60, 90];
  const today = Math.floor(Date.now() / 1000);
  let scope = $state<(typeof SCOPES)[number]>("all");
  let accountGroup = $state.raw<Choice | null>(null);
  let userGroup = $state.raw<(Choice & { login: string }) | null>(null);
  let days = $state(30);
  let everyone = $state(true);
  let reviewers = $state<string[]>([]);
  let keep = $state(false);

  /** Whether there is a group to choose, on each side. */
  let usable = $state.raw({ all: true, accounts: false, users: false });
  let able = $state<PersonItem[]>([]);
  onMount(async () => {
    // Without one of them, the rest of the page still serves.
    const [accounts, groups, roles] = await Promise.allSettled([findAccountGroups(""), people.groups({ limit: 1 }), people.list("", "roles")]);
    usable = {
      all: true,
      accounts: accounts.status === "fulfilled" && accounts.value.choices.length > 0,
      users: groups.status === "fulfilled" && groups.value.total > 0,
    };
    able = roles.status === "fulfilled" ? roles.value.people.filter((p) => choiceOf(p.administration ?? []).held.has("reviews.answer") && p.state === "active") : [];
  });

  const missing = $derived((scope === "accounts" && accountGroup === null) || (scope === "users" && userGroup === null));

  function open(event: SubmitEvent) {
    event.preventDefault();
    const review: NewReview = {
      duration_days: days,
      ...(scope === "accounts" && accountGroup !== null ? { account_group: accountGroup.name } : {}),
      ...(scope === "users" && userGroup !== null ? { user_group: userGroup.login } : {}),
      ...(everyone ? {} : { reviewers }),
      ...(keep ? { keep_unanswered: true } : {}),
    };
    void changes.run(async (despite) => {
      await adminReviews.open(despite ? { ...review, despite_advice: true } : review);
      onSaid(t("campaigns.opened"));
      window.location.hash = "#campaigns";
    });
  }
</script>

{#snippet option(group: string, value: string, label: string, checked: boolean, choose: () => void, disabled = false)}
  <label class="option">
    <input type="radio" name={`review-${group}`} {value} {checked} {disabled} onchange={choose} />
    <span>{label}</span>
  </label>
{/snippet}

{#snippet large(value: string, title: string, text: string, checked: boolean, choose: () => void)}
  <label class="pick-one">
    <input type="radio" name="review-silence" {value} {checked} onchange={choose} />
    <span class="pick-text"><strong>{title}</strong><span class="muted">{text}</span></span>
  </label>
{/snippet}

<section class="stack" aria-labelledby="titre-campaigns">
  <a class="back" href="#campaigns"><Icon name="back" />{t("title.campaigns")}</a>
  <div>
    <h1 id="titre-campaigns" tabindex="-1">{t("campaigns.new")}</h1>
    <p class="lead">{t("campaigns.newIntro")}</p>
  </div>
  <form class="card terms new-review" onsubmit={open}>
    <fieldset class="options">
      <legend>{t("campaigns.scope")}</legend>
      {#each SCOPES as s (s)}
        {@render option("scope", s, t(`campaigns.scope.${s}`), scope === s, () => (scope = s), !usable[s])}
      {/each}
    </fieldset>
    {#if scope === "accounts"}
      <Finder
        label={t("campaigns.accounts")}
        find={findAccountGroups}
        chosen={accountGroup}
        onChange={(g) => (accountGroup = g)}
        {onFailure}
      />
    {:else if scope === "users"}
      <Finder label={t("campaigns.users")} find={findTeams(false)} chosen={userGroup} onChange={(g) => (userGroup = g)} {onFailure} />
    {/if}
    <fieldset class="options">
      <legend>{t("campaigns.days")}</legend>
      {#each DAYS as d (d)}
        {@render option("days", String(d), t("campaigns.daysOf", { count: d }), days === d, () => (days = d))}
      {/each}
    </fieldset>
    <p class="hint">{t("rights.untilDay", { when: formatDate(today + days * 86_400) })}</p>
    <fieldset class="options">
      <legend>{t("campaigns.reviewers")}</legend>
      {@render option("reviewers", "all", t("campaigns.everyReviewer"), everyone, () => (everyone = true))}
      {@render option("reviewers", "some", t("campaigns.someReviewers"), !everyone, () => (everyone = false), able.length === 0)}
    </fieldset>
    {#if !everyone}
      <fieldset class="options">
        <legend class="visually-hidden">{t("campaigns.someReviewers")}</legend>
        {#each able as p (p.id)}
          <label class="option">
            <input type="checkbox" value={p.name} bind:group={reviewers} />
            <span>{p.display_name}</span>
          </label>
        {/each}
      </fieldset>
    {/if}
    <p class="hint">{t("campaigns.reviewersHint")}</p>
    <fieldset class="silence">
      <legend>{t("campaigns.silence")}</legend>
      {@render large("pause", t("campaigns.pause"), t("campaigns.pauseWhy"), !keep, () => (keep = false))}
      {@render large("keep", t("campaigns.keep"), t("campaigns.keepWhy"), keep, () => (keep = true))}
    </fieldset>
    <ChangeNotes {changes} {session} {onFailure} />
    <div class="actions">
      <button type="submit" disabled={changes.busy || missing || (!everyone && reviewers.length === 0)}>{t("campaigns.open")}</button>
      <a class="button secondary" href="#campaigns">{t("common.cancel")}</a>
    </div>
    <p class="hint">{t("campaigns.periodic")}</p>
  </form>
</section>
