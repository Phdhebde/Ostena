<script lang="ts">
  // The accesses on hold, for the role admin (ADR-0040, section 10): why
  // each one is, and one click to give it back. Below, those nobody uses,
  // still in force.
  import { onMount, tick } from "svelte";
  import { adminReviews } from "./api";
  import type { ReviewedRight, SessionInfo, SuspendedRight, SuspendedRights } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
  import { formatDate, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { keyOf, refOf } from "./reviews";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let rights = $state.raw<SuspendedRights | null>(null);
  let error = $state<string | null>(null);

  async function load() {
    try {
      rights = await adminReviews.suspended();
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(load);

  async function restore(r: ReviewedRight) {
    await changes.run(async () => {
      await adminReviews.restore(refOf(r));
      changes.done = t("suspended.restored", { name: r.display_name });
      await load();
      await tick();
      document.getElementById("suspended-result")?.focus();
    });
  }

  const ORIGINS: Record<SuspendedRight["origin"], Key> = {
    review: "suspended.review",
    expiry: "suspended.expiry",
    dormant: "suspended.dormantSince",
  };
  const targetOf = (r: ReviewedRight) => (r.target_group ? t("reviews.group", { name: r.target }) : r.target);
  const usedOf = (r: ReviewedRight) =>
    r.last_used_at === null ? t("reviews.neverUsed") : t("reviews.lastUsed", { when: formatDate(r.last_used_at) });
</script>

<section class="stack" aria-labelledby="titre-suspended">
  <a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>
  <div>
    <h1 id="titre-suspended" tabindex="-1">{t("title.suspended")}</h1>
    <p class="lead">{t("suspended.intro")}</p>
  </div>
  <p id="suspended-result" class={changes.done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{changes.done}</p>
  {#if error}<ErrorNote code={error} />{/if}
  <ChangeNotes {changes} {session} {onFailure} />
  {#if rights === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else}
    {#if rights.suspended.length === 0}
      <p>{t("suspended.none")}</p>
    {:else}
      <Paged items={rights.suspended} label={t("suspended.pages")}>
        {#snippet children(part)}
          <div class="card list-card">
            <table class="list-table">
              <thead>
                <tr>
                  <th scope="col">{t("rights.who")}</th>
                  <th scope="col">{t("rights.where")}</th>
                  <th scope="col" class="wide-only">{t("rights.lastUse")}</th>
                  <th scope="col"><span class="visually-hidden">{t("suspended.restore")}</span></th>
                </tr>
              </thead>
              <tbody>
                {#each part as s (keyOf(s.right))}
                  <tr>
                    <th scope="row">
                      <strong>{s.right.display_name}</strong>
                      <span class="muted">{t(ORIGINS[s.origin], { when: formatDate(s.suspended_at) })}</span>
                    </th>
                    <td>{targetOf(s.right)}</td>
                    <td class="wide-only muted">{usedOf(s.right)}</td>
                    <td class="last">
                      {#if s.right.user === session.username}
                        <span class="muted">{t("suspended.own")}</span>
                      {:else}
                        <button
                          type="button"
                          class="secondary"
                          disabled={changes.busy}
                          aria-label={t("suspended.restoreLabel", { name: s.right.display_name, target: targetOf(s.right) })}
                          onclick={() => void restore(s.right)}>{t("suspended.restore")}</button
                        >
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/snippet}
      </Paged>
    {/if}
    {#if rights.dormant.length > 0}
      <div>
        <h2>{t("suspended.dormant", { count: rights.dormant_total })}</h2>
        <p class="muted">{t("suspended.dormantIntro")}</p>
      </div>
      <Paged items={rights.dormant} label={t("suspended.dormantPages")}>
        {#snippet children(part)}
          <div class="card list-card">
            <table class="list-table">
              <thead>
                <tr>
                  <th scope="col">{t("rights.who")}</th>
                  <th scope="col">{t("rights.where")}</th>
                  <th scope="col">{t("rights.lastUse")}</th>
                  <th scope="col" class="wide-only">{t("suspended.next")}</th>
                </tr>
              </thead>
              <tbody>
                {#each part as d (keyOf(d.right))}
                  <tr>
                    <th scope="row"><strong>{d.right.display_name}</strong></th>
                    <td>{targetOf(d.right)}</td>
                    <td>{usedOf(d.right)}</td>
                    <td class="wide-only muted">
                      {d.suspended_from === null
                        ? t("suspended.flagged", { when: formatDate(d.flagged_at) })
                        : t("suspended.from", { when: formatDate(d.suspended_from) })}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/snippet}
      </Paged>
    {/if}
    {#if rights.suspended.length < rights.suspended_total || rights.dormant.length < rights.dormant_total}
      <p class="hint">{t("suspended.truncated")}</p>
    {/if}
  {/if}
</section>
