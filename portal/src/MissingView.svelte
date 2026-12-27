<script lang="ts">
  // A page one may not open, for someone who can change that (ADR-0057): the
  // role it takes, added at once, for an hour if that is enough.
  import { onMount, tick } from "svelte";
  import { currentSession, people } from "./api";
  import type { AdminGrant, Permission, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";
  import { completed, holdsPart, presetWith } from "./administration";
  import { t } from "./i18n.svelte";
  import { dateField, endOfDay } from "./rights";

  interface Props {
    /** The page wanted, and what opens it. */
    title: string;
    name: string;
    permission: Permission;
    session: SessionInfo;
    onSession: (s: SessionInfo) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { title, name, permission, session, onSession, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  const TIMES = ["hour", "0", "none"] as const;
  let time = $state<(typeof TIMES)[number]>("hour");
  let own = $state.raw<AdminGrant[]>([]);
  const role = $derived(t(`preset.${presetWith(permission)}`));

  onMount(async () => {
    own = (await people.page(session.user).catch(() => null))?.person.administration ?? [];
  });

  function add() {
    void changes.run(async (despite) => {
      const now = Math.floor(Date.now() / 1000);
      const end = time === "none" ? undefined : time === "hour" ? now + 3600 : endOfDay(dateField(now));
      // As it is now: nothing given meanwhile is lost.
      const held = (await people.page(session.user)).person.administration ?? [];
      await people.administer(session.user, completed(held, permission, end), despite);
      const next = await currentSession();
      if (next !== null) {
        onSession(next);
        await tick();
        document.getElementById(`titre-${name}`)?.focus();
      }
    });
  }
</script>

<section class="narrow missing" aria-labelledby={`titre-${name}`}>
  <div class="card">
    <Icon name="shield" />
    <h1 id={`titre-${name}`} tabindex="-1">{t("missing.title")}</h1>
    <p>{t("missing.why", { page: title, role })}</p>
    {#if holdsPart(own, permission)}
      <p class="muted">{t("missing.same")}</p>
    {:else}
      <Segmented
        legend={t("missing.time")}
        name="missing-time"
        value={time}
        options={TIMES.map((x) => ({ value: x, label: t(`administer.until.${x}`) }))}
        onChange={(x) => (time = x)}
      />
    {/if}
    <ChangeNotes {changes} {session} {onFailure} />
    <button type="button" class="wide" disabled={changes.busy} onclick={add}>{t("missing.add")}</button>
    <a class="button secondary wide" href="#administrators/new">{t("missing.other")}</a>
    <p class="muted small">{t("missing.logged")}</p>
  </div>
</section>
