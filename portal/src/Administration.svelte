<script lang="ts">
  // The pages of the administration, in a file of their own: the login page
  // and the people who only connect never load it (budget, ADR-0020).
  import AdminView from "./AdminView.svelte";
  import InviteView from "./InviteView.svelte";
  import PeopleView from "./PeopleView.svelte";
  import PersonView from "./PersonView.svelte";
  import ReviewsAdmin from "./ReviewsAdmin.svelte";
  import TeamsView from "./TeamsView.svelte";
  import VaultView from "./VaultView.svelte";
  import type { SessionInfo } from "./api";

  let {
    shown,
    page,
    session,
    onFailure,
  }: {
    shown: string;
    /** What follows the view in the address: a person, a group. */
    page: string;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  } = $props();
</script>

{#if shown === "people"}
  {#key page}
    {#if page === ""}
      <PeopleView {onFailure} />
    {:else if page === "new"}
      <InviteView {session} {onFailure} />
    {:else}
      <PersonView id={page} {session} {onFailure} />
    {/if}
  {/key}
{:else if shown === "teams"}
  {#key page}<TeamsView id={page} {session} {onFailure} />{/key}
{:else if shown === "vault"}
  <VaultView {onFailure} />
{:else if shown === "campaigns" || shown === "suspended"}
  {#key shown}
    <ReviewsAdmin {session} suspended={shown === "suspended"} {onFailure} />
  {/key}
{:else}
  <AdminView {session} groups={shown === "groups"} {onFailure} />
{/if}
