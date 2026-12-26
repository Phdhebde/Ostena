<script lang="ts">
  // The pages of the administration, in a file of their own: the login page
  // and the people who only connect never load it (budget, ADR-0020).
  import "./locales/admin";
  import AdminView from "./AdminView.svelte";
  import AddMachineView from "./AddMachineView.svelte";
  import GatewayView from "./GatewayView.svelte";
  import GatewaysView from "./GatewaysView.svelte";
  import InviteView from "./InviteView.svelte";
  import NewGatewayView from "./NewGatewayView.svelte";
  import PeopleView from "./PeopleView.svelte";
  import PersonView from "./PersonView.svelte";
  import RightsView from "./RightsView.svelte";
  import ReviewsAdmin from "./ReviewsAdmin.svelte";
  import TeamsView from "./TeamsView.svelte";
  import VaultView from "./VaultView.svelte";
  import type { SessionInfo } from "./api";

  let {
    shown,
    page,
    session,
    onSession,
    onFailure,
  }: {
    shown: string;
    /** What follows the view in the address: a person, a group. */
    page: string;
    session: SessionInfo;
    /** The roles of the session changed. */
    onSession: (s: SessionInfo) => void;
    onFailure: (e: unknown) => string | null;
  } = $props();
  /** What was just done to a right, told on the list. */
  let said = $state("");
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
{:else if shown === "rights"}
  {#key page}
    <RightsView {page} {session} {said} onSaid={(text) => (said = text)} {onSession} {onFailure} />
  {/key}
{:else if shown === "teams"}
  {#key page}<TeamsView id={page} {session} {onFailure} />{/key}
{:else if shown === "gateways"}
  {#key page}
    {#if page === ""}
      <GatewaysView {onFailure} />
    {:else if page === "new"}
      <NewGatewayView {session} {onFailure} />
    {:else if page.startsWith("add:")}
      <AddMachineView id={page.slice(4)} {session} {onFailure} />
    {:else}
      <GatewayView id={page} {session} {onFailure} />
    {/if}
  {/key}
{:else if shown === "vault"}
  <VaultView {onFailure} />
{:else if shown === "campaigns" || shown === "suspended"}
  {#key shown}
    <ReviewsAdmin {session} suspended={shown === "suspended"} {onFailure} />
  {/key}
{:else}
  <AdminView {session} groups={shown === "groups"} {onFailure} />
{/if}
