<script lang="ts">
  // The pages of the administration, in a file of their own: the login page
  // and the people who only connect never load it (budget, ADR-0020).
  import "./locales/admin";
  import ApprovalsView from "./ApprovalsView.svelte";
  import AuditView from "./AuditView.svelte";
  import AccountGroupsView from "./AccountGroupsView.svelte";
  import AdministerView from "./AdministerView.svelte";
  import AdministratorNew from "./AdministratorNew.svelte";
  import AdministratorsView from "./AdministratorsView.svelte";
  import AlertView from "./AlertView.svelte";
  import AlertsView from "./AlertsView.svelte";
  import AddMachineView from "./AddMachineView.svelte";
  import CampaignsView from "./CampaignsView.svelte";
  import DestinationView from "./DestinationView.svelte";
  import DestinationsView from "./DestinationsView.svelte";
  import EmergenciesView from "./EmergenciesView.svelte";
  import GatewayView from "./GatewayView.svelte";
  import GatewaysView from "./GatewaysView.svelte";
  import DiscoveryView from "./DiscoveryView.svelte";
  import ImportView from "./ImportView.svelte";
  import InviteView from "./InviteView.svelte";
  import MissingView from "./MissingView.svelte";
  import NewDestinationView from "./NewDestinationView.svelte";
  import NewGatewayView from "./NewGatewayView.svelte";
  import NewReviewView from "./NewReviewView.svelte";
  import OverviewView from "./OverviewView.svelte";
  import PeopleView from "./PeopleView.svelte";
  import PersonView from "./PersonView.svelte";
  import RightsView from "./RightsView.svelte";
  import RequirementsView from "./RequirementsView.svelte";
  import ReviewsView from "./ReviewsView.svelte";
  import SecurityView from "./SecurityView.svelte";
  import SessionsView from "./SessionsView.svelte";
  import SupervisionView from "./SupervisionView.svelte";
  import SuspendedView from "./SuspendedView.svelte";
  import TeamsView from "./TeamsView.svelte";
  import Trail from "./Trail.svelte";
  import VaultAccountView from "./VaultAccountView.svelte";
  import VaultAddView from "./VaultAddView.svelte";
  import VaultLinkView from "./VaultLinkView.svelte";
  import VaultView from "./VaultView.svelte";
  import { keyOf, opens } from "./admin-nav";
  import type { AdminView } from "./admin-nav";
  import { isPreset } from "./administration";
  import type { SessionInfo } from "./api";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  let {
    shown,
    page,
    session,
    onSession,
    onChange,
    onFailure,
  }: {
    shown: AdminView;
    /** What follows the view in the address: a person, a group. */
    page: string;
    session: SessionInfo;
    /** What the session may do changed. */
    onSession: (s: SessionInfo) => void;
    /** Something that waited was answered: the counts are read again. */
    onChange: () => void;
    onFailure: (e: unknown) => string | null;
  } = $props();
  /** What was just done, told on the page that follows. */
  let said = $state("");
</script>

<Trail {shown} {session} />
{#if !opens(session, shown)}
  {#key shown}
    <MissingView
      title={t((shown === "admin" ? "admin.resources" : `title.${shown}`) as Key)}
      name={shown}
      permission={keyOf(shown)}
      {session}
      {onSession}
      {onFailure}
    />
  {/key}
{:else if shown === "administrators"}
  {#key page}
    {@const [id = "", ready = ""] = page.split(":")}
    {@const preset = isPreset(ready) ? ready : null}
    {#if page === ""}
      <AdministratorsView {said} onSaid={(text) => (said = text)} {onFailure} />
    {:else if id === "new"}
      <AdministratorNew {preset} {onFailure} />
    {:else}
      <AdministerView {id} {preset} {session} {onSession} onSaid={(text) => (said = text)} {onFailure} />
    {/if}
  {/key}
{:else if shown === "overview"}
  <OverviewView {session} {onFailure} />
{:else if shown === "journal"}
  {#key page}<AuditView about={page} {onFailure} />{/key}
{:else if shown === "people"}
  {#key page}
    {#if page === "" || page === "expired" || page === "inactive"}
      <PeopleView first={page === "" ? null : page} {session} {onFailure} />
    {:else if page === "new"}
      <InviteView {session} {onFailure} />
    {:else}
      {@const [id = "", part = ""] = page.split(":")}
      <PersonView {id} {part} {session} {onFailure} />
    {/if}
  {/key}
{:else if shown === "rights"}
  {#key page}
    <RightsView {page} {session} {said} onSaid={(text) => (said = text)} {onFailure} />
  {/key}
{:else if shown === "teams"}
  {#key page}<TeamsView id={page} {session} {onFailure} />{/key}
{:else if shown === "gateways"}
  {#key page}
    {#if page === ""}
      <GatewaysView {session} {onFailure} />
    {:else if page === "new"}
      <NewGatewayView {session} {onFailure} />
    {:else if page.startsWith("add:")}
      <AddMachineView id={page.slice(4)} {session} {onFailure} />
    {:else}
      <GatewayView id={page} {session} {onFailure} />
    {/if}
  {/key}
{:else if shown === "alerts"}
  {#key page}
    {#if page === ""}
      <AlertsView {session} {said} onSaid={(text) => (said = text)} {onFailure} />
    {:else}
      <AlertView id={page} {session} onSaid={(text) => (said = text)} {onFailure} />
    {/if}
  {/key}
{:else if shown === "requirements"}
  <RequirementsView {session} {onFailure} />
{:else if shown === "vault"}
  {#key page}
    {@const [id = "", resource = ""] = page.split(":")}
    {#if page === "" || page === "attention"}
      <VaultView attention={page === "attention"} {session} {said} onSaid={(text) => (said = text)} {onFailure} />
    {:else if page === "link"}
      <VaultLinkView />
    {:else if id === "new"}
      <VaultAddView {resource} {session} onSaid={(text) => (said = text)} {onFailure} />
    {:else}
      <VaultAccountView {id} {session} {onFailure} />
    {/if}
  {/key}
{:else if shown === "campaigns"}
  {#key page}
    {#if page === "new"}
      <NewReviewView {session} onSaid={(text) => (said = text)} {onFailure} />
    {:else}
      <CampaignsView {session} {said} onSaid={(text) => (said = text)} {onFailure} />
    {/if}
  {/key}
{:else if shown === "suspended"}
  <SuspendedView {session} {onFailure} />
{:else if shown === "approvals"}
  <ApprovalsView {session} {onFailure} {onChange} />
{:else if shown === "reviews"}
  <ReviewsView {session} {onFailure} {onChange} />
{:else if shown === "emergencies"}
  <EmergenciesView {session} {onFailure} {onChange} />
{:else if shown === "security"}
  <SecurityView {session} {onFailure} />
{:else if shown === "live"}
  <SupervisionView me={session} {onFailure} />
{:else if shown === "audit"}
  {#key page}<SessionsView audit about={page} me={session.username} {onFailure} />{/key}
{:else if shown === "groups"}
  <AccountGroupsView {session} {onFailure} />
{:else}
  {#key page}
    {#if page === "" || page === "bare" || page === "vault"}
      <DestinationsView first={page === "" ? "all" : page} {session} {said} onSaid={(text) => (said = text)} {onFailure} />
    {:else if page === "new"}
      <NewDestinationView {session} onSaid={(text) => (said = text)} {onFailure} />
    {:else if page === "import"}
      <ImportView {session} {onFailure} />
    {:else if page === "discovery"}
      <DiscoveryView {session} {onFailure} />
    {:else}
      <DestinationView id={page} {session} {said} onSaid={(text) => (said = text)} {onFailure} />
    {/if}
  {/key}
{/if}
