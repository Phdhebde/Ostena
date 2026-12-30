//! The `OpenAPI` document of the portal API against the route table and the
//! Rust types (ADR-0020): every route is described with the same method,
//! authentication, role and fresh authentication, nothing else is
//! described, and every example of every schema goes through the strict
//! Rust type and encodes back to the same JSON.

#![allow(clippy::unwrap_used, clippy::panic, reason = "test")]

use std::collections::BTreeSet;

use ostena_common::api::device::{DeviceDecisionRequest, DeviceInfo, DeviceLookupRequest};
use ostena_common::api::portal::{
    AccessSessionItem, AccessSessionList, AccountGroupItem, AccountGroupMember, Catalog,
    CatalogAccess, CatalogItem, Created, InventoryView, NewAccountGroup, NewResource, Protocol,
    RdpMode, Recording, ResourceDisplayName, ResourceItem, ResourceRdp, ResourceVnc, ResourceWeb,
    SessionChannel, SessionEnd, VncCredentials, VncLegacy, VncSecurity, WebMode, is_display_name,
    parse_account,
};
use ostena_common::api::web::{
    AccessChannel, AccessGrant, AccessProtocol, AccessRequest, Channel, Desktop, ErrorBody,
    LoginSessionItem, LoginSessionList, LogoutRedirect, NegotiateRequest, ProviderItem,
    ProviderKind, ProviderList, ReauthenticateRequest, RevokeRequest, Role, SecondFactorRequest,
    SessionInfo, SessionRequest, SsoRedirect,
};
use ostena_common::api::webauthn::{
    WebAuthnAssertion, WebAuthnChallenge, WebAuthnCreation, WebAuthnCredentialItem,
    WebAuthnCredentialList, WebAuthnRegistration,
};
use ostena_core::web::OPENAPI;
use ostena_core::web::routes::{Access, ROUTES};
use serde_json::Value;

fn document() -> Value {
    serde_json::from_str(OPENAPI).unwrap()
}

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

#[test]
fn every_route_is_described_and_nothing_else() {
    let doc = document();
    assert_eq!(doc["openapi"], "3.1.0");
    // The default: a session.
    assert_eq!(doc["security"], serde_json::json!([{ "session": [] }]));
    let mut described = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, _) in item.as_object().unwrap() {
            assert!(METHODS.contains(&method.as_str()), "{path}: {method}");
            described.insert((method.clone(), path.clone()));
        }
    }
    let routed: BTreeSet<_> = ROUTES
        .iter()
        .map(|r| (r.method.openapi().to_owned(), r.path.to_owned()))
        .collect();
    assert_eq!(described, routed);

    for route in ROUTES {
        let operation = &doc["paths"][route.path][route.method.openapi()];
        let at = format!("{} {}", route.method.openapi(), route.path);
        // Authentication: `security: []` exactly for the public routes.
        let public = operation.get("security") == Some(&serde_json::json!([]));
        assert_eq!(public, route.access == Access::Public, "{at}: security");
        if let Some(security) = operation.get("security") {
            assert!(
                security == &serde_json::json!([]),
                "{at}: only the default security or none"
            );
        }
        // The permissions, one of which is enough.
        let permissions = operation.get("x-ostena-permissions").cloned();
        let expected = match route.access {
            Access::May(p) => Some(serde_json::to_value(p).unwrap()),
            _ => None,
        };
        assert_eq!(permissions, expected, "{at}: permissions");
        // Fresh authentication.
        let fresh = operation
            .get("x-ostena-fresh-authentication")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(fresh, route.fresh, "{at}: fresh authentication");
        // Every route with a session can answer 401.
        if route.access != Access::Public {
            assert!(
                operation["responses"].get("401").is_some(),
                "{at}: no 401 described"
            );
        }
        // A path parameter is declared for each `{…}` segment.
        if route.path.contains("{id}") {
            let parameters = operation["parameters"].as_array().unwrap();
            assert!(
                parameters
                    .iter()
                    .any(|p| p["name"] == "id" && p["in"] == "path" && p["required"] == true),
                "{at}: parameter id"
            );
        }
    }
}

/// [`round_trip`] for the schemas of the views of the portal.
fn portal_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    Some(match name {
        "Catalog" => serde_json::to_value(Catalog::parse(bytes).unwrap()).unwrap(),
        "CatalogItem" => {
            let item: CatalogItem = serde_json::from_slice(bytes).unwrap();
            Catalog::parse(
                &serde_json::to_vec(&Catalog {
                    items: vec![item.clone()],
                    truncated: false,
                    policy_version: 1,
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "CatalogAccess" => {
            serde_json::to_value(serde_json::from_slice::<CatalogAccess>(bytes).unwrap()).unwrap()
        }
        "Protocol" => {
            serde_json::to_value(serde_json::from_slice::<Protocol>(bytes).unwrap()).unwrap()
        }
        "AccessSessionList" => {
            serde_json::to_value(AccessSessionList::parse(bytes).unwrap()).unwrap()
        }
        "AccessSessionItem" => {
            let item: AccessSessionItem = serde_json::from_slice(bytes).unwrap();
            AccessSessionList::parse(
                &serde_json::to_vec(&AccessSessionList {
                    sessions: vec![item.clone()],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "SessionChannel" => {
            serde_json::to_value(serde_json::from_slice::<SessionChannel>(bytes).unwrap()).unwrap()
        }
        "SessionEnd" => {
            serde_json::to_value(serde_json::from_slice::<SessionEnd>(bytes).unwrap()).unwrap()
        }
        "Recording" => {
            serde_json::to_value(serde_json::from_slice::<Recording>(bytes).unwrap()).unwrap()
        }
        _ => return approval_round_trip(name, bytes).or_else(|| admin_round_trip(name, bytes)),
    })
}

/// The messages of the access requests and of the windows (ADR-0031).
fn approval_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::approval::{
        AccessRequestItem, AccessRequestList, NetworkItem, NetworkList, NewAccessRequest,
        RequestApproval, RequestBasis, RequestDecision, RequestState, ScheduleItem, ScheduleList,
    };
    Some(match name {
        "NewAccessRequest" => {
            serde_json::to_value(NewAccessRequest::parse(bytes).unwrap()).unwrap()
        }
        "AccessRequestList" => {
            serde_json::to_value(AccessRequestList::parse(bytes).unwrap()).unwrap()
        }
        "AccessRequestItem" => {
            let item: AccessRequestItem = serde_json::from_slice(bytes).unwrap();
            AccessRequestList::parse(
                &serde_json::to_vec(&AccessRequestList {
                    requests: vec![item.clone()],
                    ticket_formats: vec![],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "RequestApproval" => {
            serde_json::to_value(serde_json::from_slice::<RequestApproval>(bytes).unwrap()).unwrap()
        }
        "Ticket" => {
            let ticket: String = serde_json::from_slice(bytes).unwrap();
            assert!(ostena_common::ticket::is_ticket(&ticket));
            Value::String(ticket)
        }
        "RequestBasis" => {
            serde_json::to_value(serde_json::from_slice::<RequestBasis>(bytes).unwrap()).unwrap()
        }
        "RequestState" => {
            serde_json::to_value(serde_json::from_slice::<RequestState>(bytes).unwrap()).unwrap()
        }
        "RequestDecision" => serde_json::to_value(RequestDecision::parse(bytes).unwrap()).unwrap(),
        "ScheduleItem" => serde_json::to_value(ScheduleItem::parse(bytes).unwrap()).unwrap(),
        "NetworkItem" => serde_json::to_value(NetworkItem::parse(bytes).unwrap()).unwrap(),
        "NetworkList" => serde_json::to_value(NetworkList::parse(bytes).unwrap()).unwrap(),
        "ScheduleList" => serde_json::to_value(ScheduleList::parse(bytes).unwrap()).unwrap(),
        _ => {
            return emergency_round_trip(name, bytes)
                .or_else(|| review_round_trip(name, bytes))
                .or_else(|| vault_round_trip(name, bytes))
                .or_else(|| security_round_trip(name, bytes))
                .or_else(|| supervision_round_trip(name, bytes))
                .or_else(|| search_round_trip(name, bytes))
                .or_else(|| federation_round_trip(name, bytes))
                .or_else(|| people_round_trip(name, bytes))
                .or_else(|| rights_round_trip(name, bytes))
                .or_else(|| gateways_round_trip(name, bytes))
                .or_else(|| alerts_round_trip(name, bytes))
                .or_else(|| discovery_round_trip(name, bytes))
                .or_else(|| requirements_round_trip(name, bytes))
                .or_else(|| destinations_round_trip(name, bytes))
                .or_else(|| journal_round_trip(name, bytes));
        }
    })
}

/// The messages of the emergency accesses (ADR-0039, section 11).
fn emergency_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::emergency::{
        EmergencyItem, EmergencyList, EmergencyReview, EmergencyReviewed, EmergencyState,
        NewEmergency, TicketCheck, Verdict,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "NewEmergency" => serde_json::to_value(NewEmergency::parse(bytes).unwrap()).unwrap(),
        "EmergencyReview" => serde_json::to_value(EmergencyReview::parse(bytes).unwrap()).unwrap(),
        "EmergencyList" => serde_json::to_value(EmergencyList::parse(bytes).unwrap()).unwrap(),
        "EmergencyItem" => {
            let item: EmergencyItem = serde_json::from_slice(bytes).unwrap();
            // Checked as a list of one.
            EmergencyList::parse(
                &serde_json::to_vec(&EmergencyList {
                    accesses: vec![item.clone()],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "EmergencyReviewed" => strict::<EmergencyReviewed>(bytes),
        "EmergencyState" => strict::<EmergencyState>(bytes),
        "TicketCheck" => strict::<TicketCheck>(bytes),
        "Verdict" => strict::<Verdict>(bytes),
        _ => return None,
    })
}

/// The messages of the applications that trust Ostena (ADR-0047).
fn federation_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::federation::{
        FederatedAccount, FederationAnswer, FederationRedirect, PendingFederation,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "FederatedAccount" => strict::<FederatedAccount>(bytes),
        "FederationAnswer" => {
            serde_json::to_value(FederationAnswer::parse(bytes).unwrap()).unwrap()
        }
        "FederationRedirect" => strict::<FederationRedirect>(bytes),
        "PendingFederation" => strict::<PendingFederation>(bytes),
        _ => return None,
    })
}

/// The messages of the administration of the people (ADR-0052).
fn people_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::administration::{
        AdminGrant, AdministrationChange, Permission, ScopeChoice, ScopeChoices,
    };
    use ostena_common::api::people::{
        Disabling, InvitationAcceptance, InvitationLink, InvitationToken, InvitationView,
        MemberChange, NewPerson, NewUserGroup, PersonAccess, PersonAccessList, PersonDetail,
        PersonGroup, PersonItem, PersonList, PersonState, SignIn, UserGroupDetail, UserGroupItem,
        UserGroupList, UserGroupMember,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    macro_rules! parsed {
        ($t:ty) => {
            // `match`: the types that hold a secret have no `Debug`.
            match <$t>::parse(bytes) {
                Ok(message) => serde_json::to_value(message).unwrap(),
                Err(e) => panic!("{name}: {e}"),
            }
        };
    }
    Some(match name {
        "PersonState" => strict::<PersonState>(bytes),
        "PersonItem" => strict::<PersonItem>(bytes),
        "PersonList" => strict::<PersonList>(bytes),
        "PersonGroup" => strict::<PersonGroup>(bytes),
        "PersonAccessList" => strict::<PersonAccessList>(bytes),
        "PersonAccess" => strict::<PersonAccess>(bytes),
        "SignIn" => strict::<SignIn>(bytes),
        "PersonDetail" => strict::<PersonDetail>(bytes),
        "NewPerson" => parsed!(NewPerson),
        "InvitationLink" => strict::<InvitationLink>(bytes),
        "AdministrationChange" => parsed!(AdministrationChange),
        "AdminGrant" => strict::<AdminGrant>(bytes),
        "Permission" => strict::<Permission>(bytes),
        "ScopeChoice" => strict::<ScopeChoice>(bytes),
        "ScopeChoices" => strict::<ScopeChoices>(bytes),
        "Disabling" => parsed!(Disabling),
        "UserGroupItem" => strict::<UserGroupItem>(bytes),
        "UserGroupList" => strict::<UserGroupList>(bytes),
        "UserGroupMember" => strict::<UserGroupMember>(bytes),
        "UserGroupDetail" => strict::<UserGroupDetail>(bytes),
        "NewUserGroup" => parsed!(NewUserGroup),
        "MemberChange" => parsed!(MemberChange),
        "InvitationToken" => parsed!(InvitationToken),
        "InvitationView" => strict::<InvitationView>(bytes),
        "InvitationAcceptance" => parsed!(InvitationAcceptance),
        _ => return None,
    })
}

/// The messages of the administration of the rights (ADR-0052).
fn rights_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::rights::{
        AccessAnswer, AccessQuestion, AccessVerdict, AccountChoice, AccountGroupChoice,
        CheckedAccess, MapLink, MapNode, MapNodeKind, NamedChoice, NewRight, RightChoices,
        RightEffect, RightItem, RightList, RightSubject, RightTarget, RightsBetween, RightsMap,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "MapNodeKind" => strict::<MapNodeKind>(bytes),
        "MapNode" => strict::<MapNode>(bytes),
        "MapLink" => strict::<MapLink>(bytes),
        "RightsMap" => strict::<RightsMap>(bytes),
        "RightsBetween" => serde_json::to_value(RightsBetween::parse(bytes).unwrap()).unwrap(),
        "RightEffect" => strict::<RightEffect>(bytes),
        "RightSubject" => strict::<RightSubject>(bytes),
        "RightTarget" => strict::<RightTarget>(bytes),
        "RightItem" => strict::<RightItem>(bytes),
        "RightList" => strict::<RightList>(bytes),
        "NamedChoice" => strict::<NamedChoice>(bytes),
        "AccountChoice" => strict::<AccountChoice>(bytes),
        "AccountGroupChoice" => strict::<AccountGroupChoice>(bytes),
        "RightChoices" => strict::<RightChoices>(bytes),
        "NewRight" => serde_json::to_value(NewRight::parse(bytes).unwrap()).unwrap(),
        "AccessQuestion" => serde_json::to_value(AccessQuestion::parse(bytes).unwrap()).unwrap(),
        "AccessVerdict" => strict::<AccessVerdict>(bytes),
        "CheckedAccess" => strict::<CheckedAccess>(bytes),
        "AccessAnswer" => strict::<AccessAnswer>(bytes),
        _ => return None,
    })
}

/// The messages of the journal (ADR-0055).
fn journal_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::journal::{
        JournalActor, JournalAnswer, JournalBucket, JournalCount, JournalCounts, JournalEntry,
        JournalFacet, JournalField, JournalFilter, JournalRequest, JournalSummary, JournalTopic,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "JournalTopic" => strict::<JournalTopic>(bytes),
        "JournalFacet" => strict::<JournalFacet>(bytes),
        "JournalFilter" => strict::<JournalFilter>(bytes),
        "JournalBucket" => strict::<JournalBucket>(bytes),
        "JournalCount" => strict::<JournalCount>(bytes),
        "JournalCounts" => strict::<JournalCounts>(bytes),
        "JournalSummary" => strict::<JournalSummary>(bytes),
        "JournalActor" => strict::<JournalActor>(bytes),
        "JournalField" => strict::<JournalField>(bytes),
        "JournalEntry" => strict::<JournalEntry>(bytes),
        "JournalAnswer" => strict::<JournalAnswer>(bytes),
        "JournalRequest" => serde_json::to_value(JournalRequest::parse(bytes).unwrap()).unwrap(),
        _ => return None,
    })
}

/// The messages of the administration of the destinations (ADR-0054).
fn destinations_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::destinations::{
        AccountGroup, AccountGroupDetail, AccountGroupList, AccountMembership, AccountState,
        CustodyChange, Destination, DestinationAccount, DestinationDetail, DestinationList,
        DestinationNames, DestinationSettings, DestinationTest, Farm, FarmInfo, FarmMember,
        FarmMemberChange, FarmMemberName, GroupedAccount, MachineTest, NewDestination,
        RemoteApplication, TestReport,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "Farm" => strict::<Farm>(bytes),
        "FarmMember" => strict::<FarmMember>(bytes),
        "FarmInfo" => serde_json::to_value(FarmInfo::parse(bytes).unwrap()).unwrap(),
        "FarmMemberName" => serde_json::to_value(FarmMemberName::parse(bytes).unwrap()).unwrap(),
        "FarmMemberChange" => {
            serde_json::to_value(FarmMemberChange::parse(bytes).unwrap()).unwrap()
        }
        "AccountMembership" => strict::<AccountMembership>(bytes),
        "DestinationDetail" => strict::<DestinationDetail>(bytes),
        "DestinationNames" => {
            serde_json::to_value(DestinationNames::parse(bytes).unwrap()).unwrap()
        }
        "AccountGroup" => strict::<AccountGroup>(bytes),
        "AccountGroupList" => strict::<AccountGroupList>(bytes),
        "GroupedAccount" => strict::<GroupedAccount>(bytes),
        "AccountGroupDetail" => strict::<AccountGroupDetail>(bytes),
        "RemoteApplication" => strict::<RemoteApplication>(bytes),
        "DestinationAccount" => strict::<DestinationAccount>(bytes),
        "Destination" => strict::<Destination>(bytes),
        "DestinationList" => strict::<DestinationList>(bytes),
        "MachineTest" => strict::<MachineTest>(bytes),
        "TestReport" => strict::<TestReport>(bytes),
        "DestinationSettings" => {
            serde_json::to_value(DestinationSettings::parse(bytes).unwrap()).unwrap()
        }
        "NewDestination" => serde_json::to_value(NewDestination::parse(bytes).unwrap()).unwrap(),
        "CustodyChange" => serde_json::to_value(CustodyChange::parse(bytes).unwrap()).unwrap(),
        "AccountState" => serde_json::to_value(AccountState::parse(bytes).unwrap()).unwrap(),
        "DestinationTest" => serde_json::to_value(DestinationTest::parse(bytes).unwrap()).unwrap(),
        _ => return None,
    })
}

/// The messages of the administration of the gateways (ADR-0053).
fn gateways_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::gateways::{
        AgentRelease, AllowedNetworks, EnrollmentSecret, GatewayGroup, GatewayGroupChange,
        GatewayLink, GatewayList, GatewayMachine, GatewayScope, GatewaySetup, MachineName,
        MachineUpdate, NewAgentRelease, NewGatewayGroup, RefusedNetworks, ReleaseDeposit,
        ReleasePiece, TokenRequest, UpdateCancel, UpdateOrder, UpdateRequest,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "AllowedNetworks" => strict::<AllowedNetworks>(bytes),
        "RefusedNetworks" => strict::<RefusedNetworks>(bytes),
        "GatewayLink" => strict::<GatewayLink>(bytes),
        "GatewayMachine" => strict::<GatewayMachine>(bytes),
        "GatewayGroup" => strict::<GatewayGroup>(bytes),
        "GatewayList" => strict::<GatewayList>(bytes),
        "GatewaySetup" => strict::<GatewaySetup>(bytes),
        "EnrollmentSecret" => strict::<EnrollmentSecret>(bytes),
        "NewGatewayGroup" => serde_json::to_value(NewGatewayGroup::parse(bytes).unwrap()).unwrap(),
        "GatewayGroupChange" => {
            serde_json::to_value(GatewayGroupChange::parse(bytes).unwrap()).unwrap()
        }
        "GatewayScope" => serde_json::to_value(GatewayScope::parse(bytes).unwrap()).unwrap(),
        "TokenRequest" => serde_json::to_value(TokenRequest::parse(bytes).unwrap()).unwrap(),
        "AgentRelease" => strict::<AgentRelease>(bytes),
        "MachineUpdate" => strict::<MachineUpdate>(bytes),
        "UpdateOrder" => strict::<UpdateOrder>(bytes),
        "ReleaseDeposit" => strict::<ReleaseDeposit>(bytes),
        "NewAgentRelease" => serde_json::to_value(NewAgentRelease::parse(bytes).unwrap()).unwrap(),
        "ReleasePiece" => serde_json::to_value(ReleasePiece::parse(bytes).unwrap()).unwrap(),
        "UpdateRequest" => serde_json::to_value(UpdateRequest::parse(bytes).unwrap()).unwrap(),
        "UpdateCancel" => serde_json::to_value(UpdateCancel::parse(bytes).unwrap()).unwrap(),
        "MachineName" => serde_json::to_value(MachineName::parse(bytes).unwrap()).unwrap(),
        _ => return None,
    })
}

/// The messages of the requirements (ADR-0068).
fn requirements_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::requirements::{
        RequiredOn, RequirementChange, RequirementItem, RequirementList,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "RequiredOn" => strict::<RequiredOn>(bytes),
        "RequirementItem" => strict::<RequirementItem>(bytes),
        "RequirementList" => strict::<RequirementList>(bytes),
        "RequirementChange" => {
            serde_json::to_value(RequirementChange::parse(bytes).unwrap()).unwrap()
        }
        _ => return None,
    })
}

/// The messages of the discovery in the directories (ADR-0067).
fn discovery_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::discovery::{
        DiscoveredAccount, DiscoveredMachine, DiscoveryReading, DiscoveryRequest, DiscoverySource,
        DiscoverySources, MachineKind, MachineList,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "MachineKind" => strict::<MachineKind>(bytes),
        "DiscoveryRequest" => {
            serde_json::to_value(DiscoveryRequest::parse(bytes).unwrap()).unwrap()
        }
        "DiscoveredMachine" => strict::<DiscoveredMachine>(bytes),
        "MachineList" => strict::<MachineList>(bytes),
        "DiscoveredAccount" => strict::<DiscoveredAccount>(bytes),
        "DiscoveryReading" => strict::<DiscoveryReading>(bytes),
        "DiscoverySource" => strict::<DiscoverySource>(bytes),
        "DiscoverySources" => strict::<DiscoverySources>(bytes),
        _ => return None,
    })
}

/// The messages of the alerts outside the portal (ADR-0066).
fn alerts_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::alerts::{
        AlertDestinationChange, AlertDestinationItem, AlertDestinationList, AlertKind,
        AlertSettings, AlertTest, AlertTopic, MailSettings, NewAlertDestination,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "AlertKind" => strict::<AlertKind>(bytes),
        "AlertTopic" => strict::<AlertTopic>(bytes),
        "MailSettings" => strict::<MailSettings>(bytes),
        "AlertSettings" => strict::<AlertSettings>(bytes),
        "AlertDestinationChange" => {
            serde_json::to_value(AlertDestinationChange::parse(bytes).unwrap()).unwrap()
        }
        "NewAlertDestination" => {
            serde_json::to_value(NewAlertDestination::parse(bytes).unwrap()).unwrap()
        }
        "AlertDestinationItem" => strict::<AlertDestinationItem>(bytes),
        "AlertDestinationList" => {
            serde_json::to_value(AlertDestinationList::parse(bytes).unwrap()).unwrap()
        }
        "AlertTest" => serde_json::to_value(AlertTest::parse(bytes).unwrap()).unwrap(),
        _ => return None,
    })
}

/// The messages of the search (ADR-0046).
fn search_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::search::{SearchAnswer, SearchHit, SearchRequest};
    Some(match name {
        "SearchRequest" => serde_json::to_value(SearchRequest::parse(bytes).unwrap()).unwrap(),
        "SearchAnswer" => serde_json::to_value(SearchAnswer::parse(bytes).unwrap()).unwrap(),
        "SearchHit" => {
            let hit: SearchHit = serde_json::from_slice(bytes).unwrap();
            // Checked as an answer of one.
            let answer = SearchAnswer {
                hits: vec![hit.clone()],
                more: false,
                pending: 0,
            };
            SearchAnswer::parse(&serde_json::to_vec(&answer).unwrap()).unwrap();
            serde_json::to_value(hit).unwrap()
        }
        _ => return None,
    })
}

/// The messages of the supervision (ADR-0045).
fn supervision_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::supervision::{
        CutAnswer, LiveSession, LiveSessionList, MessageRequest, ReasonRequest,
    };
    Some(match name {
        "ReasonRequest" => serde_json::to_value(ReasonRequest::parse(bytes).unwrap()).unwrap(),
        "CutAnswer" => serde_json::to_value(CutAnswer::parse(bytes).unwrap()).unwrap(),
        "MessageRequest" => serde_json::to_value(MessageRequest::parse(bytes).unwrap()).unwrap(),
        "LiveSessionList" => serde_json::to_value(LiveSessionList::parse(bytes).unwrap()).unwrap(),
        "LiveSession" => {
            let item: LiveSession = serde_json::from_slice(bytes).unwrap();
            // Checked as a list of one.
            LiveSessionList::parse(
                &serde_json::to_vec(&LiveSessionList {
                    sessions: vec![item.clone()],
                    truncated: false,
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        _ => return None,
    })
}

/// The messages of the security page (ADR-0060).
fn security_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::history::StateAt;
    use ostena_common::api::security::{
        AccessCounts, AdministratorCounts, EmergencyCounts, JournalSeal, PastAccess, PastChoice,
        PastChoices, PastEntry, PastQuestion, PeopleCounts, ReviewCounts, SecurityState,
        SessionCounts, VaultCounts,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "PastQuestion" => serde_json::to_value(PastQuestion::parse(bytes).unwrap()).unwrap(),
        "AccessCounts" => strict::<AccessCounts>(bytes),
        "AdministratorCounts" => strict::<AdministratorCounts>(bytes),
        "EmergencyCounts" => strict::<EmergencyCounts>(bytes),
        "JournalSeal" => strict::<JournalSeal>(bytes),
        "PastAccess" => strict::<PastAccess>(bytes),
        "PastChoice" => strict::<PastChoice>(bytes),
        "PastChoices" => strict::<PastChoices>(bytes),
        "PastEntry" => strict::<PastEntry>(bytes),
        "PeopleCounts" => strict::<PeopleCounts>(bytes),
        "ReviewCounts" => strict::<ReviewCounts>(bytes),
        "SecurityState" => strict::<SecurityState>(bytes),
        "SessionCounts" => strict::<SessionCounts>(bytes),
        "StateAt" => strict::<StateAt>(bytes),
        "VaultCounts" => strict::<VaultCounts>(bytes),
        _ => return None,
    })
}

/// The messages of the vault (ADR-0038, section 13).
fn vault_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::checkout::{
        CheckoutItem, CheckoutList, CheckoutState, NewCheckout, RequestableAccount,
        RequestableList, ShowCheckout, ShownPassword,
    };
    use ostena_common::api::vault::{
        ChangeOrder, ChangeOutcome, ChangeReport, ChangeResult, SeenPassword, VaultAccount,
        VaultAccountDetail, VaultAccountList, VaultAccountState, VaultAccountStatus, VaultSummary,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "NewCheckout" => serde_json::to_value(NewCheckout::parse(bytes).unwrap()).unwrap(),
        "ShowCheckout" => serde_json::to_value(ShowCheckout::parse(bytes).unwrap()).unwrap(),
        "ShownPassword" => serde_json::to_value(ShownPassword::parse(bytes).unwrap()).unwrap(),
        "CheckoutList" => serde_json::to_value(CheckoutList::parse(bytes).unwrap()).unwrap(),
        "CheckoutItem" => {
            let item: CheckoutItem = serde_json::from_slice(bytes).unwrap();
            // Checked as a list of one.
            let list = CheckoutList {
                enabled: true,
                checkouts: vec![item.clone()],
            };
            CheckoutList::parse(&serde_json::to_vec(&list).unwrap()).unwrap();
            serde_json::to_value(item).unwrap()
        }
        "RequestableList" => serde_json::to_value(RequestableList::parse(bytes).unwrap()).unwrap(),
        "ChangeOrder" => serde_json::to_value(ChangeOrder::parse(bytes).unwrap()).unwrap(),
        "ChangeOutcome" => strict::<ChangeOutcome>(bytes),
        "ChangeReport" => strict::<ChangeReport>(bytes),
        "ChangeResult" => strict::<ChangeResult>(bytes),
        "SeenPassword" => strict::<SeenPassword>(bytes),
        "VaultAccountList" => strict::<VaultAccountList>(bytes),
        "VaultAccountDetail" => strict::<VaultAccountDetail>(bytes),
        "VaultSummary" => strict::<VaultSummary>(bytes),
        "CheckoutState" => strict::<CheckoutState>(bytes),
        "RequestableAccount" => strict::<RequestableAccount>(bytes),
        "VaultAccount" => strict::<VaultAccount>(bytes),
        "VaultAccountState" => strict::<VaultAccountState>(bytes),
        "VaultAccountStatus" => strict::<VaultAccountStatus>(bytes),
        _ => return None,
    })
}

/// The messages of the review of the rights (ADR-0040, section 10).
fn review_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    use ostena_common::api::review::{
        DormantRight, NewReview, ReviewDecision, ReviewExtension, ReviewItem, ReviewList,
        ReviewState, ReviewedRight, ReviewedRights, RightRef, SuspendedRight, SuspendedRights,
        SuspensionOrigin,
    };
    fn strict<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Value {
        serde_json::to_value(serde_json::from_slice::<T>(bytes).unwrap()).unwrap()
    }
    Some(match name {
        "NewReview" => serde_json::to_value(NewReview::parse(bytes).unwrap()).unwrap(),
        "ReviewExtension" => serde_json::to_value(ReviewExtension::parse(bytes).unwrap()).unwrap(),
        "RightRef" => serde_json::to_value(RightRef::parse(bytes).unwrap()).unwrap(),
        "ReviewDecision" => serde_json::to_value(ReviewDecision::parse(bytes).unwrap()).unwrap(),
        "ReviewState" => strict::<ReviewState>(bytes),
        "ReviewItem" => strict::<ReviewItem>(bytes),
        "ReviewList" => strict::<ReviewList>(bytes),
        "ReviewedRight" => strict::<ReviewedRight>(bytes),
        "ReviewedRights" => strict::<ReviewedRights>(bytes),
        "SuspensionOrigin" => strict::<SuspensionOrigin>(bytes),
        "SuspendedRight" => strict::<SuspendedRight>(bytes),
        "DormantRight" => strict::<DormantRight>(bytes),
        "SuspendedRights" => strict::<SuspendedRights>(bytes),
        _ => return None,
    })
}

/// The messages of the administration of the inventory.
fn admin_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    let view = |resources, account_groups| {
        serde_json::to_vec(&InventoryView {
            gateway_groups: vec!["lab".to_owned()],
            resources,
            account_groups,
            truncated: false,
        })
        .unwrap()
    };
    Some(match name {
        "InventoryView" => serde_json::to_value(InventoryView::parse(bytes).unwrap()).unwrap(),
        "ResourceItem" => {
            let item: ResourceItem = serde_json::from_slice(bytes).unwrap();
            InventoryView::parse(&view(vec![item.clone()], vec![])).unwrap();
            serde_json::to_value(item).unwrap()
        }
        "AccountGroupItem" => {
            let item: AccountGroupItem = serde_json::from_slice(bytes).unwrap();
            InventoryView::parse(&view(vec![], vec![item.clone()])).unwrap();
            serde_json::to_value(item).unwrap()
        }
        "AccountRef" => serde_json::to_value(parse_account(bytes).unwrap()).unwrap(),
        "NewResource" => serde_json::to_value(NewResource::parse(bytes).unwrap()).unwrap(),
        "ResourceDisplayName" => {
            serde_json::to_value(ResourceDisplayName::parse(bytes).unwrap()).unwrap()
        }
        "DisplayName" => {
            let display_name: String = serde_json::from_slice(bytes).unwrap();
            assert!(is_display_name(&display_name));
            serde_json::to_value(display_name).unwrap()
        }
        "NewAccountGroup" => serde_json::to_value(NewAccountGroup::parse(bytes).unwrap()).unwrap(),
        "AccountGroupMember" => {
            serde_json::to_value(AccountGroupMember::parse(bytes).unwrap()).unwrap()
        }
        "Created" => serde_json::to_value(Created::parse(bytes).unwrap()).unwrap(),
        "ResourceRdp" => {
            let rdp: ResourceRdp = serde_json::from_slice(bytes).unwrap();
            rdp.check().unwrap();
            serde_json::to_value(rdp).unwrap()
        }
        "RdpMode" => {
            serde_json::to_value(serde_json::from_slice::<RdpMode>(bytes).unwrap()).unwrap()
        }
        "ResourceWeb" => {
            let web: ResourceWeb = serde_json::from_slice(bytes).unwrap();
            web.check().unwrap();
            serde_json::to_value(web).unwrap()
        }
        "WebMode" => {
            serde_json::to_value(serde_json::from_slice::<WebMode>(bytes).unwrap()).unwrap()
        }
        "ResourceVnc" => {
            let vnc: ResourceVnc = serde_json::from_slice(bytes).unwrap();
            vnc.check().unwrap();
            serde_json::to_value(vnc).unwrap()
        }
        "VncSecurity" => {
            serde_json::to_value(serde_json::from_slice::<VncSecurity>(bytes).unwrap()).unwrap()
        }
        "VncLegacy" => {
            serde_json::to_value(serde_json::from_slice::<VncLegacy>(bytes).unwrap()).unwrap()
        }
        "VncCredentials" => {
            serde_json::to_value(serde_json::from_slice::<VncCredentials>(bytes).unwrap()).unwrap()
        }
        "Desktop" => {
            let desktop: Desktop = serde_json::from_slice(bytes).unwrap();
            // Checked as part of an RDP access request.
            AccessRequest::parse(
                &serde_json::to_vec(&AccessRequest {
                    resource: "win-lab01".to_owned(),
                    account: "adm".to_owned(),
                    protocol: AccessProtocol::Rdp,
                    desktop: Some(desktop),
                    channel: AccessChannel::Web,
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(desktop).unwrap()
        }
        _ => return None,
    })
}

/// Parses `example` with the Rust type of schema `name` and encodes it
/// back.
fn round_trip(name: &str, example: &Value) -> Value {
    let bytes = serde_json::to_vec(example).unwrap();
    match name {
        "SessionRequest" => {
            let parsed = SessionRequest::parse(&bytes).unwrap();
            serde_json::to_value(&parsed).unwrap()
        }
        "ReauthenticateRequest" => {
            let parsed = ReauthenticateRequest::parse(&bytes).unwrap();
            serde_json::to_value(&parsed).unwrap()
        }
        "NegotiateRequest" => {
            let parsed = NegotiateRequest::parse(&bytes).unwrap();
            serde_json::to_value(&parsed).unwrap()
        }
        "SessionInfo" => serde_json::to_value(SessionInfo::parse(&bytes).unwrap()).unwrap(),
        "LoginSessionList" => {
            serde_json::to_value(LoginSessionList::parse(&bytes).unwrap()).unwrap()
        }
        "LoginSessionItem" => {
            let item: LoginSessionItem = serde_json::from_slice(&bytes).unwrap();
            // Checked as a list of one.
            LoginSessionList::parse(
                &serde_json::to_vec(&LoginSessionList {
                    sessions: vec![item.clone()],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "RevokeRequest" => serde_json::to_value(RevokeRequest::parse(&bytes).unwrap()).unwrap(),
        "Error" => serde_json::to_value(ErrorBody::parse(&bytes).unwrap()).unwrap(),
        "AccessRequest" => serde_json::to_value(AccessRequest::parse(&bytes).unwrap()).unwrap(),
        "AccessGrant" => serde_json::to_value(AccessGrant::parse(&bytes).unwrap()).unwrap(),
        "AccessProtocol" => {
            serde_json::to_value(serde_json::from_slice::<AccessProtocol>(&bytes).unwrap()).unwrap()
        }
        "SecondFactorRequest" => {
            serde_json::to_value(SecondFactorRequest::parse(&bytes).unwrap()).unwrap()
        }
        "ProviderList" => serde_json::to_value(ProviderList::parse(&bytes).unwrap()).unwrap(),
        "ProviderItem" => {
            let item: ProviderItem = serde_json::from_slice(&bytes).unwrap();
            // Checked as a list of one.
            ProviderList::parse(
                &serde_json::to_vec(&ProviderList {
                    providers: vec![item.clone()],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        "ProviderKind" => {
            serde_json::to_value(serde_json::from_slice::<ProviderKind>(&bytes).unwrap()).unwrap()
        }
        "LogoutRedirect" => serde_json::to_value(LogoutRedirect::parse(&bytes).unwrap()).unwrap(),
        "SsoRedirect" => serde_json::to_value(SsoRedirect::parse(&bytes).unwrap()).unwrap(),
        "DeviceLookupRequest" => {
            serde_json::to_value(DeviceLookupRequest::parse(&bytes).unwrap()).unwrap()
        }
        "DeviceDecisionRequest" => {
            serde_json::to_value(DeviceDecisionRequest::parse(&bytes).unwrap()).unwrap()
        }
        "DeviceInfo" => {
            serde_json::to_value(serde_json::from_slice::<DeviceInfo>(&bytes).unwrap()).unwrap()
        }
        "Role" => serde_json::to_value(serde_json::from_slice::<Role>(&bytes).unwrap()).unwrap(),
        "Notice" => serde_json::to_value(
            serde_json::from_slice::<ostena_common::api::web::NoticeBody>(&bytes).unwrap(),
        )
        .unwrap(),
        "Channel" => {
            serde_json::to_value(serde_json::from_slice::<Channel>(&bytes).unwrap()).unwrap()
        }
        "Uuid" => {
            let text: String = serde_json::from_slice(&bytes).unwrap();
            assert!(ostena_common::api::login::is_uuid(&text), "{text}");
            Value::String(text)
        }
        "Username" => {
            let text: String = serde_json::from_slice(&bytes).unwrap();
            assert!(ostena_common::api::login::is_username(&text), "{text}");
            Value::String(text)
        }
        other => webauthn_round_trip(other, &bytes)
            .or_else(|| portal_round_trip(other, &bytes))
            .unwrap_or_else(|| panic!("schema {other} has no Rust type in this test")),
    }
}

/// [`round_trip`] for the WebAuthn schemas.
fn webauthn_round_trip(name: &str, bytes: &[u8]) -> Option<Value> {
    Some(match name {
        "WebAuthnAssertion" => {
            let parsed: WebAuthnAssertion = serde_json::from_slice(bytes).unwrap();
            parsed.check().unwrap();
            serde_json::to_value(parsed).unwrap()
        }
        "WebAuthnRegistration" => {
            serde_json::to_value(WebAuthnRegistration::parse(bytes).unwrap()).unwrap()
        }
        "WebAuthnChallenge" => {
            let parsed: WebAuthnChallenge = serde_json::from_slice(bytes).unwrap();
            serde_json::to_value(parsed).unwrap()
        }
        "WebAuthnCreation" => {
            let parsed: WebAuthnCreation = serde_json::from_slice(bytes).unwrap();
            serde_json::to_value(parsed).unwrap()
        }
        "WebAuthnCredentialList" => {
            serde_json::to_value(WebAuthnCredentialList::parse(bytes).unwrap()).unwrap()
        }
        "WebAuthnCredentialItem" => {
            let item: WebAuthnCredentialItem = serde_json::from_slice(bytes).unwrap();
            // Checked as a list of one.
            WebAuthnCredentialList::parse(
                &serde_json::to_vec(&WebAuthnCredentialList {
                    credentials: vec![item.clone()],
                })
                .unwrap(),
            )
            .unwrap();
            serde_json::to_value(item).unwrap()
        }
        _ => return None,
    })
}

#[test]
fn every_example_goes_through_its_rust_type() {
    let doc = document();
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    assert!(!schemas.is_empty());
    for (name, schema) in schemas {
        let examples = schema["examples"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: no examples"));
        assert!(!examples.is_empty(), "{name}: no examples");
        for example in examples {
            assert_eq!(&round_trip(name, example), example, "{name}");
        }
        // Objects are closed, as the Rust types (deny_unknown_fields).
        // Every field is required, but those of exclusive alternatives
        // (`oneOf`) and those declared optional (`x-ostena-optional`).
        if schema["type"] == "object" {
            assert_eq!(schema["additionalProperties"], false, "{name}");
            let names = |v: &Value| -> Vec<String> {
                v.as_array().map_or_else(Vec::new, |a| {
                    a.iter().map(|n| n.as_str().unwrap().to_owned()).collect()
                })
            };
            let mut required: BTreeSet<String> = names(&schema["required"]).into_iter().collect();
            let alternatives = schema["oneOf"].as_array().map_or(&[][..], Vec::as_slice);
            for alternative in alternatives {
                for field in names(&alternative["required"]) {
                    assert!(required.insert(field), "{name}: an alternative is required");
                }
            }
            required.extend(names(&schema["x-ostena-optional"]));
            let properties: BTreeSet<String> = schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            assert_eq!(required, properties, "{name}: every field is required");
        }
    }
    // An unknown field is refused by the types the examples went through.
    assert!(
        SessionRequest::parse(br#"{"username":"a","password":"p","totp":"1","extra":1}"#).is_err()
    );
}

#[test]
fn every_reference_resolves() {
    let doc = document();
    let mut stack = vec![&doc];
    let mut seen = 0;
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(target)) = map.get("$ref") {
                    let pointer = target.strip_prefix('#').unwrap();
                    assert!(doc.pointer(pointer).is_some(), "{target}");
                    seen += 1;
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items.iter()),
            _ => {}
        }
    }
    assert!(seen > 10);
}
