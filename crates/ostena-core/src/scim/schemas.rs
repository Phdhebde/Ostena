//! What the core says of its SCIM (RFC 7643, sections 5 to 7): only what it
//! really does, so that a provider that reads it asks for nothing else.

use ostena_common::api::scim::{GROUP_SCHEMA, MAX_COUNT, USER_SCHEMA};
use serde_json::{Value, json};

const SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
const RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
const CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

pub(super) fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": [CONFIG],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_COUNT },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer",
            "description": "Jeton émis par « ostena core scim »",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": format!("{base}/ServiceProviderConfig"),
        },
    })
}

pub(super) fn resource_types(base: &str) -> Vec<Value> {
    [
        ("User", "Users", USER_SCHEMA),
        ("Group", "Groups", GROUP_SCHEMA),
    ]
    .into_iter()
    .map(|(name, endpoint, schema)| {
        json!({
            "schemas": [RESOURCE_TYPE],
            "id": name,
            "name": name,
            "endpoint": format!("/{endpoint}"),
            "schema": schema,
            "schemaExtensions": [],
            "meta": {
                "resourceType": "ResourceType",
                "location": format!("{base}/ResourceTypes/{name}"),
            },
        })
    })
    .collect()
}

fn attribute(name: &str, kind: &str, required: bool, mutability: &str, uniqueness: &str) -> Value {
    json!({
        "name": name,
        "type": kind,
        "multiValued": false,
        "required": required,
        "caseExact": name == "externalId",
        "mutability": mutability,
        "returned": "default",
        "uniqueness": uniqueness,
    })
}

pub(super) fn schemas(base: &str) -> Vec<Value> {
    let members = json!({
        "name": "members",
        "type": "complex",
        "multiValued": true,
        "required": false,
        "mutability": "readWrite",
        "returned": "default",
        "uniqueness": "none",
        "subAttributes": [attribute("value", "string", true, "immutable", "none")],
    });
    [
        (
            USER_SCHEMA,
            "User",
            json!([
                attribute("userName", "string", true, "readWrite", "server"),
                attribute("externalId", "string", true, "immutable", "server"),
                attribute("displayName", "string", false, "readWrite", "none"),
                attribute("active", "boolean", false, "readWrite", "none"),
            ]),
        ),
        (
            GROUP_SCHEMA,
            "Group",
            json!([
                attribute("displayName", "string", true, "readWrite", "server"),
                attribute("externalId", "string", false, "readWrite", "server"),
                members,
            ]),
        ),
    ]
    .into_iter()
    .map(|(id, name, attributes)| {
        json!({
            "schemas": [SCHEMA],
            "id": id,
            "name": name,
            "attributes": attributes,
            "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{id}") },
        })
    })
    .collect()
}
