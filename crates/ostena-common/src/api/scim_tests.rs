//! Tests of the SCIM parsers: the shapes two common identity providers
//! publish in their documentation, the bounds, and properties.

use proptest::prelude::*;

use super::*;

const A: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const B: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

fn user(body: &str) -> Result<UserInput, ScimFault> {
    UserInput::parse(body.as_bytes())
}

fn patch(operations: &str) -> Vec<u8> {
    format!(r#"{{"schemas":["{PATCH_SCHEMA}"],"Operations":[{operations}]}}"#).into_bytes()
}

fn user_patch(operations: &str) -> Result<UserChange, ScimFault> {
    UserChange::parse(&patch(operations))
}

fn group_patch(operations: &str) -> Result<Vec<GroupOperation>, ScimFault> {
    parse_group_patch(&patch(operations))
}

#[test]
fn a_user_created_by_a_provider() {
    let parsed = user(
        r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User",
             "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "externalId":"0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
            "userName":"JDupont@corp.example","active":true,
            "emails":[{"primary":true,"type":"work","value":"jd@corp.example"}],
            "meta":{"resourceType":"User"},
            "name":{"formatted":"Jean Dupont","familyName":"Dupont","givenName":"Jean"},
            "roles":[{"value":"admin"}]}"#,
    )
    .unwrap();
    assert_eq!(parsed.user_name, "JDupont@corp.example");
    assert_eq!(parsed.display_name.as_deref(), Some("Jean Dupont"));
    assert_eq!(parsed.active, Some(true));
    let parsed = user(
        r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName":"test.user@corp.example",
            "name":{"givenName":"Test","familyName":"User"},
            "emails":[{"primary":true,"value":"test.user@corp.example","type":"work"}],
            "displayName":"","locale":"en-US","externalId":"00ujl29u0le5T6Aj10h7",
            "groups":[],"password":"1mz050nq","active":true}"#,
    )
    .unwrap();
    assert_eq!(parsed.display_name.as_deref(), Some("Test User"));
    assert_eq!(parsed.external_id.as_deref(), Some("00ujl29u0le5T6Aj10h7"));
}

#[test]
fn malformed_bodies_are_refused() {
    let schema = USER_SCHEMA;
    for (body, kind) in [
        ("", ScimType::InvalidSyntax),
        ("[]", ScimType::InvalidSyntax),
        (r#"{"userName":"a"}"#, ScimType::InvalidSyntax),
        (
            &format!(r#"{{"schemas":["{schema}"],"userName":"a"}} x"#),
            ScimType::InvalidSyntax,
        ),
        // One attribute under two cases.
        (
            &format!(r#"{{"schemas":["{schema}"],"userName":"a","USERNAME":"b"}}"#),
            ScimType::InvalidSyntax,
        ),
        (
            &format!(r#"{{"schemas":["{schema}"]}}"#),
            ScimType::InvalidValue,
        ),
        (
            &format!(r#"{{"schemas":["{schema}"],"userName":7}}"#),
            ScimType::InvalidValue,
        ),
        (
            &format!(r#"{{"schemas":["{schema}"],"userName":"a\u0000"}}"#),
            ScimType::InvalidValue,
        ),
        (
            &format!(r#"{{"schemas":["{schema}"],"userName":"a","active":"yes"}}"#),
            ScimType::InvalidValue,
        ),
    ] {
        assert_eq!(user(body).unwrap_err().kind, kind, "{body}");
    }
}

#[test]
fn bodies_are_bounded() {
    let deep = |levels: usize| {
        format!(
            r#"{{"schemas":["{USER_SCHEMA}"],"userName":"a","x":{}{}}}"#,
            "[".repeat(levels),
            "]".repeat(levels)
        )
    };
    assert!(user(&deep(MAX_DEPTH - 1)).is_ok());
    assert!(user(&deep(MAX_DEPTH)).is_err());
    assert!(user(&deep(100_000)).is_err());
    let wide = format!(
        r#"{{"schemas":["{USER_SCHEMA}"],"userName":"a","x":[{}1]}}"#,
        "1,".repeat(MAX_NODES)
    );
    assert!(user(&wide).is_err());
    let long = vec![b' '; MAX_BODY + 1];
    assert_eq!(UserInput::parse(&long).unwrap_err().kind, ScimType::TooMany);
    // The largest list of members fits in a body and in the values.
    let members: Vec<String> = (0..=MAX_MEMBERS)
        .map(|_| format!(r#"{{"value":"{A}"}}"#))
        .collect();
    let group = |n: usize| {
        GroupInput::parse(
            format!(
                r#"{{"schemas":["{GROUP_SCHEMA}"],"displayName":"g","members":[{}]}}"#,
                members[..n].join(",")
            )
            .as_bytes(),
        )
    };
    assert_eq!(
        group(MAX_MEMBERS).unwrap().members.unwrap().len(),
        MAX_MEMBERS
    );
    assert_eq!(group(MAX_MEMBERS + 1).unwrap_err().kind, ScimType::TooMany);
}

/// A refusal never quotes the message: it goes to the logs.
#[test]
fn a_refusal_says_nothing_of_the_body() {
    let e = user(r#"{"schemas":["x"],"userName":"jdupont","userName":"jdupont"}"#).unwrap_err();
    assert!(!e.detail.contains("jdupont"), "{e}");
}

#[test]
fn users_are_disabled_in_every_documented_shape() {
    for operations in [
        r#"{"op":"Replace","path":"active","value":false}"#,
        r#"{"op":"Replace","path":"active","value":"False"}"#,
        r#"{"op":"replace","value":{"active":false}}"#,
        r#"{"op":"add","path":"active","value":"false"}"#,
        r#"{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":false}"#,
    ] {
        let change = user_patch(operations).unwrap();
        assert_eq!(change.active, Some(false), "{operations}");
        assert_eq!(change.user_name, None);
    }
}

#[test]
fn a_user_patch_keeps_only_what_the_core_keeps() {
    let change = user_patch(
        r#"{"op":"Add","path":"emails[type eq \"work\"].value","value":"x@corp.example"},
           {"op":"Replace","path":"name.familyName","value":"Durand"},
           {"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"DSI"},
           {"op":"Replace","path":"roles","value":[{"value":"admin"}]},
           {"op":"Replace","value":{"displayName":"J. Durand","name.givenName":"Jean",
              "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager":"x"}},
           {"op":"Replace","path":"userName","value":"jdurand@corp.example"}"#,
    )
    .unwrap();
    assert_eq!(
        change,
        UserChange {
            user_name: Some("jdurand@corp.example".into()),
            external_id: None,
            display_name: Some(Some("J. Durand".into())),
            active: None,
        }
    );
    // In order: the last one wins.
    let change = user_patch(
        r#"{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":true}"#,
    )
    .unwrap();
    assert_eq!(change.active, Some(true));
    let removed = user_patch(r#"{"op":"remove","path":"displayName"}"#).unwrap();
    assert_eq!(removed.display_name, Some(None));
    for (operations, kind) in [
        (r#"{"op":"remove","path":"userName"}"#, ScimType::Mutability),
        (r#"{"op":"remove","path":"active"}"#, ScimType::Mutability),
        (r#"{"op":"remove"}"#, ScimType::InvalidPath),
        (r#"{"op":"move","path":"active"}"#, ScimType::InvalidSyntax),
        (
            r#"{"op":"replace","path":"active"}"#,
            ScimType::InvalidValue,
        ),
        (
            r#"{"op":"replace","path":"a b","value":1}"#,
            ScimType::InvalidPath,
        ),
        (
            r#"{"op":"replace","path":"emails[type co \"x\"]","value":1}"#,
            ScimType::InvalidPath,
        ),
        (r#"{"op":"replace","value":"x"}"#, ScimType::InvalidValue),
        ("", ScimType::InvalidSyntax),
    ] {
        assert_eq!(
            user_patch(operations).unwrap_err().kind,
            kind,
            "{operations}"
        );
    }
    let many = vec![r#"{"op":"replace","path":"active","value":true}"#; MAX_OPERATIONS + 1];
    assert!(user_patch(&many.join(",")).is_err());
}

#[test]
fn group_members_change_in_every_documented_shape() {
    use GroupOperation::{Add, DisplayName, Remove, Replace};
    let ids = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    for (operations, expected) in [
        (
            format!(r#"{{"op":"Add","path":"members","value":[{{"$ref":null,"value":"{A}"}}]}}"#),
            vec![Add(ids(&[A]))],
        ),
        (
            format!(
                r#"{{"op":"Remove","path":"members","value":[{{"value":"{A}"}},{{"value":"{B}"}}]}}"#
            ),
            vec![Remove(ids(&[A, B]))],
        ),
        (
            format!(r#"{{"op":"remove","path":"members[value eq \"{B}\"]"}}"#),
            vec![Remove(ids(&[B]))],
        ),
        (
            format!(
                r#"{{"op":"replace","path":"members","value":[{{"value":"{A}","display":"x"}}]}}"#
            ),
            vec![Replace(ids(&[A]))],
        ),
        (
            r#"{"op":"remove","path":"members"}"#.to_owned(),
            vec![Replace(Vec::new())],
        ),
        (
            format!(r#"{{"op":"replace","value":{{"id":"{A}","displayName":"Admins"}}}}"#),
            vec![DisplayName("Admins".into())],
        ),
    ] {
        assert_eq!(group_patch(&operations).unwrap(), expected, "{operations}");
    }
    for operations in [
        r#"{"op":"add","path":"members","value":[{"value":"jdupont"}]}"#,
        r#"{"op":"add","path":"members","value":"x"}"#,
        r#"{"op":"remove","path":"members[display eq \"x\"]"}"#,
        r#"{"op":"remove","path":"members.value"}"#,
        r#"{"op":"remove","path":"displayName"}"#,
        // An empty value is not "everyone".
        r#"{"op":"remove","path":"members","value":{}}"#,
    ] {
        assert!(group_patch(operations).is_err(), "{operations}");
    }
    assert_eq!(
        group_patch(r#"{"op":"remove","path":"members","value":[]}"#).unwrap(),
        [Remove(Vec::new())]
    );
}

#[test]
fn only_equality_filters() {
    let f = Filter::parse(r#"userName eq "jdupont@corp.example""#).unwrap();
    assert_eq!(
        (f.by, f.value.as_str()),
        (FilterBy::UserName, "jdupont@corp.example")
    );
    assert_eq!(
        Filter::parse(r#" EXTERNALID  EQ  "a\"b" "#).unwrap().value,
        "a\"b"
    );
    for text in [
        "",
        "userName",
        "userName pr",
        "userName eq jdupont",
        r#"userName sw "j""#,
        r#"id eq "x""#,
        r#"userName eq "a" or userName eq "b""#,
        r#"(userName eq "a")"#,
        r#"userName eq "a\u0000""#,
        r#"not userName eq "a""#,
    ] {
        assert_eq!(
            Filter::parse(text).unwrap_err().kind,
            ScimType::InvalidFilter,
            "{text}"
        );
    }
}

#[test]
fn queries() {
    let q = Query::parse(
        "filter=userName+eq+%22a%2Bb%40c%22&startIndex=0&count=5000&excludedAttributes=members&x=1",
    )
    .unwrap();
    assert_eq!(q.filter.unwrap().value, "a+b@c");
    assert_eq!((q.start_index, q.count), (1, MAX_COUNT));
    assert_eq!(q.excluded, ["members"]);
    assert_eq!(Query::parse("").unwrap(), Query::default());
    assert_eq!(Query::parse("count=-3").unwrap().count, 0);
    for text in [
        "count=x",
        "count=1&count=2",
        "filter=%2",
        "filter=%ff",
        "startIndex=",
        "filter=",
    ] {
        assert!(Query::parse(text).is_err(), "{text}");
    }
    assert!(Query::parse(&"a".repeat(MAX_QUERY + 1)).is_err());
}

proptest! {
    /// Any value goes through a filter unchanged, and cannot become a part
    /// of the filter.
    #[test]
    fn a_filter_value_is_only_a_value(value in "[^\\x00]{0,80}") {
        let text = format!("userName eq {}", serde_json::Value::from(&*value));
        prop_assume!(text.len() <= MAX_FILTER);
        let filter = Filter::parse(&text).unwrap();
        prop_assert_eq!(filter.value, value);
    }

    #[test]
    fn no_input_panics(data in proptest::collection::vec(any::<u8>(), 0..400)) {
        fuzz(&data);
    }

    #[test]
    fn no_patch_panics(op in "(?i)(add|remove|replace)", path in "[a-zA-Z.\\[\\]\" :]{0,40}", v in "[a-z0-9\\[\\]{}:\",]{0,40}") {
        let body = patch(&format!(r#"{{"op":"{op}","path":{},"value":{v}}}"#, serde_json::Value::from(path)));
        let _ = UserChange::parse(&body);
        let _ = parse_group_patch(&body);
    }

    /// The shape of `active` never matters, nor does the case of `op`.
    #[test]
    fn active_reads_the_same_in_every_shape(active: bool, text: bool, whole: bool, op in "(?i)replace") {
        let v = if text { format!("\"{active}\"") } else { active.to_string() };
        let operation = if whole {
            format!(r#"{{"op":"{op}","value":{{"active":{v}}}}}"#)
        } else {
            format!(r#"{{"op":"{op}","path":"active","value":{v}}}"#)
        };
        prop_assert_eq!(user_patch(&operation).unwrap().active, Some(active));
    }
}
