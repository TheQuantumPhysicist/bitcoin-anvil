//! Envelope tests: the strict reply contract over pinned shapes.

use super::{Envelope, REQUEST_ID};
use crate::error::ParseError;
use std::collections::HashMap;

/// A concrete envelope type for the tests (the client instantiates T).
type TestEnvelope = Envelope<String>;

#[test]
fn success_envelope_yields_the_result() {
    let envelope: TestEnvelope = serde_json::from_str(&format!(
        r#"{{"result":"hello","error":null,"id":"{REQUEST_ID}"}}"#
    ))
    .unwrap();
    assert_eq!(envelope.into_result().unwrap(), Some(String::from("hello")));
}

#[test]
fn null_result_envelope_yields_none() {
    let envelope: TestEnvelope = serde_json::from_str(&format!(
        r#"{{"result":null,"error":null,"id":"{REQUEST_ID}"}}"#
    ))
    .unwrap();
    assert_eq!(envelope.into_result().unwrap(), None);
}

#[test]
fn error_envelope_yields_the_typed_refusal() {
    let envelope: TestEnvelope = serde_json::from_str(&format!(
        r#"{{"result":null,"error":{{"code":-26,"message":"insufficient fee"}},"id":"{REQUEST_ID}"}}"#
    ))
    .unwrap();
    match envelope.into_result() {
        Err(crate::error::RpcError::Rpc { code, message }) => {
            assert_eq!(code, -26);
            assert_eq!(message, "insufficient fee");
        }
        other => panic!("expected an Rpc refusal, got {other:?}"),
    }
}

#[test]
fn wrong_id_is_refused() {
    let envelope: TestEnvelope =
        serde_json::from_str(r#"{"result":"x","error":null,"id":"someone-else"}"#).unwrap();
    match envelope.into_result().unwrap_err() {
        crate::error::RpcError::Parse(ParseError::IdMismatch { actual, expected }) => {
            assert_eq!(actual, Some(String::from("someone-else")));
            assert_eq!(expected, REQUEST_ID);
        }
        other => panic!("expected IdMismatch, got {other:?}"),
    }
}

#[test]
fn absent_id_is_refused() {
    let envelope: TestEnvelope = serde_json::from_str(r#"{"result":"x","error":null}"#).unwrap();
    match envelope.into_result().unwrap_err() {
        crate::error::RpcError::Parse(ParseError::IdMismatch { actual, expected }) => {
            assert_eq!(actual, None);
            assert_eq!(expected, REQUEST_ID);
        }
        other => panic!("expected IdMismatch, got {other:?}"),
    }
}

#[test]
fn unknown_envelope_fields_are_denied() {
    let error = serde_json::from_str::<TestEnvelope>(&format!(
        r#"{{"result":null,"error":null,"id":"{REQUEST_ID}","extra":1}}"#
    ))
    .unwrap_err();
    assert!(error.to_string().contains("unknown field"), "{error}");
}

#[test]
fn result_and_error_together_is_a_parse_error() {
    let envelope: TestEnvelope = serde_json::from_str(&format!(
        r#"{{"result":"x","error":{{"code":-1,"message":"m"}},"id":"{REQUEST_ID}"}}"#
    ))
    .unwrap();
    match envelope.into_result() {
        Err(crate::error::RpcError::Parse(ParseError::ResultWithError { code })) => {
            assert_eq!(code, -1)
        }
        other => panic!("expected ResultWithError, got {other:?}"),
    }
}

#[test]
fn typed_result_shapes_parse_strictly() {
    // A typed T is enforced: an object where a string is required fails.
    let error = serde_json::from_str::<Envelope<HashMap<String, String>>>(&format!(
        r#"{{"result":5,"error":null,"id":"{REQUEST_ID}"}}"#
    ))
    .unwrap_err();
    assert!(error.to_string().contains("invalid type"), "{error}");
}
