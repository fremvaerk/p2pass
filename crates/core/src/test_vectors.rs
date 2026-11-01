//! Test-only loader for `tests/vectors/v1.json`, shared by every module's tests.

use serde_json::Value;

/// The whole vector file.
pub(crate) fn vectors() -> Value {
    serde_json::from_str(include_str!("../tests/vectors/v1.json")).expect("v1.json is valid JSON")
}

/// Decodes the hex string at a dot-separated path, e.g. `"inputs.vault_id"`.
pub(crate) fn hex_field(path: &str) -> Vec<u8> {
    let mut node = vectors();
    for part in path.split('.') {
        node = node
            .get(part)
            .unwrap_or_else(|| panic!("vector path {path} missing at {part}"))
            .clone();
    }
    hex::decode(
        node.as_str()
            .unwrap_or_else(|| panic!("vector {path} is not a string")),
    )
    .unwrap_or_else(|e| panic!("vector {path} is not hex: {e}"))
}
