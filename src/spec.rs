//! The generation-bound spec the module emits.
//!
//! The spec is a store path fixed by the generation. It carries file names,
//! destinations, ownership and modes, and the vault and item pairs a token is
//! granted; it never carries a secret value.

use serde::Deserialize;

/// The schema version this build understands.
pub const SCHEMA_VERSION: u32 = 1;

/// One rendered file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    pub name: String,
    pub template: String,
    pub owner: String,
    pub group: String,
    pub mode: String,
    pub multiline: bool,
    pub services: Vec<String>,
    pub path: String,
}

/// One Proton Pass grant: a vault and an item, never a field.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub vault: String,
    pub item: String,
}

/// The whole spec. Field order is the serialized order of `files`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub schema: u32,
    pub set_id: String,
    pub base: String,
    pub pending: String,
    pub manifest: String,
    pub files: Vec<FileSpec>,
    pub grants: Vec<Grant>,
}

/// Why a spec was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum SpecError {
    NotJson,
    UnknownSchema(u32),
    DuplicateFile,
    InvalidName,
    InvalidOwnerOrGroup,
    InvalidMode,
    InvalidService,
    InvalidSetId,
    EmptyPath,
}

/// Parse and validate a spec document. Unknown fields, an unknown schema
/// version, a duplicate file, an unsupported mode and any name that fails its
/// predicate are all refused before anything else looks at the document.
pub fn parse(document: &str) -> Result<Spec, SpecError> {
    let _ = document;
    unimplemented!("slice not implemented yet")
}
