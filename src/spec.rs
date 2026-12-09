//! The generation-bound spec the module emits.
//!
//! The spec is a store path fixed by the generation. It carries file names,
//! destinations, ownership and modes, and the vault and item pairs a token is
//! granted; it never carries a secret value.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;

use crate::token::is_format_character;
use crate::validate::{is_owner_or_group, is_secret_file_name, is_service_basename, is_set_id};

/// The schema version this build understands.
pub const SCHEMA_VERSION: u32 = 1;

/// The field that carries the schema version.
const SCHEMA_FIELD: &str = "schema";

/// The only modes a rendered file may ask for.
const SUPPORTED_MODES: [&str; 4] = ["0400", "0440", "0600", "0640"];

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
///
/// `NotJson` covers every structural refusal: a document that is not JSON, a
/// document that is not an object, a missing or wrongly typed field, an
/// unknown field, a duplicate key and a JSON array where this schema has an
/// object. No variant carries a name, a path or any other value from the
/// document, except `UnknownSchema`, which carries the version number the
/// document declared.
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
    /// One of the four paths the document carries — `base`, `pending`,
    /// `manifest` or a file's `path` — is the empty string.
    EmptyPath,
    /// One of those four paths is not absolute, carries a control character,
    /// NUL among them, or has a component that is empty, `.` or `..` — which
    /// `/` alone, a path with no component at all, fails as well.
    InvalidPath,
    /// Two of those four paths are the same destination: `base`, `pending`,
    /// `manifest` and every file's `path` are pairwise distinct.
    DuplicatePath,
    /// A grant's vault or item is empty, is nothing but spaces, starts with a
    /// dash, or carries a control character, a Unicode format character,
    /// whitespace other than the ASCII space, `/`, `{` or `}`.
    InvalidGrant,
}

/// Parse and validate a spec document. Unknown fields, an unknown schema
/// version, a duplicate file, an unsupported mode and any name that fails its
/// predicate are all refused before anything else looks at the document.
///
/// The document is read three times, each time for one question:
///
/// 1. a probe that accepts a JSON object only, refuses a duplicate top-level
///    key and reads the schema version, so an unknown version is refused
///    before this build's fields are interpreted at all — a later schema may
///    not have them;
/// 2. a shape check on the parsed value, because serde accepts a JSON array
///    where a struct is expected and this schema has no array in that place;
/// 3. the typed document, which is where serde refuses an unknown field, a
///    duplicate key at any depth, a missing field and a wrong scalar type.
///
/// Only then is the content validated — the set id, the three paths the
/// generation fixes, every file's name, owner, group, mode, services and path,
/// the uniqueness of the file names, the uniqueness of the destinations, and
/// every grant's vault and item — and only a fully validated document is
/// returned.
pub fn parse(document: &str) -> Result<Spec, SpecError> {
    let probe: VersionProbe = serde_json::from_str(document).map_err(|_| SpecError::NotJson)?;
    if probe.schema != SCHEMA_VERSION {
        return Err(SpecError::UnknownSchema(probe.schema));
    }

    let value: Value = serde_json::from_str(document).map_err(|_| SpecError::NotJson)?;
    check_object_positions(&value)?;

    let spec: Spec = serde_json::from_str(document).map_err(|_| SpecError::NotJson)?;
    validate(&spec)?;
    Ok(spec)
}

/// The schema version of a document, read without interpreting any other
/// field.
struct VersionProbe {
    schema: u32,
}

impl<'de> Deserialize<'de> for VersionProbe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(VersionVisitor)
    }
}

struct VersionVisitor;

impl<'de> Visitor<'de> for VersionVisitor {
    type Value = VersionProbe;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a spec document object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<VersionProbe, A::Error> {
        let mut schema: Option<u32> = None;
        // A set, so a hostile object with many top-level keys costs a constant
        // amount of work per key rather than a scan of everything seen so far.
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let is_schema = key == SCHEMA_FIELD;
            // The message is fixed: a refusal never repeats a key from the
            // document. The key is moved into the set, never cloned.
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate key in a spec document"));
            }
            if is_schema {
                schema = Some(map.next_value::<u32>()?);
            } else {
                // Skipped without allocating: a later schema may put anything
                // here, and this build must not read it.
                map.next_value::<IgnoredAny>()?;
            }
        }
        match schema {
            Some(schema) => Ok(VersionProbe { schema }),
            None => Err(de::Error::missing_field(SCHEMA_FIELD)),
        }
    }
}

/// Refuse a JSON array where this schema has an object. A derived struct also
/// deserializes from a sequence, so `files: [[...]]` would otherwise become a
/// file and `grants: [[...]]` a grant.
fn check_object_positions(value: &Value) -> Result<(), SpecError> {
    let root = value.as_object().ok_or(SpecError::NotJson)?;
    for field in ["files", "grants"] {
        if let Some(entries) = root.get(field) {
            let entries = entries.as_array().ok_or(SpecError::NotJson)?;
            for entry in entries {
                if !entry.is_object() {
                    return Err(SpecError::NotJson);
                }
            }
        }
    }
    Ok(())
}

/// The content checks, in a fixed order: the set id, then the three paths the
/// generation fixes, then every file in document order — name, owner and
/// group, mode, services, path — then the uniqueness of the file names, then
/// the uniqueness of the destinations, and finally every grant in document
/// order — vault, then item.
fn validate(spec: &Spec) -> Result<(), SpecError> {
    if !is_set_id(&spec.set_id) {
        return Err(SpecError::InvalidSetId);
    }

    for path in [&spec.base, &spec.pending, &spec.manifest] {
        check_path(path)?;
    }

    for file in &spec.files {
        if !is_secret_file_name(&file.name) {
            return Err(SpecError::InvalidName);
        }
        if !is_owner_or_group(&file.owner) || !is_owner_or_group(&file.group) {
            return Err(SpecError::InvalidOwnerOrGroup);
        }
        if !SUPPORTED_MODES.contains(&file.mode.as_str()) {
            return Err(SpecError::InvalidMode);
        }
        for service in &file.services {
            if !is_service_basename(service) {
                return Err(SpecError::InvalidService);
            }
        }
        check_path(&file.path)?;
    }

    let mut names: HashSet<&str> = HashSet::with_capacity(spec.files.len());
    for file in &spec.files {
        if !names.insert(file.name.as_str()) {
            return Err(SpecError::DuplicateFile);
        }
    }

    // Every destination is distinct: two entries that resolve to one path would
    // have the second overwrite the first, and a file whose destination is the
    // pending file or the manifest would be read as one of them.
    let mut destinations: HashSet<&str> = HashSet::with_capacity(spec.files.len() + 3);
    for destination in [&spec.base, &spec.pending, &spec.manifest] {
        if !destinations.insert(destination.as_str()) {
            return Err(SpecError::DuplicatePath);
        }
    }
    for file in &spec.files {
        if !destinations.insert(file.path.as_str()) {
            return Err(SpecError::DuplicatePath);
        }
    }

    for grant in &spec.grants {
        if !is_grant_component(&grant.vault) || !is_grant_component(&grant.item) {
            return Err(SpecError::InvalidGrant);
        }
    }

    Ok(())
}

/// Refuse a path that cannot be used as one: the empty string, a path that is
/// not absolute, a path that carries a control character — NUL among them,
/// which would end a C string long before the path does — and a path with a
/// component that names nothing or that resolves somewhere else. The root
/// alone has no component at all; `//` and a trailing slash carry an empty
/// one; `.` and `..` resolve to a directory other than the one written, so
/// `/var/lib/../../etc/shadow` is refused rather than left for the installer
/// to resolve. Nothing else is judged: a destination is not a name, and a
/// space or a non-ASCII character in a directory is the generator's business.
fn check_path(path: &str) -> Result<(), SpecError> {
    if path.is_empty() {
        return Err(SpecError::EmptyPath);
    }
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        return Err(SpecError::InvalidPath);
    }
    // The path is absolute, so what precedes the first separator is the root
    // itself and everything after it has to name something.
    for component in path.split('/').skip(1) {
        if component.is_empty() || component == "." || component == ".." {
            return Err(SpecError::InvalidPath);
        }
    }
    Ok(())
}

/// Whether a grant component — a vault or an item — is safe to hand to the
/// CLI as an argument value.
///
/// The module's own extraction of a `pass://` reference excludes the empty
/// value, `/`, `{`, `}` and every control character, and those are excluded
/// here as well. Three more are refused here that the extraction admits: a
/// leading dash, which an option parser reads as a flag rather than as a
/// value; every whitespace character other than the ASCII space; and the
/// Unicode format characters.
///
/// The ASCII space is admitted because the extraction admits it and because a
/// Proton Pass item may be named with spaces: `{{ pass://Work/API Keys/api_key }}`
/// is a reference the current deployment path resolves. The broker passes each
/// component as one argument value, so nothing has to quote it. Every other
/// whitespace is refused — the separators U+00A0, U+2028 and U+2029 among
/// them, which a notice that checks only `is_control()` would print as
/// ordinary text while a terminal breaks a line there. The format characters
/// are refused because they render as nothing or reorder what surrounds them,
/// the bidirectional overrides U+202A to U+202E and the isolates U+2066 to
/// U+2069 among them, so a hostile flake could otherwise make the operator's
/// grant notice show something other than what was granted. A component made
/// of nothing but spaces names nothing. The control class is the Unicode one,
/// so a C1 control is refused with the rest.
fn is_grant_component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value.chars().all(is_grant_character)
        && value.chars().any(|character| character != ' ')
}

/// Whether one character of a grant component is admitted.
fn is_grant_character(character: char) -> bool {
    if character.is_control() || is_format_character(character) {
        return false;
    }
    if matches!(character, '/' | '{' | '}') {
        return false;
    }
    // The ASCII space is the one whitespace a Proton Pass item may be named
    // with; every other whitespace is refused, whether or not it is a control
    // character.
    character == ' ' || !character.is_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SET_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn file(name: &str, owner: &str, group: &str, mode: &str, services: &[&str], path: &str) -> Value {
        json!({
            "name": name,
            "template": "KEY={{ item.field }}",
            "owner": owner,
            "group": group,
            "mode": mode,
            "multiline": false,
            "services": services,
            "path": path,
        })
    }

    fn good_file(name: &str) -> Value {
        file(name, "root", "root", "0400", &["app"], "/run/proton-pass/app.env")
    }

    /// The whole document as a value, so that a test can replace one field.
    fn base_document(files: Value) -> Value {
        json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/nix/store/base",
            "pending": "/nix/store/pending",
            "manifest": "/nix/store/manifest",
            "files": files,
            "grants": [{ "vault": "Personal", "item": "app" }],
        })
    }

    fn document(files: Value) -> String {
        base_document(files).to_string()
    }

    fn refusal(raw: &str) -> Option<SpecError> {
        parse(raw).err()
    }

    /// The refusal a document gets when one of the three paths the generation
    /// fixes carries `value`.
    fn refusal_with_path(field: &str, value: &str) -> Option<SpecError> {
        let mut raw = base_document(json!([]));
        raw[field] = json!(value);
        parse(&raw.to_string()).err()
    }

    /// The refusal a document gets when a file's `path` carries `value`.
    fn refusal_with_file_path(path: &str) -> Option<SpecError> {
        let raw = document(json!([file("app.env", "root", "root", "0400", &[], path)]));
        parse(&raw).err()
    }

    /// The refusal a document gets when a grant's vault or item carries a
    /// value, with the other component well formed.
    fn refusal_with_grant(vault: &str, item: &str) -> Option<SpecError> {
        let mut raw = base_document(json!([]));
        raw["grants"] = json!([{ "vault": vault, "item": item }]);
        parse(&raw.to_string()).err()
    }

    #[test]
    fn the_documented_constants_are_what_they_say() {
        assert_eq!(SCHEMA_VERSION, 1);
        assert_eq!(SCHEMA_FIELD, "schema");
        assert_eq!(SUPPORTED_MODES, ["0400", "0440", "0600", "0640"]);
    }

    #[test]
    fn a_valid_document_parses() {
        let raw = document(json!([
            good_file("app.env"),
            file("second.env", "app", "users", "0640", &["a@1", "b:c"], "/run/proton-pass/second.env"),
        ]));
        let spec = parse(&raw).unwrap();
        assert_eq!(spec.schema, SCHEMA_VERSION);
        assert_eq!(spec.set_id, SET_ID);
        assert_eq!(spec.base, "/nix/store/base");
        assert_eq!(spec.pending, "/nix/store/pending");
        assert_eq!(spec.manifest, "/nix/store/manifest");
        assert_eq!(spec.files.len(), 2);
        assert_eq!(spec.files[0].name, "app.env");
        assert_eq!(spec.files[0].template, "KEY={{ item.field }}");
        assert_eq!(spec.files[0].owner, "root");
        assert_eq!(spec.files[0].group, "root");
        assert_eq!(spec.files[0].mode, "0400");
        assert!(!spec.files[0].multiline);
        assert_eq!(spec.files[0].services, vec!["app".to_string()]);
        assert_eq!(spec.files[0].path, "/run/proton-pass/app.env");
        assert_eq!(spec.files[1].mode, "0640");
        assert_eq!(spec.files[1].services, vec!["a@1".to_string(), "b:c".to_string()]);
        assert_eq!(spec.grants.len(), 1);
        assert_eq!(spec.grants[0].vault, "Personal");
        assert_eq!(spec.grants[0].item, "app");
    }

    #[test]
    fn every_supported_mode_is_accepted() {
        for mode in ["0400", "0440", "0600", "0640"] {
            let raw = document(json!([file("app.env", "root", "root", mode, &[], "/run/app.env")]));
            assert_eq!(parse(&raw).unwrap().files[0].mode, mode);
        }
    }

    #[test]
    fn an_empty_file_list_is_a_valid_document() {
        let raw = document(json!([]));
        let spec = parse(&raw).unwrap();
        assert!(spec.files.is_empty());
    }

    #[test]
    fn a_document_that_is_not_json_is_refused() {
        for raw in [
            "",
            " ",
            "not json",
            "{",
            "{\"schema\":1,}",
            "{'schema':1}",
            "{\"schema\":1} trailing",
            "{\"schema\":1}{}",
            "\u{feff}{\"schema\":1}",
        ] {
            assert_eq!(refusal(raw), Some(SpecError::NotJson), "for {raw:?}");
        }
    }

    #[test]
    fn a_document_that_is_not_an_object_is_refused() {
        for raw in ["null", "true", "1", "\"spec\"", "[]", "[1]"] {
            assert_eq!(refusal(raw), Some(SpecError::NotJson), "for {raw:?}");
        }
        // A sequence in the place of the document would be read as a struct by
        // serde; the probe refuses it first.
        let as_sequence = json!([1, SET_ID, "/base", "/pending", "/manifest", [], []]).to_string();
        assert_eq!(refusal(&as_sequence), Some(SpecError::NotJson));
    }

    #[test]
    fn an_unknown_schema_version_is_refused() {
        for version in [0u64, 2, 3, 4_294_967_295] {
            let raw = json!({
                "schema": version,
                "set_id": SET_ID,
                "base": "/base",
                "pending": "/pending",
                "manifest": "/manifest",
                "files": [],
                "grants": [],
            })
            .to_string();
            assert_eq!(refusal(&raw), Some(SpecError::UnknownSchema(version as u32)));
        }
        // A later schema may not have this build's fields at all, and an
        // unknown field must not be reported as the reason.
        let raw = json!({ "schema": 2, "something": { "else": true } }).to_string();
        assert_eq!(refusal(&raw), Some(SpecError::UnknownSchema(2)));
    }

    #[test]
    fn a_schema_version_that_is_not_a_u32_is_refused() {
        let versions = json!([
            4294967296u64,
            18446744073709551615u64,
            -1,
            1.5,
            "1",
            null,
            true,
            [1],
            {}
        ]);
        for version in versions.as_array().unwrap() {
            let mut raw = json!({
                "schema": 1,
                "set_id": SET_ID,
                "base": "/base",
                "pending": "/pending",
                "manifest": "/manifest",
                "files": [],
                "grants": [],
            });
            raw["schema"] = version.clone();
            assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson), "for {version}");
        }
        // A missing version is not a version.
        let mut raw = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": [],
            "grants": [],
        });
        raw.as_object_mut().unwrap().remove("schema");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));
    }

    #[test]
    fn an_unknown_field_is_refused() {
        let mut raw = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": [],
            "grants": [],
        });
        raw["extra"] = json!(true);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry["extra"] = json!("x");
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut grant = json!({ "vault": "Personal", "item": "app" });
        grant["field"] = json!("secret");
        let mut with_grant = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": [],
            "grants": [grant],
        });
        assert_eq!(refusal(&with_grant.to_string()), Some(SpecError::NotJson));
        // An unknown field in a grant is refused even when everything else is
        // well formed.
        with_grant["grants"] = json!([{ "vault": "Personal", "item": "app", "field": "secret" }]);
        assert_eq!(refusal(&with_grant.to_string()), Some(SpecError::NotJson));
    }

    #[test]
    fn a_missing_field_is_refused() {
        let mut raw = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": [],
            "grants": [],
        });
        raw.as_object_mut().unwrap().remove("manifest");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry.as_object_mut().unwrap().remove("multiline");
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));
    }

    #[test]
    fn a_wrong_type_is_refused() {
        let mut entry = good_file("app.env");
        entry["multiline"] = json!("false");
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry["mode"] = json!(400);
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry["services"] = json!("app");
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry["services"] = json!(["app", 1]);
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut entry = good_file("app.env");
        entry["name"] = json!(null);
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut raw = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": {},
            "grants": [],
        });
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));
        raw["files"] = json!([good_file("app.env")]);
        raw["grants"] = json!({ "vault": "Personal", "item": "app" });
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));
    }

    #[test]
    fn an_array_where_an_object_belongs_is_refused() {
        // serde would read a sequence of eight values as a file and a sequence
        // of two values as a grant.
        let entry = json!(["app.env", "KEY", "root", "root", "0400", false, ["app"], "/run/app.env"]);
        assert_eq!(refusal(&document(json!([entry]))), Some(SpecError::NotJson));

        let mut raw = json!({
            "schema": 1,
            "set_id": SET_ID,
            "base": "/base",
            "pending": "/pending",
            "manifest": "/manifest",
            "files": [],
            "grants": [["Personal", "app"]],
        });
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));

        raw["files"] = json!([[]]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::NotJson));
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        let raw = format!(
            "{{\"schema\":1,\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[],\"grants\":[]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));

        // Two values for one key, whatever the key.
        let raw = format!(
            "{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"base\":\"/other\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[],\"grants\":[]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));

        // A duplicate inside a file and inside a grant.
        let raw = format!(
            "{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[{{\"name\":\"app.env\",\"name\":\"other.env\",\"template\":\"K\",\"owner\":\"root\",\"group\":\"root\",\"mode\":\"0400\",\"multiline\":false,\"services\":[],\"path\":\"/run/app.env\"}}],\"grants\":[]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));

        let raw = format!(
            "{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[],\"grants\":[{{\"vault\":\"Personal\",\"vault\":\"Other\",\"item\":\"app\"}}]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));
    }

    #[test]
    fn a_duplicate_key_among_many_keys_is_still_refused() {
        // The probe has to answer the same question for a hostile object with
        // thousands of top-level keys, so it keeps what it has seen in a set.
        // A serialised document is the only way to write a duplicate key: a
        // `Value` object cannot hold one.
        let mut entries: Vec<String> = (0..4_000).map(|index| format!("\"k{index}\":1")).collect();
        entries.push("\"k1\":2".to_string());
        let raw = format!("{{\"schema\":1,{}}}", entries.join(","));
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));

        // The same shape without a duplicate is refused for another reason:
        // an unknown field, which the typed document refuses.
        let entries: Vec<String> = (0..4_000).map(|index| format!("\"k{index}\":1")).collect();
        let raw = format!("{{\"schema\":1,{}}}", entries.join(","));
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));
    }

    #[test]
    fn a_duplicate_file_name_is_refused() {
        let raw = document(json!([good_file("app.env"), good_file("app.env")]));
        assert_eq!(refusal(&raw), Some(SpecError::DuplicateFile));

        // The same name with a different mode and destination is still a
        // duplicate.
        let other = file("app.env", "root", "root", "0600", &[], "/run/proton-pass/other.env");
        let raw = document(json!([good_file("app.env"), other]));
        assert_eq!(refusal(&raw), Some(SpecError::DuplicateFile));

        // A name that differs only in case is a different name, and its
        // destination has to differ as well: two files that share a destination
        // are refused by the check that follows this one.
        let other = file("App.env", "root", "root", "0400", &["app"], "/run/proton-pass/App.env");
        let raw = document(json!([good_file("app.env"), other]));
        assert!(parse(&raw).is_ok());
    }

    #[test]
    fn a_duplicate_destination_is_refused() {
        // The three paths the generation fixes are distinct from one another.
        for (field, value) in [
            ("pending", "/nix/store/base"),
            ("manifest", "/nix/store/base"),
            ("manifest", "/nix/store/pending"),
        ] {
            assert_eq!(
                refusal_with_path(field, value),
                Some(SpecError::DuplicatePath),
                "for {field} {value:?}"
            );
        }
        // All three at once is the same refusal.
        let mut raw = base_document(json!([]));
        raw["pending"] = json!("/nix/store/base");
        raw["manifest"] = json!("/nix/store/base");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::DuplicatePath));

        // And each of them is distinct from every file's destination.
        for destination in ["/nix/store/base", "/nix/store/pending", "/nix/store/manifest"] {
            let raw = document(json!([file("app.env", "root", "root", "0400", &[], destination)]));
            assert_eq!(refusal(&raw), Some(SpecError::DuplicatePath), "for {destination:?}");
        }

        // Two files that resolve to one destination, whatever their names,
        // owners, modes and services.
        let raw = document(json!([
            good_file("app.env"),
            file("other.env", "app", "users", "0640", &["a@1"], "/run/proton-pass/app.env"),
        ]));
        assert_eq!(refusal(&raw), Some(SpecError::DuplicatePath));

        // Three files, the first and the third sharing a destination.
        let raw = document(json!([
            good_file("app.env"),
            file("second.env", "root", "root", "0400", &[], "/run/proton-pass/second.env"),
            file("third.env", "root", "root", "0400", &[], "/run/proton-pass/app.env"),
        ]));
        assert_eq!(refusal(&raw), Some(SpecError::DuplicatePath));

        // A destination that differs only in case is a different destination.
        let raw = document(json!([
            good_file("app.env"),
            file("other.env", "root", "root", "0400", &[], "/run/proton-pass/App.env"),
        ]));
        assert!(parse(&raw).is_ok());

        // The same path written twice with a component that resolves to itself
        // is one destination, and such a path is refused before this check.
        let raw = document(json!([
            good_file("app.env"),
            file("other.env", "root", "root", "0400", &[], "/run/proton-pass/./app.env"),
        ]));
        assert_eq!(refusal(&raw), Some(SpecError::InvalidPath));
    }

    #[test]
    fn an_invalid_file_name_is_refused() {
        let too_long = "a".repeat(81);
        for name in [
            "",
            "..",
            ".",
            "-leading",
            "-",
            "a/b",
            "/absolute",
            "a b",
            "a\nb",
            "a\u{0}b",
            "caf\u{e9}",
            "_leading",
            too_long.as_str(),
        ] {
            let raw = document(json!([good_file(name)]));
            assert_eq!(refusal(&raw), Some(SpecError::InvalidName), "for {name:?}");
        }
        // Eighty bytes is the last accepted name.
        let raw = document(json!([good_file(&"a".repeat(80))]));
        assert!(parse(&raw).is_ok());
    }

    #[test]
    fn an_invalid_owner_or_group_is_refused() {
        for bad in ["", "-root", "root:root", "root/x", "root x", "ro\u{0}ot", "caf\u{e9}", "."] {
            let raw = document(json!([file("app.env", bad, "root", "0400", &[], "/run/app.env")]));
            assert_eq!(refusal(&raw), Some(SpecError::InvalidOwnerOrGroup), "owner {bad:?}");
            let raw = document(json!([file("app.env", "root", bad, "0400", &[], "/run/app.env")]));
            assert_eq!(refusal(&raw), Some(SpecError::InvalidOwnerOrGroup), "group {bad:?}");
        }
        // An owner and a group may lead with a digit or an underscore and may
        // contain dots.
        let raw = document(json!([file("app.env", "_1root", "sys.adm", "0400", &[], "/run/app.env")]));
        assert!(parse(&raw).is_ok());
    }

    #[test]
    fn an_unsupported_mode_is_refused() {
        for mode in ["", "400", "0444", "0604", "0644", "0777", "0400 ", " 0400", "0400\n", "0o400", "r--------"] {
            let raw = document(json!([file("app.env", "root", "root", mode, &[], "/run/app.env")]));
            assert_eq!(refusal(&raw), Some(SpecError::InvalidMode), "for {mode:?}");
        }
    }

    #[test]
    fn an_invalid_service_is_refused() {
        for service in ["", "-app", "app/x", "app service", "app\n", "app\u{0}", "caf\u{e9}", ".app"] {
            let raw = document(json!([file("app.env", "root", "root", "0400", &["good", service], "/run/app.env")]));
            assert_eq!(refusal(&raw), Some(SpecError::InvalidService), "for {service:?}");
        }
        // A basename may carry `@`, `:` and dots, and may be an instance.
        let raw = document(json!([file(
            "app.env",
            "root",
            "root",
            "0400",
            &["app@1:x", "_app", "app.service.x"],
            "/run/app.env"
        )]));
        assert!(parse(&raw).is_ok());
        // An empty service list is a file no unit restarts.
        let raw = document(json!([file("app.env", "root", "root", "0400", &[], "/run/app.env")]));
        assert!(parse(&raw).is_ok());
    }

    #[test]
    fn an_invalid_set_id_is_refused() {
        let short = "0".repeat(63);
        let long = "0".repeat(65);
        let upper = "A".repeat(64);
        let not_hex = "g".repeat(64);
        let dashed = format!("{SET_ID}-");
        let with_nul = format!("{SET_ID}\u{0}");
        for set_id in [
            "",
            short.as_str(),
            long.as_str(),
            upper.as_str(),
            not_hex.as_str(),
            dashed.as_str(),
            with_nul.as_str(),
        ] {
            let mut raw = json!({
                "schema": 1,
                "set_id": SET_ID,
                "base": "/base",
                "pending": "/pending",
                "manifest": "/manifest",
                "files": [],
                "grants": [],
            });
            raw["set_id"] = json!(set_id);
            assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidSetId), "for {set_id:?}");
        }
    }

    #[test]
    fn an_empty_path_is_refused() {
        for field in ["base", "pending", "manifest"] {
            assert_eq!(refusal_with_path(field, ""), Some(SpecError::EmptyPath), "for {field}");
        }
        assert_eq!(refusal_with_file_path(""), Some(SpecError::EmptyPath));
    }

    #[test]
    fn a_path_that_cannot_be_used_is_refused() {
        for bad in [
            "base",             // relative
            "nix/store/base",   // relative
            "./base",           // relative
            " base",            // relative
            "/base\u{0}",       // NUL
            "/base\u{1}",       // a C0 control
            "/base\u{7f}",      // DEL
            "/base\u{1b}[0m",   // an ANSI sequence
            "/base\n",          // LF
            "/base\r",          // CR
            "/base\t",          // TAB
            "/base\u{85}",      // a C1 control: the next line
            "/base\u{9b}[0m",   // a C1 control: the 8-bit CSI
            "/",                // the root alone: no component at all
            "//",               // an empty component
            "///",              // empty components
            "/base//x",         // an empty component
            "/base/",           // a trailing slash
            "/base//",          // a trailing empty component
            "/.",               // a component that names this directory
            "/..",              // a component that names the parent
            "/base/.",
            "/base/..",
            "/base/./x",
            "/base/../base",
            "/base/..//x",
            "/var/lib/../../etc/shadow", // what the installer would resolve
        ] {
            for field in ["base", "pending", "manifest"] {
                assert_eq!(
                    refusal_with_path(field, bad),
                    Some(SpecError::InvalidPath),
                    "for {field} {bad:?}"
                );
            }
            assert_eq!(
                refusal_with_file_path(bad),
                Some(SpecError::InvalidPath),
                "for a file path {bad:?}"
            );
        }

        // A path is not a name: a space, a dot inside a component and a
        // character outside ASCII are not judged here. Every one of these is
        // distinct from the three paths the generation fixes, which the
        // document carries by default.
        for good in [
            "/base",
            "/nix/store/other",
            "/run/proton-pass/my app.env",
            "/run/caf\u{e9}.env",
            "/run/proton-pass/.hidden",
            "/a..b",
            "/a/..b/..c",
        ] {
            for field in ["base", "pending", "manifest"] {
                assert_eq!(refusal_with_path(field, good), None, "for {field} {good:?}");
            }
            assert_eq!(refusal_with_file_path(good), None, "for a file path {good:?}");
        }
    }

    #[test]
    fn an_invalid_grant_is_refused() {
        for bad in [
            "",
            "-vault",
            "--vault",
            "a/b",
            "/a",
            "a{b",
            "a}b",
            "{",
            "}",
            "a\tb",
            "a\nb",
            "a\rb",
            "\u{0}",
            "a\u{0}b",
            "a\u{1}b",
            "a\u{7f}b",
            "a\u{1b}[0m",
            "\u{9b}",
            "a\u{85}b",
            // Every whitespace that is not the ASCII space, separators
            // included: a notice that checks only for control characters would
            // print these as ordinary text.
            "a\u{b}b",    // LINE TABULATION
            "a\u{c}b",    // FORM FEED
            "a\u{a0}b",   // NO-BREAK SPACE
            "\u{a0}",     // NO-BREAK SPACE alone
            "a\u{1680}b", // OGHAM SPACE MARK
            "a\u{2000}b", // EN QUAD
            "a\u{2003}b", // EM SPACE
            "a\u{200a}b", // HAIR SPACE
            "a\u{2028}b", // LINE SEPARATOR
            "a\u{2029}b", // PARAGRAPH SEPARATOR
            "\u{2028}",   // LINE SEPARATOR alone
            "\u{2029}",   // PARAGRAPH SEPARATOR alone
            "a\u{202f}b", // NARROW NO-BREAK SPACE
            "a\u{205f}b", // MEDIUM MATHEMATICAL SPACE
            "a\u{3000}b", // IDEOGRAPHIC SPACE
        ] {
            assert_eq!(
                refusal_with_grant(bad, "app"),
                Some(SpecError::InvalidGrant),
                "vault {bad:?}"
            );
            assert_eq!(
                refusal_with_grant("Personal", bad),
                Some(SpecError::InvalidGrant),
                "item {bad:?}"
            );
        }

        // A component is otherwise opaque: a dash that does not lead, a dot, a
        // colon, a space and a character outside ASCII are all accepted. A
        // space is accepted because the module's own extraction accepts it and
        // a Proton Pass item may be named with spaces.
        for good in [
            "Personal",
            "app",
            "a-b",
            "a.b",
            "a_b",
            "a:b",
            "0",
            "caf\u{e9}",
            "\u{4e2d}\u{6587}",
            "My Vault",
            "API Keys",
            "a b",
            " a",
            "a ",
            "My V\u{e0}ult",
        ] {
            assert_eq!(refusal_with_grant(good, "app"), None, "vault {good:?}");
            assert_eq!(refusal_with_grant("Personal", good), None, "item {good:?}");
        }

        // A document that grants nothing at all is a document like any other.
        let mut raw = base_document(json!([]));
        raw["grants"] = json!([]);
        assert!(parse(&raw.to_string()).is_ok());
    }

    #[test]
    fn a_grant_component_that_carries_an_invisible_character_is_refused() {
        // The Unicode format characters, alone and in every position worth
        // trying. A component that carries one is not the component an
        // operator reads: the bidirectional overrides and isolates reorder what
        // follows them, so a hostile flake could make the grant notice show
        // something other than what was granted, and the zero-width characters
        // hide it.
        for hostile in [
            "\u{ad}",     // SOFT HYPHEN
            "\u{600}",    // ARABIC NUMBER SIGN
            "\u{605}",    // ARABIC NUMBER MARK BELOW
            "\u{61c}",    // ARABIC LETTER MARK
            "\u{6dd}",    // ARABIC END OF AYAH
            "\u{70f}",    // SYRIAC ABBREVIATION MARK
            "\u{890}",    // ARABIC POUND MARK ABOVE
            "\u{891}",    // ARABIC PIASTRE MARK ABOVE
            "\u{8e2}",    // ARABIC DISPUTED END OF AYAH
            "\u{180e}",   // MONGOLIAN VOWEL SEPARATOR
            "\u{200b}",   // ZERO WIDTH SPACE
            "\u{200c}",   // ZERO WIDTH NON-JOINER
            "\u{200d}",   // ZERO WIDTH JOINER
            "\u{200e}",   // LEFT-TO-RIGHT MARK
            "\u{200f}",   // RIGHT-TO-LEFT MARK
            "\u{202a}",   // LEFT-TO-RIGHT EMBEDDING
            "\u{202b}",   // RIGHT-TO-LEFT EMBEDDING
            "\u{202c}",   // POP DIRECTIONAL FORMATTING
            "\u{202d}",   // LEFT-TO-RIGHT OVERRIDE
            "\u{202e}",   // RIGHT-TO-LEFT OVERRIDE
            "\u{2060}",   // WORD JOINER
            "\u{2061}",   // FUNCTION APPLICATION
            "\u{2062}",   // INVISIBLE TIMES
            "\u{2063}",   // INVISIBLE SEPARATOR
            "\u{2064}",   // INVISIBLE PLUS
            "\u{2065}",   // the unassigned code point inside the format block
            "\u{2066}",   // LEFT-TO-RIGHT ISOLATE
            "\u{2067}",   // RIGHT-TO-LEFT ISOLATE
            "\u{2068}",   // FIRST STRONG ISOLATE
            "\u{2069}",   // POP DIRECTIONAL ISOLATE
            "\u{206a}",   // INHIBIT SYMMETRIC SWAPPING
            "\u{206f}",   // NOMINAL DIGIT SHAPES
            "\u{feff}",   // ZERO WIDTH NO-BREAK SPACE
            "\u{fff9}",   // INTERLINEAR ANNOTATION ANCHOR
            "\u{fffb}",   // INTERLINEAR ANNOTATION TERMINATOR
            "\u{110bd}",  // KAITHI NUMBER SIGN
            "\u{110cd}",  // KAITHI NUMBER SIGN
            "\u{13430}",  // EGYPTIAN HIEROGLYPH VERTICAL JOINER
            "\u{1343f}",  // EGYPTIAN HIEROGLYPH END WALLED ENCLOSURE
            "\u{1bca0}",  // SHORTHAND FORMAT LETTER OVERLAP
            "\u{1bca3}",  // SHORTHAND FORMAT UP STEP
            "\u{1d173}",  // MUSICAL SYMBOL BEGIN BEAM
            "\u{1d17a}",  // MUSICAL SYMBOL END PHRASE
            "\u{e0001}",  // LANGUAGE TAG
            "\u{e0020}",  // TAG SPACE
            "\u{e007f}",  // CANCEL TAG
        ] {
            for value in [
                hostile.to_string(),
                format!("a{hostile}"),
                format!("{hostile}a"),
                format!("a{hostile}b"),
            ] {
                assert_eq!(
                    refusal_with_grant(&value, "app"),
                    Some(SpecError::InvalidGrant),
                    "vault {value:?}"
                );
                assert_eq!(
                    refusal_with_grant("Personal", &value),
                    Some(SpecError::InvalidGrant),
                    "item {value:?}"
                );
            }
        }

        // The whole class, every code point of it, in a component short enough
        // that nothing else can be the reason for a refusal.
        for character in '\u{0}'..='\u{10ffff}' {
            if is_format_character(character) {
                let value = format!("a{character}b");
                assert_eq!(
                    refusal_with_grant(&value, "app"),
                    Some(SpecError::InvalidGrant),
                    "vault {value:?}"
                );
            }
        }
    }

    #[test]
    fn a_grant_component_made_of_spaces_names_nothing() {
        for blank in [" ", "  ", "   ", "        "] {
            assert_eq!(
                refusal_with_grant(blank, "app"),
                Some(SpecError::InvalidGrant),
                "vault {blank:?}"
            );
            assert_eq!(
                refusal_with_grant("Personal", blank),
                Some(SpecError::InvalidGrant),
                "item {blank:?}"
            );
        }

        // A space is admitted in every position as long as the component names
        // something as well: the module's own extraction admits it, and a
        // Proton Pass item may be named with spaces.
        for spaced in [" a", "a ", " a ", "a b", "a  b", "My Vault", "API Keys", " a b "] {
            assert_eq!(refusal_with_grant(spaced, "app"), None, "vault {spaced:?}");
            assert_eq!(refusal_with_grant("Personal", spaced), None, "item {spaced:?}");
        }
    }

    #[test]
    fn the_checks_run_in_a_fixed_order() {
        // The set id comes before the paths the generation fixes.
        let mut raw = base_document(json!([file("..", "root", "root", "9999", &["-x"], "")]));
        raw["set_id"] = json!("nope");
        raw["base"] = json!("relative");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidSetId));

        // Then those three paths, in field order.
        raw["set_id"] = json!(SET_ID);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidPath));
        raw["base"] = json!("/base");
        raw["pending"] = json!("");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::EmptyPath));
        raw["pending"] = json!("/pending");
        raw["manifest"] = json!("/manifest\u{0}");
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidPath));
        raw["manifest"] = json!("/manifest");

        // Inside a file: name, owner and group, mode, services, path.
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidName));
        raw["files"] = json!([file("app.env", "-root", "root", "9999", &["-x"], "")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidOwnerOrGroup));
        raw["files"] = json!([file("app.env", "root", "root", "9999", &["-x"], "")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidMode));
        raw["files"] = json!([file("app.env", "root", "root", "0400", &["-x"], "")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidService));
        raw["files"] = json!([file("app.env", "root", "root", "0400", &[], "")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::EmptyPath));
        raw["files"] = json!([file("app.env", "root", "root", "0400", &[], "relative")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidPath));

        // A file that is individually valid is checked for uniqueness next.
        raw["files"] = json!([good_file("app.env"), good_file("app.env")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::DuplicateFile));

        // Then the destinations, which come after the names: two files with one
        // destination and a grant that is wrong are reported as the
        // destination.
        raw["files"] = json!([
            good_file("app.env"),
            file("other.env", "root", "root", "0400", &[], "/run/proton-pass/app.env"),
        ]);
        raw["grants"] = json!([{ "vault": "", "item": "-app" }]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::DuplicatePath));
        // The same document with one destination among the three the
        // generation fixes.
        raw["files"] = json!([file("app.env", "root", "root", "0400", &[], "/pending")]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::DuplicatePath));

        // And every grant comes last, vault before item.
        raw["files"] = json!([good_file("app.env")]);
        raw["grants"] = json!([{ "vault": "", "item": "-app" }]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidGrant));
        raw["grants"] = json!([{ "vault": "Personal", "item": "-app" }]);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidGrant));
        raw["grants"] = json!([{ "vault": "Personal", "item": "app" }]);
        assert!(parse(&raw.to_string()).is_ok());

        // A document that is wrong in a way the version decides is reported as
        // the version.
        raw["schema"] = json!(2);
        raw["extra"] = json!(true);
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::UnknownSchema(2)));
    }

    #[test]
    fn a_refusal_never_repeats_a_value_from_the_document() {
        // The errors the new checks produce are fixed variants: whatever the
        // document carried, the rendering of the error carries none of it.
        let marker = "s3cret-marker";

        let mut raw = base_document(json!([]));
        raw["base"] = json!(format!("/{marker}\u{0}"));
        raw["grants"] = json!([{ "vault": format!("-{marker}"), "item": "app" }]);
        let error = parse(&raw.to_string()).unwrap_err();
        assert_eq!(error, SpecError::InvalidPath);
        assert!(!format!("{error:?}").contains(marker));

        raw["base"] = json!("/base");
        let error = parse(&raw.to_string()).unwrap_err();
        assert_eq!(error, SpecError::InvalidGrant);
        assert!(!format!("{error:?}").contains(marker));

        let raw = document(json!([file(
            &format!("{marker}\u{0}"),
            "root",
            "root",
            "0400",
            &[],
            "/run/app.env"
        )]));
        let error = parse(&raw).unwrap_err();
        assert_eq!(error, SpecError::InvalidName);
        assert!(!format!("{error:?}").contains(marker));

        // A duplicate destination is a fixed variant as well, and it repeats
        // neither of the two paths that collided.
        let destination = format!("/run/{marker}.env");
        let raw = document(json!([
            file("app.env", "root", "root", "0400", &[], &destination),
            file("other.env", "root", "root", "0400", &[], &destination),
        ]));
        let error = parse(&raw).unwrap_err();
        assert_eq!(error, SpecError::DuplicatePath);
        assert!(!format!("{error:?}").contains(marker));
    }

    #[test]
    fn a_hostile_document_is_refused_without_panicking() {
        // Enormous values in every field that is judged.
        let huge = "a".repeat(200_000);
        let raw = document(json!([file(&huge, &huge, &huge, &huge, &[&huge], &huge)]));
        assert_eq!(refusal(&raw), Some(SpecError::InvalidName));

        let raw = json!({
            "schema": 1,
            "set_id": huge,
            "base": huge,
            "pending": huge,
            "manifest": huge,
            "files": [],
            "grants": [{ "vault": huge, "item": huge }],
        });
        assert_eq!(refusal(&raw.to_string()), Some(SpecError::InvalidSetId));

        // A number that no u32 can hold, and one that no u64 can hold.
        for version in ["4294967296", "18446744073709551616", "1e400", "-0.0", "0.0"] {
            let raw = format!(
                "{{\"schema\":{version},\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[],\"grants\":[]}}"
            );
            assert_eq!(refusal(&raw), Some(SpecError::NotJson), "for {version}");
        }

        // Deep nesting is refused by the parser's own depth limit. The depth
        // stays modest on purpose: the point is that the parser refuses it,
        // not that this test drives the stack to its end.
        let depth = "[".repeat(500);
        let close = "]".repeat(500);
        assert_eq!(refusal(&format!("{depth}{close}")), Some(SpecError::NotJson));
        let deep_object = format!("{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":{depth}{close}}}");
        assert_eq!(refusal(&deep_object), Some(SpecError::NotJson));

        // Escapes that a careless parser would read as a name.
        let raw = format!(
            "{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"/base\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[{{\"name\":\"a\\u0000b\",\"template\":\"K\",\"owner\":\"root\",\"group\":\"root\",\"mode\":\"0400\",\"multiline\":false,\"services\":[],\"path\":\"/run/app.env\"}}],\"grants\":[]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::InvalidName));

        // A lone surrogate escape is not a string.
        let raw = format!(
            "{{\"schema\":1,\"set_id\":\"{SET_ID}\",\"base\":\"\\ud800\",\"pending\":\"/pending\",\"manifest\":\"/manifest\",\"files\":[],\"grants\":[]}}"
        );
        assert_eq!(refusal(&raw), Some(SpecError::NotJson));
    }

    #[test]
    fn a_document_is_refused_whole() {
        // Nothing of a refused document survives: the error carries no value
        // from it, and no partially validated spec is returned.
        let raw = document(json!([good_file("app.env"), good_file("app.env")]));
        match parse(&raw) {
            Err(error) => assert_eq!(error, SpecError::DuplicateFile),
            Ok(_) => panic!("a duplicate file must not parse"),
        }
    }
}
