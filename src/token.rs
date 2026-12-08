//! The Proton Pass token and the personal-access-token id.
//!
//! A token never reaches a log line: the type has no `Debug`, and every error
//! is a fixed variant that carries no value from the input.

/// The exact assignment prefix `pat create` may put in front of the value.
pub const ASSIGNMENT_PREFIX: &str = "PROTON_PASS_PERSONAL_ACCESS_TOKEN=";

/// Bytes the tagged login parser requires after `pst_`, on the left of `::`.
pub const TOKEN_SUFFIX_BYTES: usize = 64;

/// Decoded key length `pat create` produces. This is a create-output
/// constraint, not a claim about the login parser.
pub const CREATE_KEY_BYTES: usize = 32;

/// Longest id accepted for an argv position.
pub const MAX_PAT_ID_BYTES: usize = 128;

/// A validated token.
pub struct Token {
    value: String,
}

/// Why a token or an id was refused. No variant carries input.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    Empty,
    TooLong,
    WrongPrefix,
    WrongSeparatorCount,
    WrongTokenLength,
    InvalidKeyEncoding,
    InvalidId,
}

impl Token {
    /// Accept the bare value, or exactly one assignment prefix in front of it.
    /// Nothing is trimmed, unquoted or otherwise interpreted.
    pub fn parse(raw: &str) -> Result<Token, TokenError> {
        let _ = raw;
        unimplemented!("slice not implemented yet")
    }

    /// The value, for the login child's environment and nowhere else.
    pub fn expose(&self) -> &str {
        &self.value
    }

    /// The decoded key length, for the create-output check.
    pub fn decoded_key_len(&self) -> Option<usize> {
        unimplemented!("slice not implemented yet")
    }
}

/// Whether an id is safe to place in an argv position: opaque, bounded,
/// non-empty, and free of anything that could be read as an option or a
/// separator. No syntax is assumed beyond that.
pub fn is_safe_pat_id(id: &str) -> bool {
    let _ = id;
    unimplemented!("slice not implemented yet")
}
