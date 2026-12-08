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

/// The tag the login parser expects on the left of the separator.
const TOKEN_PREFIX: &str = "pst_";

/// The separator between the tag and the key.
const SEPARATOR: &str = "::";

/// Longest accepted token value, prefix included.
///
/// The documented shape is a few hundred bytes at most; the bound is what
/// keeps a hostile value out of the child's environment.
const MAX_TOKEN_BYTES: usize = 1024;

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
    ///
    /// The shape is checked in a fixed order, and each failure has its own
    /// variant: the length of the input, then the presence of exactly one
    /// `::` and no other colon, then the `pst_` tag, then exactly
    /// `TOKEN_SUFFIX_BYTES` bytes after it, then an unpadded URL-safe base64
    /// key. The stored value is the bare token: the assignment prefix is
    /// accepted on input and never kept.
    pub fn parse(raw: &str) -> Result<Token, TokenError> {
        if raw.is_empty() {
            return Err(TokenError::Empty);
        }
        if raw.len() > MAX_TOKEN_BYTES {
            return Err(TokenError::TooLong);
        }

        // One prefix at most: a second one leaves a value that no longer starts
        // with the tag, and is refused below.
        let value = raw.strip_prefix(ASSIGNMENT_PREFIX).unwrap_or(raw);
        if value.is_empty() {
            return Err(TokenError::Empty);
        }

        let (left, right) = split_once(value)?;
        if !left.starts_with(TOKEN_PREFIX) {
            return Err(TokenError::WrongPrefix);
        }
        if left.len() != TOKEN_PREFIX.len() + TOKEN_SUFFIX_BYTES {
            return Err(TokenError::WrongTokenLength);
        }
        if !is_unpadded_base64url(right) {
            return Err(TokenError::InvalidKeyEncoding);
        }

        Ok(Token { value: value.to_string() })
    }

    /// The value, for the login child's environment and nowhere else.
    pub fn expose(&self) -> &str {
        &self.value
    }

    /// The decoded key length, for the create-output check.
    ///
    /// Every token `parse` returns has an unpadded base64 key, so this is
    /// `Some` for a parsed token; the `None` arm keeps the signature and
    /// answers a value this type never holds.
    pub fn decoded_key_len(&self) -> Option<usize> {
        let separator = self.value.find(SEPARATOR)?;
        let key = &self.value[separator + SEPARATOR.len()..];
        if !is_unpadded_base64url(key) {
            return None;
        }
        Some(key.len() * 3 / 4)
    }
}

/// Whether an id is safe to place in an argv position: opaque, bounded,
/// non-empty, and free of anything that could be read as an option or a
/// separator. No syntax is assumed beyond that.
pub fn is_safe_pat_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PAT_ID_BYTES {
        return false;
    }
    // An id that starts with a dash would be read as an option.
    if id.as_bytes()[0] == b'-' {
        return false;
    }
    // A control byte, a NUL and any ASCII whitespace would end or split an
    // argument; everything else is opaque.
    id.chars().all(|character| !character.is_ascii_control() && !character.is_ascii_whitespace())
}

/// Split a value at its single `::`.
///
/// A value is accepted only when it carries exactly two colons and they are
/// adjacent, so `a::b`, `a:::b`, `a::b::c` and `a:b` are all refused here
/// rather than being read as a shape with one separator.
fn split_once(value: &str) -> Result<(&str, &str), TokenError> {
    let bytes = value.as_bytes();
    let mut colons = 0usize;
    let mut first = None;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b':' {
            colons += 1;
            if first.is_none() {
                first = Some(index);
            }
        }
    }
    match first {
        Some(index) if colons == 2 && bytes.get(index + 1) == Some(&b':') => {
            // A colon is a single byte, so both slices fall on a character
            // boundary whatever else the value carries.
            Ok((&value[..index], &value[index + SEPARATOR.len()..]))
        }
        _ => Err(TokenError::WrongSeparatorCount),
    }
}

/// Whether a key is unpadded URL-safe base64: the `A-Za-z0-9-_` alphabet, not
/// empty, and of a length that some unpadded encoding has.
fn is_unpadded_base64url(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && key.len() % 4 != 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left() -> String {
        let value = "a".repeat(64);
        assert_eq!(value.len(), TOKEN_SUFFIX_BYTES);
        value
    }

    /// A key of 43 characters, the unpadded encoding of `CREATE_KEY_BYTES`.
    fn key() -> String {
        "A".repeat(43)
    }

    fn token() -> String {
        format!("{TOKEN_PREFIX}{}::{}", left(), key())
    }

    #[test]
    fn the_documented_constants_are_what_they_say() {
        assert_eq!(ASSIGNMENT_PREFIX, "PROTON_PASS_PERSONAL_ACCESS_TOKEN=");
        assert_eq!(TOKEN_PREFIX, "pst_");
        assert_eq!(SEPARATOR, "::");
        assert_eq!(TOKEN_SUFFIX_BYTES, 64);
        assert_eq!(CREATE_KEY_BYTES, 32);
        assert_eq!(MAX_PAT_ID_BYTES, 128);
        assert_eq!(MAX_TOKEN_BYTES, 1024);
    }

    #[test]
    fn the_bare_value_is_accepted() {
        let value = token();
        let parsed = Token::parse(&value).unwrap();
        assert_eq!(parsed.expose(), value);
        assert_eq!(parsed.decoded_key_len(), Some(CREATE_KEY_BYTES));
    }

    #[test]
    fn exactly_one_assignment_prefix_is_accepted() {
        let value = token();
        let parsed = Token::parse(&format!("{ASSIGNMENT_PREFIX}{value}")).unwrap();
        // The prefix is accepted on input and never kept.
        assert_eq!(parsed.expose(), value);
        assert_eq!(parsed.decoded_key_len(), Some(CREATE_KEY_BYTES));

        // A second prefix is not a value.
        let twice = format!("{ASSIGNMENT_PREFIX}{ASSIGNMENT_PREFIX}{value}");
        assert_eq!(Token::parse(&twice).err(), Some(TokenError::WrongPrefix));
    }

    #[test]
    fn a_wrong_prefix_is_refused() {
        let value = token();
        for wrong in [
            "PROTON_PASS_PAT=",
            "proton_pass_personal_access_token=",
            "PROTON_PASS_PERSONAL_ACCESS_TOKEN",
            "=",
            " ",
            "PROTON_PASS_PERSONAL_ACCESS_TOKEN =",
        ] {
            let raw = format!("{wrong}{value}");
            assert_eq!(Token::parse(&raw).err(), Some(TokenError::WrongPrefix), "for {wrong:?}");
        }

        // A value that carries no tag at all.
        let raw = format!("xst_{}::{}", left(), key());
        assert_eq!(Token::parse(&raw).err(), Some(TokenError::WrongPrefix));
        let raw = format!("pst-{}::{}", left(), key());
        assert_eq!(Token::parse(&raw).err(), Some(TokenError::WrongPrefix));
    }

    #[test]
    fn the_separator_must_appear_exactly_once() {
        let left = left();
        let key = key();
        // Two separators.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}::{key}::{key}")).err(),
            Some(TokenError::WrongSeparatorCount)
        );
        // Three colons are not one separator.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}:::{key}")).err(),
            Some(TokenError::WrongSeparatorCount)
        );
        // A single colon is not a separator.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}:{key}")).err(),
            Some(TokenError::WrongSeparatorCount)
        );
        // No separator at all.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}")).err(),
            Some(TokenError::WrongSeparatorCount)
        );
        // A stray colon in the key.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}::ab:cd")).err(),
            Some(TokenError::WrongSeparatorCount)
        );
    }

    #[test]
    fn the_left_component_is_exactly_sixty_four_bytes() {
        let key = key();
        for length in [0usize, 1, 63, 65, 128] {
            let raw = format!("{TOKEN_PREFIX}{}::{key}", "a".repeat(length));
            assert_eq!(Token::parse(&raw).err(), Some(TokenError::WrongTokenLength), "for {length}");
        }

        // The rule counts bytes: sixty-four bytes that are not ASCII are still
        // sixty-four bytes, and no alphabet is claimed for them.
        let wide = "\u{e9}".repeat(32);
        assert_eq!(wide.len(), TOKEN_SUFFIX_BYTES);
        let raw = format!("{TOKEN_PREFIX}{wide}::{key}");
        assert!(Token::parse(&raw).is_ok());
    }

    #[test]
    fn the_key_is_unpadded_url_safe_base64() {
        let left = left();
        let key = key();

        // Padding is refused.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}::{key}=")).err(),
            Some(TokenError::InvalidKeyEncoding)
        );
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}::{}==", "A".repeat(42))).err(),
            Some(TokenError::InvalidKeyEncoding)
        );

        // The standard base64 alphabet is not the URL-safe one, and neither is
        // anything else.
        for bad in ["+", "/", " ", "\n", "\t", "\u{e9}", "\u{0}", "="] {
            let raw = format!("{TOKEN_PREFIX}{left}::ab{bad}cd");
            assert_eq!(
                Token::parse(&raw).err(),
                Some(TokenError::InvalidKeyEncoding),
                "for {bad:?}"
            );
        }

        // The URL-safe alphabet itself, including the two extra characters.
        let raw = format!("{TOKEN_PREFIX}{left}::ab-_CD09");
        assert!(Token::parse(&raw).is_ok());

        // An empty key is not a key.
        assert_eq!(
            Token::parse(&format!("{TOKEN_PREFIX}{left}::")).err(),
            Some(TokenError::InvalidKeyEncoding)
        );

        // A length that no unpadded encoding has.
        for length in [1usize, 5, 9, 41] {
            let raw = format!("{TOKEN_PREFIX}{left}::{}", "A".repeat(length));
            assert_eq!(
                Token::parse(&raw).err(),
                Some(TokenError::InvalidKeyEncoding),
                "for {length}"
            );
        }
    }

    #[test]
    fn an_empty_value_is_refused() {
        assert_eq!(Token::parse("").err(), Some(TokenError::Empty));
        assert_eq!(Token::parse(ASSIGNMENT_PREFIX).err(), Some(TokenError::Empty));
    }

    #[test]
    fn an_over_long_value_is_refused() {
        let left = left();
        let over = format!("{TOKEN_PREFIX}{left}::{}", "A".repeat(MAX_TOKEN_BYTES));
        assert!(over.len() > MAX_TOKEN_BYTES);
        assert_eq!(Token::parse(&over).err(), Some(TokenError::TooLong));

        // The bound is on the whole input, prefix included.
        let with_prefix = format!("{ASSIGNMENT_PREFIX}{over}");
        assert_eq!(Token::parse(&with_prefix).err(), Some(TokenError::TooLong));

        // Exactly at the bound, with a key length that base64 admits.
        let room = MAX_TOKEN_BYTES - TOKEN_PREFIX.len() - left.len() - SEPARATOR.len();
        assert_eq!(room % 4, 2);
        let at_bound = format!("{TOKEN_PREFIX}{left}::{}", "A".repeat(room));
        assert_eq!(at_bound.len(), MAX_TOKEN_BYTES);
        let parsed = Token::parse(&at_bound).unwrap();
        assert_eq!(parsed.decoded_key_len(), Some(room * 3 / 4));
    }

    #[test]
    fn nothing_is_trimmed_or_unquoted() {
        let value = token();
        for raw in [
            format!(" {value}"),
            format!("{value} "),
            format!("{value}\n"),
            format!("{value}\r\n"),
            format!("\"{value}\""),
            format!("'{value}'"),
            format!("`{value}`"),
        ] {
            assert!(Token::parse(&raw).is_err(), "for {raw:?}");
        }
    }

    #[test]
    fn the_decoded_key_length_follows_the_key_length() {
        let left = left();
        for (characters, decoded) in [(2usize, 1usize), (3, 2), (4, 3), (6, 4), (7, 5), (43, 32), (44, 33)] {
            let raw = format!("{TOKEN_PREFIX}{left}::{}", "A".repeat(characters));
            let parsed = Token::parse(&raw).unwrap();
            assert_eq!(parsed.decoded_key_len(), Some(decoded), "for {characters}");
        }
        // The create-output constraint is exactly the 43-character key.
        assert_eq!(Token::parse(&token()).unwrap().decoded_key_len(), Some(CREATE_KEY_BYTES));
    }

    #[test]
    fn a_safe_id_is_opaque_and_bounded() {
        assert!(is_safe_pat_id("a"));
        assert!(is_safe_pat_id("0"));
        assert!(is_safe_pat_id("abc"));
        assert!(is_safe_pat_id("AbC-123_x.y"));
        assert!(is_safe_pat_id("a-b"));
        assert!(is_safe_pat_id("a=b"));
        assert!(is_safe_pat_id("a:b"));
        assert!(is_safe_pat_id("a/b"));
        assert!(is_safe_pat_id(".."));
        assert!(is_safe_pat_id("\u{e9}"));
        assert!(is_safe_pat_id("\u{4e2d}\u{6587}"));
        assert!(is_safe_pat_id(&"a".repeat(MAX_PAT_ID_BYTES)));
        assert!(is_safe_pat_id(&"a".repeat(128)));
        // The bound counts bytes.
        assert!(is_safe_pat_id(&"\u{e9}".repeat(MAX_PAT_ID_BYTES / 2)));
        assert!(is_safe_pat_id(&"\u{e9}".repeat(64)));
    }

    #[test]
    fn a_hostile_id_is_refused() {
        assert!(!is_safe_pat_id(""));
        assert!(!is_safe_pat_id("-"));
        assert!(!is_safe_pat_id("-a"));
        assert!(!is_safe_pat_id("--help"));
        assert!(!is_safe_pat_id("--"));
        assert!(!is_safe_pat_id(" a"));
        assert!(!is_safe_pat_id("a "));
        assert!(!is_safe_pat_id("a b"));
        assert!(!is_safe_pat_id("a\tb"));
        assert!(!is_safe_pat_id("a\nb"));
        assert!(!is_safe_pat_id("a\rb"));
        assert!(!is_safe_pat_id("a\u{b}b"));
        assert!(!is_safe_pat_id("a\u{0}b"));
        assert!(!is_safe_pat_id("\u{0}"));
        assert!(!is_safe_pat_id("\u{1}"));
        assert!(!is_safe_pat_id("\u{1b}[0m"));
        assert!(!is_safe_pat_id("\u{7f}"));
        assert!(!is_safe_pat_id(&"a".repeat(MAX_PAT_ID_BYTES + 1)));
        assert!(!is_safe_pat_id(&"a".repeat(129)));
        assert!(!is_safe_pat_id(&"\u{e9}".repeat(MAX_PAT_ID_BYTES / 2 + 1)));
        assert!(!is_safe_pat_id(&"\u{e9}".repeat(65)));
    }

    #[test]
    fn an_id_is_not_a_token() {
        // The two checks are separate questions: a safe id is not a token, and
        // a token-shaped value is not refused as an id.
        let value = token();
        assert!(is_safe_pat_id(&value));
        assert_eq!(Token::parse(&value).err(), None);
    }
}
