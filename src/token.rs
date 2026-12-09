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
    /// The bytes after the tag carry something that is not an ASCII graphic
    /// character: a control byte, DEL, a space or a byte outside ASCII.
    InvalidSuffix,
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
    /// `TOKEN_SUFFIX_BYTES` bytes after it, then the ASCII graphic alphabet of
    /// those bytes, then an unpadded URL-safe base64 key. The stored value is
    /// the bare token: the assignment prefix is accepted on input and never
    /// kept.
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
        // The suffix is opaque, but it is not arbitrary: every one of its bytes
        // is an ASCII graphic character. That refuses NUL — which would make
        // the child's environment fail at spawn time instead of here — every
        // control byte, DEL, the space the shell this replaces also excludes,
        // and every byte outside ASCII. The index is the length of a tag made
        // of ASCII bytes, so the slice always falls on a character boundary.
        if !left[TOKEN_PREFIX.len()..].bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(TokenError::InvalidSuffix);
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
/// non-empty, and free of anything that could be read as an option, a
/// separator or a path. No syntax is assumed beyond that.
pub fn is_safe_pat_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PAT_ID_BYTES {
        return false;
    }
    // An id that starts with a dash would be read as an option.
    if id.as_bytes()[0] == b'-' {
        return false;
    }
    // A control character, a NUL and any whitespace would end or split an
    // argument, or reach a terminal as a sequence. The classes are the Unicode
    // ones on purpose: an ASCII-only test lets a C1 control (U+0080 to U+009F,
    // the 8-bit CSI U+009B among them) and a Unicode separator (U+00A0,
    // U+2028, U+2029) through. A character that renders as nothing, as
    // something other than what it is, or that reorders what surrounds it is
    // refused as well — the class `is_format_character` documents. Everything
    // else is opaque.
    if !id
        .chars()
        .all(|character| {
            !character.is_control() && !character.is_whitespace() && !is_format_character(character)
        })
    {
        return false;
    }
    // A `/` and a `..` are path syntax, not id syntax: an id that may be
    // joined onto a directory must not be able to name another one, and an id
    // that carries either is not the opaque value it claims to be.
    //
    // A lone dot is refused as well, because it names the directory the id is
    // joined onto: `dir.join(".")` is `dir`, so a removal that follows the join
    // — `fs::remove_dir_all` on the joined path, say — empties the directory
    // instead of removing one entry of it. The spec's own path rule refuses a
    // `.` component for the same reason, and an id is one component. A dot
    // that is part of a longer id is an ordinary character and stays accepted.
    !id.contains('/') && !id.contains("..") && id != "."
}

/// Whether a character renders as nothing, as something other than what it is,
/// or reorders what surrounds it.
///
/// The class is exactly three things, 435 code points in all:
///
/// 1. the Unicode general category Cf — the format characters, 170 code points
///    in Unicode 16.0 — together with U+2065, the unassigned code point inside
///    the block that carries them. These are the zero-width characters U+200B
///    to U+200F, the bidirectional embeddings and overrides U+202A to U+202E,
///    the isolates U+2066 to U+2069, the soft hyphen U+00AD and the byte-order
///    mark U+FEFF among them;
/// 2. some of the Default_Ignorable_Code_Point characters that are *not* Cf:
///    U+034F COMBINING GRAPHEME JOINER, the Khmer vowel inherents U+17B4 and
///    U+17B5, and the variation selectors U+FE00 to U+FE0F and U+E0100 to
///    U+E01EF. The unassigned reserved ranges and the Mongolian free variation
///    selectors are left out: they are not produced by a Proton Pass item name
///    or id, and an unassigned code point renders as a replacement glyph rather
///    than as invisible text, so it cannot make one value look like another;
/// 3. the blank fillers that render as nothing: U+2800 BRAILLE PATTERN BLANK
///    and the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0.
///
/// It is deliberately not Cf alone. A value can render as something other than
/// what it is without being a format character: `app\u{e0100}` and `app` are
/// the same text to the operator reading a grant notice, and a grant or an id
/// made of a Hangul filler or of a braille blank is one that renders empty.
/// With the class, a value that carries one of these is not the value an
/// operator reads: a terminal, a log line or a notice that is handed one can
/// show something other than what was asked for, and two different values can
/// look identical.
///
/// The class is written out by hand, one range at a time, and every range is
/// checked in the tests, which also sweep the whole code-point range and pin
/// the size of the class. It lives here because this module is a leaf: the spec
/// validator already depends on the character-class validators, so sharing it
/// in this direction keeps the crate's dependencies one-way.
pub(crate) fn is_format_character(character: char) -> bool {
    matches!(
        character,
        '\u{ad}'                    // SOFT HYPHEN
            | '\u{34f}'             // COMBINING GRAPHEME JOINER
            | '\u{600}'..='\u{605}' // ARABIC NUMBER SIGN .. ARABIC NUMBER MARK BELOW
            | '\u{61c}'             // ARABIC LETTER MARK
            | '\u{6dd}'             // ARABIC END OF AYAH
            | '\u{70f}'             // SYRIAC ABBREVIATION MARK
            | '\u{890}'..='\u{891}' // ARABIC POUND MARK ABOVE .. ARABIC PIASTRE MARK ABOVE
            | '\u{8e2}'             // ARABIC DISPUTED END OF AYAH
            | '\u{115f}'..='\u{1160}' // HANGUL CHOSEONG FILLER .. HANGUL JUNGSEONG FILLER
            | '\u{17b4}'..='\u{17b5}' // KHMER VOWEL INHERENT AQ .. KHMER VOWEL INHERENT AA
            | '\u{180e}'            // MONGOLIAN VOWEL SEPARATOR
            | '\u{200b}'..='\u{200f}' // ZERO WIDTH SPACE .. RIGHT-TO-LEFT MARK
            | '\u{202a}'..='\u{202e}' // LEFT-TO-RIGHT EMBEDDING .. RIGHT-TO-LEFT OVERRIDE
            | '\u{2060}'..='\u{206f}' // WORD JOINER .. NOMINAL DIGIT SHAPES
            | '\u{2800}'            // BRAILLE PATTERN BLANK
            | '\u{3164}'            // HANGUL FILLER
            | '\u{fe00}'..='\u{fe0f}' // VARIATION SELECTOR-1 .. VARIATION SELECTOR-16
            | '\u{feff}'            // ZERO WIDTH NO-BREAK SPACE
            | '\u{ffa0}'            // HALFWIDTH HANGUL FILLER
            | '\u{fff9}'..='\u{fffb}' // INTERLINEAR ANNOTATION ANCHOR .. TERMINATOR
            | '\u{110bd}'           // KAITHI NUMBER SIGN
            | '\u{110cd}'           // KAITHI NUMBER SIGN
            | '\u{13430}'..='\u{1343f}' // EGYPTIAN HIEROGLYPH VERTICAL JOINER .. FORMAT CONTROLS
            | '\u{1bca0}'..='\u{1bca3}' // SHORTHAND FORMAT LETTER OVERLAP .. UP STEP
            | '\u{1d173}'..='\u{1d17a}' // MUSICAL SYMBOL BEGIN BEAM .. END PHRASE
            | '\u{e0001}'           // LANGUAGE TAG
            | '\u{e0020}'..='\u{e007f}' // TAG SPACE .. CANCEL TAG
            | '\u{e0100}'..='\u{e01ef}' // VARIATION SELECTOR-17 .. VARIATION SELECTOR-256
    )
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
/// empty, of a length that some unpadded encoding has, and canonical — the
/// bits an unpadded encoding leaves over in the last character carry no data.
fn is_unpadded_base64url(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some(last) = bytes.last() else {
        return false;
    };
    if bytes.len() % 4 == 1 {
        return false;
    }
    if !bytes.iter().all(|byte| base64url_value(*byte).is_some()) {
        return false;
    }
    // A key two characters longer than a whole group encodes one byte and
    // leaves four bits over; three characters encode two bytes and leave two.
    // An encoder writes those bits as zero, so a key that does not is not the
    // output of one: it decodes to the same bytes as its canonical form while
    // being a different string.
    let leftover = match bytes.len() % 4 {
        2 => 0b0000_1111,
        3 => 0b0000_0011,
        _ => 0,
    };
    match base64url_value(*last) {
        Some(value) => value & leftover == 0,
        None => false,
    }
}

/// The six bits a URL-safe base64 character carries, or `None` for a byte
/// outside the alphabet.
fn base64url_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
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

    /// A suffix of exactly `TOKEN_SUFFIX_BYTES` bytes that carries `hostile`
    /// at byte `position` and `a` everywhere else.
    fn suffix_with(hostile: &str, position: usize) -> String {
        let filler = TOKEN_SUFFIX_BYTES - hostile.len();
        assert!(position <= filler, "the hostile run has to fit in the suffix");
        let value = format!("{}{hostile}{}", "a".repeat(position), "a".repeat(filler - position));
        assert_eq!(value.len(), TOKEN_SUFFIX_BYTES);
        value
    }

    /// Every position worth trying for a hostile run of `hostile.len()` bytes:
    /// the first one, one in the middle and the last one.
    fn positions(hostile: &str) -> [usize; 3] {
        let filler = TOKEN_SUFFIX_BYTES - hostile.len();
        [0, filler / 2, filler]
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

        // Sixty-four bytes of ASCII graphic characters are sixty-four bytes.
        let raw = format!("{TOKEN_PREFIX}{}::{key}", left());
        assert!(Token::parse(&raw).is_ok());
    }

    #[test]
    fn every_suffix_byte_is_an_ascii_graphic_character() {
        // The whole graphic range, in the first, a middle and the last
        // position of the suffix.
        let key = key();
        for byte in 0x21u8..=0x7e {
            if byte == b':' {
                // A colon in the suffix is not judged here: the separator check
                // above counts a third colon and refuses the value first.
                continue;
            }
            let graphic = (byte as char).to_string();
            for position in positions(&graphic) {
                let raw = format!("{TOKEN_PREFIX}{}::{key}", suffix_with(&graphic, position));
                assert!(Token::parse(&raw).is_ok(), "for {graphic:?} at {position}");
            }
        }

        // And the one graphic character that cannot be in the suffix.
        let raw = format!("{TOKEN_PREFIX}{}::{key}", suffix_with(":", 32));
        assert_eq!(Token::parse(&raw).err(), Some(TokenError::WrongSeparatorCount));
    }

    #[test]
    fn a_suffix_byte_outside_the_graphic_range_is_refused() {
        let key = key();
        for hostile in [
            "\u{0}",     // NUL: the child's environment would refuse it at spawn
            "\u{1}",     // a C0 control
            "\u{7f}",    // DEL
            "\u{1b}",    // ESC, the start of an ANSI sequence
            "\n",        // LF
            "\r",        // CR
            "\t",        // TAB
            " ",         // the space the shell this replaces also excludes
            "\u{e9}",    // outside ASCII
            "\u{4e2d}",  // outside ASCII, three bytes
            "\u{9b}",    // a C1 control
            "\u{2028}",  // a Unicode line separator
        ] {
            for position in positions(hostile) {
                let raw = format!("{TOKEN_PREFIX}{}::{key}", suffix_with(hostile, position));
                assert_eq!(
                    Token::parse(&raw).err(),
                    Some(TokenError::InvalidSuffix),
                    "for {hostile:?} at {position}"
                );
            }
        }

        // Sixty-four bytes that are not ASCII are still sixty-four bytes, and
        // are refused: no alphabet outside the graphic one is claimed here.
        let wide = "\u{e9}".repeat(32);
        assert_eq!(wide.len(), TOKEN_SUFFIX_BYTES);
        let raw = format!("{TOKEN_PREFIX}{wide}::{key}");
        assert_eq!(Token::parse(&raw).err(), Some(TokenError::InvalidSuffix));
    }

    #[test]
    fn an_accepted_token_carries_no_byte_a_child_environment_refuses() {
        // Every byte of an accepted value is graphic ASCII or one of the two
        // colons of the separator, so a NUL — which would make
        // `Command::env` fail at spawn time instead of refusing the token —
        // can never reach the child.
        let value = token();
        let parsed = Token::parse(&value).unwrap();
        let exposed = parsed.expose();
        assert!(exposed.bytes().all(|byte| byte.is_ascii_graphic() || byte == b':'));
        assert_eq!(exposed.bytes().filter(|byte| *byte == b':').count(), 2);
        assert!(!exposed.contains('\u{0}'));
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
    fn a_key_with_non_canonical_trailing_bits_is_refused() {
        let left = left();

        // Two characters encode one byte and leave four bits over: only the
        // characters whose value has those four bits clear are canonical.
        for good in ["A", "Q", "g", "w"] {
            let raw = format!("{TOKEN_PREFIX}{left}::a{good}");
            assert!(Token::parse(&raw).is_ok(), "for {good}");
        }
        for bad in ["B", "R", "h", "x", "-", "_"] {
            let raw = format!("{TOKEN_PREFIX}{left}::a{bad}");
            assert_eq!(
                Token::parse(&raw).err(),
                Some(TokenError::InvalidKeyEncoding),
                "for {bad}"
            );
        }

        // Three characters encode two bytes and leave two bits over.
        for good in ["A", "E", "I", "M", "Q", "U", "Y", "c", "g", "k", "o", "s", "w", "0", "4", "8"] {
            let raw = format!("{TOKEN_PREFIX}{left}::ab{good}");
            assert!(Token::parse(&raw).is_ok(), "for {good}");
        }
        for bad in ["B", "F", "J", "-", "_"] {
            let raw = format!("{TOKEN_PREFIX}{left}::ab{bad}");
            assert_eq!(
                Token::parse(&raw).err(),
                Some(TokenError::InvalidKeyEncoding),
                "for {bad}"
            );
        }

        // A whole number of three-byte groups leaves no bits over at all, so
        // every character of the alphabet may end the key.
        for last in ["A", "B", "-", "_"] {
            let raw = format!("{TOKEN_PREFIX}{left}::abc{last}");
            assert!(Token::parse(&raw).is_ok(), "for {last}");
        }

        // The forty-three-character key `pat create` produces ends with a
        // character that carries no leftover bits.
        let raw = format!("{TOKEN_PREFIX}{left}::{}", "A".repeat(43));
        assert_eq!(Token::parse(&raw).unwrap().decoded_key_len(), Some(CREATE_KEY_BYTES));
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
        assert!(is_safe_pat_id("a.b"));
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

        // The classes are the Unicode ones: a C1 control and a Unicode
        // separator are as hostile as their ASCII counterparts. U+009B is the
        // 8-bit CSI and U+0085 the next line; an ASCII-only test lets both
        // through.
        for hostile in [
            "\u{80}", "\u{85}", "\u{9b}", "\u{9f}", "\u{a0}", "\u{1680}", "\u{2003}", "\u{2028}",
            "\u{2029}", "\u{202f}", "\u{205f}", "\u{3000}",
        ] {
            assert!(!is_safe_pat_id(hostile), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("a{hostile}")), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("{hostile}a")), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("a{hostile}b")), "for {hostile:?}");
        }
    }

    #[test]
    fn path_syntax_is_not_id_syntax() {
        // An id may be joined onto a directory, so it must not be able to name
        // another one: neither a separator nor a parent directory.
        for hostile in [
            "/",
            "a/b",
            "/a",
            "a/",
            "a//b",
            "..",
            "../a",
            "a/..",
            "../..",
            "a..b",
            "a..",
            "..a",
            "...",
        ] {
            assert!(!is_safe_pat_id(hostile), "for {hostile:?}");
        }
        // A lone dot is refused too: it is not a separator, but joined onto a
        // directory it names that directory, so a removal that follows the join
        // would empty the directory rather than remove one entry of it.
        assert!(!is_safe_pat_id("."));
        // A dot that is part of a longer id is an ordinary character: it names
        // nothing on its own, because the id is a single component.
        assert!(is_safe_pat_id("a.b"));
        assert!(is_safe_pat_id("a.b.c"));
        assert!(is_safe_pat_id(".a"));
        assert!(is_safe_pat_id("a."));
    }

    #[test]
    fn an_invisible_character_in_an_id_is_refused() {
        // The characters that render as nothing or as something other than
        // what they are, alone and in every position worth trying. A value that
        // carries one is not the value an operator reads: the bidirectional
        // overrides and isolates reorder what follows them, the zero-width
        // characters hide it, and a variation selector or a filler makes two
        // different values look like one — or one look like nothing at all.
        for hostile in [
            "\u{ad}",     // SOFT HYPHEN
            "\u{34f}",    // COMBINING GRAPHEME JOINER
            "\u{600}",    // ARABIC NUMBER SIGN
            "\u{605}",    // ARABIC NUMBER MARK BELOW
            "\u{61c}",    // ARABIC LETTER MARK
            "\u{6dd}",    // ARABIC END OF AYAH
            "\u{70f}",    // SYRIAC ABBREVIATION MARK
            "\u{890}",    // ARABIC POUND MARK ABOVE
            "\u{891}",    // ARABIC PIASTRE MARK ABOVE
            "\u{8e2}",    // ARABIC DISPUTED END OF AYAH
            "\u{115f}",   // HANGUL CHOSEONG FILLER
            "\u{1160}",   // HANGUL JUNGSEONG FILLER
            "\u{17b4}",   // KHMER VOWEL INHERENT AQ
            "\u{17b5}",   // KHMER VOWEL INHERENT AA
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
            "\u{2800}",   // BRAILLE PATTERN BLANK
            "\u{3164}",   // HANGUL FILLER
            "\u{fe00}",   // VARIATION SELECTOR-1
            "\u{fe0f}",   // VARIATION SELECTOR-16
            "\u{feff}",   // ZERO WIDTH NO-BREAK SPACE
            "\u{ffa0}",   // HALFWIDTH HANGUL FILLER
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
            "\u{e0100}",  // VARIATION SELECTOR-17
            "\u{e01ef}",  // VARIATION SELECTOR-256
        ] {
            assert!(!is_safe_pat_id(hostile), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("a{hostile}")), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("{hostile}a")), "for {hostile:?}");
            assert!(!is_safe_pat_id(&format!("a{hostile}b")), "for {hostile:?}");
        }

        // A value made of nothing but a filler renders as nothing at all.
        for blank in ["\u{2800}", "\u{115f}", "\u{1160}", "\u{3164}", "\u{ffa0}"] {
            assert!(!is_safe_pat_id(blank), "for {blank:?}");
            assert!(!is_safe_pat_id(&format!("{blank}{blank}")), "for {blank:?}");
        }

        // Two values that differ only by a variation selector are one value to
        // the eye, and both are refused rather than one of them accepted.
        assert!(!is_safe_pat_id("app\u{e0100}"));
        assert!(!is_safe_pat_id("app\u{fe0f}"));

        // The whole class, every code point of it, in a short id so that no
        // length bound can be the reason for a refusal. The sweep also pins the
        // size of the class, so a range that is added or dropped by accident
        // cannot pass unnoticed.
        let mut count = 0usize;
        for character in '\u{0}'..='\u{10ffff}' {
            if is_format_character(character) {
                count += 1;
                assert!(!is_safe_pat_id(&format!("a{character}b")), "for {character:?}");
            }
        }
        // The size of the ranges written out above. The Cf ranges and U+2065 —
        // 1 + 6 + 1 + 1 + 1 + 2 + 1 + 1 + 5 + 5 + 16 + 1 + 3 + 1 + 1 + 16 + 4 +
        // 8 + 1 + 96, that is the 170 code points of category Cf in Unicode
        // 16.0 plus the one unassigned code point inside their block — and the
        // 264 Default_Ignorable and filler code points that are not Cf: 1 + 2 +
        // 2 + 1 + 1 + 16 + 1 + 240.
        assert_eq!(count, 171 + 264);
    }

    #[test]
    fn the_format_class_is_exactly_the_documented_ranges() {
        // The first and the last code point of every range are inside it...
        for inside in [
            '\u{ad}', '\u{34f}', '\u{600}', '\u{605}', '\u{61c}', '\u{6dd}', '\u{70f}', '\u{890}',
            '\u{891}', '\u{8e2}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{180e}',
            '\u{200b}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2060}', '\u{206f}', '\u{2800}',
            '\u{3164}', '\u{fe00}', '\u{fe0f}', '\u{feff}', '\u{ffa0}', '\u{fff9}', '\u{fffb}',
            '\u{110bd}', '\u{110cd}', '\u{13430}', '\u{1343f}', '\u{1bca0}', '\u{1bca3}',
            '\u{1d173}', '\u{1d17a}', '\u{e0001}', '\u{e0020}', '\u{e007f}', '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_character(inside), "for {inside:?}");
        }
        // ...and the code points on either side of every range are not.
        for outside in [
            '\u{ac}', '\u{ae}', '\u{34e}', '\u{350}', '\u{5ff}', '\u{606}', '\u{61b}', '\u{61d}',
            '\u{6dc}', '\u{6de}', '\u{70e}', '\u{710}', '\u{88f}', '\u{892}', '\u{8e1}', '\u{8e3}',
            '\u{115e}', '\u{1161}', '\u{17b3}', '\u{17b6}', '\u{180d}', '\u{180f}', '\u{200a}',
            '\u{2010}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{2070}', '\u{27ff}', '\u{2801}',
            '\u{3163}', '\u{3165}', '\u{fdff}', '\u{fe10}', '\u{fefe}', '\u{ff9f}', '\u{ffa1}',
            '\u{fff8}', '\u{fffc}', '\u{110bc}', '\u{110be}', '\u{110cc}', '\u{110ce}', '\u{1342f}',
            '\u{13440}', '\u{1bc9f}', '\u{1bca4}', '\u{1d172}', '\u{1d17b}', '\u{e0000}',
            '\u{e0002}', '\u{e001f}', '\u{e0080}', '\u{e00ff}', '\u{e01f0}',
        ] {
            assert!(!is_format_character(outside), "for {outside:?}");
        }

        // The class is not Cf alone: a Default_Ignorable code point that is not
        // a format character, and a filler that is not Default_Ignorable at
        // all, are both inside it.
        assert!(is_format_character('\u{34f}'));
        assert!(is_format_character('\u{fe00}'));
        assert!(is_format_character('\u{e0100}'));
        assert!(is_format_character('\u{2800}'));
        assert!(is_format_character('\u{3164}'));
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
