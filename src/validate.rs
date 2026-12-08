//! Character-class validators.
//!
//! Each predicate is deliberately distinct. A secret file name, an issuer
//! account, a file owner or group, a service basename, a full unit name and a
//! set id are not interchangeable, and a value accepted by one must not be
//! accepted by another by accident.
//!
//! Every class is checked by hand, one byte at a time. Nothing here uses a
//! pattern-matching engine, and the lint in tests/no-regex.sh keeps it that way.
//!
//! Two consequences of the documented classes are worth stating, because they
//! are properties of the contract rather than accidents of this code:
//!
//! * a value is measured in bytes, and every accepted byte is ASCII, so a
//!   length in bytes and a length in characters agree for every accepted
//!   value;
//! * the class alphabets overlap by construction — `abc` is a valid secret file
//!   name, issuer account, owner and service basename — so what keeps the
//!   predicates distinct is the alphabet each one admits and the position
//!   rules, never a value set that happens to be disjoint.

/// Longest secret file name, in bytes.
const MAX_SECRET_FILE_NAME_BYTES: usize = 80;

/// Length of a set id, in bytes.
const SET_ID_BYTES: usize = 64;

/// The suffix that turns a service basename into a full unit name.
const UNIT_SUFFIX: &str = ".service";

/// A secret file name: 1 to 80 characters, the first an ASCII letter or digit,
/// the rest ASCII letters, digits, `.`, `_` or `-`.
pub fn is_secret_file_name(value: &str) -> bool {
    value.len() <= MAX_SECRET_FILE_NAME_BYTES && matches_class(value, letter_or_digit, file_name_byte)
}

/// An issuer account name: the first character an ASCII letter or `_`, the rest
/// ASCII letters, digits, `_` or `-`.
pub fn is_issuer_account(value: &str) -> bool {
    matches_class(value, letter_or_underscore, account_byte)
}

/// A file owner or group: the first character an ASCII letter, digit or `_`,
/// the rest ASCII letters, digits, `_`, `.` or `-`.
pub fn is_owner_or_group(value: &str) -> bool {
    matches_class(value, letter_digit_or_underscore, owner_byte)
}

/// A systemd service basename, without the `.service` suffix: the first
/// character an ASCII letter, digit or `_`, the rest ASCII letters, digits,
/// `_`, `.`, `@`, `:` or `-`.
pub fn is_service_basename(value: &str) -> bool {
    matches_class(value, letter_digit_or_underscore, service_byte)
}

/// A full unit name: a service basename followed by `.service`.
pub fn is_unit_name(value: &str) -> bool {
    match value.strip_suffix(UNIT_SUFFIX) {
        Some(basename) => is_service_basename(basename),
        None => false,
    }
}

/// A set id: exactly 64 characters of `0-9` and `a-f`.
pub fn is_set_id(value: &str) -> bool {
    value.len() == SET_ID_BYTES && value.bytes().all(lowercase_hex)
}

/// A non-empty run of ASCII digits.
pub fn is_digits(value: &str) -> bool {
    matches_class(value, digit, digit)
}

/// Check a value against a first-byte class and a rest-of-value class. The
/// empty value has no first byte and is refused by every class.
fn matches_class(value: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    match value.as_bytes().split_first() {
        Some((head, tail)) => first(*head) && tail.iter().all(|byte| rest(*byte)),
        None => false,
    }
}

fn letter(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
}

fn letter_or_digit(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn letter_or_underscore(byte: u8) -> bool {
    letter(byte) || byte == b'_'
}

fn letter_digit_or_underscore(byte: u8) -> bool {
    letter_or_digit(byte) || byte == b'_'
}

fn file_name_byte(byte: u8) -> bool {
    letter_or_digit(byte) || matches!(byte, b'.' | b'_' | b'-')
}

fn account_byte(byte: u8) -> bool {
    letter_or_digit(byte) || matches!(byte, b'_' | b'-')
}

fn owner_byte(byte: u8) -> bool {
    letter_or_digit(byte) || matches!(byte, b'_' | b'.' | b'-')
}

fn service_byte(byte: u8) -> bool {
    letter_or_digit(byte) || matches!(byte, b'_' | b'.' | b'@' | b':' | b'-')
}

fn lowercase_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn digit(byte: u8) -> bool {
    byte.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Column order of every expectation row below.
    const FILE_NAME: usize = 0;
    const ACCOUNT: usize = 1;
    const OWNER: usize = 2;
    const SERVICE: usize = 3;
    const UNIT: usize = 4;
    const SET_ID: usize = 5;
    const DIGITS: usize = 6;

    /// What each predicate says about one value.
    fn row(value: &str) -> [bool; 7] {
        [
            is_secret_file_name(value),
            is_issuer_account(value),
            is_owner_or_group(value),
            is_service_basename(value),
            is_unit_name(value),
            is_set_id(value),
            is_digits(value),
        ]
    }

    fn assert_row(value: &str, expected: [bool; 7]) {
        assert_eq!(row(value), expected, "unexpected acceptance for {value:?}");
    }

    #[test]
    fn the_documented_bounds_are_what_they_say() {
        assert_eq!(MAX_SECRET_FILE_NAME_BYTES, 80);
        assert_eq!(SET_ID_BYTES, 64);
        assert_eq!(UNIT_SUFFIX, ".service");
    }

    #[test]
    fn the_empty_value_is_nothing() {
        assert_row("", [false; 7]);
    }

    #[test]
    fn one_character_values_follow_the_first_character_rules() {
        assert_row("a", [true, true, true, true, false, false, false]);
        assert_row("Z", [true, true, true, true, false, false, false]);
        assert_row("0", [true, false, true, true, false, false, true]);
        assert_row("_", [false, true, true, true, false, false, false]);
        assert_row("-", [false; 7]);
        assert_row(".", [false; 7]);
        assert_row("@", [false; 7]);
        assert_row(":", [false; 7]);
        assert_row("/", [false; 7]);
        assert_row(" ", [false; 7]);
    }

    #[test]
    fn the_alphabets_stay_distinct() {
        // `@` and `:` belong to a service basename and to nothing else.
        assert_row("a@b", [false, false, false, true, false, false, false]);
        assert_row("a:b", [false, false, false, true, false, false, false]);
        // `.` is a file name, an owner and a service, never an account.
        assert_row("a.b", [true, false, true, true, false, false, false]);
        // `_` leads an account, an owner and a service, never a file name.
        assert_row("_a", [false, true, true, true, false, false, false]);
        // A leading digit is a file name, an owner and a service, never an
        // account.
        assert_row("1a", [true, false, true, true, false, false, false]);
        // A leading `-` is nothing at all.
        assert_row("-a", [false; 7]);
        // A dot inside a name is allowed; a name made of dots is not.
        assert_row("a..b", [true, false, true, true, false, false, false]);
        assert_row("..", [false; 7]);
        assert_row("a/b", [false; 7]);
    }

    #[test]
    fn a_unit_name_is_a_service_basename_plus_the_suffix() {
        assert_row("a.service", [true, false, true, true, true, false, false]);
        assert_row("a@1.service", [false, false, false, true, true, false, false]);
        assert_row("1_x:y.service", [false, false, false, true, true, false, false]);
        // The suffix is case sensitive and must be the whole tail.
        assert_row("a.Service", [true, false, true, true, false, false, false]);
        assert_row("a.servicex", [true, false, true, true, false, false, false]);
        assert_row("service", [true, true, true, true, false, false, false]);
        assert_row(".service", [false; 7]);
        // The dot belongs to the suffix: a basename that merely ends in the
        // word is not a unit name.
        assert_row("aservice", [true, true, true, true, false, false, false]);
        assert_row("xservice", [true, true, true, true, false, false, false]);
        // The basename alphabet admits `.service` inside it, so a unit whose
        // basename ends in `.service` is accepted by both predicates.
        assert_row("a.service.service", [true, false, true, true, true, false, false]);
    }

    #[test]
    fn a_secret_file_name_is_one_to_eighty_bytes() {
        let eighty = "a".repeat(80);
        let eighty_one = "a".repeat(81);
        assert!(is_secret_file_name(&eighty));
        assert!(!is_secret_file_name(&eighty_one));

        // The whole alphabet, at exactly eighty bytes and at eighty-one.
        let at_limit = format!("0{}.", "._-".repeat(26));
        assert_eq!(at_limit.len(), 80);
        assert!(is_secret_file_name(&at_limit));
        let over_limit = format!("{at_limit}a");
        assert_eq!(over_limit.len(), 81);
        assert!(!is_secret_file_name(&over_limit));

        // The bound belongs to the file name alone.
        assert!(is_owner_or_group(&eighty_one));
        assert!(is_service_basename(&eighty_one));
    }

    #[test]
    fn a_set_id_is_exactly_sixty_four_lowercase_hex_bytes() {
        assert!(is_set_id(&"0".repeat(64)));
        assert!(is_set_id(&"a".repeat(64)));
        assert!(is_set_id(&"0123456789abcdef".repeat(4)));
        assert!(!is_set_id(&"0".repeat(63)));
        assert!(!is_set_id(&"0".repeat(65)));
        assert!(!is_set_id(&"A".repeat(64)));
        assert!(!is_set_id(&"g".repeat(64)));
        assert!(!is_set_id(&format!("{}A", "0".repeat(63))));
        assert!(!is_set_id(&format!("{}g", "0".repeat(63))));
        assert!(!is_set_id(&"a-".repeat(32)));
        // A set id is not a unit name, and a full-length run of digits is both
        // a set id and a run of digits.
        assert!(!is_unit_name(&"0".repeat(64)));
        assert!(is_digits(&"0".repeat(64)));
    }

    #[test]
    fn digits_are_a_non_empty_run() {
        assert!(is_digits("0"));
        assert!(is_digits("0123456789"));
        assert!(!is_digits(""));
        assert!(!is_digits(" 1"));
        assert!(!is_digits("1 "));
        assert!(!is_digits("1a"));
        assert!(!is_digits("-1"));
        assert!(!is_digits("+1"));
        assert!(!is_digits("1.0"));
        assert!(!is_digits("١٢"));
    }

    #[test]
    fn hostile_bytes_are_refused_in_every_position() {
        let hostile = [
            "\u{0}", "\u{1}", "\u{7f}", "\u{1b}", "\n", "\t", "\r", " ", "/", "\\", "\u{e9}",
            "\u{4e2d}", "\u{2028}", "%", "$", "\"", "'", "*", "?", "|", "&", ";", "=", "+", "~",
            "#", "!", "(", ")", "[", "]", "{", "}", "<", ">", ",", "`", "^",
        ];
        for byte in hostile {
            for prefix in ["", "a", "ab"] {
                assert_row(&format!("{prefix}{byte}"), [false; 7]);
                assert_row(&format!("{byte}{prefix}"), [false; 7]);
            }
        }
    }

    // A deterministic corpus, generated from a fixed seed, checked against a
    // second description of the same classes written as byte tables.

    const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

    /// A small xorshift64* generator: no dependency, and the same corpus on
    /// every run and every machine.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut state = self.0;
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            self.0 = state;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    const POOL_MIXED: &[char] = &[
        'a', 'b', 'c', 'f', 'g', 'z', 'A', 'F', 'G', 'Z', '0', '1', '9', '_', '-', '.', '@', ':',
        '/', ' ', '\u{0}', '\u{1}', '\u{7f}', '\n', '\t', '\u{e9}', '\u{4e2d}', '%', '$', '"',
        '\'',
    ];
    const POOL_NAME: &[char] = &['a', 'b', 'z', 'A', 'Z', '0', '9', '_', '-', '.'];
    const POOL_HEXISH: &[char] = &['0', '1', '9', 'a', 'b', 'f', 'g', 'A'];
    const POOL_SERVICE: &[char] = &['a', 'z', '0', '9', '_', '-', '.', '@', ':'];
    const POOL_HEX: &[char] = &['0', '1', '9', 'a', 'b', 'f'];
    const POOL_NUMERIC: &[char] = &['0', '1', '9'];

    fn insert_char(value: &mut String, position: usize, character: char) {
        let index = value
            .char_indices()
            .nth(position)
            .map_or(value.len(), |(index, _)| index);
        value.insert(index, character);
    }

    fn generate(rng: &mut Rng, round: usize) -> String {
        let (pool, length) = match round % 6 {
            0 => (POOL_MIXED, rng.below(91)),
            1 => (POOL_NAME, rng.below(91)),
            2 => (POOL_HEXISH, 58 + rng.below(13)),
            3 => (POOL_SERVICE, rng.below(91)),
            4 => (POOL_HEX, 64),
            _ => (POOL_NUMERIC, 1 + rng.below(20)),
        };
        let mut value: String = (0..length).map(|_| pool[rng.below(pool.len())]).collect();
        match rng.below(8) {
            0 => insert_char(&mut value, 0, '-'),
            1 => insert_char(&mut value, 0, '_'),
            2 => insert_char(&mut value, 0, '.'),
            3 => value.push_str(UNIT_SUFFIX),
            4 => value.push_str(".."),
            5 => {
                let at = rng.below(value.chars().count() + 1);
                insert_char(&mut value, at, '/');
            }
            6 => {
                let at = rng.below(value.chars().count() + 1);
                insert_char(&mut value, at, '@');
            }
            _ => {}
        }
        value
    }

    /// One documented class, as byte tables.
    struct Rule {
        first: &'static [u8],
        rest: &'static [u8],
        min: usize,
        max: usize,
    }

    const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGIT_BYTES: &str = "0123456789";

    const FILE_NAME_RULE: Rule = Rule {
        first: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        rest: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
        min: 1,
        max: 80,
    };
    const ACCOUNT_RULE: Rule = Rule {
        first: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_",
        rest: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
        min: 1,
        max: usize::MAX,
    };
    const OWNER_RULE: Rule = Rule {
        first: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        rest: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-",
        min: 1,
        max: usize::MAX,
    };
    const SERVICE_RULE: Rule = Rule {
        first: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        rest: b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@:-",
        min: 1,
        max: usize::MAX,
    };
    const SET_ID_RULE: Rule = Rule {
        first: b"0123456789abcdef",
        rest: b"0123456789abcdef",
        min: 64,
        max: 64,
    };
    const DIGITS_RULE: Rule = Rule {
        first: b"0123456789",
        rest: b"0123456789",
        min: 1,
        max: usize::MAX,
    };

    fn rule_accepts(rule: &Rule, value: &str) -> bool {
        let bytes = value.as_bytes();
        if bytes.len() < rule.min || bytes.len() > rule.max {
            return false;
        }
        bytes.iter().enumerate().all(|(index, byte)| {
            let allowed = if index == 0 { rule.first } else { rule.rest };
            allowed.contains(byte)
        })
    }

    /// The documented answer for one value, derived from the byte tables
    /// rather than from the predicates under test.
    fn expected(value: &str) -> [bool; 7] {
        [
            rule_accepts(&FILE_NAME_RULE, value),
            rule_accepts(&ACCOUNT_RULE, value),
            rule_accepts(&OWNER_RULE, value),
            rule_accepts(&SERVICE_RULE, value),
            matches!(value.strip_suffix(".service"), Some(basename) if rule_accepts(&SERVICE_RULE, basename)),
            rule_accepts(&SET_ID_RULE, value),
            rule_accepts(&DIGITS_RULE, value),
        ]
    }

    /// Every accepted value stays inside the alphabet of the predicate that
    /// accepted it.
    fn check_alphabets(value: &str) {
        let bytes = value.as_bytes();
        let head = bytes.first().copied();
        if is_secret_file_name(value) {
            assert!((1..=80).contains(&bytes.len()));
            assert!(head.map_or(false, letter_or_digit));
            assert!(bytes.iter().all(|byte| file_name_byte(*byte)));
        }
        if is_issuer_account(value) {
            assert!(head.map_or(false, letter_or_underscore));
            assert!(bytes.iter().all(|byte| account_byte(*byte)));
        }
        if is_owner_or_group(value) {
            assert!(head.map_or(false, letter_digit_or_underscore));
            assert!(bytes.iter().all(|byte| owner_byte(*byte)));
        }
        if is_service_basename(value) {
            assert!(head.map_or(false, letter_digit_or_underscore));
            assert!(bytes.iter().all(|byte| service_byte(*byte)));
        }
        if is_unit_name(value) {
            let basename = value.strip_suffix(".service").expect("a unit name ends with the suffix");
            assert!(is_service_basename(basename));
        }
        if is_set_id(value) {
            assert_eq!(bytes.len(), 64);
            assert!(bytes.iter().all(|byte| lowercase_hex(*byte)));
        }
        if is_digits(value) {
            assert!(!bytes.is_empty());
            assert!(bytes.iter().all(|byte| digit(*byte)));
        }
    }

    /// No value is accepted by a predicate whose class does not admit it.
    fn check_distinctness(value: &str) {
        let accepted = row(value);
        let union = format!("{LETTERS}{DIGIT_BYTES}._@:-");
        let outside = value.bytes().any(|byte| !union.as_bytes().contains(&byte));
        if outside {
            assert_eq!(accepted, [false; 7], "a byte outside every class was accepted: {value:?}");
        }
        if value.contains('@') || value.contains(':') {
            for column in [FILE_NAME, ACCOUNT, OWNER, SET_ID, DIGITS] {
                assert!(!accepted[column], "only a service class may admit @ or :: {value:?}");
            }
        }
        if value.contains('.') {
            for column in [ACCOUNT, SET_ID, DIGITS] {
                assert!(!accepted[column], "a dot is not an account, a set id or a digit: {value:?}");
            }
        }
        if value.starts_with('_') {
            assert!(!accepted[FILE_NAME], "a file name may not lead with _: {value:?}");
        }
        if value.starts_with('-') || value.starts_with('.') || value.starts_with('@') || value.starts_with(':') {
            assert_eq!(accepted, [false; 7], "no class admits that first byte: {value:?}");
        }
        if value.as_bytes().first().map_or(false, |byte| byte.is_ascii_digit()) {
            assert!(!accepted[ACCOUNT], "an account may not lead with a digit: {value:?}");
        }
        if accepted[UNIT] {
            assert!(!accepted[SET_ID] && !accepted[DIGITS], "a unit name is neither: {value:?}");
        }

        // The classes nest exactly as documented: a set id is a file name, a
        // file name is an owner, an account is an owner, and an owner is a
        // service basename. Nothing else follows in that direction.
        if accepted[SET_ID] {
            assert!(
                accepted[FILE_NAME] && accepted[OWNER] && accepted[SERVICE],
                "a set id is a file name, an owner and a service basename: {value:?}"
            );
        }
        if accepted[FILE_NAME] {
            assert!(
                accepted[OWNER] && accepted[SERVICE],
                "a file name is an owner and a service basename: {value:?}"
            );
        }
        if accepted[ACCOUNT] {
            assert!(
                accepted[OWNER] && accepted[SERVICE],
                "an account is an owner and a service basename: {value:?}"
            );
        }
        if accepted[OWNER] {
            assert!(accepted[SERVICE], "an owner is a service basename: {value:?}");
        }
    }

    #[test]
    fn generated_values_agree_with_the_documented_classes() {
        let mut rng = Rng(SEED);
        let mut accepted = [0usize; 7];
        let mut refused = [0usize; 7];
        for round in 0..6000 {
            let value = generate(&mut rng, round);
            let actual = row(&value);
            assert_eq!(actual, expected(&value), "round {round} disagrees on {value:?}");
            check_alphabets(&value);
            check_distinctness(&value);
            for column in 0..7 {
                if actual[column] {
                    accepted[column] += 1;
                } else {
                    refused[column] += 1;
                }
            }
        }
        // The corpus has to exercise both answers of every predicate, or the
        // comparison above would be vacuous.
        for column in 0..7 {
            assert!(accepted[column] > 0, "column {column} never accepted a generated value");
            assert!(refused[column] > 0, "column {column} never refused a generated value");
        }
    }

    #[test]
    fn the_generator_is_deterministic() {
        let mut first = Rng(SEED);
        let mut second = Rng(SEED);
        for round in 0..200 {
            assert_eq!(generate(&mut first, round), generate(&mut second, round));
        }
    }
}
