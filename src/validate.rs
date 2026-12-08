//! Character-class validators.
//!
//! Each predicate is deliberately distinct. A secret file name, an issuer
//! account, a file owner or group, a service basename, a full unit name and a
//! set id are not interchangeable, and a value accepted by one must not be
//! accepted by another by accident.

/// A secret file name: 1 to 80 characters, the first an ASCII letter or digit,
/// the rest ASCII letters, digits, `.`, `_` or `-`.
pub fn is_secret_file_name(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// An issuer account name: the first character an ASCII letter or `_`, the rest
/// ASCII letters, digits, `_` or `-`.
pub fn is_issuer_account(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// A file owner or group: the first character an ASCII letter, digit or `_`,
/// the rest ASCII letters, digits, `_`, `.` or `-`.
pub fn is_owner_or_group(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// A systemd service basename, without the `.service` suffix: the first
/// character an ASCII letter, digit or `_`, the rest ASCII letters, digits,
/// `_`, `.`, `@`, `:` or `-`.
pub fn is_service_basename(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// A full unit name: a service basename followed by `.service`.
pub fn is_unit_name(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// A set id: exactly 64 characters of `0-9` and `a-f`.
pub fn is_set_id(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}

/// A non-empty run of ASCII digits.
pub fn is_digits(value: &str) -> bool {
    let _ = value;
    unimplemented!("slice not implemented yet")
}
