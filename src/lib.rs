//! proton-pass-nix runtime library.
//!
//! Every module owns one boundary. Nothing in this crate spawns a shell, and no
//! module may depend on a regular-expression engine: character classes are
//! checked by hand, and the lint in tests/no-regex.sh enforces it.

#![forbid(unsafe_code)]

pub mod frame;
pub mod runner_entrypoint;
pub mod spec;
pub mod token;
pub mod validate;
