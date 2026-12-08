//! proton-pass-nix runtime entry point.
//!
//! The binary is multi-call: a privileged launcher fixes both the operation and
//! the generation's spec, so the operation is taken from the launcher's name
//! and never from an argument. Every argument is checked against a fixed
//! grammar before anything else happens, so an unrecognised invocation has no
//! effect.
//!
//! No operation is implemented in this build: each one refuses to run. This
//! slice exists so the packaging, the launchers and the verdict tests have
//! something real to build and drive.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

/// Exit code for an invocation that does not match a fixed grammar.
const USAGE: u8 = 2;
/// Exit code for an operation that is reached but not implemented yet.
const NOT_IMPLEMENTED: u8 = 70;

/// Operations reachable through a launcher, in documented order.
const OPERATIONS: [&str; 7] = [
    "apply",
    "check-for-switch",
    "deploy",
    "fetch-for-switch",
    "issuer",
    "prune",
    "restart-pending",
];

/// The fixed argument grammar of each operation. Anything else is rejected
/// before a side effect, including an argument that names another operation.
fn grammar_accepts(operation: &str, args: &[String]) -> bool {
    match (operation, args) {
        ("apply", []) => true,
        ("apply", [flag]) => flag == "--report-changes",
        ("check-for-switch", [action]) => matches!(action.as_str(), "boot" | "switch" | "test"),
        ("deploy", _) => true,
        ("fetch-for-switch", []) => true,
        ("issuer", [command]) => matches!(command.as_str(), "info" | "login" | "logout"),
        ("prune", []) => true,
        ("prune", [flag]) => flag == "--dry-run",
        ("restart-pending", []) => true,
        _ => false,
    }
}

/// The operation a launcher name selects, if any.
fn operation_from_launcher(name: &str) -> Option<&'static str> {
    let stem = name.strip_prefix("proton-pass-").unwrap_or(name);
    OPERATIONS.iter().copied().find(|op| *op == stem)
}

fn usage() -> ExitCode {
    eprintln!("usage: proton-pass-nix <operation> [arguments]");
    eprintln!("operations: {}", OPERATIONS.join(", "));
    ExitCode::from(USAGE)
}

fn main() -> ExitCode {
    let mut argv = env::args();
    let program = argv.next().unwrap_or_default();
    let name = program.rsplit('/').next().unwrap_or(&program).to_string();
    let args: Vec<String> = argv.collect();

    // A launcher fixes the operation. The generic name takes it as the first
    // argument, which is only ever used outside privileged sudo rules.
    let (operation, args): (&str, &[String]) = match operation_from_launcher(&name) {
        Some(op) => (op, args.as_slice()),
        None => match args.split_first() {
            Some((first, _)) if first == "--version" => {
                println!("proton-pass-nix {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Some((first, rest)) => {
                match OPERATIONS.iter().copied().find(|op| *op == first.as_str()) {
                    Some(op) => (op, rest),
                    None => return usage(),
                }
            }
            None => return usage(),
        },
    };

    if !grammar_accepts(operation, args) {
        eprintln!("proton-pass-nix: invalid arguments for {operation}");
        return ExitCode::from(USAGE);
    }

    eprintln!("proton-pass-nix: {operation} is not implemented in this build");
    ExitCode::from(NOT_IMPLEMENTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn launcher_names_select_operations() {
        assert_eq!(operation_from_launcher("proton-pass-apply"), Some("apply"));
        assert_eq!(operation_from_launcher("proton-pass-prune"), Some("prune"));
        assert_eq!(operation_from_launcher("apply"), Some("apply"));
        assert_eq!(operation_from_launcher("proton-pass-nix"), None);
        assert_eq!(operation_from_launcher("proton-pass-"), None);
    }

    #[test]
    fn grammars_accept_only_the_documented_forms() {
        assert!(grammar_accepts("apply", &args(&[])));
        assert!(grammar_accepts("apply", &args(&["--report-changes"])));
        assert!(!grammar_accepts("apply", &args(&["--force"])));
        assert!(!grammar_accepts("apply", &args(&["prune"])));
        assert!(!grammar_accepts("apply", &args(&["--report-changes", "--force"])));

        assert!(grammar_accepts("restart-pending", &args(&[])));
        assert!(!grammar_accepts("restart-pending", &args(&["--all"])));

        assert!(grammar_accepts("prune", &args(&[])));
        assert!(grammar_accepts("prune", &args(&["--dry-run"])));
        assert!(!grammar_accepts("prune", &args(&["--dry-run", "--force"])));

        assert!(grammar_accepts("issuer", &args(&["login"])));
        assert!(grammar_accepts("issuer", &args(&["logout"])));
        assert!(grammar_accepts("issuer", &args(&["info"])));
        assert!(!grammar_accepts("issuer", &args(&["pat"])));
        assert!(!grammar_accepts("issuer", &args(&[])));

        assert!(grammar_accepts("check-for-switch", &args(&["switch"])));
        assert!(grammar_accepts("check-for-switch", &args(&["boot"])));
        assert!(grammar_accepts("check-for-switch", &args(&["test"])));
        assert!(!grammar_accepts("check-for-switch", &args(&["rebuild"])));
        assert!(!grammar_accepts("check-for-switch", &args(&[])));

        assert!(grammar_accepts("fetch-for-switch", &args(&[])));
        assert!(!grammar_accepts("fetch-for-switch", &args(&["switch"])));
    }

    #[test]
    fn unknown_operations_are_rejected() {
        assert!(!grammar_accepts("nonsense", &args(&[])));
        assert!(!grammar_accepts("", &args(&[])));
    }
}
