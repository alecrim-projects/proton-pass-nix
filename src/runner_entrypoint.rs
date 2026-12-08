//! The self-hosted runner entrypoint.

use std::process::ExitCode;

/// Run the entrypoint: validate the registration scope, read the registration
/// token from standard input, configure the runner with the token in the
/// child's environment only, and then replace this process with the runner.
///
/// A failed configuration must not start the runner.
pub fn run() -> ExitCode {
    unimplemented!("slice not implemented yet")
}
