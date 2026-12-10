//! The runner image entrypoint.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    proton_pass_nix::runner_entrypoint::run()
}
