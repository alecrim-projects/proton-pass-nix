//! The runner image entrypoint.

fn main() -> std::process::ExitCode {
    proton_pass_nix::runner_entrypoint::run()
}
