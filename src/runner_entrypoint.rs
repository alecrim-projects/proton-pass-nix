//! The self-hosted runner entrypoint.
//!
//! The runner image starts this binary instead of a shell script. It validates
//! the registration scope, reads the registration token from standard input,
//! hands the token to the runner's configuration step in the child's
//! environment only, and then replaces itself with the runner, so the runner's
//! exit status and signal behaviour are preserved.
//!
//! The token never reaches an argument vector, a diagnostic or the environment
//! of the run step: it is held in a type without a `Debug` implementation, and
//! every diagnostic is a fixed string.
//!
//! An environment value that is not valid UTF-8 is refused with a fixed
//! diagnostic: `RUNNER_URL`, `RUNNER_GROUP`, `NIX_CONFIG`, `RUNNER_NAME` and
//! `RUNNER_LABELS` are never read as if they were not set.
//!
//! `RUNNER_NAME` and `RUNNER_LABELS` are refused as well when they are text the
//! configuration step must not be given: a value that would be read as an
//! option, a value that carries a control or a format character, and a value
//! with no graphic character at all. Both are refused before the registration
//! token is read, so no token is consumed for a registration that cannot
//! happen.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitCode, ExitStatus, Stdio};

/// The prefix every accepted registration URL starts with.
const URL_PREFIX: &str = "https://github.com/";

/// The runner group every organisation scope has to replace.
const RESERVED_GROUP: &str = "default";

/// The runner's configuration step, relative to the working directory.
const CONFIG_SCRIPT: &str = "./config.sh";

/// The runner itself, relative to the working directory.
const RUN_SCRIPT: &str = "./run.sh";

/// The work directory the configuration step is told to use.
const WORK_DIRECTORY: &str = "_work";

/// The labels a runner gets when `RUNNER_LABELS` is unset or empty.
const DEFAULT_LABELS: &str = "proton-pass-nix";

/// The prefix of the runner name when `RUNNER_NAME` is unset or empty.
const NAME_PREFIX: &str = "proton-pass-nix-";

/// The only place the registration token is handed to a child.
const TOKEN_VARIABLE: &str = "ACTIONS_RUNNER_INPUT_TOKEN";

/// The device whose accessibility enables the KVM feature.
const KVM_DEVICE: &str = "/dev/kvm";

/// The line appended to `NIX_CONFIG` when KVM is usable.
const KVM_FEATURE: &str = "extra-system-features = kvm";

/// Where the host name comes from, in order of preference. Both hold the same
/// value the `hostname` command prints.
const HOSTNAME_PATHS: [&str; 2] = ["/proc/sys/kernel/hostname", "/etc/hostname"];

/// The longest line accepted from standard input. A registration token is
/// short; the bound keeps a stray stream from growing the buffer without end.
const MAX_TOKEN_BYTES: usize = 4096;

/// Exit status of a refused registration.
const REFUSED: u8 = 1;

/// Exit status when a child could not be started at all.
const NOT_STARTED: u8 = 127;

/// The registration scope a runner URL selects.
#[derive(Debug, PartialEq, Eq)]
pub enum Scope {
    /// `https://github.com/OWNER/REPO`: no runner group exists.
    Repository,
    /// `https://github.com/ORG`: a dedicated runner group is required.
    Organization { group: String },
}

/// Why a registration scope was refused. No variant carries input.
#[derive(Debug, PartialEq, Eq)]
pub enum ScopeError {
    /// The URL is neither an organisation nor a repository URL.
    InvalidUrl,
    /// A repository scope cannot name a runner group.
    GroupWithRepository,
    /// An organisation scope needs a dedicated runner group.
    GroupMissing,
    /// The reserved default group cannot be used.
    GroupReserved,
    /// The group name contains a character that is not allowed.
    GroupInvalid,
}

impl ScopeError {
    /// The diagnostic for this refusal. It is a fixed string: nothing from the
    /// environment reaches a log line.
    fn message(&self) -> &'static str {
        match self {
            ScopeError::InvalidUrl => {
                "Set RUNNER_URL to https://github.com/ORG or https://github.com/OWNER/REPO"
            }
            ScopeError::GroupWithRepository => "RUNNER_GROUP requires an organization URL",
            ScopeError::GroupMissing | ScopeError::GroupReserved | ScopeError::GroupInvalid => {
                "Set RUNNER_GROUP to the name of a dedicated organization runner group"
            }
        }
    }
}

/// What an environment variable holds.
#[derive(Debug, PartialEq, Eq)]
enum Variable {
    /// The variable is not set at all.
    Unset,
    /// The variable holds text.
    Text(String),
    /// The variable holds bytes that are not valid UTF-8.
    NotUnicode,
}

impl Variable {
    /// Read `name` from the environment, telling an absent variable apart from
    /// one whose value is not valid UTF-8. A value that cannot be read as text
    /// is never treated as if it were not set.
    fn read(name: &str) -> Self {
        match env::var(name) {
            Ok(value) => Variable::Text(value),
            Err(env::VarError::NotPresent) => Variable::Unset,
            Err(env::VarError::NotUnicode(_)) => Variable::NotUnicode,
        }
    }
}

/// Why the environment was refused. No variant carries input.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The registration scope is not acceptable.
    Scope(ScopeError),
    /// `NIX_CONFIG` is set to bytes that are not valid UTF-8.
    NixConfig,
    /// `RUNNER_NAME` is set to bytes that are not valid UTF-8.
    RunnerName,
    /// `RUNNER_LABELS` is set to bytes that are not valid UTF-8.
    RunnerLabels,
    /// The runner name cannot be handed to the configuration step.
    RunnerNameShape,
    /// The runner labels cannot be handed to the configuration step.
    RunnerLabelsShape,
}

impl Refusal {
    /// The diagnostic for this refusal. It is a fixed string: nothing from the
    /// environment reaches a log line.
    fn message(&self) -> &'static str {
        match self {
            Refusal::Scope(error) => error.message(),
            Refusal::NixConfig => "Set NIX_CONFIG to UTF-8 text, or leave it unset",
            Refusal::RunnerName => "Set RUNNER_NAME to UTF-8 text, or leave it unset",
            Refusal::RunnerLabels => "Set RUNNER_LABELS to UTF-8 text, or leave it unset",
            Refusal::RunnerNameShape => {
                "Set RUNNER_NAME to visible text that is not an option, or leave it unset"
            }
            Refusal::RunnerLabelsShape => {
                "Set RUNNER_LABELS to visible text that is not an option, or leave it unset"
            }
        }
    }
}

/// A registration token. There is deliberately no `Debug` implementation, so
/// the value cannot be printed by accident.
struct RegistrationToken {
    value: String,
}

impl RegistrationToken {
    /// The value, for the configuration child's environment and nowhere else.
    fn expose(&self) -> &str {
        &self.value
    }
}

/// Why a registration token was refused. No variant carries input.
#[derive(Debug, PartialEq, Eq)]
enum TokenError {
    /// Nothing was on the line.
    Empty,
    /// The line is longer than any registration token.
    TooLong,
    /// The line is not valid UTF-8, or it carries a NUL byte.
    Invalid,
    /// Standard input could not be read.
    Unreadable,
}

/// Whether `byte` may appear in an owner, an organisation or a repository name
/// of a GitHub URL.
fn is_url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'-'
}

/// Whether `segment` is one non-empty URL path segment.
fn is_url_segment(segment: &str) -> bool {
    !segment.is_empty() && segment.bytes().all(is_url_byte)
}

/// Whether `group` is a runner group name: it starts with an ASCII letter or
/// digit, so it can never be read as an option, and continues with ASCII
/// letters, digits, `_`, `.`, `-` and spaces.
fn is_runner_group(group: &str) -> bool {
    let mut bytes = group.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|byte| {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'-' || byte == b' '
    })
}

/// Whether `character` is a Unicode format character, the general category Cf.
///
/// A format character has no visible width of its own and can hide or reorder
/// what surrounds it: a name that carries one is not the name an operator reads
/// in the runner list. The standard library has no predicate for this category,
/// so the category is spelled out here, range by range.
fn is_format(character: char) -> bool {
    matches!(
        character,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whether `character` is a graphic character: a letter, a mark, a number, a
/// punctuation mark or a symbol. A separator, a control character and a format
/// character are not graphic.
fn is_graphic(character: char) -> bool {
    !character.is_whitespace() && !character.is_control() && !is_format(character)
}

/// Whether `value` may be handed to the configuration step as a runner name or
/// as runner labels.
///
/// The configuration step reads its arguments as options, so a value that
/// starts with a dash is refused: it would be read as an option of its own,
/// after the registration token has already been consumed. A control or a
/// format character is refused as well, because a name or a label that carries
/// one is not the name or the label an operator sees. A value with no graphic
/// character at all is refused instead of replacing the default: a runner that
/// registers with blank labels picks up the workflow jobs of nobody's choosing.
fn is_runner_identity(value: &str) -> bool {
    if value.starts_with('-') {
        return false;
    }
    if value.chars().any(|character| character.is_control() || is_format(character)) {
        return false;
    }
    value.chars().any(is_graphic)
}

/// Decide the registration scope from `RUNNER_URL` and `RUNNER_GROUP`.
///
/// A repository URL takes no group at all; an organisation URL requires a
/// dedicated group, because the default group would let the runner pick up
/// jobs from every repository of the organisation.
pub fn resolve_scope(url: &str, group: &str) -> Result<Scope, ScopeError> {
    let path = url.strip_prefix(URL_PREFIX).ok_or(ScopeError::InvalidUrl)?;
    let path = path.strip_suffix('/').unwrap_or(path);
    match path.split('/').collect::<Vec<&str>>().as_slice() {
        [organization] if is_url_segment(organization) => {
            if group.is_empty() {
                return Err(ScopeError::GroupMissing);
            }
            if !is_runner_group(group) {
                return Err(ScopeError::GroupInvalid);
            }
            if group.eq_ignore_ascii_case(RESERVED_GROUP) {
                return Err(ScopeError::GroupReserved);
            }
            Ok(Scope::Organization { group: group.to_string() })
        }
        [owner, repository] if is_url_segment(owner) && is_url_segment(repository) => {
            if !group.is_empty() {
                return Err(ScopeError::GroupWithRepository);
            }
            Ok(Scope::Repository)
        }
        _ => Err(ScopeError::InvalidUrl),
    }
}

/// The exact argument vector handed to the runner's configuration step.
pub fn config_arguments(scope: &Scope, url: &str, name: &str, labels: &str) -> Vec<String> {
    let mut arguments = vec![
        "--unattended".to_string(),
        "--ephemeral".to_string(),
        "--url".to_string(),
        url.to_string(),
    ];
    if let Scope::Organization { group } = scope {
        arguments.push("--runnergroup".to_string());
        arguments.push(group.clone());
    }
    arguments.push("--name".to_string());
    arguments.push(name.to_string());
    arguments.push("--labels".to_string());
    arguments.push(labels.to_string());
    arguments.push("--work".to_string());
    arguments.push(WORK_DIRECTORY.to_string());
    arguments
}

/// The runner name: `RUNNER_NAME`, or the host name behind a fixed prefix.
/// An empty variable counts as unset.
pub fn runner_name(configured: Option<&str>, hostname: &str) -> String {
    match configured {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => format!("{NAME_PREFIX}{hostname}"),
    }
}

/// The runner labels: `RUNNER_LABELS`, or the project default. An empty
/// variable counts as unset.
pub fn runner_labels(configured: Option<&str>) -> String {
    match configured {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => DEFAULT_LABELS.to_string(),
    }
}

/// The `NIX_CONFIG` the children see, or `None` when it stays as it is.
///
/// An existing value is preserved and the KVM feature is appended to it, so a
/// host that configures Nix its own way keeps that configuration.
pub fn nix_config(current: Option<&str>, kvm_usable: bool) -> Option<String> {
    if !kvm_usable {
        return None;
    }
    match current {
        Some(existing) if !existing.is_empty() => Some(format!("{existing}\n{KVM_FEATURE}")),
        _ => Some(KVM_FEATURE.to_string()),
    }
}

/// What the environment selects for this registration.
struct Settings {
    /// The accepted registration scope.
    scope: Scope,
    /// The URL the configuration step registers with.
    url: String,
    /// The `NIX_CONFIG` the children see, or `None` when it stays as it is.
    nix_config: Option<String>,
}

/// Decide the registration scope and the Nix configuration from what the
/// environment holds.
///
/// A variable that is set to bytes which are not valid UTF-8 is refused instead
/// of being read as absent: a URL that cannot be read is not a URL this runner
/// may register with, a group that cannot be read is still a group that is set,
/// and a `NIX_CONFIG` that cannot be read must never be replaced by the KVM
/// feature. Every refusal keeps the fixed diagnostic and the exit status of the
/// refusal it stands in for.
fn settings(
    url: &Variable,
    group: &Variable,
    nix: &Variable,
    kvm_usable: bool,
) -> Result<Settings, Refusal> {
    let url = match url {
        Variable::Text(value) => value.as_str(),
        Variable::Unset => "",
        Variable::NotUnicode => return Err(Refusal::Scope(ScopeError::InvalidUrl)),
    };
    let scope = match group {
        Variable::Text(value) => resolve_scope(url, value),
        Variable::Unset => resolve_scope(url, ""),
        // The group is set, so it is refused the way a set group is refused:
        // a repository URL takes none, and an organisation URL needs a name.
        Variable::NotUnicode => match resolve_scope(url, "") {
            Ok(Scope::Repository) => Err(ScopeError::GroupWithRepository),
            Err(ScopeError::InvalidUrl) => Err(ScopeError::InvalidUrl),
            _ => Err(ScopeError::GroupInvalid),
        },
    }
    .map_err(Refusal::Scope)?;
    let current = match nix {
        Variable::Text(value) => Some(value.as_str()),
        Variable::Unset => None,
        Variable::NotUnicode => return Err(Refusal::NixConfig),
    };
    Ok(Settings { scope, url: url.to_string(), nix_config: nix_config(current, kvm_usable) })
}

/// The runner name and the labels the configuration step is given, or the
/// refusal of a variable that is set to bytes which are not valid UTF-8, or of
/// a value the configuration step must not be given.
///
/// Neither variable is read as if it were not set. `RUNNER_LABELS` decides
/// which workflow jobs schedule onto this runner, so a value that cannot be
/// read must never be replaced by the default labels: the runner would
/// register as a runner nobody asked for and would pick up jobs it was not
/// meant to pick up. `RUNNER_NAME` identifies the registration in the same way,
/// so it is refused the same way.
///
/// The value that is checked is the value the configuration step is handed, and
/// not only the variable: an empty variable is replaced by a default, and the
/// default name is built from the host name of the container, which the
/// configuration step has to be able to read as well.
///
/// This runs before the registration token is read, so a registration that is
/// refused here consumes no token at all.
fn identity(
    name: &Variable,
    labels: &Variable,
    hostname: &str,
) -> Result<(String, String), Refusal> {
    let name = match name {
        Variable::Text(value) => runner_name(Some(value.as_str()), hostname),
        Variable::Unset => runner_name(None, hostname),
        Variable::NotUnicode => return Err(Refusal::RunnerName),
    };
    if !is_runner_identity(&name) {
        return Err(Refusal::RunnerNameShape);
    }
    let labels = match labels {
        Variable::Text(value) => runner_labels(Some(value.as_str())),
        Variable::Unset => runner_labels(None),
        Variable::NotUnicode => return Err(Refusal::RunnerLabels),
    };
    if !is_runner_identity(&labels) {
        return Err(Refusal::RunnerLabelsShape);
    }
    Ok((name, labels))
}

/// Read one line of standard input as a registration token.
///
/// The line ends at the first newline or at end of file, whichever comes
/// first: a token written without a trailing newline is accepted, and a token
/// followed by a newline does not make the entrypoint wait for the stream to
/// close. Nothing else on the stream is read.
fn read_token_line<R: BufRead>(reader: &mut R) -> Result<RegistrationToken, TokenError> {
    let mut raw: Vec<u8> = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(TokenError::Unreadable),
        };
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let line = newline.unwrap_or(available.len());
        if raw.len() + line > MAX_TOKEN_BYTES {
            return Err(TokenError::TooLong);
        }
        raw.extend_from_slice(&available[..line]);
        let consumed = newline.map_or(available.len(), |index| index + 1);
        reader.consume(consumed);
        if newline.is_some() {
            break;
        }
    }
    if raw.is_empty() {
        return Err(TokenError::Empty);
    }
    // A NUL byte is valid UTF-8, but no child can be handed an environment
    // value that contains one: refusing the line here keeps the refusal a fixed
    // diagnostic instead of a failure to start the configuration step.
    if raw.contains(&0) {
        return Err(TokenError::Invalid);
    }
    match String::from_utf8(raw) {
        Ok(value) => Ok(RegistrationToken { value }),
        Err(_) => Err(TokenError::Invalid),
    }
}

/// The host name the default runner name is built from, or an empty string
/// when it cannot be determined.
fn hostname() -> String {
    for path in HOSTNAME_PATHS {
        let Ok(contents) = fs::read_to_string(path) else {
            continue;
        };
        let name = contents.trim_end_matches(|character| character == '\n' || character == '\r');
        if !name.is_empty() {
            return name.to_string();
        }
    }
    String::new()
}

/// Whether the KVM device can be opened for reading and for writing. Opening
/// it for both at once is the access check, and the handle is closed again
/// immediately.
fn kvm_is_usable() -> bool {
    OpenOptions::new().read(true).write(true).open(KVM_DEVICE).is_ok()
}

/// The exit status this process reports when a child ends.
fn exit_status_of(status: ExitStatus) -> u8 {
    match status.code() {
        Some(code) => u8::try_from(code).unwrap_or(REFUSED),
        None => {
            let signal = status.signal().unwrap_or(0);
            u8::try_from(128 + signal).unwrap_or(REFUSED)
        }
    }
}

/// Run the entrypoint: validate the registration scope, read the registration
/// token from standard input, configure the runner with the token in the
/// child's environment only, and then replace this process with the runner.
///
/// A failed configuration must not start the runner.
pub fn run() -> ExitCode {
    let url = Variable::read("RUNNER_URL");
    let group = Variable::read("RUNNER_GROUP");
    let nix = Variable::read("NIX_CONFIG");
    let configured_name = Variable::read("RUNNER_NAME");
    let configured_labels = Variable::read("RUNNER_LABELS");
    let settings = match settings(&url, &group, &nix, kvm_is_usable()) {
        Ok(settings) => settings,
        Err(refusal) => {
            eprintln!("{}", refusal.message());
            return ExitCode::from(REFUSED);
        }
    };
    // The name and the labels are refused before the token is read: a runner
    // that cannot be given the name or the labels it was asked for must not
    // register at all, and no token is consumed for a registration that will
    // not happen. That holds for a value that is not text as much as for a
    // value the configuration step would read as an option.
    let (name, labels) = match identity(&configured_name, &configured_labels, &hostname()) {
        Ok(identity) => identity,
        Err(refusal) => {
            eprintln!("{}", refusal.message());
            return ExitCode::from(REFUSED);
        }
    };

    let token = match read_token_line(&mut io::stdin().lock()) {
        Ok(token) => token,
        Err(_) => {
            eprintln!("Supply a GitHub runner registration token on standard input");
            return ExitCode::from(REFUSED);
        }
    };

    // The runner reads and clears ACTIONS_RUNNER_INPUT_TOKEN, which keeps the
    // token out of process arguments. It is set on this child only.
    let mut configure = Command::new(CONFIG_SCRIPT);
    configure
        .args(config_arguments(&settings.scope, &settings.url, &name, &labels))
        .env(TOKEN_VARIABLE, token.expose())
        .stdin(Stdio::null());
    if let Some(value) = &settings.nix_config {
        configure.env("NIX_CONFIG", value);
    }

    let status = match configure.status() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("runner-entrypoint: could not start {CONFIG_SCRIPT}: {error}");
            return ExitCode::from(NOT_STARTED);
        }
    };
    drop(token);
    if !status.success() {
        return ExitCode::from(exit_status_of(status));
    }

    // Replacing this process keeps the exit status and the signal behaviour of
    // the runner. The token is removed explicitly, so it cannot reach the run
    // step even when the image already carried the variable.
    let mut runner = Command::new(RUN_SCRIPT);
    runner.env_remove(TOKEN_VARIABLE).stdin(Stdio::null());
    if let Some(value) = &settings.nix_config {
        runner.env("NIX_CONFIG", value);
    }
    let error = runner.exec();
    eprintln!("runner-entrypoint: could not start {RUN_SCRIPT}: {error}");
    ExitCode::from(NOT_STARTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A reader that hands out one line and then refuses to be read again, so
    /// a caller that waits for end of file instead of stopping at the newline
    /// fails instead of passing.
    struct OneLine {
        data: Vec<u8>,
        position: usize,
        exhausted: bool,
    }

    impl OneLine {
        fn new(data: &[u8]) -> Self {
            Self { data: data.to_vec(), position: 0, exhausted: false }
        }
    }

    impl Read for OneLine {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let available = self.fill_buf()?;
            let count = available.len().min(buffer.len());
            buffer[..count].copy_from_slice(&available[..count]);
            self.consume(count);
            Ok(count)
        }
    }

    impl BufRead for OneLine {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.exhausted {
                return Err(io::Error::new(io::ErrorKind::Other, "read past the newline"));
            }
            Ok(&self.data[self.position..])
        }

        fn consume(&mut self, count: usize) {
            let end = (self.position + count).min(self.data.len());
            if self.data[self.position..end].contains(&b'\n') {
                self.exhausted = true;
            }
            self.position = end;
        }
    }

    fn scope_of(url: &str, group: &str) -> Result<Scope, ScopeError> {
        resolve_scope(url, group)
    }

    #[test]
    fn repository_urls_are_accepted_with_and_without_a_trailing_slash() {
        assert_eq!(scope_of("https://github.com/owner/repo", ""), Ok(Scope::Repository));
        assert_eq!(scope_of("https://github.com/owner/repo/", ""), Ok(Scope::Repository));
        assert_eq!(scope_of("https://github.com/o_w.ner/re-po_1.x", ""), Ok(Scope::Repository));
    }

    #[test]
    fn organization_urls_need_a_dedicated_group() {
        let expected = |group: &str| Ok(Scope::Organization { group: group.to_string() });
        assert_eq!(scope_of("https://github.com/org", "CI runners"), expected("CI runners"));
        assert_eq!(scope_of("https://github.com/org/", "ci-1"), expected("ci-1"));
        assert_eq!(scope_of("https://github.com/o_rg.1", "a.b_c-d e"), expected("a.b_c-d e"));
        assert_eq!(scope_of("https://github.com/org", ""), Err(ScopeError::GroupMissing));
    }

    #[test]
    fn a_repository_scope_refuses_a_group() {
        assert_eq!(
            scope_of("https://github.com/owner/repo", "ci"),
            Err(ScopeError::GroupWithRepository)
        );
        assert_eq!(
            scope_of("https://github.com/owner/repo/", "ci"),
            Err(ScopeError::GroupWithRepository)
        );
    }

    #[test]
    fn other_urls_are_refused() {
        for url in [
            "",
            "https://github.com",
            "https://github.com/",
            "https://example.com/owner/repo",
            "http://github.com/owner/repo",
            "https://github.com/owner/repo/extra",
            "https://github.com/owner/repo//",
            "https://github.com/owner//repo",
            "https://github.com/owner/repo ",
            " https://github.com/owner/repo",
            "https://github.com/ow ner/repo",
            "https://github.com/owner/re:po",
            "https://github.com/owner/repo?x=1",
            "https://www.github.com/owner/repo",
            "https://github.com//org",
        ] {
            assert_eq!(scope_of(url, ""), Err(ScopeError::InvalidUrl), "{url}");
        }
    }

    #[test]
    fn the_reserved_group_is_refused_in_any_ascii_case() {
        for group in ["default", "Default", "DEFAULT", "dEfAuLt"] {
            assert_eq!(
                scope_of("https://github.com/org", group),
                Err(ScopeError::GroupReserved),
                "{group}"
            );
        }
        assert_eq!(scope_of("https://github.com/org", "defaults"), Ok(Scope::Organization {
            group: "defaults".to_string()
        }));
    }

    #[test]
    fn group_names_are_restricted() {
        for group in ["-flag", "_ci", ".ci", " ci", "ci/runners", "ci:1", "ci\t", "ci\n", "ci*"] {
            assert_eq!(
                scope_of("https://github.com/org", group),
                Err(ScopeError::GroupInvalid),
                "{group}"
            );
        }
    }

    #[test]
    fn configuration_arguments_are_exact() {
        assert_eq!(
            config_arguments(&Scope::Repository, "https://github.com/owner/repo", "n", "l"),
            vec![
                "--unattended",
                "--ephemeral",
                "--url",
                "https://github.com/owner/repo",
                "--name",
                "n",
                "--labels",
                "l",
                "--work",
                "_work",
            ]
        );
        let organization = Scope::Organization { group: "CI runners".to_string() };
        assert_eq!(
            config_arguments(&organization, "https://github.com/org", "n", "l"),
            vec![
                "--unattended",
                "--ephemeral",
                "--url",
                "https://github.com/org",
                "--runnergroup",
                "CI runners",
                "--name",
                "n",
                "--labels",
                "l",
                "--work",
                "_work",
            ]
        );
    }

    #[test]
    fn an_empty_name_or_label_variable_counts_as_unset() {
        assert_eq!(runner_name(Some("test-runner"), "host"), "test-runner");
        assert_eq!(runner_name(Some(""), "host"), "proton-pass-nix-host");
        assert_eq!(runner_name(None, "host"), "proton-pass-nix-host");
        assert_eq!(runner_name(None, ""), "proton-pass-nix-");
        assert_eq!(runner_labels(Some("a,b")), "a,b");
        assert_eq!(runner_labels(Some("")), "proton-pass-nix");
        assert_eq!(runner_labels(None), "proton-pass-nix");
    }

    #[test]
    fn nix_config_keeps_an_existing_value() {
        assert_eq!(nix_config(None, false), None);
        assert_eq!(nix_config(Some(""), false), None);
        assert_eq!(nix_config(Some("sandbox = false"), false), None);
        assert_eq!(nix_config(None, true), Some("extra-system-features = kvm".to_string()));
        assert_eq!(nix_config(Some(""), true), Some("extra-system-features = kvm".to_string()));
        assert_eq!(
            nix_config(Some("sandbox = false"), true),
            Some("sandbox = false\nextra-system-features = kvm".to_string())
        );
    }

    #[test]
    fn a_token_without_a_final_newline_is_accepted() {
        let token = read_token_line(&mut &b"AAAA-token"[..]).expect("token");
        assert_eq!(token.expose(), "AAAA-token");
    }

    #[test]
    fn a_token_with_a_final_newline_is_accepted() {
        let token = read_token_line(&mut &b"AAAA-token\n"[..]).expect("token");
        assert_eq!(token.expose(), "AAAA-token");
    }

    #[test]
    fn only_the_first_line_is_read() {
        let token = read_token_line(&mut &b"AAAA-token\nsecond line\n"[..]).expect("token");
        assert_eq!(token.expose(), "AAAA-token");
    }

    #[test]
    fn reading_stops_at_the_newline_without_waiting_for_the_end() {
        let mut reader = OneLine::new(b"AAAA-token\nand more that never ends");
        let token = read_token_line(&mut reader).expect("token");
        assert_eq!(token.expose(), "AAAA-token");
    }

    #[test]
    fn an_empty_token_is_refused() {
        assert_eq!(read_token_line(&mut &b""[..]).err(), Some(TokenError::Empty));
        assert_eq!(read_token_line(&mut &b"\n"[..]).err(), Some(TokenError::Empty));
        assert_eq!(read_token_line(&mut &b"\nsecond"[..]).err(), Some(TokenError::Empty));
    }

    #[test]
    fn an_oversized_token_is_refused() {
        let mut long = vec![b'a'; MAX_TOKEN_BYTES + 1];
        assert_eq!(read_token_line(&mut &long[..]).err(), Some(TokenError::TooLong));
        long.truncate(MAX_TOKEN_BYTES);
        assert_eq!(read_token_line(&mut &long[..]).expect("token").expose().len(), MAX_TOKEN_BYTES);
    }

    #[test]
    fn a_token_that_is_not_utf8_is_refused() {
        assert_eq!(read_token_line(&mut &[0xffu8, 0xfe][..]).err(), Some(TokenError::Invalid));
    }

    #[test]
    fn a_token_with_a_nul_byte_is_refused() {
        // A NUL byte is valid UTF-8, but no child can be given an environment
        // value that carries one: the line is an invalid token, not a token
        // that makes the configuration step fail to start.
        assert_eq!(read_token_line(&mut &b"AAAA\0token"[..]).err(), Some(TokenError::Invalid));
        assert_eq!(read_token_line(&mut &b"\0"[..]).err(), Some(TokenError::Invalid));
        assert_eq!(read_token_line(&mut &b"AAAA-token\0\n"[..]).err(), Some(TokenError::Invalid));
    }

    #[test]
    fn a_carriage_return_stays_part_of_the_line() {
        let token = read_token_line(&mut &b"AAAA-token\r\n"[..]).expect("token");
        assert_eq!(token.expose(), "AAAA-token\r");
    }

    #[test]
    fn a_variable_that_is_not_utf8_is_refused_instead_of_counting_as_unset() {
        let repository = || Variable::Text("https://github.com/owner/repo".to_string());
        let organization = || Variable::Text("https://github.com/org".to_string());
        let elsewhere = || Variable::Text("https://example.com/owner/repo".to_string());

        // A URL that cannot be read is not a URL this runner may register with.
        assert_eq!(
            settings(&Variable::NotUnicode, &Variable::Unset, &Variable::Unset, false).err(),
            Some(Refusal::Scope(ScopeError::InvalidUrl))
        );

        // A group that cannot be read is still a group that is set: a repository
        // URL takes none, and an organisation URL needs a readable name.
        assert_eq!(
            settings(&repository(), &Variable::NotUnicode, &Variable::Unset, false).err(),
            Some(Refusal::Scope(ScopeError::GroupWithRepository))
        );
        assert_eq!(
            settings(&organization(), &Variable::NotUnicode, &Variable::Unset, false).err(),
            Some(Refusal::Scope(ScopeError::GroupInvalid))
        );
        // An unusable URL is still refused as an unusable URL.
        assert_eq!(
            settings(&elsewhere(), &Variable::NotUnicode, &Variable::Unset, false).err(),
            Some(Refusal::Scope(ScopeError::InvalidUrl))
        );

        // A NIX_CONFIG that cannot be read is refused whether or not KVM is
        // usable: it must never be silently replaced by the KVM feature.
        for kvm_usable in [false, true] {
            assert_eq!(
                settings(&repository(), &Variable::Unset, &Variable::NotUnicode, kvm_usable).err(),
                Some(Refusal::NixConfig)
            );
        }
    }

    #[test]
    fn settings_read_the_environment_when_it_holds_text() {
        let organization = settings(
            &Variable::Text("https://github.com/org".to_string()),
            &Variable::Text("ci".to_string()),
            &Variable::Text("sandbox = false".to_string()),
            true,
        )
        .expect("settings");
        assert_eq!(organization.scope, Scope::Organization { group: "ci".to_string() });
        assert_eq!(organization.url, "https://github.com/org");
        assert_eq!(
            organization.nix_config,
            Some("sandbox = false\nextra-system-features = kvm".to_string())
        );

        // An unset variable counts as unset.
        let repository = settings(
            &Variable::Text("https://github.com/owner/repo".to_string()),
            &Variable::Unset,
            &Variable::Unset,
            false,
        )
        .expect("settings");
        assert_eq!(repository.scope, Scope::Repository);
        assert_eq!(repository.url, "https://github.com/owner/repo");
        assert_eq!(repository.nix_config, None);
    }

    #[test]
    fn a_name_or_label_variable_that_is_not_utf8_is_refused_instead_of_counting_as_unset() {
        // A label that cannot be read decides nothing: replacing it with the
        // default would let the runner pick up jobs it was not meant to pick up.
        assert_eq!(
            identity(&Variable::Unset, &Variable::NotUnicode, "host").err(),
            Some(Refusal::RunnerLabels)
        );
        assert_eq!(
            identity(&Variable::NotUnicode, &Variable::Unset, "host").err(),
            Some(Refusal::RunnerName)
        );
        // Both unreadable: the name is refused first, and the refusal never
        // carries the value.
        assert_eq!(
            identity(&Variable::NotUnicode, &Variable::NotUnicode, "host").err(),
            Some(Refusal::RunnerName)
        );
    }

    #[test]
    fn identity_reads_the_name_and_the_labels_when_they_hold_text() {
        assert_eq!(
            identity(
                &Variable::Text("test-runner".to_string()),
                &Variable::Text("custom,labels".to_string()),
                "host"
            ),
            Ok(("test-runner".to_string(), "custom,labels".to_string()))
        );

        // An unset variable counts as unset, and so does an empty one.
        let default = Ok(("proton-pass-nix-host".to_string(), DEFAULT_LABELS.to_string()));
        assert_eq!(identity(&Variable::Unset, &Variable::Unset, "host"), default);
        assert_eq!(
            identity(&Variable::Text(String::new()), &Variable::Text(String::new()), "host"),
            Ok(("proton-pass-nix-host".to_string(), DEFAULT_LABELS.to_string()))
        );
        assert_eq!(identity(&Variable::Unset, &Variable::Unset, ""), Ok((
            "proton-pass-nix-".to_string(),
            DEFAULT_LABELS.to_string()
        )));
    }

    #[test]
    fn a_name_or_a_label_that_starts_with_a_dash_is_refused() {
        // The configuration step reads its arguments as options: a value that
        // starts with a dash is an option of its own, and the registration
        // token has already been read by then.
        for value in ["-", "--help", "-flag", "--name", "--url"] {
            assert_eq!(
                identity(&Variable::Text(value.to_string()), &Variable::Unset, "host").err(),
                Some(Refusal::RunnerNameShape),
                "{value}"
            );
            assert_eq!(
                identity(&Variable::Unset, &Variable::Text(value.to_string()), "host").err(),
                Some(Refusal::RunnerLabelsShape),
                "{value}"
            );
        }
        // A dash anywhere else is an ordinary character.
        assert_eq!(
            identity(
                &Variable::Text("run-ner".to_string()),
                &Variable::Text("ci-1,ci-2".to_string()),
                "host"
            ),
            Ok(("run-ner".to_string(), "ci-1,ci-2".to_string()))
        );
    }

    #[test]
    fn a_name_or_a_label_that_carries_a_control_character_is_refused() {
        for value in [
            "run\u{0}ner",
            "run\u{1}ner",
            "run\u{7}ner",
            "run\u{8}ner",
            "run\tner",
            "run\nner",
            "run\rner",
            "run\u{1b}[1mner",
            "run\u{7f}ner",
            "run\u{85}ner",
            "run\u{9b}ner",
        ] {
            assert_eq!(
                identity(&Variable::Text(value.to_string()), &Variable::Unset, "host").err(),
                Some(Refusal::RunnerNameShape),
                "{value:?}"
            );
            assert_eq!(
                identity(&Variable::Unset, &Variable::Text(value.to_string()), "host").err(),
                Some(Refusal::RunnerLabelsShape),
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_name_or_a_label_that_carries_a_format_character_is_refused() {
        // A format character has no visible width: the name an operator reads
        // in the runner list is not the name the configuration step was given.
        for value in [
            "run\u{ad}ner",
            "run\u{600}ner",
            "run\u{61c}ner",
            "run\u{6dd}ner",
            "run\u{70f}ner",
            "run\u{890}ner",
            "run\u{8e2}ner",
            "run\u{180e}ner",
            "run\u{200b}ner",
            "run\u{200c}ner",
            "run\u{200d}ner",
            "run\u{200e}ner",
            "run\u{200f}ner",
            "run\u{202a}ner",
            "run\u{202e}ner",
            "run\u{2060}ner",
            "run\u{2066}ner",
            "run\u{206f}ner",
            "run\u{feff}ner",
            "run\u{fff9}ner",
            "run\u{110bd}ner",
            "run\u{110cd}ner",
            "run\u{13430}ner",
            "run\u{1bca0}ner",
            "run\u{1d173}ner",
            "run\u{e0001}ner",
            "run\u{e0020}ner",
            "\u{e007f}",
        ] {
            assert_eq!(
                identity(&Variable::Text(value.to_string()), &Variable::Unset, "host").err(),
                Some(Refusal::RunnerNameShape),
                "{value:?}"
            );
            assert_eq!(
                identity(&Variable::Unset, &Variable::Text(value.to_string()), "host").err(),
                Some(Refusal::RunnerLabelsShape),
                "{value:?}"
            );
        }
        // The ends of the ranges that are spelled out are format characters
        // too, and the characters around them are not.
        for character in ['\u{5ff}', '\u{606}', '\u{200a}', '\u{2010}', '\u{2029}', '\u{2065}'] {
            assert!(!is_format(character), "{character:?}");
        }
        for character in ['\u{ad}', '\u{600}', '\u{605}', '\u{200b}', '\u{200f}', '\u{2064}'] {
            assert!(is_format(character), "{character:?}");
        }
    }

    #[test]
    fn a_name_or_a_label_without_a_graphic_character_is_refused() {
        // A whitespace-only label would replace the default labels with labels
        // nobody can read, and would decide which workflow jobs schedule onto
        // this runner.
        for value in [
            " ",
            "   ",
            "\u{a0}",
            "\u{1680}",
            "\u{2000}",
            "\u{202f}",
            "\u{205f}",
            "\u{3000}",
            " \u{a0} \u{3000}",
        ] {
            assert_eq!(
                identity(&Variable::Text(value.to_string()), &Variable::Unset, "host").err(),
                Some(Refusal::RunnerNameShape),
                "{value:?}"
            );
            assert_eq!(
                identity(&Variable::Unset, &Variable::Text(value.to_string()), "host").err(),
                Some(Refusal::RunnerLabelsShape),
                "{value:?}"
            );
        }
        // An empty variable still counts as unset: it is the default that is
        // handed to the configuration step, and the default is visible text.
        assert_eq!(
            identity(&Variable::Text(String::new()), &Variable::Text(String::new()), "host"),
            Ok(("proton-pass-nix-host".to_string(), DEFAULT_LABELS.to_string()))
        );
        // A separator among graphic characters is an ordinary character.
        assert_eq!(
            identity(
                &Variable::Text("CI runner 1".to_string()),
                &Variable::Text("custom, labels".to_string()),
                "host"
            ),
            Ok(("CI runner 1".to_string(), "custom, labels".to_string()))
        );
    }

    #[test]
    fn a_default_name_the_configuration_step_cannot_read_is_refused() {
        // The default name is built from the host name of the container, so
        // the value that is checked is the value the configuration step is
        // handed and not only the variable.
        assert_eq!(
            identity(&Variable::Unset, &Variable::Unset, "host\u{200b}").err(),
            Some(Refusal::RunnerNameShape)
        );
        assert_eq!(
            identity(&Variable::Unset, &Variable::Unset, "host\n").err(),
            Some(Refusal::RunnerNameShape)
        );
    }

    #[test]
    fn a_refusal_keeps_the_diagnostic_of_the_refusal_it_stands_in_for() {
        assert_eq!(
            Refusal::Scope(ScopeError::InvalidUrl).message(),
            ScopeError::InvalidUrl.message()
        );
        assert_eq!(
            Refusal::Scope(ScopeError::GroupWithRepository).message(),
            "RUNNER_GROUP requires an organization URL"
        );
        assert_eq!(
            Refusal::Scope(ScopeError::GroupInvalid).message(),
            "Set RUNNER_GROUP to the name of a dedicated organization runner group"
        );
        assert_eq!(Refusal::NixConfig.message(), "Set NIX_CONFIG to UTF-8 text, or leave it unset");
        assert_eq!(
            Refusal::RunnerName.message(),
            "Set RUNNER_NAME to UTF-8 text, or leave it unset"
        );
        assert_eq!(
            Refusal::RunnerLabels.message(),
            "Set RUNNER_LABELS to UTF-8 text, or leave it unset"
        );
        assert_eq!(
            Refusal::RunnerNameShape.message(),
            "Set RUNNER_NAME to visible text that is not an option, or leave it unset"
        );
        assert_eq!(
            Refusal::RunnerLabelsShape.message(),
            "Set RUNNER_LABELS to visible text that is not an option, or leave it unset"
        );
    }
}
