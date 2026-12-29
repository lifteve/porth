mod argescape;
mod help;
mod history;
mod probe;
mod record;
mod sshargv;
mod sshconfig;
mod tui;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::thread;
use std::time::Instant;

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

const ACTIVE_ENV: &str = "PORTH_ACTIVE";
const SSH_ENV: &str = "PORTH_SSH";
/// Connect timeout used when `porth exec` executes a remote command.
const COMMAND_CONNECT_TIMEOUT: &str = "ConnectTimeout=15";

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(code) => exit_code(code),
        Err(error) => {
            eprintln!("porth: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(mut args: Vec<OsString>) -> Result<i32, String> {
    // A bare `porth` opens the TUI. Without a terminal (scripts, pipes) it
    // stays a usage error, as it was before the TUI became the default.
    if args.is_empty() {
        if io::stdout().is_terminal() {
            return tui::run();
        }
        return Err(usage());
    }
    if args.len() == 1 && matches!(args[0].to_str(), Some("-h" | "--help" | "help")) {
        return help::print(None);
    }
    if args.len() == 3 && args[0] == "help" && args[1] == "import" && args[2] == "ssh-config" {
        return help::print(Some("import ssh-config"));
    }
    if args.len() == 2 && args[0] == "help" {
        return help::print(Some(args[1].to_str().unwrap_or_default()));
    }

    // `porth --name=<name> ssh ...` — the name flag only exists in the joined
    // form and only applies to the `ssh` command.
    let mut name: Option<String> = None;
    if args
        .first()
        .is_some_and(|arg| record::os_bytes(arg).starts_with(b"--name"))
    {
        let flag = args.remove(0);
        let text = flag
            .to_str()
            .ok_or_else(|| "--name value must be valid UTF-8".to_owned())?;
        let value = text.strip_prefix("--name=").ok_or_else(usage)?;
        name = Some(normalize_cli_name(value)?);
    }

    let Some(command) = args
        .first()
        .and_then(|value| value.to_str())
        .map(str::to_owned)
    else {
        return Err(usage());
    };
    if name.is_some() && command != "ssh" {
        return Err(usage());
    }

    if wants_command_help(&command, &args[1..]) {
        return help::print(Some(&command));
    }

    match command.as_str() {
        "ssh" => {
            args.remove(0);
            if args.is_empty() {
                return Err("ssh requires at least one SSH argument".into());
            }
            if let Some(name) = name.as_deref() {
                warn_existing_name(name);
            }
            execute_ssh(&args, true, name.as_deref())
        }
        "import" if args.get(1).is_some_and(|arg| arg == "ssh-config") => {
            if wants_command_help("import ssh-config", &args[2..]) {
                help::print(Some("import ssh-config"))
            } else {
                sshconfig::import(&args[2..])
            }
        }
        "list" | "names" => list_connections(&args[1..], command == "names"),
        "connect" => {
            let mut args = args[1..].iter().peekable();
            let mut forward_agent = false;
            while args.peek().is_some_and(|arg| *arg == "--forward-agent") {
                args.next();
                forward_agent = true;
            }
            let key = args
                .next()
                .ok_or_else(usage)?
                .to_str()
                .ok_or("connection id or name must be valid UTF-8")?;
            if args.next().is_some() {
                return Err(usage());
            }
            let saved = resolve_run(&record::connection_dir()?, key, "connect")?;
            execute_ssh(&session_argv(&saved.ssh_argv(), forward_agent), false, None)
        }
        "exec" => {
            let request = parse_run(&args[1..])?;
            if request.command.is_empty() {
                return Err("exec requires a remote command".into());
            }
            let saved = resolve_run(&record::connection_dir()?, &request.key, "exec")?;
            let argv = command_argv(&saved, &request)?;
            let started = Instant::now();
            let code = execute_command(&argv)?;
            if let Err(error) =
                history::record_command(&saved, &request.command, code, started.elapsed())
            {
                eprintln!("porth: warning: the command was not logged: {error}");
            }
            Ok(code)
        }
        "remove" => remove_connection(&args[1..]),
        "log" => history::cli(&args[1..]),
        "tui" if args.len() == 1 => tui::run(),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: porth [--name=<name>] ssh [SSH_ARGS...] | porth import ssh-config [--config PATH] <alias> [--name NAME] | porth list [--no-header] [--group GROUP] | porth names [--group GROUP] | porth connect [--forward-agent] <id|name> | porth exec [-t] [--forward-agent] <id|name> [--] COMMAND... | porth remove <id|name> | porth log [init | prune --before YYYY-MM | [--passphrase-stdin] [-n N] [<id|name>]] | porth [tui] | porth help [<command>]\nrun `porth --help` for details"
        .into()
}

/// Whether `porth <command> ARGS...` asks for that command's help. `-h` and
/// `--help` only count where they cannot belong to something else: for
/// `ssh` they must be the sole argument (anything else goes to ssh), and
/// for `exec` they must come before the id or name (after it they are part
/// of the remote command).
fn wants_command_help(command: &str, args: &[OsString]) -> bool {
    let is_help = |arg: &OsString| arg.to_str().is_some_and(help::is_help_flag);
    match command {
        "ssh" | "import" | "import ssh-config" | "list" | "names" | "tui" | "remove" => {
            args.len() == 1 && is_help(&args[0])
        }
        "connect" => args
            .iter()
            .find(|arg| arg.as_os_str() != "--forward-agent")
            .is_some_and(is_help),
        "exec" => args
            .iter()
            .find(|arg| !matches!(arg.to_str(), Some("-t" | "--forward-agent")))
            .is_some_and(is_help),
        "log" => args.iter().any(is_help),
        _ => false,
    }
}

fn list_connections(args: &[OsString], names: bool) -> Result<i32, String> {
    let mut header = !names;
    let mut group = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str().ok_or_else(usage)? {
            "--no-header" if header => header = false,
            "--group" if group.is_none() => {
                group = Some(
                    args.next()
                        .and_then(|v| v.to_str())
                        .filter(|v| !v.starts_with("--"))
                        .ok_or_else(usage)?,
                );
            }
            flag if group.is_none() && flag.starts_with("--group=") => {
                group = flag.strip_prefix("--group=")
            }
            _ => return Err(usage()),
        }
    }
    let mut records = record::list_records(&record::connection_dir()?)?;
    if let Some(group) = group {
        records.retain(|record| record.group == group);
    }
    if names {
        list_names(&records)
    } else {
        list_records(header, &records)
    }
}

/// Parsed `porth exec [-t] [--forward-agent] <id|name> [--] COMMAND...`.
/// porth options only appear before the key; every token after it belongs
/// to the remote command, apart from one optional leading `--`.
#[derive(Debug)]
struct RunRequest {
    tty: bool,
    forward_agent: bool,
    key: String,
    command: Vec<OsString>,
}

fn parse_run(args: &[OsString]) -> Result<RunRequest, String> {
    let mut tty = false;
    let mut forward_agent = false;
    let mut index = 0;
    while let Some(flag) = args.get(index).and_then(|arg| arg.to_str()) {
        match flag {
            "-t" => tty = true,
            "--forward-agent" => forward_agent = true,
            _ => break,
        }
        index += 1;
    }
    let key = args
        .get(index)
        .ok_or_else(usage)?
        .to_str()
        .ok_or_else(|| "connection id or name must be valid UTF-8".to_owned())?
        .to_owned();
    index += 1;
    if args.get(index).is_some_and(|arg| arg == "--") {
        index += 1;
    }
    let command = args[index..].to_vec();
    if tty && command.is_empty() {
        return Err("-t requires a remote command".into());
    }
    if !command.is_empty() && command.iter().all(|arg| arg.is_empty()) {
        return Err("the remote command must not be empty".into());
    }
    Ok(RunRequest {
        tty,
        forward_agent,
        key,
        command,
    })
}

/// Agent forwarding is off for saved connections unless asked for:
/// `-o ForwardAgent=no` beats `ForwardAgent yes` from ssh_config, while an
/// explicit `-A` inside the saved arguments still wins over it.
fn agent_options(forward_agent: bool) -> Vec<OsString> {
    if forward_agent {
        vec!["-A".into()]
    } else {
        vec!["-o".into(), "ForwardAgent=no".into()]
    }
}

/// Argv for an interactive session over a saved connection (`porth connect`
/// and the TUI). `-o` takes the first value seen, so the
/// porth defaults go before the saved arguments.
pub(crate) fn session_argv(saved: &[OsString], forward_agent: bool) -> Vec<OsString> {
    let mut argv = agent_options(forward_agent);
    argv.extend_from_slice(saved);
    argv
}

/// Argv for `porth exec <key> COMMAND...`: non-interactive defaults (or `-t`),
/// the saved connection, then the command placed so ssh never reads it as
/// options. Errors name the record but never its saved arguments.
fn command_argv(saved: &record::Record, request: &RunRequest) -> Result<Vec<OsString>, String> {
    let full = sshargv::append_command(&saved.ssh_argv(), &request.command).map_err(|error| {
        let mut message = format!("connection {}: {error}", saved.id);
        if error == sshargv::AppendError::SavedCommand {
            message.push_str("; remove it with `e` in porth tui to run other commands");
        }
        message
    })?;
    let mut argv = agent_options(request.forward_agent);
    if request.tty {
        argv.push("-t".into());
    } else {
        for option in ["-T", "-o", "BatchMode=yes", "-o", COMMAND_CONNECT_TIMEOUT] {
            argv.push(option.into());
        }
    }
    argv.extend(full);
    Ok(argv)
}

/// `--name` labels a new record; it never selects a saved one. Warn when the
/// label is already taken, since the save would make `porth connect <name>`
/// ambiguous. Lookup failures are ignored: this is advice only.
fn warn_existing_name(name: &str) {
    let Ok(directory) = record::connection_dir() else {
        return;
    };
    if record::find_by_name(&directory, name).is_ok_and(|matches| !matches.is_empty()) {
        eprintln!(
            "porth: warning: {name:?} is already saved; use `porth connect {name}` to connect to it. Saving again adds another record with the same name."
        );
    }
}

/// Argument resolution for `porth exec` and `porth remove`: an exact record id
/// wins. Otherwise the saved display name must match exactly one record. The
/// key is not trimmed. Failures never print stored connection arguments — an
/// ambiguous name lists only ids and names. `action` is the verb in that
/// message (`connect`, `exec`, or `remove`).
fn resolve_run(directory: &Path, key: &str, action: &str) -> Result<record::Record, String> {
    let id_path = directory.join(format!("{key}.record"));
    if !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_digit()) && id_path.is_file() {
        return record::read_record(directory, key);
    }
    let matches = record::find_by_name(directory, key)?;
    match matches.as_slice() {
        [] => Err(format!("no connection matches {key:?}")),
        [record] => Ok(record.clone()),
        _ => {
            let mut error = format!("{key:?} matches multiple connections; {action} by id:");
            for record in &matches {
                error.push_str(&format!(
                    "\n  {}\t{}",
                    record.id,
                    record.name.as_deref().unwrap_or_default()
                ));
            }
            Err(error)
        }
    }
}

/// `porth remove <id|name>`: delete that record file and nothing else.
/// No prompt. Missing arguments are the same usage error as `porth exec`.
fn remove_connection(args: &[OsString]) -> Result<i32, String> {
    let key = match args {
        [key] => key
            .to_str()
            .ok_or_else(|| "connection id or name must be valid UTF-8".to_owned())?
            .to_owned(),
        _ => return Err(usage()),
    };
    let directory = record::connection_dir()?;
    let saved = resolve_run(&directory, &key, "remove")?;
    if let Some(warning) = record::remove_record(&directory, &saved.id)? {
        eprintln!("porth: warning: {warning}");
    }
    let name = saved.name.as_deref().unwrap_or("");
    let mut out = io::stdout().lock();
    writeln!(out, "removed\t{}\t{name}", saved.id)
        .map_err(|error| format!("failed to write remove output: {error}"))?;
    Ok(0)
}

/// CLI name normalization: control characters are rejected in the raw input,
/// then the value is trimmed; an empty result is a usage error.
fn normalize_cli_name(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("--name must not contain control characters".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(usage());
    }
    Ok(trimmed.to_owned())
}

fn refuse_recursion() -> Result<(), String> {
    if env::var_os(ACTIVE_ENV).is_some() {
        return Err("refusing recursive porth invocation".into());
    }
    Ok(())
}

/// Run a remote command: no `-v`, no stderr relay (nothing is saved), and
/// stdin, stdout, and stderr fully inherited. ssh's exit status — the
/// remote command's status, or 255 for ssh errors — is returned unchanged.
fn execute_command(args: &[OsString]) -> Result<i32, String> {
    refuse_recursion()?;
    run_inherited(&resolve_ssh()?, args)
}

fn execute_ssh(args: &[OsString], save: bool, name: Option<&str>) -> Result<i32, String> {
    refuse_recursion()?;

    let ssh = resolve_ssh()?;
    let mut child = Command::new(&ssh)
        .arg("-v")
        .args(args)
        .env(ACTIVE_ENV, "1")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to start {}: {error}", ssh.display()))?;

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture ssh stderr".to_owned())?;
    let relay = thread::spawn(move || relay_stderr(stderr));
    let status = child
        .wait()
        .map_err(|error| format!("failed to wait for ssh: {error}"))?;
    let evidence = relay
        .join()
        .map_err(|_| "ssh stderr relay panicked".to_owned())?
        .map_err(|error| format!("failed to read ssh stderr: {error}"))?;

    if save && evidence.authenticated() && !contains_secret(args) {
        // Only the connection is saved; a remote command never is. When the
        // command boundary is unknown, skip the save rather than risk
        // storing the command.
        let saved = sshargv::connection_region(args)
            .ok_or_else(|| {
                "the connection arguments could not be separated from a remote command".to_owned()
            })
            .and_then(|region| record::save_args_named(name, &region));
        if let Err(error) = saved {
            eprintln!("porth: warning: authenticated connection was not saved: {error}");
        }
    }

    Ok(status_code(status))
}

/// Run a program in the foreground with the terminal fully inherited.
fn run_inherited(program: &Path, args: &[OsString]) -> Result<i32, String> {
    let status = Command::new(program)
        .args(args)
        .env(ACTIVE_ENV, "1")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|error| format!("failed to start {}: {error}", program.display()))?;
    Ok(status_code(status))
}

/// Locate `name` on PATH. Unlike `resolve_ssh` there is no recursion risk for
/// helper tools such as `rsync`.
fn find_in_path(name: &str) -> Result<PathBuf, String> {
    let path = env::var_os("PATH").ok_or_else(|| "PATH is not set".to_owned())?;
    for directory in env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!("could not find {name} in PATH"))
}

#[derive(Default)]
struct AuthEvidence {
    authenticated_to: bool,
    reused_control_master: bool,
}

impl AuthEvidence {
    fn authenticated(&self) -> bool {
        self.authenticated_to || self.reused_control_master
    }

    fn observe(&mut self, line: &str) {
        self.authenticated_to |= line.contains("Authenticated to ");
        self.reused_control_master |=
            line.contains("mux_client_request_session: master session id:");
    }
}

fn relay_stderr(stderr: impl io::Read) -> io::Result<AuthEvidence> {
    let mut reader = BufReader::new(stderr);
    let mut evidence = AuthEvidence::default();
    let mut buffer = Vec::new();
    let mut parent_stderr = io::stderr().lock();

    loop {
        buffer.clear();
        if reader.read_until(b'\n', &mut buffer)? == 0 {
            break;
        }
        parent_stderr.write_all(&buffer)?;
        parent_stderr.flush()?;
        evidence.observe(&String::from_utf8_lossy(&buffer));
    }

    Ok(evidence)
}

fn resolve_ssh() -> Result<PathBuf, String> {
    if let Some(path) = env::var_os(SSH_ENV) {
        return validate_ssh(PathBuf::from(path));
    }

    let path = env::var_os("PATH").ok_or_else(|| "PATH is not set".to_owned())?;
    for directory in env::split_paths(&path) {
        let candidate = directory.join("ssh");
        if candidate.is_file() && !is_current_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err("could not find a non-recursive ssh executable in PATH".into())
}

fn validate_ssh(path: PathBuf) -> Result<PathBuf, String> {
    if !path.is_file() {
        return Err(format!(
            "{} does not exist or is not a file",
            path.display()
        ));
    }
    if is_current_executable(&path) {
        return Err("refusing to use porth itself as ssh".into());
    }
    Ok(path)
}

fn is_current_executable(candidate: &Path) -> bool {
    let Ok(current) = env::current_exe() else {
        return false;
    };
    match (fs::canonicalize(candidate), fs::canonicalize(current)) {
        (Ok(candidate), Ok(current)) => candidate == current,
        _ => false,
    }
}

fn contains_secret(args: &[OsString]) -> bool {
    if env::var_os("SSHPASS").is_some() {
        return true;
    }

    args_contain_secret(args)
}

/// Argument-marker scan shared with the TUI edit flow (the `SSHPASS`
/// environment check stays on the CLI side).
pub(crate) fn args_contain_secret(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        let value = arg.to_string_lossy().to_ascii_lowercase();
        value.contains("sshpass")
            || value.starts_with("sshpass=")
            || value == "--password"
            || value.starts_with("--password=")
    })
}

/// Human-oriented listing: tab-separated NAME, ID, CONNECTION, with `-` for
/// unnamed records so every row has the same columns. `porth names` is the
/// machine-readable counterpart.
fn list_records(header: bool, records: &[record::Record]) -> Result<i32, String> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let write_error = |error: io::Error| format!("failed to write list output: {error}");
    if header {
        writeln!(out, "NAME\tID\tCONNECTION").map_err(write_error)?;
    }
    for record in records {
        let name = record.name.as_deref().unwrap_or("-");
        writeln!(out, "{name}\t{}\t{}", record.id, record.describe()).map_err(write_error)?;
    }
    Ok(0)
}

/// Machine-readable name registry for AI callers: one JSON object per record
/// with only `id` and `name` (`null` when unnamed). Connection settings such
/// as host, user, port, identity, and argv are never emitted.
fn list_names(records: &[record::Record]) -> Result<i32, String> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for record in records {
        let name = match &record.name {
            Some(name) => json_string(name),
            None => "null".to_owned(),
        };
        // Ids are decimal digits and never need escaping.
        writeln!(out, "{{\"id\":\"{}\",\"name\":{name}}}", record.id)
            .map_err(|error| format!("failed to write names output: {error}"))?;
    }
    Ok(0)
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch < ' ' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return 128 + signal;
    }
    1
}

fn exit_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}
