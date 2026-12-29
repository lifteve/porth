#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    stub: PathBuf,
    argv_log: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let unique = format!(
            "porth-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let root = std::env::temp_dir().join(unique);
        fs::create_dir_all(&root).expect("create temp directory");
        let stub = root.join("ssh-stub");
        let argv_log = root.join("argv");
        fs::write(
            &stub,
            "#!/bin/sh\n: > \"$PORTH_TEST_ARGV\"\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> \"$PORTH_TEST_ARGV\"; done\nif [ -n \"${PORTH_TEST_STDIN:-}\" ]; then cat > \"$PORTH_TEST_STDIN\"; fi\nif [ -n \"${PORTH_TEST_STDOUT:-}\" ]; then printf '%s\\n' \"$PORTH_TEST_STDOUT\"; fi\nprintf '%s\\n' \"${PORTH_TEST_STDERR:-}\" >&2\nexit \"${PORTH_TEST_EXIT:-0}\"\n",
        )
        .expect("write stub");
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).expect("chmod stub");
        Self {
            root,
            stub,
            argv_log,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_porth"));
        command
            .env("PORTH_SSH", &self.stub)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("PORTH_TEST_ARGV", &self.argv_log)
            .env_remove("SSHPASS")
            .env_remove("PORTH_ACTIVE");
        command
    }

    fn records(&self) -> Vec<PathBuf> {
        let path = self.root.join("data/porth/connections");
        let Ok(entries) = fs::read_dir(path) else {
            return Vec::new();
        };
        entries
            .map(|entry| entry.expect("record entry").path())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn output(command: &mut Command) -> Output {
    command.output().expect("run porth")
}

fn record_id(path: &Path) -> String {
    path.file_stem()
        .and_then(|value| value.to_str())
        .expect("record id")
        .to_owned()
}

fn hex(value: &str) -> String {
    value.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn write_v3_record(fixture: &Fixture, id: &str, name: &str, args: &[&str]) {
    let directory = fixture.root.join("data/porth/connections");
    fs::create_dir_all(&directory).expect("create connections dir");
    let mut text = String::from("porth-v3\n");
    text.push_str(&hex(name));
    text.push('\n');
    for arg in args {
        text.push_str(&hex(arg));
        text.push('\n');
    }
    fs::write(directory.join(format!("{id}.record")), text).expect("write record");
}

#[test]
fn ssh_preserves_arguments_and_saves_after_authentication() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args([
                "ssh",
                "user@example.test",
                "value with spaces",
                "$(literal)",
            ]),
    );

    assert!(result.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\nuser@example.test\nvalue with spaces\n$(literal)\n"
    );
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        fs::metadata(&records[0]).expect("metadata").mode() & 0o777,
        0o600
    );
}

#[test]
fn authenticated_remote_failure_is_saved_and_status_is_preserved() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .env("PORTH_TEST_EXIT", "42")
            .args(["ssh", "example.test", "false"]),
    );

    assert_eq!(result.status.code(), Some(42));
    assert_eq!(fixture.records().len(), 1);
}

#[test]
fn storage_failure_does_not_replace_the_ssh_status() {
    let fixture = Fixture::new();
    let unusable_data_home = fixture.root.join("not-a-directory");
    fs::write(&unusable_data_home, "file").expect("create blocking file");
    let result = output(
        fixture
            .command()
            .env("XDG_DATA_HOME", unusable_data_home)
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .env("PORTH_TEST_EXIT", "42")
            .args(["ssh", "example.test", "false"]),
    );

    assert_eq!(result.status.code(), Some(42));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("authenticated connection was not saved")
    );
}

#[test]
fn authentication_failure_is_not_saved_even_with_zero_exit() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env("PORTH_TEST_STDERR", "Permission denied (publickey).")
            .args(["ssh", "example.test"]),
    );

    assert!(result.status.success());
    assert!(fixture.records().is_empty());
}

#[test]
fn control_master_reuse_is_an_explicit_success_fallback() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "debug1: mux_client_request_session: master session id: 2",
            )
            .args(["ssh", "example.test"]),
    );

    assert!(result.status.success());
    assert_eq!(fixture.records().len(), 1);
}

#[test]
fn list_and_run_use_the_saved_argument_array_without_a_shell() {
    let fixture = Fixture::new();
    let initial = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args(["ssh", "-o", "User=a b", "example.test"]),
    );
    assert!(initial.status.success());
    let id = record_id(&fixture.records()[0]);

    let listed = output(fixture.command().arg("list"));
    assert!(listed.status.success());
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&id));

    let run = output(fixture.command().args(["connect", &id]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-o\nForwardAgent=no\n-o\nUser=a b\nexample.test\n"
    );
    assert_eq!(fixture.records().len(), 1, "run must not duplicate history");
}

fn saved_argv_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("record file")
        .lines()
        .skip(1)
        .map(|line| {
            let bytes = (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("hex"))
                .collect();
            String::from_utf8(bytes).expect("utf-8 argument")
        })
        .collect()
}

#[test]
fn ssh_with_command_saves_only_the_connection() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args(["ssh", "-p", "2222", "example.test", "echo a b", "*.txt"]),
    );
    assert!(result.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-p\n2222\nexample.test\necho a b\n*.txt\n",
        "ssh still receives the command"
    );
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        saved_argv_lines(&records[0]),
        ["-p", "2222", "example.test"]
    );
}

#[test]
fn ssh_with_command_after_options_keeps_post_destination_options() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args([
                "--name=web",
                "ssh",
                "u@example.test",
                "-p",
                "22",
                "--",
                "ls",
            ]),
    );
    assert!(result.status.success());
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    // A v3 record: the name line, then the argv.
    assert_eq!(
        saved_argv_lines(&records[0]),
        ["web", "u@example.test", "-p", "22"]
    );
}

#[test]
fn ssh_with_unparseable_args_skips_saving_with_warning() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .env("PORTH_TEST_EXIT", "3")
            .args(["ssh", "-z", "example.test", "ls"]),
    );
    assert_eq!(result.status.code(), Some(3), "ssh status is preserved");
    assert!(fixture.records().is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("authenticated connection was not saved")
    );
}

#[test]
fn name_flag_warns_when_name_already_exists() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web", &["web.test"]);
    let result = output(
        fixture
            .command()
            .env("PORTH_TEST_STDERR", "Permission denied (publickey).")
            .args(["--name=web", "ssh", "other.test"]),
    );
    assert!(result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("\"web\" is already saved") && stderr.contains("porth connect web"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("web.test"),
        "the warning must not leak settings: {stderr}"
    );
}

#[test]
fn run_with_command_passes_noninteractive_options_and_command() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["u@dev.test", "-p", "22222"]);
    let run = output(fixture.command().args(["exec", "dev", "uname -a; df -h"]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-o\nForwardAgent=no\n-T\n-o\nBatchMode=yes\n-o\nConnectTimeout=15\nu@dev.test\n-p\n22222\n--\nuname -a; df -h\n"
    );
}

#[test]
fn run_with_command_keeps_arguments_verbatim() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(fixture.command().args([
        "exec",
        "dev",
        "--",
        "echo",
        "a b",
        "$(literal)",
        "*.txt",
        "x;y",
    ]));
    assert!(run.status.success());
    let log = fs::read_to_string(&fixture.argv_log).expect("argv log");
    assert!(
        log.ends_with("dev.test\n--\necho\na b\n$(literal)\n*.txt\nx;y\n"),
        "{log}"
    );
}

#[test]
fn run_with_command_starting_with_dash_is_not_an_ssh_option() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(fixture.command().args(["exec", "dev", "--", "-v"]));
    assert!(run.status.success());
    let log = fs::read_to_string(&fixture.argv_log).expect("argv log");
    assert!(log.ends_with("dev.test\n--\n-v\n"), "{log}");
}

#[test]
fn run_with_command_returns_remote_exit_code() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    for code in ["0", "42", "255"] {
        let run = output(
            fixture
                .command()
                .env("PORTH_TEST_EXIT", code)
                .args(["exec", "dev", "false"]),
        );
        assert_eq!(run.status.code(), Some(code.parse().unwrap()), "{code}");
    }
}

#[test]
fn run_with_command_passes_stdin_and_stdout_through() {
    use std::io::Write;
    use std::process::Stdio;

    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let stdin_log = fixture.root.join("stdin");
    let mut child = fixture
        .command()
        .env("PORTH_TEST_STDIN", &stdin_log)
        .env("PORTH_TEST_STDOUT", "remote output")
        .env("PORTH_TEST_STDERR", "remote error")
        .args(["exec", "dev", "wc -l"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn porth");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"line 1\nline 2\n")
        .expect("write stdin");
    let result = child.wait_with_output().expect("wait porth");
    assert!(result.status.success());
    assert_eq!(
        fs::read_to_string(&stdin_log).expect("stdin log"),
        "line 1\nline 2\n"
    );
    assert_eq!(String::from_utf8_lossy(&result.stdout), "remote output\n");
    assert_eq!(String::from_utf8_lossy(&result.stderr), "remote error\n");
}

#[test]
fn run_with_command_does_not_relay_or_save() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to dev.test ([127.0.0.1]:22).",
            )
            .args(["exec", "dev", "true"]),
    );
    assert!(run.status.success());
    assert_eq!(fixture.records().len(), 1, "run must not save");
    let log = fs::read_to_string(&fixture.argv_log).expect("argv log");
    assert!(!log.starts_with("-v\n"), "no -v for commands: {log}");
}

#[test]
fn run_tty_flag_uses_t_without_batchmode() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(fixture.command().args(["exec", "-t", "dev", "top"]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-o\nForwardAgent=no\n-t\ndev.test\n--\ntop\n"
    );
}

#[test]
fn run_forward_agent_flag_adds_a_instead_of_disabling() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(
        fixture
            .command()
            .args(["exec", "--forward-agent", "dev", "ls"]),
    );
    assert!(run.status.success());
    let log = fs::read_to_string(&fixture.argv_log).expect("argv log");
    assert!(log.starts_with("-A\n-T\n"), "{log}");
    assert!(!log.contains("ForwardAgent=no"), "{log}");

    let session = output(
        fixture
            .command()
            .args(["connect", "--forward-agent", "dev"]),
    );
    assert!(session.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-A\ndev.test\n"
    );
}

#[test]
fn run_with_command_refuses_saved_command_without_leaking_settings() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["secret.test", "echo stored"]);
    let run = output(fixture.command().args(["exec", "dev", "ls"]));
    assert_eq!(run.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("already includes a remote command"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("secret.test") && !stderr.contains("echo stored"),
        "{stderr}"
    );
    assert!(!fixture.argv_log.exists(), "no ssh may run");
}

#[test]
fn run_usage_errors() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    for args in [
        vec!["exec"],
        vec!["exec", "-t"],
        vec!["exec", "-t", "dev"],
        vec!["exec", "dev", ""],
        vec!["exec", "dev", "", ""],
    ] {
        let result = output(fixture.command().args(&args));
        assert_eq!(result.status.code(), Some(2), "{args:?}");
    }
    assert!(!fixture.argv_log.exists(), "no ssh may run");
}

#[test]
fn help_prints_usage_to_stdout_and_exits_zero() {
    let fixture = Fixture::new();
    for flag in ["--help", "-h", "help"] {
        let result = output(fixture.command().arg(flag));
        assert_eq!(result.status.code(), Some(0), "{flag}");
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(stdout.starts_with("porth "), "{flag}: {stdout}");
        for expected in [
            "Usage:",
            "Commands:",
            "Examples:",
            "  connect ",
            "  exec ",
            "  list ",
            "  remove ",
        ] {
            assert!(stdout.contains(expected), "{flag}: {expected}: {stdout}");
        }
        assert!(
            !stdout.contains('\x1b') && !stdout.contains('`'),
            "help to a pipe must be plain text: {stdout}"
        );
    }
}

#[test]
fn command_help_prints_the_command_page() {
    let fixture = Fixture::new();
    for (args, expected) in [
        (vec!["ssh", "-h"], "porth [--name=<name>] ssh"),
        (
            vec!["--name=x", "ssh", "--help"],
            "porth [--name=<name>] ssh",
        ),
        (vec!["list", "--help"], "porth list [--no-header]"),
        (vec!["names", "-h"], "porth names"),
        (vec!["exec", "-h"], "porth exec [-t] [--forward-agent]"),
        (
            vec!["exec", "-t", "--help"],
            "porth exec [-t] [--forward-agent]",
        ),
        (vec!["log", "-h"], "porth log init"),
        (vec!["log", "prune", "--help"], "porth log init"),
        (vec!["tui", "--help"], "porth tui"),
        (vec!["help", "exec"], "porth exec [-t] [--forward-agent]"),
        (vec!["remove", "-h"], "porth remove <id|name>"),
        (vec!["help", "remove"], "porth remove dev"),
    ] {
        let result = output(fixture.command().args(&args));
        assert_eq!(result.status.code(), Some(0), "{args:?}");
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(stdout.contains(expected), "{args:?}: {stdout}");
    }
    assert!(!fixture.argv_log.exists(), "help must not run ssh");
}

#[test]
fn help_flags_after_the_key_or_beside_ssh_arguments_are_passed_through() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);

    let run = output(fixture.command().args(["exec", "dev", "--help"]));
    assert!(run.status.success());
    assert!(
        fs::read_to_string(&fixture.argv_log)
            .expect("argv log")
            .ends_with("dev.test\n--\n--help\n"),
        "--help after the key belongs to the remote command"
    );

    let ssh = output(fixture.command().args(["ssh", "-h", "dev.test"]));
    assert!(ssh.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-h\ndev.test\n"
    );
}

#[test]
fn unknown_help_topic_is_a_usage_error() {
    let fixture = Fixture::new();
    let result = output(fixture.command().args(["help", "nope"]));
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn bare_porth_without_a_terminal_is_a_usage_error() {
    let fixture = Fixture::new();
    let result = output(&mut fixture.command());
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("usage: porth"));
}

#[test]
fn list_prints_a_header_and_the_name_first() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let directory = fixture.root.join("data/porth/connections");
    fs::write(
        directory.join("8.record"),
        format!("porth-v1\n{}\n", hex("plain.test")),
    )
    .expect("write v1 record");

    let listed = output(fixture.command().arg("list"));
    assert!(listed.status.success());
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "NAME\tID\tCONNECTION");
    assert_eq!(lines.len(), 3, "{stdout}");
    assert!(lines[1..].iter().any(|line| line.starts_with("dev\t7\t")));
    assert!(
        lines[1..].iter().any(|line| line.starts_with("-\t8\t")),
        "unnamed records keep the column count with -: {stdout}"
    );
    for line in &lines {
        assert_eq!(line.matches('\t').count(), 2, "{line:?}");
    }

    let bare = output(fixture.command().args(["list", "--no-header"]));
    assert!(bare.status.success());
    let bare = String::from_utf8_lossy(&bare.stdout);
    assert_eq!(bare.lines().count(), 2, "{bare}");
    assert!(!bare.contains("NAME\tID"));

    let bad = output(fixture.command().args(["list", "--bogus"]));
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn secrets_prevent_saving() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env("SSHPASS", "secret")
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args(["ssh", "example.test"]),
    );
    assert!(result.status.success());
    assert!(fixture.records().is_empty());
}

#[test]
fn named_v2_records_run_and_list_like_v1() {
    let fixture = Fixture::new();
    let directory = fixture.root.join("data/porth/connections");
    fs::create_dir_all(&directory).expect("create connections dir");
    let encode =
        |value: &str| -> String { value.bytes().map(|byte| format!("{byte:02x}")).collect() };
    fs::write(
        directory.join("42.record"),
        format!(
            "porth-v2\n{}\n{}\n{}\n{}\n{}\n",
            encode("web"),
            encode("example.test"),
            encode("deploy"),
            encode("2222"),
            encode("/keys/id file"),
        ),
    )
    .expect("write v2 record");

    let listed = output(fixture.command().arg("list"));
    assert!(listed.status.success());
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(
        stdout.contains("\nweb\t42\t"),
        "list must show the saved name first: {stdout}"
    );

    let run = output(fixture.command().args(["connect", "42"]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-o\nForwardAgent=no\n-p\n2222\n-i\n/keys/id file\ndeploy@example.test\n",
        "v2 fields must expand to ssh argv without a shell"
    );
    assert_eq!(fixture.records().len(), 1, "run must not duplicate history");
}

#[test]
fn name_flag_saves_a_named_v3_record() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env(
                "PORTH_TEST_STDERR",
                "Authenticated to example.test ([127.0.0.1]:22).",
            )
            .args(["--name=web box", "ssh", "example.test"]),
    );

    assert!(result.status.success());
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    let text = fs::read_to_string(&records[0]).expect("record file");
    assert!(
        text.starts_with("porth-v3\n"),
        "a named save must write v3: {text}"
    );

    let listed = output(fixture.command().arg("list"));
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(
        stdout.contains("\nweb box\t"),
        "list must show the saved name first: {stdout}"
    );

    let id = record_id(&records[0]);
    let run = output(fixture.command().args(["connect", &id]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-o\nForwardAgent=no\nexample.test\n"
    );
}

#[test]
fn name_flag_rejects_non_ssh_and_malformed_forms() {
    let fixture = Fixture::new();
    for args in [
        vec!["--name=x", "list"],
        vec!["--name=x", "exec", "1"],
        vec!["--name=x", "tui"],
        vec!["--name", "ssh", "host"],
        vec!["--name=", "ssh", "host"],
        vec!["--name=   ", "ssh", "host"],
        vec!["--name=x"],
    ] {
        let result = output(fixture.command().args(&args));
        assert_eq!(
            result.status.code(),
            Some(2),
            "{args:?} must be a usage error"
        );
        assert!(fixture.records().is_empty(), "{args:?} must save nothing");
    }
}

#[test]
fn name_flag_does_not_affect_unauthenticated_runs() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env("PORTH_TEST_STDERR", "Permission denied (publickey).")
            .args(["--name=web", "ssh", "example.test"]),
    );
    assert!(result.status.success());
    assert!(fixture.records().is_empty());
}

#[test]
fn run_prefers_a_matching_id_over_a_name() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web", &["by-id.test"]);
    write_v3_record(&fixture, "8", "7", &["by-name.test"]);

    let run = output(fixture.command().args(["connect", "7"]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-o\nForwardAgent=no\nby-id.test\n",
        "an exact record id must win over a record named the same"
    );
}

#[test]
fn run_resolves_a_unique_name() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web box", &["-p", "2222", "web.test"]);

    let run = output(fixture.command().args(["connect", "web box"]));
    assert!(run.status.success());
    assert_eq!(
        fs::read_to_string(&fixture.argv_log).expect("argv log"),
        "-v\n-o\nForwardAgent=no\n-p\n2222\nweb.test\n"
    );
    assert_eq!(fixture.records().len(), 1, "run must not duplicate history");
}

#[test]
fn run_rejects_an_ambiguous_name_without_leaking_settings() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web", &["-i", "/keys/first", "first.test"]);
    write_v3_record(&fixture, "8", "web", &["-i", "/keys/second", "second.test"]);

    let run = output(fixture.command().args(["connect", "web"]));
    assert_eq!(run.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("7\tweb"), "stderr must list id 7: {stderr}");
    assert!(stderr.contains("8\tweb"), "stderr must list id 8: {stderr}");
    let combined = format!("{}{}", String::from_utf8_lossy(&run.stdout), stderr);
    for leaked in ["first.test", "second.test", "/keys/first", "/keys/second"] {
        assert!(
            !combined.contains(leaked),
            "ambiguous-name output leaked {leaked:?}: {combined}"
        );
    }
    assert!(!fixture.argv_log.exists(), "no ssh may run");
}

#[test]
fn run_fails_for_unknown_or_inexact_names_without_leaking_settings() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web", &["-i", "/keys/secret", "secret.test"]);

    for key in ["missing", "we", "WEB"] {
        let run = output(fixture.command().args(["connect", key]));
        assert_eq!(run.status.code(), Some(2), "{key:?} must fail");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(
            !combined.contains("secret.test") && !combined.contains("/keys/secret"),
            "{key:?} output leaked the stored connection: {combined}"
        );
    }
    assert!(!fixture.argv_log.exists(), "no ssh may run");
}

#[test]
fn tui_requires_a_terminal() {
    let fixture = Fixture::new();
    let result = output(fixture.command().arg("tui"));
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires a terminal"));
}

#[test]
fn refuses_to_use_itself_as_ssh() {
    let fixture = Fixture::new();
    let result = output(
        fixture
            .command()
            .env("PORTH_SSH", env!("CARGO_BIN_EXE_porth"))
            .args(["ssh", "example.test"]),
    );

    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("refusing to use porth itself"));
}

#[test]
fn names_outputs_only_id_and_name_per_record() {
    let fixture = Fixture::new();
    let directory = fixture.root.join("data/porth/connections");
    fs::create_dir_all(&directory).expect("create connections dir");
    let encode =
        |value: &str| -> String { value.bytes().map(|byte| format!("{byte:02x}")).collect() };
    fs::write(
        directory.join("11.record"),
        format!("porth-v1\n{}\n{}\n", encode("v1host.test"), encode("echo")),
    )
    .expect("write v1 record");
    fs::write(
        directory.join("22.record"),
        format!("porth-v3\n{}\n{}\n", encode("web"), encode("v3host.test")),
    )
    .expect("write named v3 record");
    fs::write(
        directory.join("33.record"),
        format!(
            "porth-v2\n{}\n{}\n{}\n{}\n{}\n",
            encode("web"),
            encode("db.internal"),
            encode("admin"),
            encode("5432"),
            encode("/keys/db"),
        ),
    )
    .expect("write v2 record");
    fs::write(
        directory.join("44.record"),
        format!(
            "porth-v3\n{}\n{}\n",
            encode("a\"b\\c"),
            encode("other.test")
        ),
    )
    .expect("write escaped-name record");

    let result = output(fixture.command().arg("names"));
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).expect("names output must be UTF-8");
    assert_eq!(
        stdout,
        "{\"id\":\"11\",\"name\":null}\n{\"id\":\"22\",\"name\":\"web\"}\n{\"id\":\"33\",\"name\":\"web\"}\n{\"id\":\"44\",\"name\":\"a\\\"b\\\\c\"}\n",
        "each line must carry only id and name; duplicate names keep their own line"
    );
    for leaked in [
        "v1host.test",
        "v3host.test",
        "db.internal",
        "admin",
        "5432",
        "/keys/db",
        "other.test",
        "echo",
    ] {
        assert!(!stdout.contains(leaked), "names must not emit {leaked}");
    }
}

#[test]
fn names_with_no_records_outputs_nothing() {
    let fixture = Fixture::new();
    let result = output(fixture.command().arg("names"));
    assert!(result.status.success());
    assert!(result.stdout.is_empty());

    let bad = output(fixture.command().args(["names", "extra"]));
    assert_eq!(bad.status.code(), Some(2));
}

fn porth_with_stdin(fixture: &Fixture, args: &[&str], stdin: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = fixture
        .command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn porth");
    // porth may exit before reading stdin (for example on a usage or setup
    // error), so a closed pipe is expected and not a test failure.
    match child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
    {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("write stdin: {error}"),
    }
    child.wait_with_output().expect("wait porth")
}

fn history_files(fixture: &Fixture) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(fixture.root.join("state/porth/history")) else {
        return Vec::new();
    };
    entries.map(|entry| entry.expect("entry").path()).collect()
}

#[test]
fn run_does_not_log_until_the_log_is_set_up() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let run = output(fixture.command().args(["exec", "dev", "uptime"]));
    assert!(run.status.success());
    assert!(
        !fixture.root.join("state").exists(),
        "nothing may be logged"
    );

    let log = porth_with_stdin(&fixture, &["log", "--passphrase-stdin"], "pw\n");
    assert_eq!(log.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&log.stderr).contains("porth log init"));
}

#[test]
fn command_log_records_encrypted_and_reads_with_the_passphrase() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    write_v3_record(&fixture, "8", "db", &["db.test"]);

    let init = porth_with_stdin(
        &fixture,
        &["log", "init", "--passphrase-stdin"],
        "s3cret pass\n",
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let again = porth_with_stdin(&fixture, &["log", "init", "--passphrase-stdin"], "other\n");
    assert_eq!(again.status.code(), Some(2), "init must not replace keys");

    let first = output(
        fixture
            .command()
            .env("PORTH_TEST_EXIT", "5")
            .args(["exec", "dev", "uname -a", "a b"]),
    );
    assert_eq!(first.status.code(), Some(5));
    let second =
        output(
            fixture
                .command()
                .args(["exec", "db", "mysql --password=hunter2 -e 'select 1'"]),
        );
    assert!(second.status.success());
    // No command, no log entry.
    assert!(
        output(fixture.command().args(["connect", "dev"]))
            .status
            .success()
    );

    let files = history_files(&fixture);
    assert_eq!(files.len(), 1, "one month file: {files:?}");
    let raw = fs::read_to_string(&files[0]).expect("log file");
    assert_eq!(raw.lines().count(), 2);
    for clear in ["uname", "hunter2", "mysql", "dev"] {
        assert!(!raw.contains(clear), "log must not hold {clear:?} in clear");
    }
    assert_eq!(
        fs::metadata(&files[0]).expect("metadata").mode() & 0o777,
        0o600
    );

    let wrong = porth_with_stdin(&fixture, &["log", "--passphrase-stdin"], "nope\n");
    assert_eq!(wrong.status.code(), Some(2));
    assert!(wrong.stdout.is_empty());

    let all = porth_with_stdin(&fixture, &["log", "--passphrase-stdin"], "s3cret pass\n");
    assert!(
        all.status.success(),
        "{}",
        String::from_utf8_lossy(&all.stderr)
    );
    let stdout = String::from_utf8_lossy(&all.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(
        lines[0].contains("\t8\tdb\texit=0\t")
            && lines[0].contains("--password=[REDACTED]")
            && lines[0].ends_with("\t[redacted]"),
        "newest first, redacted: {stdout}"
    );
    assert!(!stdout.contains("hunter2"), "{stdout}");
    assert!(
        lines[1].contains("\t7\tdev\texit=5\t") && lines[1].contains("'uname -a' 'a b'"),
        "{stdout}"
    );

    let by_name = porth_with_stdin(
        &fixture,
        &["log", "--passphrase-stdin", "dev"],
        "s3cret pass\n",
    );
    assert_eq!(String::from_utf8_lossy(&by_name.stdout).lines().count(), 1);
    let limited = porth_with_stdin(
        &fixture,
        &["log", "--passphrase-stdin", "-n", "1"],
        "s3cret pass\n",
    );
    let limited = String::from_utf8_lossy(&limited.stdout).into_owned();
    assert_eq!(limited.lines().count(), 1);
    assert!(limited.contains("\tdb\t"), "{limited}");
}

#[test]
fn log_failures_never_change_the_run_status() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "dev", &["dev.test"]);
    let config = fixture.root.join("config/porth");
    fs::create_dir_all(&config).expect("config dir");
    fs::write(config.join("log-recipient.txt"), "not a recipient\n").expect("bad recipient");
    let run = output(
        fixture
            .command()
            .env("PORTH_TEST_EXIT", "9")
            .args(["exec", "dev", "true"]),
    );
    assert_eq!(run.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&run.stderr).contains("the command was not logged"));
}

#[test]
fn log_prune_removes_only_earlier_months() {
    let fixture = Fixture::new();
    let history = fixture.root.join("state/porth/history");
    fs::create_dir_all(&history).expect("history dir");
    for name in ["2026-08.log", "2026-09.log", "2026-10.log", "notes.txt"] {
        fs::write(history.join(name), "x\n").expect("write");
    }
    let pruned = output(
        fixture
            .command()
            .args(["log", "prune", "--before", "2026-10"]),
    );
    assert!(pruned.status.success());
    let mut left: Vec<String> = history_files(&fixture)
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["2026-10.log", "notes.txt"]);

    let bad = output(
        fixture
            .command()
            .args(["log", "prune", "--before", "2026-13"]),
    );
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn log_without_a_terminal_requires_passphrase_stdin() {
    let fixture = Fixture::new();
    let init = porth_with_stdin(&fixture, &["log", "init"], "pw\n");
    assert_eq!(init.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&init.stderr).contains("--passphrase-stdin"));
    assert!(
        !fixture.root.join("config").exists(),
        "nothing may be created"
    );
}

#[test]
fn remove_by_id_prints_the_id_and_name_and_leaves_other_files() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "1", "web", &["secret-host.example"]);
    write_v3_record(&fixture, "2", "db", &["db.example"]);
    write_v3_record(&fixture, "3", "", &["unnamed.example"]);
    let connections = fixture.root.join("data/porth/connections");
    fs::write(connections.join("note.txt"), "keep").expect("foreign");
    fs::write(connections.join("1.key"), "key").expect("sibling");
    let history = fixture.root.join("state/porth/history");
    fs::create_dir_all(&history).expect("history dir");
    fs::write(history.join("2026-11.log"), "log\n").expect("history");
    let config = fixture.root.join("config/porth");
    fs::create_dir_all(&config).expect("config dir");
    fs::write(config.join("log-recipient.txt"), "recipient\n").expect("config");

    let removed = output(fixture.command().args(["remove", "1"]));
    assert!(removed.status.success());
    assert_eq!(
        String::from_utf8(removed.stdout).expect("stdout"),
        "removed\t1\tweb\n"
    );
    assert!(removed.stderr.is_empty());
    assert!(!connections.join("1.record").exists());
    assert!(connections.join("2.record").exists());
    assert!(connections.join("3.record").exists());
    assert_eq!(
        fs::read_to_string(connections.join("note.txt")).unwrap(),
        "keep"
    );
    assert!(connections.join("1.key").exists());
    assert!(history.join("2026-11.log").exists());
    assert!(config.join("log-recipient.txt").exists());
    assert!(!fixture.argv_log.exists(), "remove must not run ssh");

    let unnamed = output(fixture.command().args(["remove", "3"]));
    assert!(unnamed.status.success());
    assert_eq!(
        String::from_utf8(unnamed.stdout).expect("stdout"),
        "removed\t3\t\n",
        "an unnamed record leaves the name field empty"
    );
    assert!(connections.join("2.record").exists());
}

#[test]
fn remove_by_exact_name() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web box", &["-p", "2222", "web.example"]);
    write_v3_record(&fixture, "8", "other", &["other.example"]);

    let removed = output(fixture.command().args(["remove", "web box"]));
    assert!(removed.status.success());
    let stdout = String::from_utf8(removed.stdout).expect("stdout");
    assert_eq!(stdout, "removed\t7\tweb box\n");
    let connections = fixture.root.join("data/porth/connections");
    assert!(!connections.join("7.record").exists());
    assert!(connections.join("8.record").exists());
    let combined = format!("{stdout}{}", String::from_utf8_lossy(&removed.stderr));
    assert!(!combined.contains("web.example") && !combined.contains("2222"));
}

#[test]
fn remove_rejects_an_ambiguous_name_without_deleting_or_leaking() {
    let fixture = Fixture::new();
    write_v3_record(
        &fixture,
        "7",
        "web",
        &["-i", "/keys/first", "first.example"],
    );
    write_v3_record(
        &fixture,
        "8",
        "web",
        &["-i", "/keys/second", "second.example"],
    );

    let removed = output(fixture.command().args(["remove", "web"]));
    assert_eq!(removed.status.code(), Some(2));
    assert!(removed.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&removed.stderr);
    assert!(
        stderr.contains("matches multiple connections; remove by id:"),
        "{stderr}"
    );
    assert!(stderr.contains("7\tweb"), "{stderr}");
    assert!(stderr.contains("8\tweb"), "{stderr}");
    let combined = format!("{}{stderr}", String::from_utf8_lossy(&removed.stdout));
    for leaked in [
        "first.example",
        "second.example",
        "/keys/first",
        "/keys/second",
    ] {
        assert!(
            !combined.contains(leaked),
            "ambiguous remove leaked {leaked:?}: {combined}"
        );
    }
    let connections = fixture.root.join("data/porth/connections");
    assert!(connections.join("7.record").exists());
    assert!(connections.join("8.record").exists());
}

#[test]
fn remove_fails_for_zero_matches_without_trimming_or_leaking() {
    let fixture = Fixture::new();
    write_v3_record(
        &fixture,
        "7",
        "web",
        &["-i", "/keys/secret", "secret.example"],
    );

    for key in ["missing", "we", "WEB", " web", "web "] {
        let removed = output(fixture.command().args(["remove", key]));
        assert_eq!(removed.status.code(), Some(2), "{key:?} must fail");
        assert!(removed.stdout.is_empty(), "{key:?}");
        let stderr = String::from_utf8_lossy(&removed.stderr);
        assert!(
            stderr.contains("no connection matches"),
            "{key:?}: {stderr}"
        );
        let combined = format!("{}{stderr}", String::from_utf8_lossy(&removed.stdout));
        assert!(
            !combined.contains("secret.example") && !combined.contains("/keys/secret"),
            "{key:?} leaked the stored connection: {combined}"
        );
    }
    assert!(
        fixture
            .root
            .join("data/porth/connections/7.record")
            .exists()
    );
}

#[test]
fn remove_prefers_an_existing_numeric_id_and_otherwise_uses_the_name() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "42", "kept-name", &["id-wins.example"]);
    write_v3_record(&fixture, "99", "42", &["name-loses.example"]);

    let by_id = output(fixture.command().args(["remove", "42"]));
    assert!(by_id.status.success());
    let stdout = String::from_utf8(by_id.stdout).expect("stdout");
    assert_eq!(stdout, "removed\t42\tkept-name\n");
    let connections = fixture.root.join("data/porth/connections");
    assert!(!connections.join("42.record").exists());
    assert!(connections.join("99.record").exists());
    let combined = format!("{stdout}{}", String::from_utf8_lossy(&by_id.stderr));
    assert!(!combined.contains("id-wins.example") && !combined.contains("name-loses.example"));

    let by_name = output(fixture.command().args(["remove", "42"]));
    assert!(
        by_name.status.success(),
        "a missing id file falls through to the name"
    );
    assert_eq!(
        String::from_utf8(by_name.stdout).expect("stdout"),
        "removed\t99\t42\n"
    );
    assert!(!connections.join("99.record").exists());
}

#[test]
fn remove_without_exactly_one_argument_is_a_usage_error() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "7", "web", &["web.example"]);
    for args in [vec!["remove"], vec!["remove", "web", "extra"]] {
        let result = output(fixture.command().args(&args));
        assert_eq!(result.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("usage: porth"),
            "{args:?}"
        );
        assert!(result.stdout.is_empty(), "{args:?}");
    }
    assert!(
        fixture
            .root
            .join("data/porth/connections/7.record")
            .exists()
    );
}

#[test]
fn import_ssh_config_saves_only_selected_alias_and_reuses_it_through_ssh() {
    let f = Fixture::new();
    let ssh_dir = f.root.join(".ssh");
    fs::create_dir(&ssh_dir).unwrap();
    let marker = f.root.join("match-exec-marker");
    fs::write(
        ssh_dir.join("config"),
        format!(
            "# Host fake\nHost * !hidden lab-*\nHost \"different bogus alias\"\n             Match exec \"touch {}\"\n             hOsT = \"lab-box\" other # example\n             HostName private.example.invalid\n             User notcopied\n             IdentityFile /private/notcopied-key-path\n",
            marker.display()
        ),
    )
    .unwrap();

    let import = || {
        output(f.command().env("HOME", &f.root).args([
            "import",
            "ssh-config",
            "lab-box",
            "--name",
            "Lab",
        ]))
    };
    let result = import();
    assert!(result.status.success(), "{result:?}");
    assert!(!f.argv_log.exists());
    assert!(!marker.exists());

    let records = f.records();
    assert_eq!(records.len(), 1);
    let id = record_id(&records[0]);
    assert_eq!(
        fs::read_to_string(&records[0]).unwrap(),
        "porth-v3\n4c6162\n6c61622d626f78\n"
    );
    assert!(import().status.success());
    assert_eq!(f.records().len(), 1);

    let result = output(f.command().args(["list", "--no-header"]));
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        format!("Lab\t{id}\tlab-box\n")
    );
    let result = output(f.command().args(["connect", "Lab"]));
    assert!(result.status.success(), "{result:?}");
    let argv = fs::read_to_string(&f.argv_log).unwrap();
    assert_eq!(argv, "-v\n-o\nForwardAgent=no\nlab-box\n");

    for excluded in ["fake", "hidden", "lab-any", "bogus", "unlisted", "-o"] {
        let result =
            output(
                f.command()
                    .env("HOME", &f.root)
                    .args(["import", "ssh-config", excluded]),
            );
        assert_eq!(result.status.code(), Some(2), "{excluded}: {result:?}");
    }
    assert_eq!(f.records().len(), 1);
}

#[test]
fn import_ssh_config_explicit_source_and_collision_policy() {
    let f = Fixture::new();
    let ssh_dir = f.root.join(".ssh");
    fs::create_dir(&ssh_dir).unwrap();
    let included = ssh_dir.join("config-extra");
    fs::write(ssh_dir.join("config"), "Include config-extra\n").unwrap();
    fs::write(&included, "Host included and-another\n").unwrap();

    let result =
        output(
            f.command()
                .env("HOME", &f.root)
                .args(["import", "ssh-config", "included"]),
        );
    assert_eq!(result.status.code(), Some(2));
    assert!(f.records().is_empty());

    let result = output(
        f.command()
            .args(["import", "ssh-config", "--config"])
            .arg(&included)
            .arg("included"),
    );
    assert!(result.status.success(), "{result:?}");
    let result = output(
        f.command()
            .args(["import", "ssh-config", "--config"])
            .arg(&included)
            .args(["and-another", "--name", "included"]),
    );
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(f.records().len(), 1);
    assert!(!f.argv_log.exists());

    for args in [
        ["import", "ssh-config", "--help"],
        ["help", "import", "ssh-config"],
    ] {
        let result = output(f.command().args(args));
        assert!(result.status.success(), "{result:?}");
        assert!(
            String::from_utf8(result.stdout)
                .unwrap()
                .contains("--config PATH")
        );
    }
}

#[test]
fn import_group_help_and_invalid_source() {
    let f = Fixture::new();
    for args in [["import", "--help"], ["help", "import"]] {
        let result = output(f.command().args(args));
        assert!(result.status.success(), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stdout).contains("import ssh-config"));
    }
    let result = output(f.command().args(["import", "unknown"]));
    assert_eq!(result.status.code(), Some(2));
    assert!(f.records().is_empty());
    assert!(!f.argv_log.exists());
}

#[test]
fn split_commands_enforce_their_argument_boundaries() {
    let f = Fixture::new();
    for args in [
        vec!["connect"],
        vec!["connect", "dev", "uptime"],
        vec!["connect", "dev", "--help"],
        vec!["connect", "dev", "--"],
        vec!["exec", "dev"],
        vec!["exec", "dev", "--"],
        vec!["exec", "dev", ""],
    ] {
        let result = output(f.command().args(&args));
        assert_eq!(result.status.code(), Some(2), "{args:?}: {result:?}");
    }
    for (args, usage) in [
        (
            vec!["connect", "--forward-agent", "--help"],
            "porth connect [--forward-agent]",
        ),
        (vec!["exec", "-t", "--help"], "porth exec [-t]"),
    ] {
        let result = output(f.command().args(&args));
        assert!(result.status.success(), "{args:?}: {result:?}");
        assert!(String::from_utf8(result.stdout).unwrap().contains(usage));
    }
    assert!(!f.argv_log.exists());
    assert!(f.records().is_empty());
}

#[test]
fn removed_run_command_is_a_usage_error_without_starting_ssh() {
    let f = Fixture::new();
    for args in [
        vec!["run", "dev"],
        vec!["run", "dev", "uptime"],
        vec!["run", "--help"],
        vec!["help", "run"],
    ] {
        let result = output(f.command().args(&args));
        assert_eq!(result.status.code(), Some(2), "{args:?}: {result:?}");
    }
    assert!(!f.argv_log.exists());
}

#[test]
fn group_filter_is_exact_and_empty_selects_legacy_records() {
    let fixture = Fixture::new();
    write_v3_record(&fixture, "11", "legacy", &["oldhost"]);
    let dir = fixture.root.join("data/porth/connections");
    fs::write(
        dir.join("22.record"),
        format!(
            "porth-v5\n{}\n{}\n{}\n",
            hex("案件 A"),
            hex("web"),
            hex("newhost")
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let result = output(fixture.command().args(args));
        assert!(result.status.success());
        String::from_utf8(result.stdout).unwrap()
    };
    assert_eq!(
        run(&["names", "--group", "案件 A"]),
        "{\"id\":\"22\",\"name\":\"web\"}\n"
    );
    assert_eq!(
        run(&["names", "--group", ""]),
        "{\"id\":\"11\",\"name\":\"legacy\"}\n"
    );
    assert_eq!(
        run(&["list", "--group=案件 A", "--no-header"]),
        "web\t22\tnewhost\n"
    );
    assert_eq!(run(&["list", "--no-header", "--group", "案件"]), "");
    assert_eq!(run(&["names"]).lines().count(), 2);
    for args in [
        &["names", "--no-header"][..],
        &["list", "--group"],
        &["names", "--group=a", "--group=b"],
    ] {
        assert!(!output(fixture.command().args(args)).status.success());
    }
}
