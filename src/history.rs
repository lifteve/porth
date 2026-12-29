//! Opt-in, encrypted command log for `porth exec <id|name> COMMAND...`.
//!
//! Logging starts with `porth log init`, which creates an age X25519 key
//! pair: the public key (the recipient) is stored as plain text and the
//! private key (the identity) is stored encrypted with a passphrase. Every
//! entry is encrypted to the recipient alone, so writing never needs the
//! passphrase; reading (`porth log`) does. Values that look like secrets are
//! redacted before encryption, and command output is never recorded.
//!
//! Entries are appended as one hex-encoded age ciphertext per line to a
//! per-month file (`YYYY-MM.log`, UTC), so old months can be removed without
//! decrypting anything.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use age::secrecy::{ExposeSecret, SecretString};
use age::{scrypt, x25519};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};

use crate::record::{Record, hex_decode, hex_encode, os_bytes, os_string};

const ENTRY_VERSION: &str = "porth-log-v1";
const RECIPIENT_FILE: &str = "log-recipient.txt";
const IDENTITY_FILE: &str = "log-identity.age";
const REDACTED: &[u8] = b"[REDACTED]";
const DEFAULT_LIMIT: usize = 20;

/// One logged `porth exec` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Seconds since the Unix epoch, UTC.
    pub(crate) time: u64,
    pub(crate) id: String,
    pub(crate) name: Option<String>,
    pub(crate) exit: i32,
    pub(crate) duration_ms: u64,
    /// True when at least one value was replaced with `[REDACTED]`.
    pub(crate) redacted: bool,
    pub(crate) command: Vec<OsString>,
}

impl Entry {
    /// Plaintext form, encrypted as a whole: a version line, then one
    /// `key value` line per field and one `arg <hex>` line per argument.
    fn encode(&self) -> Vec<u8> {
        let mut text = format!(
            "{ENTRY_VERSION}\ntime {}\nid {}\nname {}\nexit {}\nduration_ms {}\nredacted {}\n",
            self.time,
            self.id,
            hex_encode(self.name.as_deref().unwrap_or_default().as_bytes()),
            self.exit,
            self.duration_ms,
            u8::from(self.redacted),
        );
        for arg in &self.command {
            text.push_str("arg ");
            text.push_str(&hex_encode(os_bytes(arg)));
            text.push('\n');
        }
        text.into_bytes()
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "entry is not UTF-8".to_owned())?;
        let mut lines = text.lines();
        if lines.next() != Some(ENTRY_VERSION) {
            return Err("unsupported entry format".into());
        }
        let mut field = |key: &str| -> Result<String, String> {
            let line = lines
                .next()
                .ok_or_else(|| format!("entry is missing {key}"))?;
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix(' '))
                .map(str::to_owned)
                .ok_or_else(|| format!("entry has no {key} field"))
        };
        let time = field("time")?.parse().map_err(|_| "bad time".to_owned())?;
        let id = field("id")?;
        let name = String::from_utf8(hex_decode(&field("name")?)?)
            .map_err(|_| "entry name is not UTF-8".to_owned())?;
        let exit = field("exit")?.parse().map_err(|_| "bad exit".to_owned())?;
        let duration_ms = field("duration_ms")?
            .parse()
            .map_err(|_| "bad duration".to_owned())?;
        let redacted = match field("redacted")?.as_str() {
            "0" => false,
            "1" => true,
            _ => return Err("bad redacted flag".into()),
        };
        let command = lines
            .map(|line| {
                let value = line
                    .strip_prefix("arg ")
                    .ok_or_else(|| "unexpected entry line".to_owned())?;
                Ok(os_string(hex_decode(value)?))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            time,
            id,
            name: (!name.is_empty()).then_some(name),
            exit,
            duration_ms,
            redacted,
            command,
        })
    }

    /// One tab-separated output line for `porth log`.
    fn display(&self) -> String {
        let command = self
            .command
            .iter()
            .map(|arg| display_quote(&arg.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ");
        let mut line = format!(
            "{}\t{}\t{}\texit={}\t{}.{:03}s\t{command}",
            format_utc(self.time),
            self.id,
            self.name.as_deref().unwrap_or("-"),
            self.exit,
            self.duration_ms / 1000,
            self.duration_ms % 1000,
        );
        if self.redacted {
            line.push_str("\t[redacted]");
        }
        line
    }
}

fn xdg_dir(variable: &str, fallback: &str) -> Result<PathBuf, String> {
    if let Some(path) = env::var_os(variable) {
        return Ok(PathBuf::from(path));
    }
    let home = env::var_os("HOME")
        .ok_or_else(|| format!("neither {variable} nor HOME is set; cannot locate it"))?;
    Ok(PathBuf::from(home).join(fallback))
}

/// `$XDG_CONFIG_HOME/porth`, or `~/.config/porth`: the key files.
fn config_dir() -> Result<PathBuf, String> {
    Ok(xdg_dir("XDG_CONFIG_HOME", ".config")?.join("porth"))
}

/// `$XDG_STATE_HOME/porth/history`, or `~/.local/state/porth/history`.
fn history_dir() -> Result<PathBuf, String> {
    Ok(xdg_dir("XDG_STATE_HOME", ".local/state")?.join("porth/history"))
}

fn create_private_dir(directory: &Path) -> Result<(), String> {
    fs::create_dir_all(directory)
        .map_err(|error| format!("failed to create {}: {error}", directory.display()))?;
    #[cfg(unix)]
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("failed to secure {}: {error}", directory.display()))?;
    Ok(())
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    options
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))
}

/// Log one finished `porth exec` command. Does nothing when logging has not
/// been set up (no recipient file). Never needs the passphrase.
pub(crate) fn record_command(
    record: &Record,
    command: &[OsString],
    exit: i32,
    duration: Duration,
) -> Result<(), String> {
    let recipient_path = config_dir()?.join(RECIPIENT_FILE);
    if !recipient_path.exists() {
        return Ok(());
    }
    let recipient = read_recipient(&recipient_path)?;
    let (command, redacted) = redact(command);
    let time = now()?;
    let entry = Entry {
        time,
        id: record.id.clone(),
        name: record.name.clone(),
        exit,
        duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        redacted,
        command,
    };
    append_entry(&history_dir()?, &recipient, &entry)
}

#[expect(
    deprecated,
    reason = "Existing porth logs use X25519 recipients for every append"
)]
fn read_recipient(path: &Path) -> Result<x25519::Recipient, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    x25519::Recipient::from_str(text.trim())
        .map_err(|_| format!("{} does not hold an age recipient", path.display()))
}

fn append_entry(
    directory: &Path,
    recipient: &impl age::Recipient,
    entry: &Entry,
) -> Result<(), String> {
    let ciphertext = age::encrypt(recipient, &entry.encode())
        .map_err(|error| format!("failed to encrypt the log entry: {error}"))?;
    create_private_dir(directory)?;
    let path = directory.join(format!("{}.log", month_of(entry.time)));
    let mut line = hex_encode(&ciphertext);
    line.push('\n');
    let mut file = private_options()
        .append(true)
        .create(true)
        .open(&path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    // One write per entry: O_APPEND keeps concurrent porth runs from
    // interleaving their lines.
    file.write_all(line.as_bytes())
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

/// `porth log ...` entry point.
pub(crate) fn cli(args: &[OsString]) -> Result<i32, String> {
    let args = args
        .iter()
        .map(|arg| {
            arg.to_str()
                .map(str::to_owned)
                .ok_or_else(|| "porth log arguments must be valid UTF-8".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["init"] => init_cli(false),
        ["init", "--passphrase-stdin"] => init_cli(true),
        ["prune", "--before", month] => prune_cli(month),
        _ => list_cli(&args),
    }
}

fn init_cli(from_stdin: bool) -> Result<i32, String> {
    let passphrase = if from_stdin {
        read_passphrase_line(&mut io::stdin().lock())?
    } else {
        let first = prompt_passphrase("New passphrase for the command log: ")?;
        let second = prompt_passphrase("Repeat the passphrase: ")?;
        if first.expose_secret() != second.expose_secret() {
            return Err("the passphrases do not match".into());
        }
        first
    };
    if passphrase.expose_secret().is_empty() {
        return Err("the passphrase must not be empty".into());
    }
    let directory = config_dir()?;
    init_in(&directory, passphrase)?;
    eprintln!(
        "porth: command log enabled. `porth exec <id|name> COMMAND...` now records commands, encrypted; read them with `porth log`. Losing the passphrase or {} makes the log unreadable.",
        directory.join(IDENTITY_FILE).display()
    );
    Ok(0)
}

/// Create the key pair. Refuses to replace existing key files, since that
/// would make every earlier entry unreadable.
fn init_in(directory: &Path, passphrase: SecretString) -> Result<(), String> {
    let identity_path = directory.join(IDENTITY_FILE);
    let recipient_path = directory.join(RECIPIENT_FILE);
    if identity_path.exists() || recipient_path.exists() {
        return Err(format!(
            "the command log is already set up in {}; remove {IDENTITY_FILE} and {RECIPIENT_FILE} there to start over (earlier entries become unreadable)",
            directory.display()
        ));
    }
    create_private_dir(directory)?;
    #[expect(
        deprecated,
        reason = "Keep new log keys readable by earlier porth versions until the key format is migrated"
    )]
    let identity = x25519::Identity::generate();
    let sealed = age::encrypt(
        &scrypt::Recipient::new(passphrase),
        identity.to_string().expose_secret().as_bytes(),
    )
    .map_err(|error| format!("failed to encrypt the log key: {error}"))?;
    // The identity is written first so a recipient file always has a
    // readable counterpart.
    write_new(&identity_path, &sealed)?;
    write_new(
        &recipient_path,
        format!("{}\n", identity.to_public()).as_bytes(),
    )
}

fn write_new(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut file = private_options()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("failed to create {}: {error}", path.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

fn unlock(directory: &Path, passphrase: SecretString) -> Result<x25519::Identity, String> {
    let path = directory.join(IDENTITY_FILE);
    let sealed = fs::read(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "the command log is not set up; run `porth log init`".to_owned()
        } else {
            format!("failed to read {}: {error}", path.display())
        }
    })?;
    let plain = age::decrypt(&scrypt::Identity::new(passphrase), &sealed)
        .map_err(|_| "could not unlock the command log; wrong passphrase?".to_owned())?;
    let text = String::from_utf8(plain).map_err(|_| "the log key is damaged".to_owned())?;
    x25519::Identity::from_str(text.trim()).map_err(|_| "the log key is damaged".to_owned())
}

/// Decrypt every entry, oldest first. Lines that fail to decode are counted
/// and skipped so one damaged line does not hide the rest.
fn read_entries(
    directory: &Path,
    identity: &x25519::Identity,
) -> Result<(Vec<Entry>, usize), String> {
    let mut entries = Vec::new();
    let mut skipped = 0;
    for path in month_files(directory)? {
        let file = File::open(&path)
            .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
        for line in BufReader::new(file).lines() {
            let line =
                line.map_err(|error| format!("failed to read {}: {error}", path.display()))?;
            if line.is_empty() {
                continue;
            }
            let decoded = hex_decode(&line).and_then(|ciphertext| {
                age::decrypt(identity, &ciphertext)
                    .map_err(|error| error.to_string())
                    .and_then(|plain| Entry::decode(&plain))
            });
            match decoded {
                Ok(entry) => entries.push(entry),
                Err(_) => skipped += 1,
            }
        }
    }
    entries.sort_by_key(|entry| entry.time);
    Ok((entries, skipped))
}

/// `YYYY-MM.log` files in `directory`, sorted by month.
fn month_files(directory: &Path) -> Result<Vec<PathBuf>, String> {
    if !directory.exists() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(directory)
        .map_err(|error| format!("failed to read {}: {error}", directory.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".log"))
                .is_some_and(is_month)
        })
        .collect();
    paths.sort();
    Ok(paths)
}

/// `YYYY-MM` with a month from 01 to 12.
fn is_month(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..].iter().all(u8::is_ascii_digit)
        && matches!(value[5..].parse::<u8>(), Ok(1..=12))
}

fn list_cli(args: &[&str]) -> Result<i32, String> {
    let mut from_stdin = false;
    let mut limit = DEFAULT_LIMIT;
    let mut key: Option<&str> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index] {
            "--passphrase-stdin" => from_stdin = true,
            "-n" => {
                index += 1;
                limit = args
                    .get(index)
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| "-n needs a number".to_owned())?;
            }
            value if key.is_none() && !value.starts_with('-') => key = Some(value),
            _ => return Err(crate::usage()),
        }
        index += 1;
    }
    let directory = config_dir()?;
    if !directory.join(IDENTITY_FILE).exists() {
        return Err("the command log is not set up; run `porth log init`".into());
    }
    let passphrase = if from_stdin {
        read_passphrase_line(&mut io::stdin().lock())?
    } else {
        prompt_passphrase("Passphrase for the command log: ")?
    };
    let identity = unlock(&directory, passphrase)?;
    let (entries, skipped) = read_entries(&history_dir()?, &identity)?;
    if skipped > 0 {
        eprintln!("porth: warning: skipped {skipped} unreadable log line(s)");
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for entry in select(&entries, key).into_iter().rev().take(limit) {
        writeln!(out, "{}", entry.display())
            .map_err(|error| format!("failed to write the log: {error}"))?;
    }
    Ok(0)
}

/// Filter like `porth exec`: an exact id wins, otherwise an exact name.
fn select<'a>(entries: &'a [Entry], key: Option<&str>) -> Vec<&'a Entry> {
    let Some(key) = key else {
        return entries.iter().collect();
    };
    let by_id: Vec<&Entry> = entries.iter().filter(|entry| entry.id == key).collect();
    if !by_id.is_empty() {
        return by_id;
    }
    entries
        .iter()
        .filter(|entry| entry.name.as_deref() == Some(key))
        .collect()
}

fn prune_cli(before: &str) -> Result<i32, String> {
    if !is_month(before) {
        return Err("--before needs a month as YYYY-MM".into());
    }
    for path in month_files(&history_dir()?)? {
        let month = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();
        if month < before {
            fs::remove_file(&path)
                .map_err(|error| format!("failed to remove {}: {error}", path.display()))?;
            eprintln!("porth: removed {month}");
        }
    }
    Ok(0)
}

/// Read a passphrase line from a non-terminal source (`--passphrase-stdin`).
fn read_passphrase_line(input: &mut impl Read) -> Result<SecretString, String> {
    let mut reader = BufReader::new(input);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|error| format!("failed to read the passphrase: {error}"))?;
    let trimmed = line.trim_end_matches(['\n', '\r']).to_owned();
    Ok(SecretString::from(trimmed))
}

/// Read a passphrase from the terminal without echoing it.
fn prompt_passphrase(prompt: &str) -> Result<SecretString, String> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "reading the passphrase needs a terminal; pass --passphrase-stdin to read it from stdin"
                .into(),
        );
    }
    eprint!("{prompt}");
    io::stderr().flush().ok();
    enable_raw_mode().map_err(|error| format!("failed to enable raw mode: {error}"))?;
    let result = read_hidden_line();
    let _ = disable_raw_mode();
    eprintln!();
    result
}

fn read_hidden_line() -> Result<SecretString, String> {
    let mut value = String::new();
    loop {
        let Event::Key(key) =
            event::read().map_err(|error| format!("failed to read the passphrase: {error}"))?
        else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match key.code {
            KeyCode::Enter => return Ok(SecretString::from(value)),
            KeyCode::Esc => return Err("cancelled".into()),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Err("cancelled".into());
            }
            KeyCode::Backspace => {
                value.pop();
            }
            KeyCode::Char(c) => value.push(c),
            _ => {}
        }
    }
}

/// Replace values that look like secrets with `[REDACTED]`. Returns the
/// redacted arguments and whether anything changed. Detection is a best
/// effort, never a guarantee.
pub(crate) fn redact(args: &[OsString]) -> (Vec<OsString>, bool) {
    let mut out = Vec::with_capacity(args.len());
    let mut changed = false;
    let mut previous_was_password_flag = false;
    for arg in args {
        let bytes = os_bytes(arg);
        let lower = bytes.to_ascii_lowercase();
        if previous_was_password_flag || contains(&lower, b"sshpass") {
            out.push(os_string(REDACTED.to_vec()));
            changed = true;
        } else if let Some(redacted) = redact_bytes(bytes) {
            out.push(os_string(redacted));
            changed = true;
        } else {
            out.push(arg.clone());
        }
        previous_was_password_flag = lower == b"--password";
    }
    (out, changed)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Patterns whose value is redacted, matched case-insensitively anywhere in
/// an argument (`access_token=` matches `token=`).
const ASSIGNMENTS: &[&[u8]] = &[
    b"password=",
    b"passwd=",
    b"token=",
    b"secret=",
    b"api_key=",
    b"apikey=",
    b"api-key=",
    b"bearer ",
];
const AUTHORIZATION: &[u8] = b"authorization:";

fn redact_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let lower = bytes.to_ascii_lowercase();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let rest = &lower[i..];
        let (pattern_len, header) = if rest.starts_with(AUTHORIZATION) {
            (AUTHORIZATION.len(), true)
        } else if let Some(pattern) = ASSIGNMENTS.iter().find(|pattern| rest.starts_with(pattern)) {
            (pattern.len(), false)
        } else {
            out.push(bytes[i]);
            i += 1;
            continue;
        };
        out.extend_from_slice(&bytes[i..i + pattern_len]);
        i += pattern_len;
        if header {
            // Keep the spaces after the colon; the whole header value,
            // scheme included, is the secret.
            while i < bytes.len() && bytes[i] == b' ' {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let start = i;
        while i < bytes.len() && !ends_value(bytes[i], header) {
            i += 1;
        }
        if i > start {
            out.extend_from_slice(REDACTED);
            changed = true;
        }
    }
    changed.then_some(out)
}

/// A header value runs to the closing quote or line end; other values stop
/// at whitespace and common shell or URL delimiters too.
fn ends_value(byte: u8, header: bool) -> bool {
    match byte {
        b'"' | b'\'' | b'\n' | b'\r' => true,
        b' ' | b'\t' | b'&' | b';' | b')' | b',' => !header,
        _ => false,
    }
}

/// Shell-style quoting for display only; `porth` never executes this text.
fn display_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-./:=@%+,".contains(&byte));
    if safe {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// `YYYY-MM` of a Unix timestamp, UTC.
fn month_of(time: u64) -> String {
    let (year, month, _) = civil_from_days(time / 86_400);
    format!("{year:04}-{month:02}")
}

fn format_utc(time: u64) -> String {
    let (year, month, day) = civil_from_days(time / 86_400);
    let seconds = time % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Proleptic Gregorian date for a count of days since 1970-01-01
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let path = env::temp_dir().join(format!(
            "porth-history-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn redacted(items: &[&str]) -> (Vec<String>, bool) {
        let (out, changed) = redact(&args(items));
        (
            out.iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            changed,
        )
    }

    fn entry(time: u64, id: &str, name: Option<&str>, command: &[&str]) -> Entry {
        Entry {
            time,
            id: id.into(),
            name: name.map(str::to_owned),
            exit: 3,
            duration_ms: 1234,
            redacted: false,
            command: args(command),
        }
    }

    #[test]
    fn redacts_assignments_headers_and_password_flags() {
        assert_eq!(
            redacted(&["mysql -uroot --password=hunter2 db"]),
            (vec!["mysql -uroot --password=[REDACTED] db".into()], true)
        );
        assert_eq!(
            redacted(&["curl 'https://x/?a=1&ACCESS_TOKEN=abc&b=2'"]),
            (
                vec!["curl 'https://x/?a=1&ACCESS_TOKEN=[REDACTED]&b=2'".into()],
                true
            )
        );
        assert_eq!(
            redacted(&["curl -H 'Authorization: Bearer abc.def' https://x"]),
            (
                vec!["curl -H 'Authorization: [REDACTED]' https://x".into()],
                true
            )
        );
        assert_eq!(
            redacted(&["export API_KEY=xyz; secret=s run"]),
            (
                vec!["export API_KEY=[REDACTED]; secret=[REDACTED] run".into()],
                true
            )
        );
        assert_eq!(
            redacted(&["tool", "--password", "p4ss", "next"]),
            (
                vec![
                    "tool".into(),
                    "--password".into(),
                    "[REDACTED]".into(),
                    "next".into()
                ],
                true
            )
        );
        assert_eq!(
            redacted(&["sshpass -p x ssh h"]),
            (vec!["[REDACTED]".into()], true)
        );
    }

    #[test]
    fn leaves_ordinary_commands_alone() {
        assert_eq!(
            redacted(&["git", "log", "-1", "token", "password="]),
            (
                vec![
                    "git".into(),
                    "log".into(),
                    "-1".into(),
                    "token".into(),
                    "password=".into()
                ],
                false
            )
        );
    }

    #[test]
    fn entry_roundtrip_is_lossless() {
        let mut original = entry(1_760_000_000, "42", Some("web box"), &["echo", "a b", ""]);
        original.command.push(os_string(vec![0xff, b'x', b'\n']));
        original.redacted = true;
        assert_eq!(Entry::decode(&original.encode()), Ok(original.clone()));
        let unnamed = entry(1, "7", None, &[]);
        assert_eq!(Entry::decode(&unnamed.encode()), Ok(unnamed));
    }

    #[test]
    fn dates_are_utc_civil_dates() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc(1_792_368_000 + 3_723), "2026-10-19T01:02:03Z");
        assert_eq!(month_of(1_792_368_000), "2026-10");
        assert_eq!(month_of(1_798_761_599), "2026-12");
        assert_eq!(month_of(1_798_761_600), "2027-01");
    }

    #[test]
    fn month_names_are_strict() {
        assert!(is_month("2026-10"));
        assert!(!is_month("2026-13"));
        assert!(!is_month("2026-00"));
        assert!(!is_month("26-10"));
        assert!(!is_month("2026_10"));
    }

    #[test]
    fn display_quotes_for_reading_only() {
        let line = entry(0, "9", None, &["ls", "-la", "a b", "it's"]).display();
        assert_eq!(
            line,
            "1970-01-01T00:00:00Z\t9\t-\texit=3\t1.234s\tls -la 'a b' 'it'\\''s'"
        );
    }

    #[test]
    fn select_prefers_ids_then_exact_names() {
        let entries = vec![
            entry(1, "7", Some("web"), &["a"]),
            entry(2, "8", Some("7"), &["b"]),
            entry(3, "9", Some("Web"), &["c"]),
        ];
        let ids = |selected: Vec<&Entry>| -> Vec<String> {
            selected.iter().map(|entry| entry.id.clone()).collect()
        };
        assert_eq!(ids(select(&entries, Some("7"))), ["7"]);
        assert_eq!(ids(select(&entries, Some("web"))), ["7"]);
        assert!(select(&entries, Some("we")).is_empty());
        assert_eq!(select(&entries, None).len(), 3);
    }

    #[test]
    fn encrypted_append_and_read_back() {
        let config = temp_dir();
        let history = temp_dir().join("history");
        init_in(&config, SecretString::from("correct horse".to_owned())).expect("init");
        assert!(
            init_in(&config, SecretString::from("again".to_owned())).is_err(),
            "init must not replace existing keys"
        );
        let recipient = read_recipient(&config.join(RECIPIENT_FILE)).expect("recipient");
        let first = entry(1_792_368_000, "7", Some("dev"), &["uname", "-a"]);
        let second = entry(1_790_000_000, "8", None, &["ls"]);
        append_entry(&history, &recipient, &first).expect("append");
        append_entry(&history, &recipient, &second).expect("append");
        fs::write(history.join("notes.txt"), "ignored").expect("foreign file");
        let mut file = OpenOptions::new()
            .append(true)
            .open(history.join("2026-10.log"))
            .expect("open");
        file.write_all(b"zz-not-hex\n").expect("damage");

        let raw = fs::read_to_string(history.join("2026-10.log")).expect("raw");
        assert!(
            !raw.contains("uname"),
            "entries must not be stored in clear"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = |path: &Path| fs::metadata(path).expect("metadata").mode() & 0o777;
            assert_eq!(mode(&history.join("2026-10.log")), 0o600);
            assert_eq!(mode(&config.join(IDENTITY_FILE)), 0o600);
            assert_eq!(mode(&history), 0o700);
        }

        assert!(unlock(&config, SecretString::from("wrong".to_owned())).is_err());
        let identity =
            unlock(&config, SecretString::from("correct horse".to_owned())).expect("unlock");
        let (entries, skipped) = read_entries(&history, &identity).expect("read");
        assert_eq!(entries, vec![second, first], "sorted oldest first");
        assert_eq!(skipped, 1);
        fs::remove_dir_all(&config).ok();
        fs::remove_dir_all(history.parent().expect("parent")).ok();
    }

    #[test]
    fn passphrase_line_strips_only_the_line_end() {
        let mut input: &[u8] = b" pass word \r\nnext\n";
        let passphrase = read_passphrase_line(&mut input).expect("read");
        assert_eq!(passphrase.expose_secret(), " pass word ");
    }
}
