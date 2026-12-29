use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const GROUPED_FIELDS: &str = "porth-v4";
const GROUPED_ARGS: &str = "porth-v5";
const VERSION_ARGS: &str = "porth-v1";
const VERSION_FIELDS: &str = "porth-v2";
const VERSION_NAMED_ARGS: &str = "porth-v3";

/// Structured connection fields collected by the TUI "add" form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fields {
    pub(crate) host: String,
    pub(crate) user: Option<String>,
    pub(crate) port: Option<u16>,
    pub(crate) identity: Option<OsString>,
}

impl Fields {
    pub(crate) fn target(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Options shared by `ssh` argv and the `rsync -e` remote shell.
    fn option_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if let Some(port) = self.port {
            args.push("-p".into());
            args.push(port.to_string().into());
        }
        if let Some(identity) = &self.identity {
            args.push("-i".into());
            args.push(identity.clone());
        }
        args
    }

    pub(crate) fn ssh_argv(&self) -> Vec<OsString> {
        let mut argv = self.option_args();
        argv.push(self.target().into());
        argv
    }
}

/// The stored form of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Connection {
    /// `porth-v1`: the raw ssh argument vector recorded after authentication.
    Args(Vec<OsString>),
    /// `porth-v2`: structured fields entered through the TUI.
    Fields(Fields),
}

impl Connection {
    /// Argument vector passed to `ssh` (after the implicit `-v`).
    pub(crate) fn ssh_argv(&self) -> Vec<OsString> {
        match self {
            Self::Args(args) => args.clone(),
            Self::Fields(fields) => fields.ssh_argv(),
        }
    }

    /// Best-effort normalized view used by the TUI for rsync defaults.
    pub(crate) fn parsed(&self) -> ParsedArgs {
        match self {
            Self::Args(args) => parse_ssh_args(args),
            Self::Fields(fields) => ParsedArgs {
                target: Some(fields.target().into()),
                port: fields.port,
                identity: fields.identity.clone(),
            },
        }
    }
}

/// Connection facts recovered from a raw ssh argument vector.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ParsedArgs {
    /// `user@host` or `host`, ready for `rsync <target>:<path>`.
    pub(crate) target: Option<OsString>,
    pub(crate) port: Option<u16>,
    pub(crate) identity: Option<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
    pub(crate) group: String,
    pub(crate) connection: Connection,
}

impl Record {
    pub(crate) fn ssh_argv(&self) -> Vec<OsString> {
        self.connection.ssh_argv()
    }

    /// One-line summary used by the TUI list and `porth list`.
    pub(crate) fn describe(&self) -> String {
        self.connection
            .ssh_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Display name: the saved name, or the ssh target, or the raw arguments.
    pub(crate) fn label(&self) -> String {
        if let Some(name) = &self.name {
            return name.clone();
        }
        if let Some(target) = self.connection.parsed().target {
            return target.to_string_lossy().into_owned();
        }
        self.describe()
    }
}

pub(crate) fn connection_dir() -> Result<PathBuf, String> {
    let base = if let Some(path) = env::var_os("XDG_DATA_HOME") {
        PathBuf::from(path)
    } else {
        let home = env::var_os("HOME").ok_or_else(|| {
            "neither XDG_DATA_HOME nor HOME is set; cannot locate data directory".to_owned()
        })?;
        PathBuf::from(home).join(".local/share")
    };
    Ok(base.join("porth/connections"))
}

pub(crate) fn list_records(directory: &Path) -> Result<Vec<Record>, String> {
    if !directory.exists() {
        return Ok(Vec::new());
    }
    let mut paths = fs::read_dir(directory)
        .map_err(|error| format!("failed to read {}: {error}", directory.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension() == Some(OsStr::new("record")))
        .collect::<Vec<_>>();
    paths.sort();

    paths
        .iter()
        .filter_map(|path| path.file_stem().and_then(OsStr::to_str))
        .map(|id| {
            let mut record = read_record(directory, id)?;
            record.id = id.to_owned();
            Ok(record)
        })
        .collect()
}

/// Records whose saved display name equals `name` exactly; unnamed records
/// never match. There is no case folding or substring matching.
pub(crate) fn find_by_name(directory: &Path, name: &str) -> Result<Vec<Record>, String> {
    Ok(list_records(directory)?
        .into_iter()
        .filter(|record| record.name.as_deref() == Some(name))
        .collect())
}

pub(crate) fn read_record(directory: &Path, id: &str) -> Result<Record, String> {
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("connection id must contain only decimal digits".into());
    }
    let path = directory.join(format!("{id}.record"));
    let file =
        File::open(&path).map_err(|error| format!("failed to open connection {id}: {error}"))?;
    let mut lines = BufReader::new(file).lines();
    let version = match lines.next().transpose() {
        Ok(Some(version)) => version,
        Ok(None) => return Err(format!("connection {id} is empty")),
        Err(error) => return Err(format!("failed to read connection {id}: {error}")),
    };

    let read_hex = |line: Option<Result<String, io::Error>>| -> Result<Vec<u8>, String> {
        let line = line
            .transpose()
            .map_err(|error| format!("failed to read connection {id}: {error}"))?
            .unwrap_or_default();
        hex_decode(&line)
    };

    let group = if matches!(version.as_str(), GROUPED_FIELDS | GROUPED_ARGS) {
        let raw = lines
            .next()
            .ok_or_else(|| format!("connection {id} is missing its group"))?;
        let group = String::from_utf8(read_hex(Some(raw))?)
            .map_err(|_| format!("connection {id} has a non UTF-8 group"))?;
        if group.chars().any(char::is_control) {
            return Err(format!("connection {id} has an invalid group"));
        }
        group
    } else {
        String::new()
    };

    match version.as_str() {
        VERSION_ARGS => {
            let args = lines
                .map(|line| {
                    let line =
                        line.map_err(|error| format!("failed to read connection {id}: {error}"))?;
                    Ok(os_string(hex_decode(&line)?))
                })
                .collect::<Result<Vec<OsString>, String>>()?;
            Ok(Record {
                id: id.to_owned(),
                group,
                name: None,
                connection: Connection::Args(args),
            })
        }
        VERSION_FIELDS | GROUPED_FIELDS => {
            let name = os_string(read_hex(lines.next())?)
                .to_string_lossy()
                .into_owned();
            let host = os_string(read_hex(lines.next())?)
                .to_string_lossy()
                .into_owned();
            let user = os_string(read_hex(lines.next())?)
                .to_string_lossy()
                .into_owned();
            let port = os_string(read_hex(lines.next())?)
                .to_string_lossy()
                .into_owned();
            let identity = os_string(read_hex(lines.next())?);
            if lines.next().is_some() {
                return Err(format!("connection {id} has unexpected extra fields"));
            }
            if host.is_empty() {
                return Err(format!("connection {id} has an empty host"));
            }
            let port = if port.is_empty() {
                None
            } else {
                Some(
                    port.parse::<u16>()
                        .map_err(|_| format!("connection {id} has an invalid port"))?,
                )
            };
            Ok(Record {
                id: id.to_owned(),
                group,
                name: (!name.is_empty()).then_some(name),
                connection: Connection::Fields(Fields {
                    host,
                    user: (!user.is_empty()).then_some(user),
                    port,
                    identity: (!identity.is_empty()).then_some(identity),
                }),
            })
        }
        VERSION_NAMED_ARGS | GROUPED_ARGS => {
            let name_line = lines
                .next()
                .ok_or_else(|| format!("connection {id} is missing its name line"))?
                .map_err(|error| format!("failed to read connection {id}: {error}"))?;
            let name = String::from_utf8(hex_decode(&name_line)?)
                .map_err(|_| format!("connection {id} has a non UTF-8 name"))?;
            let args = lines
                .map(|line| {
                    let line =
                        line.map_err(|error| format!("failed to read connection {id}: {error}"))?;
                    Ok(os_string(hex_decode(&line)?))
                })
                .collect::<Result<Vec<OsString>, String>>()?;
            if args.is_empty() {
                return Err(format!("connection {id} has no arguments"));
            }
            Ok(Record {
                id: id.to_owned(),
                group,
                name: (!name.is_empty()).then_some(name),
                connection: Connection::Args(args),
            })
        }
        _ => Err(format!("connection {id} has an unsupported format")),
    }
}

/// Save raw ssh arguments, named when `name` is set (`porth-v3`) and plain
/// (`porth-v1`) otherwise. Used by `porth [--name=<name>] ssh`.
pub(crate) fn save_args_named(name: Option<&str>, args: &[OsString]) -> Result<String, String> {
    let directory = prepare_dir()?;
    match name {
        Some(name) => save_named_args_in(&directory, name, args),
        None => save_args_in(&directory, args),
    }
}

/// Save structured fields (`porth-v2`). Used by the TUI add flow.
pub(crate) fn save_fields(name: &str, group: &str, fields: &Fields) -> Result<String, String> {
    save_fields_in(&prepare_dir()?, name, group, fields)
}

pub(crate) fn save_args_in(directory: &Path, args: &[OsString]) -> Result<String, String> {
    write_record(directory, VERSION_ARGS, &encode_all(args.iter().cloned()))
}

/// Save named raw ssh arguments (`porth-v3`). The name line is always written
/// (empty hex encodes `None`) and at least one argv line is required.
pub(crate) fn save_named_args_in(
    directory: &Path,
    name: &str,
    args: &[OsString],
) -> Result<String, String> {
    if args.is_empty() {
        return Err("cannot save an empty argument vector".into());
    }
    let mut lines = Vec::with_capacity(args.len() + 1);
    lines.push(hex_encode(name.as_bytes()));
    lines.extend(encode_all(args.iter().cloned()));
    write_record(directory, VERSION_NAMED_ARGS, &lines)
}

pub(crate) fn save_fields_in(
    directory: &Path,
    name: &str,
    group: &str,
    fields: &Fields,
) -> Result<String, String> {
    let (version, lines) = fields_lines(name, group, fields);
    write_record(directory, version, &lines)
}

// Grouped formats prepend one hex line so the group can never become an SSH argument.
fn grouped(
    group: &str,
    mut lines: Vec<String>,
    plain: &'static str,
    with_group: &'static str,
) -> (&'static str, Vec<String>) {
    if group.is_empty() {
        return (plain, lines);
    }
    lines.insert(0, hex_encode(group.as_bytes()));
    (with_group, lines)
}

fn fields_lines(name: &str, group: &str, fields: &Fields) -> (&'static str, Vec<String>) {
    let port = fields.port.map(|port| port.to_string()).unwrap_or_default();
    let lines = [
        OsString::from(name),
        OsString::from(&fields.host),
        fields.user.clone().unwrap_or_default().into(),
        OsString::from(port),
        fields.identity.clone().unwrap_or_default(),
    ];
    grouped(
        group,
        encode_all(lines.into_iter()),
        VERSION_FIELDS,
        GROUPED_FIELDS,
    )
}

/// Replace `<id>.record` in place, keeping the id. The on-disk record is
/// re-read and compared with `expected` first (compare-before-save); a
/// mismatch aborts the write and leaves the old record untouched.
///
/// The write goes through a unique tmp file, a file sync, an atomic rename,
/// and a directory fsync. `Ok(Some(_))` means the rename succeeded but the
/// directory sync failed: the change is applied but its durability is not
/// confirmed. `Err` means the old record is unchanged.
pub(crate) fn overwrite_record(
    directory: &Path,
    id: &str,
    expected: &Record,
    name: Option<&str>,
    group: &str,
    connection: &Connection,
) -> Result<Option<String>, String> {
    let current = read_record(directory, id)?;
    if &current != expected {
        return Err(format!(
            "connection {id} changed on disk; the edit was not saved"
        ));
    }

    let name = name.unwrap_or_default();
    let (version, lines) = match connection {
        Connection::Args(args) => {
            if args.is_empty() {
                return Err("cannot save an empty argument vector".into());
            }
            let mut lines = Vec::with_capacity(args.len() + 1);
            lines.push(hex_encode(name.as_bytes()));
            lines.extend(encode_all(args.iter().cloned()));
            grouped(group, lines, VERSION_NAMED_ARGS, GROUPED_ARGS)
        }
        Connection::Fields(fields) => fields_lines(name, group, fields),
    };

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))?
        .as_nanos();
    let tmp = directory.join(format!(".{id}.{nonce}.tmp"));
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&tmp)
            .map_err(|error| format!("failed to create {}: {error}", tmp.display()))?;
        let result = file
            .write_all(version.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| {
                for line in &lines {
                    file.write_all(line.as_bytes())?;
                    file.write_all(b"\n")?;
                }
                file.sync_all()
            });
        if let Err(error) = result {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to write {}: {error}", tmp.display()));
        }
    }
    fs::rename(&tmp, directory.join(format!("{id}.record")))
        .map_err(|error| format!("failed to replace connection {id}: {error}"))?;
    match File::open(directory).and_then(|dir| dir.sync_all()) {
        Ok(()) => Ok(None),
        Err(error) => Ok(Some(format!(
            "saved, but the directory could not be synced: {error}"
        ))),
    }
}

/// Delete `<id>.record` and nothing else in `directory`. `id` must be a
/// non-empty string of ASCII digits. SSH keys, config, and logs are not
/// touched because this never looks outside that one file.
///
/// `Ok(Some(_))` means the file is gone but the directory sync failed, the
/// same outcome as `overwrite_record` after a successful rename. `Err` means
/// the file was not removed.
pub(crate) fn remove_record(directory: &Path, id: &str) -> Result<Option<String>, String> {
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("connection id must contain only decimal digits".into());
    }
    let path = directory.join(format!("{id}.record"));
    fs::remove_file(&path).map_err(|error| format!("failed to remove connection {id}: {error}"))?;
    match File::open(directory).and_then(|dir| dir.sync_all()) {
        Ok(()) => Ok(None),
        Err(error) => Ok(Some(format!(
            "removed, but the directory could not be synced: {error}"
        ))),
    }
}

fn prepare_dir() -> Result<PathBuf, String> {
    let directory = connection_dir()?;
    fs::create_dir_all(&directory)
        .map_err(|error| format!("failed to create {}: {error}", directory.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("failed to secure {}: {error}", directory.display()))?;
    Ok(directory)
}

fn encode_all(lines: impl Iterator<Item = OsString>) -> Vec<String> {
    lines.map(|value| hex_encode(os_bytes(&value))).collect()
}

fn write_record(directory: &Path, version: &str, lines: &[String]) -> Result<String, String> {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))?
        .as_nanos()
        .to_string();
    let path = directory.join(format!("{id}.record"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&path)
        .map_err(|error| format!("failed to create {}: {error}", path.display()))?;
    file.write_all(version.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| {
            for line in lines {
                file.write_all(line.as_bytes())?;
                file.write_all(b"\n")?;
            }
            file.sync_all()
        })
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    Ok(id)
}

/// Recover target/port/identity from a raw ssh argv for TUI display and rsync.
///
/// Heuristic: the first positional argument is the destination; ssh options
/// that take a value are skipped so their values are not mistaken for it.
pub(crate) fn parse_ssh_args(args: &[OsString]) -> ParsedArgs {
    const OPTIONS_WITH_VALUE: &[u8] = b"BbcDEeFIiJLlmOopQRSUwW";

    let mut parsed = ParsedArgs::default();
    let mut user = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy();
        index += 1;
        if arg == "--" {
            break;
        }
        let Some(option) = arg.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
            parsed.target = Some(apply_user(&args[index - 1], &user));
            return parsed;
        };
        let flag = option.as_bytes()[0];
        if !OPTIONS_WITH_VALUE.contains(&flag) {
            continue;
        }
        let value = if option.len() > 1 {
            option[1..].to_owned()
        } else {
            let Some(next) = args.get(index) else { break };
            index += 1;
            next.to_string_lossy().into_owned()
        };
        match flag {
            b'p' => parsed.port = value.parse().ok(),
            b'i' => parsed.identity = Some(value.into()),
            b'l' => user = Some(value),
            b'o' => apply_config_option(&mut parsed, &mut user, &value),
            _ => {}
        }
    }
    // `--` or end of options: the next argument is the destination.
    if let Some(destination) = args.get(index) {
        parsed.target = Some(apply_user(destination, &user));
    }
    parsed
}

fn apply_user(destination: &OsString, user: &Option<String>) -> OsString {
    let destination = destination.to_string_lossy();
    match user {
        Some(user) if !destination.contains('@') => format!("{user}@{destination}").into(),
        _ => destination.into_owned().into(),
    }
}

fn apply_config_option(parsed: &mut ParsedArgs, user: &mut Option<String>, option: &str) {
    let (key, value) = option
        .split_once('=')
        .or_else(|| option.split_once(char::is_whitespace))
        .map(|(key, value)| (key.trim(), value.trim()))
        .unwrap_or_default();
    match key.to_ascii_lowercase().as_str() {
        "port" => parsed.port = value.parse().ok(),
        "user" => *user = Some(value.to_owned()),
        "identityfile" => parsed.identity = Some(value.into()),
        _ => {}
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(crate) fn hex_decode(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("saved argument has invalid hex length".into());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = hex_digit(pair[0])?;
            let low = hex_digit(pair[1])?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_digit(value: u8) -> Result<u8, String> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err("saved argument contains invalid hex".into()),
    }
}

#[cfg(unix)]
pub(crate) fn os_bytes(value: &OsStr) -> &[u8] {
    value.as_bytes()
}

#[cfg(not(unix))]
pub(crate) fn os_bytes(value: &OsStr) -> &[u8] {
    value.to_str().unwrap_or_default().as_bytes()
}

#[cfg(unix)]
pub(crate) fn os_string(value: Vec<u8>) -> OsString {
    OsString::from_vec(value)
}

#[cfg(not(unix))]
pub(crate) fn os_string(value: Vec<u8>) -> OsString {
    String::from_utf8_lossy(&value).into_owned().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let unique = format!(
            "porth-record-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let path = env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn fields() -> Fields {
        Fields {
            host: "example.test".into(),
            user: Some("deploy".into()),
            port: Some(2222),
            identity: Some("~/.ssh/id_ed25519".into()),
        }
    }

    #[test]
    fn v2_roundtrip_preserves_fields_and_name() {
        let dir = temp_dir();
        let id = save_fields_in(&dir, "web", "", &fields()).expect("save");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name.as_deref(), Some("web"));
        assert_eq!(
            record.connection,
            Connection::Fields(fields()),
            "fields must roundtrip"
        );
        assert_eq!(
            record.ssh_argv(),
            vec![
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("-i"),
                OsString::from("~/.ssh/id_ed25519"),
                OsString::from("deploy@example.test"),
            ]
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v2_optional_fields_may_be_empty() {
        let dir = temp_dir();
        let minimal = Fields {
            host: "example.test".into(),
            user: None,
            port: None,
            identity: None,
        };
        let id = save_fields_in(&dir, "", "", &minimal).expect("save");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name, None);
        assert_eq!(record.connection, Connection::Fields(minimal));
        assert_eq!(
            record.ssh_argv(),
            vec![OsString::from("example.test")],
            "bare host only"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v1_roundtrip_preserves_raw_argv() {
        let dir = temp_dir();
        let args = vec![
            OsString::from("-o"),
            OsString::from("StrictHostKeyChecking=no"),
            OsString::from("user@host"),
            OsString::from("echo a b"),
        ];
        let id = save_args_in(&dir, &args).expect("save");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name, None);
        assert_eq!(record.ssh_argv(), args);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v3_roundtrip_preserves_name_and_raw_argv() {
        let dir = temp_dir();
        let args = vec![
            OsString::from("-p"),
            OsString::from("2222"),
            OsString::from("u@h"),
            OsString::from("echo hi"),
        ];
        let id = save_named_args_in(&dir, "web", &args).expect("save");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name.as_deref(), Some("web"));
        assert_eq!(record.ssh_argv(), args);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v3_requires_a_name_line_and_one_argument() {
        let dir = temp_dir();
        // Missing name line entirely.
        fs::write(dir.join("1.record"), "porth-v3\n").expect("write");
        assert!(read_record(&dir, "1").is_err());
        // Name line present but no argv line.
        fs::write(dir.join("2.record"), "porth-v3\n\n").expect("write");
        assert!(read_record(&dir, "2").is_err());
        // An empty name line plus one argument is a valid unnamed record.
        let arg = hex_encode(b"host");
        fs::write(dir.join("3.record"), format!("porth-v3\n\n{arg}\n")).expect("write");
        let record = read_record(&dir, "3").expect("read");
        assert_eq!(record.name, None);
        assert_eq!(record.ssh_argv(), vec![OsString::from("host")]);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn overwrite_replaces_the_same_id_and_upgrades_v1_to_v3() {
        let dir = temp_dir();
        let id = save_args_in(&dir, &[OsString::from("old@host")]).expect("save");
        let original = read_record(&dir, &id).expect("read");
        overwrite_record(
            &dir,
            &id,
            &original,
            Some("renamed"),
            "",
            &Connection::Args(vec![
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("new@host"),
            ]),
        )
        .expect("overwrite");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name.as_deref(), Some("renamed"));
        assert_eq!(
            record.ssh_argv(),
            vec![
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("new@host")
            ]
        );
        assert_eq!(
            fs::read_to_string(dir.join(format!("{id}.record")))
                .expect("record file")
                .lines()
                .next(),
            Some("porth-v3"),
            "editing a v1 record writes v3"
        );
        let leftover: Vec<_> = fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover.is_empty(), "no tmp files may linger");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn overwrite_fields_keeps_v2_and_the_id() {
        let dir = temp_dir();
        let id = save_fields_in(&dir, "web", "", &fields()).expect("save");
        let original = read_record(&dir, &id).expect("read");
        let mut updated = fields();
        updated.port = Some(22);
        overwrite_record(
            &dir,
            &id,
            &original,
            None,
            "",
            &Connection::Fields(updated.clone()),
        )
        .expect("overwrite");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(record.name, None);
        assert_eq!(record.connection, Connection::Fields(updated));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn overwrite_refuses_when_the_record_changed() {
        let dir = temp_dir();
        let id = save_args_in(&dir, &[OsString::from("host")]).expect("save");
        let snapshot = read_record(&dir, &id).expect("read");
        // A concurrent write replaces the record underneath the edit.
        save_args_in(&dir, &[OsString::from("other")]).expect("noise");
        fs::write(
            dir.join(format!("{id}.record")),
            format!("porth-v1\n{}\n", hex_encode(b"changed")),
        )
        .expect("concurrent write");
        let result = overwrite_record(
            &dir,
            &id,
            &snapshot,
            None,
            "",
            &Connection::Args(vec![OsString::from("edit")]),
        );
        assert!(result.is_err(), "changed records must not be overwritten");
        let record = read_record(&dir, &id).expect("read");
        assert_eq!(
            record.ssh_argv(),
            vec![OsString::from("changed")],
            "the on-disk record survives a refused overwrite"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v2_rejects_invalid_port() {
        let dir = temp_dir();
        let path = dir.join("1.record");
        let encode = |s: &str| hex_encode(s.as_bytes());
        fs::write(
            &path,
            format!(
                "porth-v2\n{}\n{}\n{}\n{}\n\n",
                encode("web"),
                encode("example.test"),
                encode("deploy"),
                encode("not-a-port"),
            ),
        )
        .expect("write fixture");
        assert!(read_record(&dir, "1").is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn group_round_trip_and_clear_preserves_ssh() {
        let dir = temp_dir();
        let id = save_fields_in(&dir, "web", "案件 A", &fields()).unwrap();
        let original = read_record(&dir, &id).unwrap();
        assert_eq!(original.group, "案件 A");
        let args = Connection::Args(original.ssh_argv());
        overwrite_record(&dir, &id, &original, Some("web"), "B", &args).unwrap();
        let edited = read_record(&dir, &id).unwrap();
        assert_eq!(edited.group, "B");
        assert_eq!(edited.ssh_argv(), original.ssh_argv());
        overwrite_record(&dir, &id, &edited, Some("web"), "", &args).unwrap();
        assert_eq!(read_record(&dir, &id).unwrap().group, "");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let dir = temp_dir();
        fs::write(dir.join("7.record"), "porth-v9\n").expect("write fixture");
        assert!(read_record(&dir, "7").is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn non_digit_ids_are_rejected() {
        let dir = temp_dir();
        for id in ["", "../etc", "abc", "1x"] {
            assert!(read_record(&dir, id).is_err(), "id {id:?}");
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_records_sorts_by_id_and_skips_foreign_files() {
        let dir = temp_dir();
        fs::write(dir.join("note.txt"), "ignored").expect("write foreign file");
        save_args_in(&dir, &[OsString::from("first@host")]).expect("save first");
        save_args_in(&dir, &[OsString::from("second@host")]).expect("save second");
        let records = list_records(&dir).expect("list");
        assert_eq!(records.len(), 2);
        assert!(records[0].id < records[1].id);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn find_by_name_matches_only_exact_saved_names() {
        let dir = temp_dir();
        save_named_args_in(&dir, "web", &[OsString::from("a.test")]).expect("save");
        save_named_args_in(&dir, "web", &[OsString::from("b.test")]).expect("save dup");
        save_named_args_in(&dir, "Web", &[OsString::from("c.test")]).expect("save case");
        save_args_in(&dir, &[OsString::from("d.test")]).expect("save unnamed");
        assert_eq!(find_by_name(&dir, "web").expect("find").len(), 2);
        assert_eq!(find_by_name(&dir, "Web").expect("find").len(), 1);
        assert!(find_by_name(&dir, "we").expect("find").is_empty());
        assert!(find_by_name(&dir, "").expect("find").is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_ssh_args_finds_destination_port_and_identity() {
        let args = vec![
            OsString::from("-p"),
            OsString::from("2222"),
            OsString::from("-i"),
            OsString::from("/keys/id file"),
            OsString::from("-4"),
            OsString::from("user@host"),
            OsString::from("echo"),
            OsString::from("hi"),
        ];
        let parsed = parse_ssh_args(&args);
        assert_eq!(parsed.target, Some("user@host".into()));
        assert_eq!(parsed.port, Some(2222));
        assert_eq!(parsed.identity, Some("/keys/id file".into()));
    }

    #[test]
    fn parse_ssh_args_handles_joined_and_config_options() {
        let args = vec![
            OsString::from("-p2200"),
            OsString::from("-o"),
            OsString::from("User=deploy"),
            OsString::from("-oIdentityFile=/id"),
            OsString::from("host"),
        ];
        let parsed = parse_ssh_args(&args);
        assert_eq!(parsed.port, Some(2200));
        assert_eq!(parsed.identity, Some("/id".into()));
        assert_eq!(
            parsed.target,
            Some("deploy@host".into()),
            "-o User/-l must qualify a bare host"
        );
    }

    #[test]
    fn parse_ssh_args_stops_at_double_dash() {
        let args = vec![
            OsString::from("-v"),
            OsString::from("--"),
            OsString::from("host"),
        ];
        assert_eq!(parse_ssh_args(&args).target, Some("host".into()));
    }

    #[test]
    fn parse_ssh_args_without_destination() {
        let args = vec![OsString::from("-p"), OsString::from("22")];
        assert_eq!(parse_ssh_args(&args).target, None);
    }

    #[test]
    fn remove_record_deletes_only_that_record_file() {
        let dir = temp_dir();
        let id = save_args_in(&dir, &[OsString::from("gone@host")]).expect("save");
        let kept = save_args_in(&dir, &[OsString::from("stay@host")]).expect("save");
        fs::write(dir.join("note.txt"), "keep").expect("foreign");
        fs::write(dir.join(format!("{id}.key")), "key").expect("sibling");
        assert!(remove_record(&dir, &id).expect("remove").is_none());
        assert!(!dir.join(format!("{id}.record")).exists());
        assert!(dir.join(format!("{kept}.record")).exists());
        assert_eq!(fs::read_to_string(dir.join("note.txt")).unwrap(), "keep");
        assert!(dir.join(format!("{id}.key")).exists());
        for bad in ["", "abc", "../1", "1x"] {
            assert!(remove_record(&dir, bad).is_err(), "{bad:?}");
        }
        assert!(dir.join(format!("{kept}.record")).exists());
        fs::remove_dir_all(&dir).ok();
    }
}
