use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal, Stdout};
use std::path::{Path, PathBuf};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

use crate::probe;
use crate::record::{self, Connection, Fields, ParsedArgs, Record, os_bytes, os_string};
use crate::sshargv::{self, Analysis};
use crate::{
    argescape, args_contain_secret, execute_ssh, find_in_path, resolve_ssh, run_inherited,
    session_argv,
};

const LIST_HELP: &str =
    "up/down move· / search· enter ssh· r rsync· a add· e edit· d delete· q quit";
const SEARCH_HELP: &str = "type to filter · up/down move · enter apply · esc cancel";
const FORM_HELP: &str =
    "tab/down next · up previous · left/right cursor/choice · enter submit · esc cancel";
const EDIT_SELECT_HELP: &str =
    "j/k move · i/enter edit · o insert · d delete · J/K move line · s save · esc cancel";
const EDIT_LINE_HELP: &str = "enter commit · esc discard · ^x escape mode";

pub(crate) fn run() -> Result<i32, String> {
    if !io::stdout().is_terminal() {
        return Err("porth tui requires a terminal".into());
    }
    let directory = record::connection_dir()?;
    let records = record::list_records(&directory)?;
    let ssh = resolve_ssh()?;

    install_panic_hook();
    let mut session = Session::enter()?;
    let result = session.run_loop(App {
        directory,
        ssh,
        records,
        selected: 0,
        search: None,
        mode: Mode::List,
        notice: None,
    });
    result.map(|()| 0)
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        previous(info);
    }));
}

/// Terminal lifetime guard: restores raw mode and the alternate screen on
/// drop, and can be suspended around foreground child processes.
struct Session {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    active: bool,
}

impl Session {
    fn enter() -> Result<Self, String> {
        enable_raw_mode()
            .map_err(|error| format!("failed to enable raw mode (is this a terminal?): {error}"))?;
        match Self::init() {
            Ok(terminal) => Ok(Self {
                terminal,
                active: true,
            }),
            Err(error) => {
                let _ = disable_raw_mode();
                Err(error)
            }
        }
    }

    fn init() -> Result<Terminal<CrosstermBackend<Stdout>>, String> {
        execute!(io::stdout(), EnterAlternateScreen)
            .map_err(|error| format!("failed to enter alternate screen: {error}"))?;
        Terminal::new(CrosstermBackend::new(io::stdout()))
            .map_err(|error| format!("failed to initialize the terminal: {error}"))
    }

    fn suspend(&mut self) {
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = disable_raw_mode();
        self.active = false;
    }

    fn resume(&mut self) -> Result<(), String> {
        enable_raw_mode().map_err(|error| format!("failed to re-enable raw mode: {error}"))?;
        execute!(io::stdout(), EnterAlternateScreen)
            .map_err(|error| format!("failed to re-enter alternate screen: {error}"))?;
        self.terminal
            .clear()
            .map_err(|error| format!("failed to clear the terminal: {error}"))?;
        self.active = true;
        Ok(())
    }

    /// Restore the normal screen, run `job` with inherited stdio, then
    /// re-enter the TUI. The terminal is restored even when `job` fails.
    fn suspend_run(&mut self, job: impl FnOnce() -> Result<i32, String>) -> Result<i32, String> {
        self.suspend();
        let outcome = job();
        self.resume()?;
        outcome
    }

    fn run_loop(&mut self, mut app: App) -> Result<(), String> {
        loop {
            self.terminal
                .draw(|frame| draw(frame, &app))
                .map_err(|error| format!("failed to draw: {error}"))?;
            let action = match event::read()
                .map_err(|error| format!("failed to read terminal input: {error}"))?
            {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.handle_key(key),
                _ => continue,
            };
            match action {
                Action::None => {}
                Action::Quit => return Ok(()),
                Action::Ssh(index) => {
                    let argv = session_argv(&app.records[index].ssh_argv(), false);
                    let outcome = self.suspend_run(|| execute_ssh(&argv, false, None));
                    app.notice = Some(match outcome {
                        Ok(code) => format!("ssh exited with status {code}"),
                        Err(error) => format!("ssh failed: {error}"),
                    });
                }
                Action::Rsync(argv) => {
                    let outcome = match find_in_path("rsync") {
                        Ok(rsync) => self.suspend_run(|| run_inherited(&rsync, &argv)),
                        Err(error) => Err(error),
                    };
                    app.notice = Some(match outcome {
                        Ok(code) => format!("rsync exited with status {code}"),
                        Err(error) => format!("rsync failed: {error}"),
                    });
                }
                Action::Check(pending) => self.check_and_save(&mut app, *pending),
                Action::SaveEdit(pending) => self.save_edit(&mut app, *pending),
            }
        }
    }

    /// Probe the connection and only then persist it. The TUI stays on the
    /// add form when the probe or the save fails.
    fn check_and_save(&mut self, app: &mut App, mut pending: PendingAdd) {
        app.notice = Some(format!("Testing connection to {} ...", pending.fields.host));
        app.mode = Mode::Add(pending.form.clone());
        let _ = self.terminal.draw(|frame| draw(frame, app));

        match probe::probe(&app.ssh, &probe::fields_region(&pending.fields)) {
            Ok(outcome) if outcome.authenticated => {
                match record::save_fields(
                    &pending.name,
                    pending.form.fields[5].trimmed(),
                    &pending.fields,
                ) {
                    Ok(id) => {
                        app.reload();
                        app.mode = Mode::List;
                        app.notice = Some(format!("saved connection {id}"));
                    }
                    Err(error) => {
                        pending.form.error = Some(format!("connected, but save failed: {error}"));
                        app.mode = Mode::Add(pending.form);
                    }
                }
            }
            Ok(outcome) => {
                pending.form.error = Some(format!(
                    "connection check failed; not saved.\n{}",
                    outcome.stderr_tail
                ));
                app.mode = Mode::Add(pending.form);
            }
            Err(error) => {
                pending.form.error = Some(error);
                app.mode = Mode::Add(pending.form);
            }
        }
    }

    /// Persist an edit: probe only when the plan requires it, then replace
    /// the record in place through compare-before-save. The old record is
    /// always intact on failure because probing happens before any write.
    fn save_edit(&mut self, app: &mut App, pending: PendingSave) {
        let PendingSave {
            id,
            original,
            name,
            group,
            connection,
            plan,
            resume,
        } = pending;

        if let SavePlan::Probe(region) = &plan {
            app.mode = (*resume).clone();
            app.notice = Some("Testing connection ...".into());
            let _ = self.terminal.draw(|frame| draw(frame, app));
            match probe::probe(&app.ssh, region) {
                Ok(outcome) if outcome.authenticated => {}
                Ok(outcome) => {
                    app.notice = None;
                    app.mode = resume_error(
                        *resume,
                        format!(
                            "connection check failed; not saved.\n{}",
                            outcome.stderr_tail
                        ),
                    );
                    return;
                }
                Err(error) => {
                    app.notice = None;
                    app.mode = resume_error(*resume, error);
                    return;
                }
            }
        }

        match record::overwrite_record(
            &app.directory,
            &id,
            &original,
            name.as_deref(),
            &group,
            &connection,
        ) {
            Ok(warning) => {
                app.reload();
                app.select_id(&id);
                app.mode = Mode::List;
                app.notice = Some(match warning {
                    Some(warning) => format!("saved {id} ({warning})"),
                    None => format!("saved {id}"),
                });
            }
            Err(error) => {
                app.mode = resume_error(*resume, error);
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.active {
            self.suspend();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Mode {
    List,
    Add(Form),
    /// Edit a `porth-v2` (structured fields) record.
    EditFields {
        original: Record,
        form: Form,
    },
    /// Edit a `porth-v1`/`porth-v3` (raw argv) record in the line editor.
    EditArgs {
        original: Record,
        editor: ArgvEditor,
    },
    Rsync {
        index: usize,
        form: Form,
    },
    /// Safety gate before rsync starts. `y`/`enter` runs, `esc`/`n` returns to
    /// the form. Cancel is the safe default: any other key is ignored.
    Confirm {
        index: usize,
        form: Form,
        argv: Vec<OsString>,
        message: String,
        command: String,
    },
    /// Ask before saving an edit whose new argv could not be analyzed — the
    /// only "unverified save" path, and never a probe-failure bypass.
    ConfirmSave {
        pending: Box<PendingSave>,
    },
    /// Ask before deleting the selected connection. Separate from rsync
    /// `Confirm`: `y`/`enter` deletes, `esc`/`n` returns to the list.
    ConfirmRemove {
        id: String,
        label: String,
    },
}

/// A pending "add" submission: validated fields plus the form to return to.
struct PendingAdd {
    name: String,
    fields: Fields,
    form: Form,
}

/// What an edit save still has to do before writing.
#[derive(Clone, PartialEq, Eq)]
enum SavePlan {
    /// Connection parameters are unchanged (or the argv is byte-identical):
    /// save without probing — this is also the name-only path.
    Direct,
    /// The connection region changed: probe this sanitized argv first.
    Probe(Vec<OsString>),
    /// The new argv cannot be analyzed: ask before saving unverified.
    Unverified,
}

/// A pending "edit" submission: the replacement record plus the editor state
/// to return to when probing or writing fails.
#[derive(Clone, PartialEq, Eq)]
struct PendingSave {
    id: String,
    /// Snapshot taken when editing started, for compare-before-save.
    original: Record,
    name: Option<String>,
    group: String,
    connection: Connection,
    plan: SavePlan,
    resume: Box<Mode>,
}

/// What the event loop should do after a key press. Side-effectful variants
/// are executed by the session, which keeps the state machine testable.
enum Action {
    None,
    Quit,
    Ssh(usize),
    Rsync(Vec<OsString>),
    Check(Box<PendingAdd>),
    SaveEdit(Box<PendingSave>),
}

#[derive(Clone, PartialEq, Eq)]
struct Field {
    label: &'static str,
    value: String,
    cursor: usize,
    choices: Option<&'static [&'static str]>,
    choice: usize,
    required: bool,
    /// Whether the user modified this field after it was prefilled. Unedited
    /// fields write back the record's original typed value.
    edited: bool,
}

impl Field {
    fn text(label: &'static str, required: bool) -> Self {
        Self {
            label,
            value: String::new(),
            cursor: 0,
            choices: None,
            choice: 0,
            required,
            edited: false,
        }
    }

    fn choice(label: &'static str, choices: &'static [&'static str]) -> Self {
        Self {
            label,
            value: String::new(),
            cursor: 0,
            choices: Some(choices),
            choice: 0,
            required: true,
            edited: false,
        }
    }

    /// Prefill without marking the field as edited.
    fn set(&mut self, value: String) {
        self.cursor = value.len();
        self.value = value;
    }

    fn trimmed(&self) -> &str {
        self.value.trim()
    }

    fn insert(&mut self, character: char) {
        self.value.insert(self.cursor, character);
        self.cursor += character.len_utf8();
        self.edited = true;
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let previous = self.prev_boundary();
        self.value.drain(previous..self.cursor);
        self.cursor = previous;
        self.edited = true;
    }

    fn delete(&mut self) {
        if self.cursor < self.value.len() {
            let next = self.next_boundary();
            self.value.drain(self.cursor..next);
            self.edited = true;
        }
    }

    fn prev_boundary(&self) -> usize {
        self.value[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(index, _)| index)
            .unwrap_or(0)
    }

    fn next_boundary(&self) -> usize {
        self.cursor
            + self.value[self.cursor..]
                .chars()
                .next()
                .map_or(0, char::len_utf8)
    }
}

#[derive(Clone, PartialEq, Eq)]
enum FormKind {
    Add,
    Rsync { ssh: PathBuf, parsed: ParsedArgs },
}

#[derive(Clone, PartialEq, Eq)]
struct Form {
    title: &'static str,
    fields: Vec<Field>,
    focus: usize,
    error: Option<String>,
    kind: FormKind,
}

#[derive(PartialEq, Eq)]
enum FormKey {
    Handled,
    Submit,
    Cancel,
}

impl Form {
    fn add_form() -> Self {
        Self {
            title: "New SSH connection (checked before saving)",
            fields: vec![
                Field::text("Name", false),
                Field::text("Host", true),
                Field::text("User", false),
                Field::text("Port", false),
                Field::text("Identity file", false),
                Field::text("Group", false),
            ],
            focus: 0,
            error: None,
            kind: FormKind::Add,
        }
    }

    /// The fields-edit form for a `porth-v2` record, prefilled with the
    /// current values. Fields left unedited write back the original value.
    fn edit_form(record: &Record) -> Self {
        let Connection::Fields(fields) = &record.connection else {
            return Self::add_form();
        };
        let mut form = Self::add_form();
        form.title = "Edit connection (checked before saving)";
        form.fields[5].set(record.group.clone());
        form.fields[0].set(record.name.clone().unwrap_or_default());
        form.fields[1].set(fields.host.clone());
        if let Some(user) = &fields.user {
            form.fields[2].set(user.clone());
        }
        if let Some(port) = fields.port {
            form.fields[3].set(port.to_string());
        }
        if let Some(identity) = &fields.identity {
            form.fields[4].set(identity.to_string_lossy().into_owned());
        }
        form
    }

    fn rsync_form(ssh: &Path, parsed: &ParsedArgs) -> Self {
        let mut remote = Field::text("Remote (user@host)", true);
        if let Some(target) = &parsed.target {
            remote.set(target.to_string_lossy().into_owned());
        }
        Self {
            title: "rsync",
            fields: vec![
                Field::text("Local path", true),
                Field::text("Remote path", true),
                Field::choice(
                    "Direction",
                    &["push (local -> remote)", "pull (remote -> local)"],
                ),
                remote,
            ],
            focus: 0,
            error: None,
            kind: FormKind::Rsync {
                ssh: ssh.to_path_buf(),
                parsed: parsed.clone(),
            },
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> FormKey {
        match key.code {
            KeyCode::Esc => return FormKey::Cancel,
            KeyCode::Enter => return FormKey::Submit,
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % self.fields.len(),
            KeyCode::BackTab | KeyCode::Up => {
                self.focus = (self.focus + self.fields.len() - 1) % self.fields.len();
            }
            _ => {
                let field = &mut self.fields[self.focus];
                match key.code {
                    KeyCode::Char(character) if field.choices.is_some() => {
                        if character == ' ' {
                            field.choice =
                                (field.choice + 1) % field.choices.expect("choice field").len();
                            field.edited = true;
                        }
                    }
                    KeyCode::Char(character) => field.insert(character),
                    KeyCode::Backspace => field.backspace(),
                    KeyCode::Delete => field.delete(),
                    KeyCode::Left if field.choices.is_some() => {
                        let count = field.choices.expect("choice field").len();
                        field.choice = (field.choice + count - 1) % count;
                        field.edited = true;
                    }
                    KeyCode::Right if field.choices.is_some() => {
                        field.choice =
                            (field.choice + 1) % field.choices.expect("choice field").len();
                        field.edited = true;
                    }
                    KeyCode::Left => field.cursor = field.prev_boundary(),
                    KeyCode::Right => field.cursor = field.next_boundary(),
                    KeyCode::Home => field.cursor = 0,
                    KeyCode::End => field.cursor = field.value.len(),
                    _ => {}
                }
            }
        }
        FormKey::Handled
    }

    /// Extract validated `Fields` + name from the add form.
    fn connection_fields(&self) -> Result<(String, Fields), String> {
        let value = |index: usize| self.fields[index].trimmed().to_owned();
        let host = value(1);
        if host.is_empty() {
            return Err("host is required".into());
        }
        let port = parse_port(&self.fields[3])?;
        Ok((
            normalize_name(&self.fields[0].value)?.unwrap_or_default(),
            Fields {
                host,
                user: (!value(2).is_empty()).then(|| value(2)),
                port,
                identity: (!value(4).is_empty()).then(|| OsString::from(value(4))),
            },
        ))
    }

    /// Build `Fields` for an edit form: unedited fields keep the record's
    /// original typed values (so a non-UTF-8 identity path survives a name
    /// edit), edited fields are re-parsed from their text.
    fn edited_fields(&self, original: &Fields) -> Result<Fields, String> {
        let text = |index: usize| self.fields[index].trimmed();
        let host = if self.fields[1].edited {
            text(1).to_owned()
        } else {
            original.host.clone()
        };
        if host.is_empty() {
            return Err("host is required".into());
        }
        let user = if self.fields[2].edited {
            (!text(2).is_empty()).then(|| text(2).to_owned())
        } else {
            original.user.clone()
        };
        let port = if self.fields[3].edited {
            parse_port(&self.fields[3])?
        } else {
            original.port
        };
        let identity = if self.fields[4].edited {
            (!text(4).is_empty()).then(|| OsString::from(text(4)))
        } else {
            original.identity.clone()
        };
        Ok(Fields {
            host,
            user,
            port,
            identity,
        })
    }

    /// Validated rsync inputs plus the built argv. The destination check
    /// (confirm vs. run) is decided by the caller.
    fn rsync_plan(&self) -> Result<RsyncPlan, String> {
        let local = self.fields[0].trimmed().to_owned();
        let remote = self.fields[1].trimmed().to_owned();
        let target = self.fields[3].trimmed().to_owned();
        if local.is_empty() {
            return Err("local path is required".into());
        }
        if remote.is_empty() {
            return Err("remote path is required".into());
        }
        if target.is_empty() {
            return Err("remote target is required".into());
        }
        let FormKind::Rsync { ssh, parsed } = &self.kind else {
            return Err("not an rsync form".into());
        };
        let push = self.fields[2].choice == 0;
        Ok(RsyncPlan {
            argv: build_rsync_argv(ssh, parsed, &local, &remote, &target, push),
            push,
            local,
            remote,
            target,
        })
    }

    /// The command the form would currently produce, for display only.
    /// Never feed this string to a shell: execution uses argv directly.
    fn preview_command(&self) -> (String, bool) {
        match &self.kind {
            FormKind::Add => {
                let value = |index: usize| self.fields[index].trimmed();
                let host = value(1);
                let mut tokens = vec!["ssh".to_owned()];
                if !value(3).is_empty() {
                    tokens.push("-p".into());
                    tokens.push(display_quote(value(3)));
                }
                if !value(4).is_empty() {
                    tokens.push("-i".into());
                    tokens.push(display_quote(value(4)));
                }
                let target = if host.is_empty() {
                    "<host>".to_owned()
                } else if value(2).is_empty() {
                    host.to_owned()
                } else {
                    format!("{}@{host}", value(2))
                };
                tokens.push(display_quote(&target));
                (tokens.join(" "), !host.is_empty())
            }
            FormKind::Rsync { ssh, parsed } => {
                let placeholder = |index: usize, marker: &str| {
                    let value = self.fields[index].trimmed();
                    if value.is_empty() {
                        marker.to_owned()
                    } else {
                        value.to_owned()
                    }
                };
                let local = placeholder(0, "<local>");
                let remote = placeholder(1, "<remote>");
                let target = placeholder(3, "<user@host>");
                let complete = self.fields.iter().all(|field| {
                    field.choices.is_some() || !field.required || !field.trimmed().is_empty()
                });
                let remote_spec = format!("{target}:{remote}");
                let (source, destination) = if self.fields[2].choice == 0 {
                    (local, remote_spec)
                } else {
                    (remote_spec, local)
                };
                let command = [
                    "rsync".to_owned(),
                    "-a".into(),
                    "-e".into(),
                    display_quote_double(&remote_shell_string(ssh, parsed)),
                    display_quote(&source),
                    display_quote(&destination),
                ]
                .join(" ");
                (command, complete)
            }
        }
    }
}

/// Name normalization shared by the CLI and every TUI form: control
/// characters are rejected in the raw input, then the value is trimmed; an
/// empty result means `None` (a name can be cleared).
fn normalize_name(raw: &str) -> Result<Option<String>, String> {
    if raw.chars().any(char::is_control) {
        return Err("name must not contain control characters".into());
    }
    let trimmed = raw.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

fn parse_port(field: &Field) -> Result<Option<u16>, String> {
    match field.trimmed() {
        "" => Ok(None),
        raw => raw
            .parse::<u16>()
            .map(Some)
            .map_err(|_| "port must be a number between 0 and 65535".to_owned()),
    }
}

/// Everything needed to gate an rsync run: the argv plus the form values the
/// confirmation decision is based on.
struct RsyncPlan {
    argv: Vec<OsString>,
    push: bool,
    local: String,
    remote: String,
    target: String,
}

/// Whether a pull destination is safe to run without a warning.
enum PullDest {
    /// Missing path with an existing parent, or an empty directory.
    Clear,
    /// The destination is an existing file.
    OverwriteFile,
    /// The destination is a directory that already has contents.
    NonEmptyDir,
    /// The destination does not exist and its parent is missing.
    MissingParent,
}

fn pull_dest_state(local: &str) -> PullDest {
    let path = Path::new(local);
    if path.is_file() {
        return PullDest::OverwriteFile;
    }
    if path.is_dir() {
        return match fs::read_dir(path).map(|mut entries| entries.next().is_some()) {
            Ok(true) => PullDest::NonEmptyDir,
            _ => PullDest::Clear,
        };
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.exists() {
        PullDest::Clear
    } else {
        PullDest::MissingParent
    }
}

/// rsync's `-e` takes a command string that rsync passes to a shell. Every
/// argument is single-quoted so nothing is re-expanded or split.
fn shell_quote(value: &OsStr) -> String {
    format!("'{}'", value.to_string_lossy().replace('\'', r"'\''"))
}

/// The `-e` remote shell string: the resolved ssh plus port/identity options.
fn remote_shell_string(ssh: &Path, parsed: &ParsedArgs) -> String {
    let mut shell = shell_quote(ssh.as_os_str());
    if let Some(port) = parsed.port {
        shell.push_str(&format!(" '-p' '{port}'"));
    }
    if let Some(identity) = &parsed.identity {
        shell.push_str(&format!(" '-i' {}", shell_quote(identity)));
    }
    shell
}

/// Quote a value for preview display: bare when it only contains characters a
/// shell would treat literally, otherwise single-quoted so spaces and special
/// characters stay visible. Display only — never executed.
fn display_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./~-".contains(c))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

/// Wrap a value in double quotes for preview, escaping `"` `\` `$` and
/// backquotes so the argument boundary stays unambiguous. Used for rsync's
/// `-e` string, which itself contains single-quoted fragments.
fn display_quote_double(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    format!("\"{escaped}\"")
}

fn build_rsync_argv(
    ssh: &Path,
    parsed: &ParsedArgs,
    local: &str,
    remote: &str,
    target: &str,
    push: bool,
) -> Vec<OsString> {
    let shell = remote_shell_string(ssh, parsed);
    let remote_spec = format!("{target}:{remote}");
    let mut argv = vec!["-a".into(), "-e".into(), shell.into()];
    if push {
        argv.push(local.into());
        argv.push(remote_spec.into());
    } else {
        argv.push(remote_spec.into());
        argv.push(local.into());
    }
    argv
}

/// `Ok(None)` runs immediately, `Ok(Some(msg))` asks for confirmation,
/// `Err(msg)` stays in the form with a validation error.
fn rsync_risk(plan: &RsyncPlan) -> Result<Option<String>, String> {
    if plan.push {
        if !Path::new(&plan.local).exists() {
            return Err(format!("local path '{}' does not exist", plan.local));
        }
        return Ok(Some(format!(
            "push will upload '{}' to '{}:{}' on the remote host",
            plan.local, plan.target, plan.remote
        )));
    }
    match pull_dest_state(&plan.local) {
        PullDest::Clear => Ok(None),
        PullDest::OverwriteFile => Ok(Some(format!(
            "destination file '{}' exists and may be overwritten",
            plan.local
        ))),
        PullDest::NonEmptyDir => Ok(Some(format!(
            "destination directory '{}' is not empty; files may be overwritten or mixed",
            plan.local
        ))),
        PullDest::MissingParent => Err(format!(
            "parent directory of '{}' does not exist",
            plan.local
        )),
    }
}

/// What the argv line editor's key handler decided.
#[derive(PartialEq, Eq)]
enum EditorKey {
    Handled,
    Submit,
    Cancel,
}

/// Which row a line edit is writing back to.
#[derive(Clone, PartialEq, Eq)]
enum EditTarget {
    Name,
    Group,
    Arg(usize),
}

/// One row being edited: a text buffer plus whether it uses the escape
/// grammar. In escape mode the buffer decodes to arbitrary bytes on commit.
#[derive(Clone, PartialEq, Eq)]
struct LineEdit {
    target: EditTarget,
    field: Field,
    escaped: bool,
}

/// The argv line editor for `porth-v1`/`porth-v3` records: a name row plus
/// one row per argument, kept as bytes so control characters and non-UTF-8
/// arguments round-trip losslessly.
#[derive(Clone, PartialEq, Eq)]
struct ArgvEditor {
    /// Committed name text (the record's raw name until edited).
    group: String,
    name_text: String,
    name_edited: bool,
    /// One entry per argument, as raw bytes.
    lines: Vec<Vec<u8>>,
    /// `0` is the name row; `1..=lines.len()` are argument rows, followed by group.
    selected: usize,
    edit: Option<LineEdit>,
    error: Option<String>,
}

impl ArgvEditor {
    fn new(record: &Record) -> Self {
        let lines = match &record.connection {
            Connection::Args(args) => args.iter().map(|arg| os_bytes(arg).to_vec()).collect(),
            _ => Vec::new(),
        };
        Self {
            group: record.group.clone(),
            name_text: record.name.clone().unwrap_or_default(),
            name_edited: false,
            lines,
            selected: 0,
            edit: None,
            error: None,
        }
    }

    fn arg_row(&self) -> Option<usize> {
        (1..=self.lines.len())
            .contains(&self.selected)
            .then(|| self.selected - 1)
    }

    fn handle_key(&mut self, key: KeyEvent) -> EditorKey {
        match &mut self.edit {
            Some(_) => self.edit_key(key),
            None => self.select_key(key),
        }
    }

    fn select_key(&mut self, key: KeyEvent) -> EditorKey {
        self.error = None;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return EditorKey::Cancel,
            KeyCode::Char('s') => return EditorKey::Submit,
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.lines.len() + 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
            }
            KeyCode::Enter | KeyCode::Char('i') => self.begin_edit(),
            KeyCode::Char('o') => {
                let at = self.selected.min(self.lines.len());
                self.lines.insert(at, Vec::new());
                self.selected = at + 1;
                self.begin_edit();
            }
            KeyCode::Char('d') => {
                if let Some(i) = self.arg_row() {
                    self.lines.remove(i);
                    self.selected = self.selected.min(self.lines.len());
                }
            }
            KeyCode::Char('J') => {
                if let Some(i) = self.arg_row()
                    && i + 1 < self.lines.len()
                {
                    self.lines.swap(i, i + 1);
                    self.selected += 1;
                }
            }
            KeyCode::Char('K') => {
                if let Some(i) = self.arg_row()
                    && i > 0
                {
                    self.lines.swap(i, i - 1);
                    self.selected -= 1;
                }
            }
            _ => {}
        }
        EditorKey::Handled
    }

    fn begin_edit(&mut self) {
        let edit = match self.arg_row() {
            None if self.selected > 0 => LineEdit {
                target: EditTarget::Group,
                field: {
                    let mut field = Field::text("group", false);
                    field.set(self.group.clone());
                    field
                },
                escaped: false,
            },
            None => LineEdit {
                target: EditTarget::Name,
                field: {
                    let mut field = Field::text("name", false);
                    field.set(self.name_text.clone());
                    field
                },
                escaped: false,
            },
            Some(i) => {
                let bytes = &self.lines[i];
                let (text, escaped) = if argescape::is_clean(bytes) {
                    (String::from_utf8_lossy(bytes).into_owned(), false)
                } else {
                    (argescape::encode(bytes), true)
                };
                LineEdit {
                    target: EditTarget::Arg(i),
                    field: {
                        let mut field = Field::text("arg", false);
                        field.set(text);
                        field
                    },
                    escaped,
                }
            }
        };
        self.edit = Some(edit);
    }

    fn edit_key(&mut self, key: KeyEvent) -> EditorKey {
        let Some(edit) = &mut self.edit else {
            return EditorKey::Handled;
        };
        match key.code {
            KeyCode::Enter => self.commit_edit(),
            KeyCode::Esc => {
                self.edit = None;
            }
            KeyCode::Char('x') if key.modifiers == KeyModifiers::CONTROL => self.toggle_escapes(),
            KeyCode::Char(c)
                if key.modifiers == KeyModifiers::NONE || key.modifiers == KeyModifiers::SHIFT =>
            {
                edit.field.insert(c)
            }
            KeyCode::Backspace => edit.field.backspace(),
            KeyCode::Delete => edit.field.delete(),
            KeyCode::Left => edit.field.cursor = edit.field.prev_boundary(),
            KeyCode::Right => edit.field.cursor = edit.field.next_boundary(),
            KeyCode::Home => edit.field.cursor = 0,
            KeyCode::End => edit.field.cursor = edit.field.value.len(),
            _ => {}
        }
        EditorKey::Handled
    }

    /// Switch a line edit between plain text and the `\xNN` escape grammar.
    /// The switch re-encodes the current bytes; escape → plain only succeeds
    /// when the decoded bytes are clean UTF-8.
    fn toggle_escapes(&mut self) {
        let Some(edit) = &mut self.edit else {
            return;
        };
        if matches!(edit.target, EditTarget::Name | EditTarget::Group) {
            return;
        }
        if !edit.escaped {
            edit.field
                .set(argescape::encode(edit.field.value.as_bytes()));
            edit.escaped = true;
            return;
        }
        match argescape::decode(&edit.field.value) {
            Ok(bytes) if argescape::is_clean(&bytes) => {
                edit.field
                    .set(String::from_utf8(bytes).expect("clean bytes are UTF-8"));
                edit.escaped = false;
            }
            Ok(_) => self.error = Some("these bytes cannot be shown as plain text".into()),
            Err(error) => self.error = Some(error),
        }
    }

    /// Write the edited buffer back to its row. Escape-grammar violations and
    /// NUL bytes keep the input instead of discarding the edit.
    fn commit_edit(&mut self) {
        let Some(edit) = &self.edit else {
            return;
        };
        match &edit.target {
            EditTarget::Group => self.group = edit.field.trimmed().to_owned(),
            EditTarget::Name => {
                if edit.field.edited {
                    self.name_text = edit.field.value.clone();
                    self.name_edited = true;
                }
            }
            EditTarget::Arg(i) => {
                let bytes = if edit.escaped {
                    match argescape::decode(&edit.field.value) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            self.error = Some(error);
                            return;
                        }
                    }
                } else {
                    edit.field.value.as_bytes().to_vec()
                };
                if bytes.contains(&0) {
                    self.error = Some("an argument cannot contain a NUL byte".into());
                    return;
                }
                self.lines[*i] = bytes;
            }
        }
        self.error = None;
        self.edit = None;
    }

    /// The current arguments as an ssh argv, for previews and saving.
    fn argv(&self) -> Vec<OsString> {
        self.lines
            .iter()
            .map(|bytes| os_string(bytes.clone()))
            .collect()
    }

    /// One row's display text: plain when editable as text, `\xNN` escapes
    /// otherwise, `(empty)` for an empty argument.
    fn row_text(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return "(empty)".into();
        }
        if argescape::is_clean(bytes) {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        argescape::encode(bytes)
    }

    /// `ssh <argv>` for the live preview (display only, never executed).
    fn preview(&self) -> String {
        let mut command = String::from("ssh");
        for bytes in &self.lines {
            command.push(' ');
            if argescape::is_clean(bytes) && !bytes.is_empty() {
                command.push_str(&display_quote(&String::from_utf8_lossy(bytes)));
            } else {
                command.push_str(&argescape::encode(bytes));
            }
        }
        command
    }
}

/// Build the save plan for an argv edit: unchanged argv saves directly, a
/// changed connection region probes the sanitized new region, and an
/// unanalyzable new argv asks the user before saving unverified.
fn pending_from_editor(original: &Record, editor: &ArgvEditor) -> Result<PendingSave, String> {
    if editor.lines.is_empty() {
        return Err("at least one argument is required".into());
    }
    let name = if editor.name_edited {
        normalize_name(&editor.name_text)?
    } else {
        original.name.clone()
    };
    let argv = editor.argv();
    let original_argv = original.ssh_argv();
    if argv != original_argv && args_contain_secret(&argv) {
        return Err("refusing to save: an argument looks like a secret".into());
    }
    let plan = if argv == original_argv {
        SavePlan::Direct
    } else {
        match (sshargv::analyze(&original_argv), sshargv::analyze(&argv)) {
            (_, Analysis::Undetermined) => SavePlan::Unverified,
            (Analysis::Undetermined, Analysis::Determined { .. }) => probe_plan(&argv),
            (
                Analysis::Determined {
                    command_start: old, ..
                },
                Analysis::Determined {
                    command_start: new, ..
                },
            ) if original_argv[..old] == argv[..new] => SavePlan::Direct,
            _ => probe_plan(&argv),
        }
    };
    Ok(PendingSave {
        id: original.id.clone(),
        original: original.clone(),
        name,
        group: editor.group.clone(),
        connection: Connection::Args(argv),
        plan,
        resume: Box::new(Mode::EditArgs {
            original: original.clone(),
            editor: editor.clone(),
        }),
    })
}

/// Build the save plan for a fields edit: only changed fields are re-parsed,
/// and only a change to the connection fields triggers a probe.
fn pending_from_fields_form(original: &Record, form: &Form) -> Result<PendingSave, String> {
    let Connection::Fields(old_fields) = &original.connection else {
        return Err("not a fields record".into());
    };
    let fields = form.edited_fields(old_fields)?;
    let name = if form.fields[0].edited {
        normalize_name(&form.fields[0].value)?
    } else {
        original.name.clone()
    };
    let changed = fields != *old_fields;
    if changed && args_contain_secret(&fields.ssh_argv()) {
        return Err("refusing to save: an argument looks like a secret".into());
    }
    Ok(PendingSave {
        id: original.id.clone(),
        original: original.clone(),
        name,
        group: form.fields[5].trimmed().to_owned(),
        connection: Connection::Fields(fields.clone()),
        plan: if changed {
            SavePlan::Probe(probe::fields_region(&fields))
        } else {
            SavePlan::Direct
        },
        resume: Box::new(Mode::EditFields {
            original: original.clone(),
            form: form.clone(),
        }),
    })
}

fn probe_plan(argv: &[OsString]) -> SavePlan {
    match probe::args_region(argv) {
        Some(region) => SavePlan::Probe(region),
        // Unreachable: callers only probe after a Determined analysis.
        None => SavePlan::Unverified,
    }
}

/// Restore the editor the user came from, carrying the failure as its error.
fn resume_error(mode: Mode, error: String) -> Mode {
    match mode {
        Mode::EditFields { original, mut form } => {
            form.error = Some(error);
            Mode::EditFields { original, form }
        }
        Mode::EditArgs {
            original,
            mut editor,
        } => {
            editor.error = Some(error);
            Mode::EditArgs { original, editor }
        }
        other => other,
    }
}

struct App {
    directory: PathBuf,
    ssh: PathBuf,
    records: Vec<Record>,
    /// Selection index into `visible()` — the filtered view of `records`.
    selected: usize,
    /// Incremental search over the list. `Some` while a query exists or its
    /// `/` input is open; the query keeps filtering after the input closes.
    search: Option<ListSearch>,
    mode: Mode,
    notice: Option<String>,
}

/// Incremental-search state for the connection list.
#[derive(Clone, PartialEq, Eq)]
struct ListSearch {
    /// The live query: filters the row on every keystroke while `editing`,
    /// and keeps filtering the list once committed.
    query: String,
    /// `true` while the `/` input captures keystrokes.
    editing: bool,
    /// The query as it was when this editing round opened; `esc` restores it.
    before: String,
}

impl App {
    fn reload(&mut self) {
        match record::list_records(&self.directory) {
            Ok(records) => {
                self.records = records;
                self.clamp_selected();
            }
            Err(error) => self.notice = Some(format!("failed to reload connections: {error}")),
        }
    }

    /// Restore the selection to a saved record by id, when it is visible.
    fn select_id(&mut self, id: &str) {
        if let Some(position) = self
            .visible()
            .iter()
            .position(|index| self.records[*index].id == id)
        {
            self.selected = position;
        }
    }

    /// The query currently filtering the list (`""` shows every record).
    fn query(&self) -> &str {
        self.search
            .as_ref()
            .map_or("", |search| search.query.as_str())
    }

    /// Indices into `records` of the rows the list currently shows. Matching
    /// is a case-insensitive substring search over the strings a row already
    /// displays: the id, the label, and the summary.
    fn visible(&self) -> Vec<usize> {
        let needle = self.query().to_lowercase();
        if needle.is_empty() {
            return (0..self.records.len()).collect();
        }
        self.records
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                format!(
                    "{}\t{}\t{}\t{}",
                    record.id,
                    record.label(),
                    record.group,
                    record.describe()
                )
                .to_lowercase()
                .contains(&needle)
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// The `records` index of the selected visible row, if any.
    fn selected_index(&self) -> Option<usize> {
        self.visible().get(self.selected).copied()
    }

    /// Keep the selection inside the currently visible rows.
    fn clamp_selected(&mut self) {
        self.selected = self.selected.min(self.visible().len().saturating_sub(1));
    }

    fn move_selection(&mut self, forward: bool) {
        let len = self.visible().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        self.selected = if forward {
            (self.selected + 1).min(len - 1)
        } else {
            self.selected.saturating_sub(1)
        };
    }

    /// Open the `/` query input, resuming the committed query when present.
    fn open_search(&mut self) {
        match &mut self.search {
            Some(search) => {
                search.editing = true;
                search.before = search.query.clone();
            }
            None => {
                self.search = Some(ListSearch {
                    query: String::new(),
                    editing: true,
                    before: String::new(),
                });
            }
        }
    }

    /// Close the `/` input. `keep` commits the live query; `!keep` restores
    /// the query as it was when the input opened. An empty committed query
    /// drops the search state entirely.
    fn close_search(&mut self, keep: bool) {
        if let Some(search) = &mut self.search {
            if !keep {
                search.query.clone_from(&search.before);
            }
            search.editing = false;
        }
        if self
            .search
            .as_ref()
            .is_some_and(|search| search.query.is_empty())
        {
            self.search = None;
        }
        self.clamp_selected();
    }

    /// Keys while the `/` input is open: characters and backspace edit the
    /// query (the list filters live), arrows still move the selection, enter
    /// commits the query, esc restores the previous one.
    fn search_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Enter => self.close_search(true),
            KeyCode::Esc => self.close_search(false),
            KeyCode::Char(c)
                if key.modifiers == KeyModifiers::NONE || key.modifiers == KeyModifiers::SHIFT =>
            {
                if let Some(search) = &mut self.search {
                    search.query.push(c);
                }
                self.clamp_selected();
            }
            KeyCode::Backspace => {
                if let Some(search) = &mut self.search {
                    search.query.pop();
                }
                self.clamp_selected();
            }
            KeyCode::Down => self.move_selection(true),
            KeyCode::Up => self.move_selection(false),
            _ => {}
        }
        Action::None
    }

    /// Route a submitted edit: an unanalyzable argv asks for confirmation
    /// first; anything else goes straight to the save pipeline.
    fn dispatch_pending(&mut self, pending: PendingSave) -> Action {
        if matches!(pending.plan, SavePlan::Unverified) {
            self.mode = Mode::ConfirmSave {
                pending: Box::new(pending),
            };
            return Action::None;
        }
        Action::SaveEdit(Box::new(pending))
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        self.notice = None;
        match &mut self.mode {
            Mode::List => self.handle_list_key(key),
            Mode::Add(form) => match form.handle_key(key) {
                FormKey::Handled => Action::None,
                FormKey::Cancel => {
                    self.mode = Mode::List;
                    Action::None
                }
                FormKey::Submit => match form.connection_fields() {
                    Ok((name, fields)) => Action::Check(Box::new(PendingAdd {
                        name,
                        fields,
                        form: form.clone(),
                    })),
                    Err(error) => {
                        form.error = Some(error);
                        Action::None
                    }
                },
            },
            Mode::EditFields { original, form } => match form.handle_key(key) {
                FormKey::Handled => Action::None,
                FormKey::Cancel => {
                    self.mode = Mode::List;
                    Action::None
                }
                FormKey::Submit => match pending_from_fields_form(original, form) {
                    Ok(pending) => self.dispatch_pending(pending),
                    Err(error) => {
                        form.error = Some(error);
                        Action::None
                    }
                },
            },
            Mode::EditArgs { original, editor } => match editor.handle_key(key) {
                EditorKey::Handled => Action::None,
                EditorKey::Cancel => {
                    self.mode = Mode::List;
                    Action::None
                }
                EditorKey::Submit => match pending_from_editor(original, editor) {
                    Ok(pending) => self.dispatch_pending(pending),
                    Err(error) => {
                        editor.error = Some(error);
                        Action::None
                    }
                },
            },
            Mode::ConfirmSave { .. } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    if let Mode::ConfirmSave { pending } =
                        std::mem::replace(&mut self.mode, Mode::List)
                    {
                        Action::SaveEdit(pending)
                    } else {
                        Action::None
                    }
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    if let Mode::ConfirmSave { pending } =
                        std::mem::replace(&mut self.mode, Mode::List)
                    {
                        self.mode = *pending.resume;
                    }
                    Action::None
                }
                _ => Action::None,
            },
            Mode::Rsync { index, form } => match form.handle_key(key) {
                FormKey::Handled => Action::None,
                FormKey::Cancel => {
                    self.mode = Mode::List;
                    Action::None
                }
                FormKey::Submit => match form.rsync_plan() {
                    Ok(plan) => {
                        let index = *index;
                        let form = std::mem::replace(form, Form::add_form());
                        self.gate_rsync(index, form, plan)
                    }
                    Err(error) => {
                        form.error = Some(error);
                        Action::None
                    }
                },
            },
            Mode::Confirm {
                index, form, argv, ..
            } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    let argv = std::mem::take(argv);
                    self.mode = Mode::List;
                    Action::Rsync(argv)
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.mode = Mode::Rsync {
                        index: *index,
                        form: form.clone(),
                    };
                    Action::None
                }
                _ => Action::None,
            },
            Mode::ConfirmRemove { .. } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    let Mode::ConfirmRemove { id, label } =
                        std::mem::replace(&mut self.mode, Mode::List)
                    else {
                        return Action::None;
                    };
                    self.delete_confirmed(id, label);
                    Action::None
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.mode = Mode::List;
                    Action::None
                }
                _ => Action::None,
            },
        }
    }

    /// Gate an rsync plan: push always needs confirmation; pull only when the
    /// local destination already holds data. Anything else runs immediately.
    fn gate_rsync(&mut self, index: usize, mut form: Form, plan: RsyncPlan) -> Action {
        let message = match rsync_risk(&plan) {
            Err(error) => {
                form.error = Some(error);
                self.mode = Mode::Rsync { index, form };
                return Action::None;
            }
            Ok(None) => {
                self.mode = Mode::List;
                return Action::Rsync(plan.argv);
            }
            Ok(Some(message)) => message,
        };
        let (command, _) = form.preview_command();
        self.mode = Mode::Confirm {
            index,
            form,
            argv: plan.argv,
            message,
            command,
        };
        Action::None
    }

    fn handle_list_key(&mut self, key: KeyEvent) -> Action {
        if self.search.as_ref().is_some_and(|search| search.editing) {
            return self.search_key(key);
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Action::Quit,
            KeyCode::Char('/') => {
                self.open_search();
                Action::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(true);
                Action::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(false);
                Action::None
            }
            KeyCode::Enter | KeyCode::Char('s') => match self.selected_index() {
                Some(index) => Action::Ssh(index),
                None => Action::None,
            },
            KeyCode::Char('r') => {
                let Some(index) = self.selected_index() else {
                    return Action::None;
                };
                let parsed = self.records[index].connection.parsed();
                self.mode = Mode::Rsync {
                    index,
                    form: Form::rsync_form(&self.ssh, &parsed),
                };
                Action::None
            }
            KeyCode::Char('a') | KeyCode::Char('n') => {
                self.mode = Mode::Add(Form::add_form());
                Action::None
            }
            KeyCode::Char('d') => {
                let Some(index) = self.selected_index() else {
                    return Action::None;
                };
                let record = &self.records[index];
                self.mode = Mode::ConfirmRemove {
                    id: record.id.clone(),
                    label: record.label(),
                };
                Action::None
            }
            KeyCode::Char('e') => {
                let Some(index) = self.selected_index() else {
                    return Action::None;
                };
                let record = self.records[index].clone();
                self.mode = match &record.connection {
                    Connection::Fields(_) => Mode::EditFields {
                        form: Form::edit_form(&record),
                        original: record,
                    },
                    Connection::Args(_) => Mode::EditArgs {
                        editor: ArgvEditor::new(&record),
                        original: record,
                    },
                };
                Action::None
            }
            _ => Action::None,
        }
    }

    /// Delete the confirmed record, then reload. A directory-sync warning is
    /// reported the same way as an edit save: the file is already gone.
    /// On failure the confirm screen stays so cancel still works.
    fn delete_confirmed(&mut self, id: String, label: String) {
        match record::remove_record(&self.directory, &id) {
            Ok(warning) => {
                self.reload();
                if self.notice.is_none() {
                    self.notice = Some(match warning {
                        Some(warning) => format!("removed {id} ({warning})"),
                        None => format!("removed {id}"),
                    });
                }
            }
            Err(error) => {
                self.mode = Mode::ConfirmRemove { id, label };
                self.notice = Some(error);
            }
        }
    }
}

fn draw(frame: &mut ratatui::Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(area);

    let title = match &app.mode {
        Mode::List => "porth - connections",
        Mode::Add(form) | Mode::EditFields { form, .. } | Mode::Rsync { form, .. } => form.title,
        Mode::EditArgs { .. } => "edit ssh arguments",
        Mode::Confirm { .. } => "confirm rsync",
        Mode::ConfirmSave { .. } => "save without checking?",
        Mode::ConfirmRemove { .. } => "delete connection",
    };
    frame.render_widget(
        Paragraph::new(format!(" {title}")).style(Style::default().add_modifier(Modifier::BOLD)),
        chunks[0],
    );

    match &app.mode {
        Mode::List => draw_list(frame, chunks[1], app),
        Mode::Add(form) | Mode::EditFields { form, .. } | Mode::Rsync { form, .. } => {
            draw_form(frame, chunks[1], form)
        }
        Mode::EditArgs { editor, .. } => draw_editor(frame, chunks[1], editor),
        Mode::Confirm {
            message, command, ..
        } => draw_confirm(frame, chunks[1], message, command),
        Mode::ConfirmSave { pending } => draw_confirm(
            frame,
            chunks[1],
            "the arguments could not be analyzed, so this connection cannot be checked",
            &confirm_save_preview(pending),
        ),
        Mode::ConfirmRemove { label, id } => draw_remove_confirm(frame, chunks[1], label, id),
    }

    if let Some(notice) = &app.notice {
        frame.render_widget(
            Paragraph::new(notice.as_str())
                .style(Style::default().fg(Color::Yellow))
                .wrap(Wrap { trim: true }),
            chunks[2],
        );
    }

    let help = match &app.mode {
        Mode::List => match &app.search {
            Some(search) if search.editing => SEARCH_HELP,
            _ => LIST_HELP,
        },
        Mode::Add(_) | Mode::EditFields { .. } | Mode::Rsync { .. } => FORM_HELP,
        Mode::EditArgs { editor, .. } => match &editor.edit {
            Some(edit) if edit.escaped => "enter commit · esc discard · ^x plain mode",
            Some(_) => EDIT_LINE_HELP,
            None => EDIT_SELECT_HELP,
        },
        Mode::Confirm { .. } => "y/enter run · esc/n cancel",
        Mode::ConfirmSave { .. } => "y/enter save anyway · esc/n back",
        Mode::ConfirmRemove { .. } => "y/enter delete · esc/n cancel",
    };
    frame.render_widget(
        Paragraph::new(format!(" {help}")).style(Style::default().fg(Color::DarkGray)),
        chunks[3],
    );
}

fn draw_list(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    if app.records.is_empty() {
        frame.render_widget(
            Paragraph::new(" no connections yet - press 'a' to add one")
                .block(Block::default().borders(Borders::ALL).title("connections")),
            area,
        );
        return;
    }
    let block = Block::default().borders(Borders::ALL).title("connections");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    // An active search takes the bottom inner row for its `/` input.
    let (list_area, search_area) = match &app.search {
        Some(_) if inner.height > 0 => (
            Rect {
                height: inner.height - 1,
                ..inner
            },
            Some(Rect {
                y: inner.bottom() - 1,
                height: 1,
                ..inner
            }),
        ),
        _ => (inner, None),
    };
    let items = app
        .visible()
        .iter()
        .map(|&index| {
            let record = &app.records[index];
            ListItem::new(Line::from(vec![
                Span::styled(record.label(), Style::default().fg(Color::Cyan)),
                Span::raw(if record.group.is_empty() {
                    "  ".to_owned()
                } else {
                    format!("  [{}]  ", record.group)
                }),
                Span::styled(record.describe(), Style::default().fg(Color::DarkGray)),
            ]))
        })
        .collect::<Vec<_>>();
    let list = List::new(items)
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, list_area, &mut state);

    if let (Some(area), Some(search)) = (search_area, &app.search) {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("/", Style::default().fg(Color::DarkGray)),
                Span::raw(search.query.as_str()),
            ])),
            area,
        );
        if search.editing {
            frame.set_cursor_position(Position::new(
                area.x + 1 + search.query.chars().count() as u16,
                area.y,
            ));
        }
    }
}

fn draw_form(frame: &mut ratatui::Frame, area: Rect, form: &Form) {
    const LABEL_WIDTH: usize = 20;

    let block = Block::default().borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    for (index, field) in form.fields.iter().enumerate() {
        let row = Rect {
            x: inner.x,
            y: inner.y + index as u16,
            width: inner.width,
            height: 1,
        };
        if row.y >= inner.bottom() {
            break;
        }
        let focused = index == form.focus;
        let marker = if focused { "> " } else { "  " };
        let value = match &field.choices {
            Some(choices) => choices[field.choice].to_owned(),
            None => field.value.clone(),
        };
        let suffix = if field.required { "" } else { " (optional)" };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(marker, Style::default().fg(Color::Cyan)),
                Span::styled(
                    format!("{:<width$}", field.label, width = LABEL_WIDTH),
                    if focused {
                        Style::default().add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                ),
                Span::raw(value),
                Span::styled(suffix, Style::default().fg(Color::DarkGray)),
            ])),
            row,
        );
        if focused && field.choices.is_none() {
            let offset = field.value[..field.cursor].chars().count() as u16;
            frame.set_cursor_position(Position::new(
                row.x + marker.len() as u16 + LABEL_WIDTH as u16 + offset,
                row.y,
            ));
        }
    }

    // Live command preview, pinned to the bottom of the block so it stays
    // visible regardless of error length above.
    const PREVIEW_HEIGHT: u16 = 4;
    let preview_top = inner
        .bottom()
        .saturating_sub(PREVIEW_HEIGHT)
        .max(inner.y + form.fields.len() as u16 + 1);
    let (command, complete) = form.preview_command();
    let mut spans = vec![
        Span::styled("command: ", Style::default().fg(Color::DarkGray)),
        Span::styled(command, Style::default().fg(Color::Green)),
    ];
    if !complete {
        spans.push(Span::styled(
            "  (incomplete)",
            Style::default().fg(Color::DarkGray),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).wrap(Wrap { trim: false }),
        Rect {
            x: inner.x,
            y: preview_top,
            width: inner.width,
            height: inner.bottom().saturating_sub(preview_top),
        },
    );

    if let Some(error) = &form.error {
        let error_top = inner.y + form.fields.len() as u16 + 1;
        let height = preview_top.saturating_sub(error_top);
        if height > 0 && error_top < inner.bottom() {
            frame.render_widget(
                Paragraph::new(error.as_str())
                    .style(Style::default().fg(Color::Red))
                    .wrap(Wrap { trim: true }),
                Rect {
                    x: inner.x,
                    y: error_top,
                    width: inner.width,
                    height,
                },
            );
        }
    }
}

fn draw_remove_confirm(frame: &mut ratatui::Frame, area: Rect, label: &str, id: &str) {
    let block = Block::default().borders(Borders::ALL).title("confirm");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = vec![
        Line::from(Span::styled(
            label.to_owned(),
            Style::default().fg(Color::Cyan),
        )),
        Line::from(Span::styled(
            format!("id {id}"),
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "delete this connection? y/enter deletes, esc/n cancels",
            Style::default().add_modifier(Modifier::BOLD),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_confirm(frame: &mut ratatui::Frame, area: Rect, message: &str, command: &str) {
    let block = Block::default().borders(Borders::ALL).title("confirm");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = vec![
        Line::from(Span::styled(
            message.to_owned(),
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "command:",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            command.to_owned(),
            Style::default().fg(Color::Green),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "run rsync? y/enter to run, esc/n to go back",
            Style::default().add_modifier(Modifier::BOLD),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// The `ssh` preview shown on the unverified-save confirmation.
fn confirm_save_preview(pending: &PendingSave) -> String {
    let argv = pending.connection.ssh_argv();
    let mut command = String::from("ssh");
    for arg in &argv {
        command.push(' ');
        let bytes = os_bytes(arg);
        if argescape::is_clean(bytes) && !bytes.is_empty() {
            command.push_str(&display_quote(&String::from_utf8_lossy(bytes)));
        } else {
            command.push_str(&argescape::encode(bytes));
        }
    }
    command
}

/// The argv line editor: a name row plus one row per argument, with the
/// `ssh` preview pinned to the bottom like the other forms.
fn draw_editor(frame: &mut ratatui::Frame, area: Rect, editor: &ArgvEditor) {
    const LABEL_WIDTH: usize = 10;

    let block = Block::default().borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let preview_height: u16 = 2;
    let error_height = editor
        .error
        .as_ref()
        .map_or(0, |error| error.lines().count().min(4) as u16 + 1);
    let list_height = inner
        .height
        .saturating_sub(preview_height + error_height)
        .max(1) as usize;
    let total = editor.lines.len() + 2;
    let visible = total.min(list_height);
    let start = if total <= visible {
        0
    } else {
        editor
            .selected
            .saturating_sub(visible / 2)
            .min(total - visible)
    };

    for (row, index) in (start..start + visible).enumerate() {
        let y = inner.y + row as u16;
        if y >= inner.bottom() {
            break;
        }
        let selected = index == editor.selected;
        let marker = if selected { "> " } else { "  " };
        let editing = match &editor.edit {
            Some(edit) => match (&edit.target, index) {
                (EditTarget::Group, n) if n == total - 1 => Some(edit),
                (EditTarget::Name, 0) => Some(edit),
                (EditTarget::Arg(i), n) if n == i + 1 => Some(edit),
                _ => None,
            },
            None => None,
        };
        let (label, text) = if index == 0 {
            let text = match editing {
                Some(edit) => edit.field.value.clone(),
                None if editor.name_text.is_empty() => "(none)".into(),
                None => editor.name_text.clone(),
            };
            ("name".to_owned(), text)
        } else if index == total - 1 {
            let text = match editing {
                Some(edit) => edit.field.value.clone(),
                None if editor.group.is_empty() => "(none)".into(),
                None => editor.group.clone(),
            };
            ("group".to_owned(), text)
        } else {
            let arg_index = index - 1;
            let text = match editing {
                Some(edit) => edit.field.value.clone(),
                None => ArgvEditor::row_text(&editor.lines[arg_index]),
            };
            (format!("argv[{arg_index}]"), text)
        };
        let style = if selected {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(marker, Style::default().fg(Color::Cyan)),
                Span::styled(format!("{label:<LABEL_WIDTH$}"), style),
                Span::styled(text, style),
            ])),
            Rect {
                x: inner.x,
                y,
                width: inner.width,
                height: 1,
            },
        );
        if let Some(edit) = editing {
            let offset = edit.field.value[..edit.field.cursor].chars().count() as u16;
            frame.set_cursor_position(Position::new(
                inner.x + marker.len() as u16 + LABEL_WIDTH as u16 + offset,
                y,
            ));
        }
    }

    let preview_top = inner.bottom().saturating_sub(preview_height);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("command: ", Style::default().fg(Color::DarkGray)),
            Span::styled(editor.preview(), Style::default().fg(Color::Green)),
        ]))
        .wrap(Wrap { trim: false }),
        Rect {
            x: inner.x,
            y: preview_top,
            width: inner.width,
            height: preview_height,
        },
    );

    if let Some(error) = &editor.error {
        let error_top = preview_top.saturating_sub(error_height);
        if error_top >= inner.y && error_top < preview_top {
            frame.render_widget(
                Paragraph::new(error.as_str())
                    .style(Style::default().fg(Color::Red))
                    .wrap(Wrap { trim: true }),
                Rect {
                    x: inner.x,
                    y: error_top,
                    width: inner.width,
                    height: preview_top - error_top,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Connection;
    use crossterm::event::KeyModifiers;
    use ratatui::backend::TestBackend;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn fields() -> Fields {
        Fields {
            host: "example.test".into(),
            user: Some("deploy".into()),
            port: Some(2222),
            identity: Some("/keys/id".into()),
        }
    }

    fn record(name: Option<&str>, connection: Connection) -> Record {
        Record {
            group: String::new(),
            id: "1".into(),
            name: name.map(str::to_owned),
            connection,
        }
    }

    fn app(records: Vec<Record>) -> App {
        App {
            directory: PathBuf::new(),
            ssh: PathBuf::from("/usr/bin/ssh"),
            records,
            selected: 0,
            search: None,
            mode: Mode::List,
            notice: None,
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn field_editing_moves_a_byte_cursor_over_characters() {
        let mut field = Field::text("Host", true);
        for c in "hé".chars() {
            field.insert(c);
        }
        field.backspace();
        assert_eq!(field.value, "h");
        field.insert('i');
        assert_eq!(field.value, "hi");
        field.cursor = 0;
        field.delete();
        assert_eq!(field.value, "i");
    }

    #[test]
    fn list_keys_navigate_and_dispatch() {
        let mut app = app(vec![
            record(Some("a"), Connection::Fields(fields())),
            record(Some("b"), Connection::Args(vec!["x@y".into()])),
        ]);
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.selected, 1);
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.selected, 1, "selection clamps at the end");
        app.handle_key(key(KeyCode::Char('k')));
        assert_eq!(app.selected, 0);
        assert!(matches!(
            app.handle_key(key(KeyCode::Enter)),
            Action::Ssh(0)
        ));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('q'))),
            Action::Quit
        ));
    }

    #[test]
    fn empty_list_ignores_run_keys() {
        let mut app = app(vec![]);
        assert!(matches!(app.handle_key(key(KeyCode::Enter)), Action::None));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('r'))),
            Action::None
        ));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('d'))),
            Action::None
        ));
        assert!(matches!(app.mode, Mode::List));
    }

    fn named(id: &str, name: &str, args: &[&str]) -> Record {
        Record {
            group: String::new(),
            id: id.into(),
            name: Some(name.into()),
            connection: Connection::Args(args.iter().map(OsString::from).collect()),
        }
    }

    fn type_query(app: &mut App, text: &str) {
        for c in text.chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
    }

    #[test]
    fn search_filters_rows_and_runs_the_filtered_selection() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
        ]);
        app.handle_key(key(KeyCode::Char('/')));
        assert!(matches!(app.search, Some(ref s) if s.editing));
        type_query(&mut app, "db");
        assert_eq!(app.visible(), vec![1]);
        assert_eq!(app.selected, 0);
        // Enter commits the filter; the next enter runs the filtered row —
        // the action carries the record index, not the visible position.
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.search, Some(ref s) if !s.editing));
        assert!(matches!(
            app.handle_key(key(KeyCode::Enter)),
            Action::Ssh(1)
        ));
    }

    #[test]
    fn clearing_the_query_restores_every_row() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
        ]);
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "db");
        assert_eq!(app.visible(), vec![1]);
        app.handle_key(key(KeyCode::Backspace));
        app.handle_key(key(KeyCode::Backspace));
        assert_eq!(
            app.visible(),
            vec![0, 1],
            "an empty query shows every record"
        );
    }

    #[test]
    fn search_esc_restores_the_previous_query() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
        ]);
        // Cancelling a fresh input restores the unfiltered list.
        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('d')));
        app.handle_key(key(KeyCode::Esc));
        assert!(app.search.is_none());
        assert_eq!(app.visible().len(), 2);
        // A committed query survives a later cancelled edit.
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "db");
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.visible(), vec![1]);
        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('z')));
        assert!(app.visible().is_empty());
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.visible(), vec![1], "esc restores the committed query");
    }

    #[test]
    fn search_with_no_matches_keeps_actions_inert() {
        let mut app = app(vec![named("1", "web", &["web@a"])]);
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "zzz");
        app.handle_key(key(KeyCode::Enter));
        assert!(app.visible().is_empty());
        for code in [
            KeyCode::Enter,
            KeyCode::Char('e'),
            KeyCode::Char('r'),
            KeyCode::Char('d'),
            KeyCode::Down,
            KeyCode::Up,
        ] {
            assert!(
                matches!(app.handle_key(key(code)), Action::None),
                "{code:?} must do nothing on an empty filtered list"
            );
            assert!(matches!(app.mode, Mode::List));
        }
    }

    #[test]
    fn search_clamps_the_selection_into_visible_rows() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
            named("3", "cache", &["c@c"]),
        ]);
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.selected, 2);
        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('w')));
        assert_eq!(app.visible(), vec![0]);
        assert_eq!(app.selected, 0, "selection clamps to the visible rows");
    }

    #[test]
    fn filtered_edit_targets_the_visible_record() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
        ]);
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "db");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('e')));
        let Mode::EditArgs { original, .. } = &app.mode else {
            panic!("expected the argv editor for the filtered record")
        };
        assert_eq!(original.id, "2");
    }

    #[test]
    fn search_matching_is_case_insensitive() {
        let mut app = app(vec![
            named("1", "web", &["web@a"]),
            named("2", "db", &["db@b"]),
        ]);
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "WEB");
        assert_eq!(app.visible(), vec![0]);
    }

    #[test]
    fn list_screen_shows_the_search_query() {
        let mut app = app(vec![named("1", "web", &["web@a"])]);
        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('w')));
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        let text = buffer_text(&terminal);
        assert!(text.contains("/w"), "search input missing: {text}");
        assert!(
            text.contains("type to filter"),
            "search help missing: {text}"
        );
    }

    #[test]
    fn add_key_opens_and_esc_closes_the_form() {
        let mut app = app(vec![]);
        app.handle_key(key(KeyCode::Char('a')));
        assert!(matches!(app.mode, Mode::Add(_)));
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.mode, Mode::List));
    }

    #[test]
    fn add_form_requires_host_and_valid_port() {
        let mut form = Form::add_form();
        assert!(form.connection_fields().is_err(), "empty host must fail");
        form.fields[1].set("example.test".into());
        form.fields[3].set("abc".into());
        assert!(
            form.connection_fields().is_err(),
            "non-numeric port must fail"
        );
        form.fields[3].set("70000".into());
        assert!(
            form.connection_fields().is_err(),
            "out-of-range port must fail"
        );
        form.fields[3].set("2222".into());
        let (name, fields) = form.connection_fields().expect("valid");
        assert_eq!(name, "");
        assert_eq!(fields.port, Some(2222));
        assert_eq!(fields.user, None);
    }

    #[test]
    fn add_form_submit_produces_a_check_action() {
        let mut app = app(vec![]);
        app.handle_key(key(KeyCode::Char('a')));
        let Mode::Add(form) = &mut app.mode else {
            panic!("expected add form")
        };
        form.fields[1].set("example.test".into());
        match app.handle_key(key(KeyCode::Enter)) {
            Action::Check(pending) => assert_eq!(pending.fields.host, "example.test"),
            _ => panic!("expected a connection check"),
        }
    }

    #[test]
    fn rsync_push_asks_for_confirmation_then_builds_argv() {
        let mut app = app(vec![record(Some("web"), Connection::Fields(fields()))]);
        app.handle_key(key(KeyCode::Char('r')));
        let Mode::Rsync { form, .. } = &mut app.mode else {
            panic!("expected rsync form")
        };
        assert_eq!(form.fields[3].value, "deploy@example.test");
        form.fields[0].set(".".into());
        form.fields[1].set("/var/www/".into());
        assert!(
            matches!(app.handle_key(key(KeyCode::Enter)), Action::None),
            "push must not run before confirmation"
        );
        let Mode::Confirm {
            message, command, ..
        } = &app.mode
        else {
            panic!("push must reach the confirm dialog")
        };
        assert!(message.contains("push"), "message: {message}");
        assert!(command.contains("rsync -a -e"), "command: {command}");
        assert!(command.contains("deploy@example.test:/var/www/"));
        match app.handle_key(key(KeyCode::Char('y'))) {
            Action::Rsync(argv) => {
                let args: Vec<String> = argv
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect();
                assert_eq!(args[0], "-a");
                assert_eq!(args[1], "-e");
                assert_eq!(
                    args[2], "'/usr/bin/ssh' '-p' '2222' '-i' '/keys/id'",
                    "remote shell must quote every argument"
                );
                assert_eq!(args[3], ".");
                assert_eq!(args[4], "deploy@example.test:/var/www/");
            }
            _ => panic!("confirm with y must run rsync"),
        }
        assert!(matches!(app.mode, Mode::List));
    }

    #[test]
    fn rsync_confirm_cancel_returns_to_the_form() {
        let mut app = app(vec![record(None, Connection::Fields(fields()))]);
        app.handle_key(key(KeyCode::Char('r')));
        let Mode::Rsync { form, .. } = &mut app.mode else {
            panic!("expected rsync form")
        };
        form.fields[0].set(".".into());
        form.fields[1].set("/var/www/".into());
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.mode, Mode::Confirm { .. }));
        for cancel in [KeyCode::Char('n'), KeyCode::Esc] {
            // re-enter confirm each iteration
            if matches!(app.mode, Mode::Rsync { .. }) {
                app.handle_key(key(KeyCode::Enter));
            }
            assert!(matches!(app.mode, Mode::Confirm { .. }));
            assert!(matches!(app.handle_key(key(cancel)), Action::None));
            assert!(
                matches!(app.mode, Mode::Rsync { .. }),
                "cancel must return to the rsync form"
            );
        }
    }

    #[test]
    fn rsync_pull_reverses_source_and_destination() {
        let parsed = ParsedArgs {
            target: Some("host".into()),
            port: None,
            identity: None,
        };
        let argv = build_rsync_argv(Path::new("ssh"), &parsed, "l", "r", "u@h", false);
        assert_eq!(argv[3], OsString::from("u@h:r"));
        assert_eq!(argv[4], OsString::from("l"));
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote(OsStr::new("a'b c")), "'a'\\''b c'");
    }

    #[test]
    fn rsync_requires_paths() {
        let mut app = app(vec![record(None, Connection::Fields(fields()))]);
        app.handle_key(key(KeyCode::Char('r')));
        assert!(matches!(app.handle_key(key(KeyCode::Enter)), Action::None));
        let Mode::Rsync { form, .. } = &app.mode else {
            panic!("form stays open on validation failure")
        };
        assert!(form.error.is_some());
    }

    #[test]
    fn list_screen_shows_labels_and_help() {
        let app = app(vec![record(Some("web"), Connection::Fields(fields()))]);
        let backend = TestBackend::new(120, 12);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        let text = buffer_text(&terminal);
        assert!(text.contains("web"), "name label missing: {text}");
        assert!(text.contains("deploy@example.test"));
        assert!(text.contains("enter ssh"));
        assert!(
            text.contains("d delete"),
            "list help missing delete: {text}"
        );
    }

    #[test]
    fn list_help_fits_on_one_row_at_width_80() {
        let app = app(vec![record(Some("web"), Connection::Fields(fields()))]);
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        let buffer = terminal.backend().buffer();
        let width = buffer.area.width as usize;
        let height = buffer.area.height as usize;
        let start = (height - 1) * width;
        let line: String = buffer.content[start..start + width]
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        let rendered = format!(" {LIST_HELP}");
        assert!(
            line.starts_with(&rendered),
            "list help must fit on one row at width 80: {line:?}"
        );
        assert!(
            line.contains("d delete"),
            "list help missing delete at width 80: {line:?}"
        );
        assert!(
            line.trim_end().ends_with("q quit"),
            "list help clips the trailing quit at width 80: {line:?}"
        );
    }

    #[test]
    fn list_delete_confirms_then_removes_only_the_selected_record() {
        let dir = temp_dir();
        let web = record::save_named_args_in(&dir, "web", &[OsString::from("secret-host.example")])
            .expect("save web");
        let db = record::save_named_args_in(&dir, "db", &[OsString::from("db.example")])
            .expect("save db");
        std::fs::write(dir.join("note.txt"), "keep").expect("foreign");
        let mut app = app(record::list_records(&dir).expect("list"));
        app.directory = dir.clone();
        app.selected = app
            .records
            .iter()
            .position(|record| record.id == web)
            .expect("web row");
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('d'))),
            Action::None
        ));
        let Mode::ConfirmRemove { id, label } = &app.mode else {
            panic!("d must ask before deleting, and not use the rsync confirm")
        };
        assert_eq!(id, &web);
        assert_eq!(label, "web");
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        let text = buffer_text(&terminal);
        assert!(text.contains("web"), "{text}");
        assert!(text.contains(&web), "{text}");
        assert!(
            !text.contains("secret-host.example"),
            "confirm must not show argv: {text}"
        );
        assert!(text.contains("y/enter delete"), "{text}");
        app.handle_key(key(KeyCode::Char('y')));
        assert!(matches!(app.mode, Mode::List));
        assert!(!dir.join(format!("{web}.record")).exists());
        assert!(dir.join(format!("{db}.record")).exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("note.txt")).unwrap(),
            "keep"
        );
        assert!(app.records.iter().all(|record| record.id != web));
        assert!(app.selected < app.records.len());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_delete_cancel_keeps_the_record_and_selection() {
        let dir = temp_dir();
        let first =
            record::save_named_args_in(&dir, "web", &[OsString::from("web.example")]).unwrap();
        let second =
            record::save_named_args_in(&dir, "db", &[OsString::from("db.example")]).unwrap();
        let mut app = app(record::list_records(&dir).unwrap());
        app.directory = dir.clone();
        app.selected = 1;
        let selected_id = app.records[app.visible()[app.selected]].id.clone();
        for cancel in [KeyCode::Char('n'), KeyCode::Esc] {
            if matches!(app.mode, Mode::List) {
                app.handle_key(key(KeyCode::Char('d')));
            }
            assert!(matches!(app.mode, Mode::ConfirmRemove { .. }));
            assert!(matches!(app.handle_key(key(cancel)), Action::None));
            assert!(matches!(app.mode, Mode::List));
            assert_eq!(app.selected, 1);
            assert_eq!(app.records[app.visible()[1]].id, selected_id);
        }
        assert!(dir.join(format!("{first}.record")).exists());
        assert!(dir.join(format!("{second}.record")).exists());
        app.handle_key(key(KeyCode::Char('d')));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('x'))),
            Action::None
        ));
        assert!(matches!(app.mode, Mode::ConfirmRemove { .. }));
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.mode, Mode::List));
        assert!(!dir.join(format!("{selected_id}.record")).exists());
        let kept = if selected_id == first {
            &second
        } else {
            &first
        };
        assert!(dir.join(format!("{kept}.record")).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_delete_targets_the_filtered_row() {
        let dir = temp_dir();
        let web =
            record::save_named_args_in(&dir, "web", &[OsString::from("web.example")]).unwrap();
        let db = record::save_named_args_in(&dir, "db", &[OsString::from("db.example")]).unwrap();
        let mut app = app(record::list_records(&dir).unwrap());
        app.directory = dir.clone();
        app.handle_key(key(KeyCode::Char('/')));
        type_query(&mut app, "db");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('d')));
        let Mode::ConfirmRemove { id, .. } = &app.mode else {
            panic!("filtered d must confirm the visible row")
        };
        assert_eq!(id, &db);
        app.handle_key(key(KeyCode::Char('y')));
        assert!(dir.join(format!("{web}.record")).exists());
        assert!(!dir.join(format!("{db}.record")).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn edit_screen_d_still_deletes_an_argv_line() {
        let mut app = app(vec![args_record(None, &["-p", "22", "u@h"])]);
        app.handle_key(key(KeyCode::Char('e')));
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char('d')));
        let Mode::EditArgs { editor, .. } = &app.mode else {
            panic!("d in the editor must not open the list delete confirm")
        };
        assert_eq!(editor.lines, vec![b"22".to_vec(), b"u@h".to_vec()]);
    }

    #[test]
    fn add_form_screen_shows_fields() {
        let mut app = app(vec![]);
        app.mode = Mode::Add(Form::add_form());
        let backend = TestBackend::new(80, 16);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        let text = buffer_text(&terminal);
        for label in ["Name", "Host", "User", "Port", "Identity file"] {
            assert!(text.contains(label), "missing {label}: {text}");
        }
    }

    #[test]
    fn v1_record_label_falls_back_to_target() {
        let record = record(
            None,
            Connection::Args(vec!["-p".into(), "2222".into(), "u@h".into()]),
        );
        assert_eq!(record.label(), "u@h");
    }

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let unique = format!(
            "porth-tui-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    /// Open the rsync form on a v2 record, fill local/remote/direction, submit,
    /// and return the resulting action.
    fn submit_rsync(local: &str, pull: bool) -> (App, Action) {
        let mut app = app(vec![record(None, Connection::Fields(fields()))]);
        app.handle_key(key(KeyCode::Char('r')));
        let Mode::Rsync { form, .. } = &mut app.mode else {
            panic!("expected rsync form")
        };
        form.fields[0].set(local.into());
        form.fields[1].set("/srv/www/".into());
        form.fields[2].choice = usize::from(pull);
        let action = app.handle_key(key(KeyCode::Enter));
        (app, action)
    }

    #[test]
    fn pull_to_missing_path_runs_without_warning() {
        let dir = temp_dir();
        let local = dir.join("new-dest").to_string_lossy().into_owned();
        let (_app, action) = submit_rsync(&local, true);
        assert!(
            matches!(action, Action::Rsync(_)),
            "missing destination with existing parent must run directly"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pull_to_empty_directory_runs_without_warning() {
        let dir = temp_dir();
        let local = dir.to_string_lossy().into_owned();
        let (_app, action) = submit_rsync(&local, true);
        assert!(matches!(action, Action::Rsync(_)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pull_to_existing_file_warns_before_running() {
        let dir = temp_dir();
        let local = dir.join("existing.tar");
        std::fs::write(&local, b"old").expect("seed file");
        let (app, action) = submit_rsync(&local.to_string_lossy(), true);
        assert!(matches!(action, Action::None), "must not run yet");
        let Mode::Confirm { message, .. } = &app.mode else {
            panic!("existing file must trigger the warning confirm")
        };
        assert!(message.contains("overwritten"), "message: {message}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pull_to_nonempty_directory_warns_before_running() {
        let dir = temp_dir();
        std::fs::write(dir.join("keep.txt"), b"x").expect("seed file");
        let (app, action) = submit_rsync(&dir.to_string_lossy(), true);
        assert!(matches!(action, Action::None));
        let Mode::Confirm { message, .. } = &app.mode else {
            panic!("non-empty directory must trigger the warning confirm")
        };
        assert!(message.contains("not empty"), "message: {message}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pull_with_missing_parent_is_a_form_error() {
        let dir = temp_dir();
        let local = dir
            .join("no-such-parent")
            .join("dest")
            .to_string_lossy()
            .into_owned();
        let (app, action) = submit_rsync(&local, true);
        assert!(matches!(action, Action::None));
        let Mode::Rsync { form, .. } = &app.mode else {
            panic!("validation error must stay in the form")
        };
        assert!(
            form.error.as_deref().unwrap_or_default().contains("parent"),
            "error: {:?}",
            form.error
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn push_with_missing_local_is_a_form_error() {
        let (app, action) = submit_rsync("/definitely/missing-porth-src", false);
        assert!(matches!(action, Action::None));
        let Mode::Rsync { form, .. } = &app.mode else {
            panic!("validation error must stay in the form")
        };
        assert!(
            form.error
                .as_deref()
                .unwrap_or_default()
                .contains("does not exist"),
            "error: {:?}",
            form.error
        );
    }

    #[test]
    fn ssh_preview_tracks_input_and_marks_incomplete() {
        let mut form = Form::add_form();
        let (command, complete) = form.preview_command();
        assert_eq!(command, "ssh '<host>'");
        assert!(!complete);

        form.fields[1].set("nas.local".into());
        form.fields[2].set("ad min".into()); // space must be quoted
        form.fields[3].set("2222".into());
        form.fields[4].set("~/.ssh/demo key".into());
        let (command, complete) = form.preview_command();
        assert_eq!(
            command,
            "ssh -p 2222 -i '~/.ssh/demo key' 'ad min@nas.local'"
        );
        assert!(complete);
    }

    #[test]
    fn rsync_preview_renders_direction_and_quotes() {
        let mut app = app(vec![record(None, Connection::Fields(fields()))]);
        app.handle_key(key(KeyCode::Char('r')));
        let Mode::Rsync { form, .. } = &app.mode else {
            panic!("expected rsync form")
        };
        let (command, complete) = form.preview_command();
        assert!(command.contains("<local>") && command.contains("<remote>"));
        assert!(!complete, "empty fields mark the preview incomplete");

        let Mode::Rsync { form, .. } = &mut app.mode else {
            panic!("expected rsync form")
        };
        form.fields[0].set("./my site/".into());
        form.fields[1].set("/srv/www/".into());
        let (command, complete) = form.preview_command();
        assert!(complete);
        assert_eq!(
            command,
            "rsync -a -e \"'/usr/bin/ssh' '-p' '2222' '-i' '/keys/id'\" './my site/' deploy@example.test:/srv/www/"
        );
        form.fields[2].choice = 1; // pull
        let (command, _) = form.preview_command();
        assert!(
            command.ends_with("deploy@example.test:/srv/www/ './my site/'"),
            "pull must flip source and destination: {command}"
        );
    }

    #[test]
    fn display_quote_shows_special_characters() {
        assert_eq!(display_quote("plain-1.txt"), "plain-1.txt");
        assert_eq!(display_quote("a b"), "'a b'");
        assert_eq!(display_quote("a'b"), r"'a'\''b'");
        assert_eq!(display_quote(""), "''");
    }

    fn args_record(name: Option<&str>, argv: &[&str]) -> Record {
        Record {
            group: String::new(),
            id: "7".into(),
            name: name.map(str::to_owned),
            connection: Connection::Args(argv.iter().map(OsString::from).collect()),
        }
    }

    #[test]
    fn edit_key_opens_the_matching_editor() {
        let mut app = app(vec![
            record(Some("a"), Connection::Fields(fields())),
            record(Some("b"), Connection::Args(vec!["u@h".into()])),
        ]);
        app.handle_key(key(KeyCode::Char('e')));
        assert!(matches!(app.mode, Mode::EditFields { .. }));
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char('e')));
        let Mode::EditArgs { editor, .. } = &app.mode else {
            panic!("expected the argv editor")
        };
        assert_eq!(editor.lines, vec![b"u@h".to_vec()]);
        assert_eq!(editor.name_text, "b");
    }

    #[test]
    fn fields_edit_prefills_and_keeps_unedited_values() {
        let original = record(Some("web"), Connection::Fields(fields()));
        let form = Form::edit_form(&original);
        assert_eq!(form.fields[0].value, "web");
        assert_eq!(form.fields[1].value, "example.test");
        assert_eq!(form.fields[2].value, "deploy");
        assert_eq!(form.fields[3].value, "2222");
        assert_eq!(form.fields[4].value, "/keys/id");
        // Submitting without touching anything keeps the original fields and
        // plans no probe.
        let pending = pending_from_fields_form(&original, &form).expect("pending");
        assert_eq!(pending.connection, Connection::Fields(fields()));
        assert_eq!(pending.name.as_deref(), Some("web"));
        assert!(matches!(pending.plan, SavePlan::Direct));
    }

    #[test]
    fn fields_edit_name_only_never_probes() {
        let original = record(None, Connection::Fields(fields()));
        let mut form = Form::edit_form(&original);
        form.fields[0].insert('n');
        form.fields[0].insert('a');
        form.fields[0].insert('s');
        let pending = pending_from_fields_form(&original, &form).expect("pending");
        assert_eq!(pending.name.as_deref(), Some("nas"));
        assert!(
            matches!(pending.plan, SavePlan::Direct),
            "a name-only edit must save without probing"
        );
        assert_eq!(pending.connection, Connection::Fields(fields()));
    }

    #[test]
    fn fields_edit_changed_fields_probe() {
        let original = record(None, Connection::Fields(fields()));
        let mut form = Form::edit_form(&original);
        form.fields[3].insert('3');
        let pending = pending_from_fields_form(&original, &form).expect("pending");
        let SavePlan::Probe(region) = &pending.plan else {
            panic!("a port change must probe")
        };
        assert_eq!(
            *region,
            vec![
                OsString::from("-p"),
                OsString::from("22223"),
                OsString::from("-i"),
                OsString::from("/keys/id"),
                OsString::from("deploy@example.test"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn fields_edit_preserves_a_non_utf8_identity() {
        use std::os::unix::ffi::OsStringExt;
        let mut raw = fields();
        raw.identity = Some(OsString::from_vec(vec![0xff, b'k']));
        let original = record(None, Connection::Fields(raw.clone()));
        // Only the name changes: the identity bytes must survive untouched.
        let mut form = Form::edit_form(&original);
        form.fields[0].insert('x');
        let pending = pending_from_fields_form(&original, &form).expect("pending");
        assert_eq!(pending.connection, Connection::Fields(raw));
    }

    #[test]
    fn group_only_edits_skip_probe() {
        let original = record(None, Connection::Fields(fields()));
        let mut form = Form::edit_form(&original);
        form.fields[5].set(" 案件 A ".into());
        let pending = pending_from_fields_form(&original, &form).unwrap();
        assert_eq!(pending.group, "案件 A");
        assert!(matches!(pending.plan, SavePlan::Direct));
        let original = args_record(None, &["u@h"]);
        let mut editor = ArgvEditor::new(&original);
        for c in "jjiweb".chars() {
            editor.handle_key(key(KeyCode::Char(c)));
        }
        editor.handle_key(key(KeyCode::Enter));
        let pending = pending_from_editor(&original, &editor).unwrap();
        assert_eq!(pending.group, "web");
        assert!(matches!(pending.plan, SavePlan::Direct));
    }

    #[test]
    fn argv_editor_navigates_edits_and_reorders() {
        let original = args_record(None, &["-p", "22", "u@h"]);
        let mut editor = ArgvEditor::new(&original);
        // Move to argv[1], edit it in place.
        for _ in 0..2 {
            editor.handle_key(key(KeyCode::Char('j')));
        }
        editor.handle_key(key(KeyCode::Char('i')));
        for c in "2222".chars() {
            editor.handle_key(key(KeyCode::Char(c)));
        }
        editor.handle_key(key(KeyCode::Enter));
        assert_eq!(editor.lines[1], b"222222".to_vec());
        // Reorder argv[1] above argv[0], then delete that row.
        editor.handle_key(key(KeyCode::Char('K')));
        assert_eq!(editor.lines[0], b"222222".to_vec());
        editor.handle_key(key(KeyCode::Char('d')));
        assert_eq!(editor.lines, vec![b"-p".to_vec(), b"u@h".to_vec()]);
    }

    #[test]
    fn argv_editor_esc_cancels_line_edit_and_whole_editor() {
        let original = args_record(None, &["u@h"]);
        let mut editor = ArgvEditor::new(&original);
        editor.handle_key(key(KeyCode::Char('j')));
        editor.handle_key(key(KeyCode::Char('i')));
        editor.handle_key(key(KeyCode::Char('x')));
        editor.handle_key(key(KeyCode::Esc));
        assert_eq!(
            editor.lines[0],
            b"u@h".to_vec(),
            "esc discards the line edit"
        );
        assert!(matches!(
            editor.handle_key(key(KeyCode::Esc)),
            EditorKey::Cancel
        ));
    }

    #[test]
    fn argv_editor_escape_toggle_reencodes() {
        let original = args_record(None, &["host"]);
        let mut editor = ArgvEditor::new(&original);
        editor.handle_key(key(KeyCode::Char('j')));
        editor.handle_key(key(KeyCode::Char('i')));
        // Type the four plain characters "\x09", then toggle: the buffer
        // re-encodes to "\\x09" in escape mode, and committing restores the
        // same eight bytes — never a tab.
        for c in "\\x09".chars() {
            editor.handle_key(key(KeyCode::Char(c)));
        }
        editor.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        let edit = editor.edit.as_ref().expect("editing");
        assert!(edit.escaped);
        assert_eq!(edit.field.value, "host\\\\x09");
        editor.handle_key(key(KeyCode::Enter));
        assert_eq!(editor.lines[0], b"host\\x09".to_vec());
    }

    #[test]
    fn argv_editor_rejects_grammar_errors_and_nul() {
        let original = args_record(None, &["host"]);
        let mut editor = ArgvEditor::new(&original);
        editor.handle_key(key(KeyCode::Char('j')));
        editor.handle_key(key(KeyCode::Char('o')));
        // 'o' opens an empty new line in edit mode; switch to escapes and
        // type a bad sequence.
        editor.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        for c in "\\xzz".chars() {
            editor.handle_key(key(KeyCode::Char(c)));
        }
        editor.handle_key(key(KeyCode::Enter));
        assert!(editor.edit.is_some(), "a grammar error keeps the edit open");
        assert!(editor.error.is_some());
        for c in "\\\\x00".chars() {
            editor.handle_key(key(KeyCode::Char(c)));
        }
        editor.handle_key(key(KeyCode::Enter));
        assert!(editor.edit.is_some(), "NUL keeps the edit open");
    }

    #[test]
    fn argv_edit_name_only_saves_without_probe() {
        let original = args_record(None, &["u@h"]);
        let mut editor = ArgvEditor::new(&original);
        // Edit the name row.
        editor.handle_key(key(KeyCode::Char('i')));
        editor.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
        editor.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
        editor.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
        editor.handle_key(key(KeyCode::Enter));
        let pending = pending_from_editor(&original, &editor).expect("pending");
        assert_eq!(pending.name.as_deref(), Some("web"));
        assert!(matches!(pending.plan, SavePlan::Direct));
    }

    #[test]
    fn argv_edit_command_only_change_skips_probe() {
        let original = args_record(None, &["u@h", "old"]);
        let mut editor = ArgvEditor::new(&original);
        // Change only the remote command: the connection region is identical.
        editor.lines[1] = b"new".to_vec();
        let pending = pending_from_editor(&original, &editor).expect("pending");
        assert!(
            matches!(pending.plan, SavePlan::Direct),
            "an identical connection region needs no probe"
        );
    }

    #[test]
    fn argv_edit_region_change_probes_sanitized_region() {
        let original = args_record(None, &["u@h", "ls"]);
        let mut editor = ArgvEditor::new(&original);
        editor.lines = vec![b"-p".to_vec(), b"2222".to_vec(), b"u@h".to_vec()];
        let pending = pending_from_editor(&original, &editor).expect("pending");
        let SavePlan::Probe(region) = &pending.plan else {
            panic!("a region change must probe")
        };
        assert_eq!(
            *region,
            vec![
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("u@h")
            ]
        );
    }

    #[test]
    fn argv_edit_unparseable_asks_for_unverified_save() {
        let original = args_record(None, &["u@h"]);
        let mut editor = ArgvEditor::new(&original);
        editor.lines = vec![b"-z".to_vec(), b"u@h".to_vec()];
        let pending = pending_from_editor(&original, &editor).expect("pending");
        assert!(matches!(pending.plan, SavePlan::Unverified));
    }

    #[test]
    fn argv_edit_secret_marker_is_rejected() {
        let original = args_record(None, &["u@h"]);
        let mut editor = ArgvEditor::new(&original);
        editor.lines.push(b"--password=x".to_vec());
        assert!(pending_from_editor(&original, &editor).is_err());
    }

    #[test]
    fn confirm_save_returns_to_the_editor() {
        let mut app = app(vec![args_record(None, &["u@h"])]);
        app.handle_key(key(KeyCode::Char('e')));
        let Mode::EditArgs { editor, .. } = &mut app.mode else {
            panic!("expected editor")
        };
        editor.lines = vec![b"-z".to_vec()];
        app.handle_key(key(KeyCode::Char('s')));
        let Mode::ConfirmSave { .. } = &app.mode else {
            panic!("unparseable argv must ask first")
        };
        app.handle_key(key(KeyCode::Char('n')));
        assert!(
            matches!(app.mode, Mode::EditArgs { .. }),
            "cancel must return to the editor"
        );
    }

    #[test]
    fn normalize_name_rules() {
        assert_eq!(normalize_name("  web  ").unwrap().as_deref(), Some("web"));
        assert_eq!(normalize_name("   ").unwrap(), None);
        assert!(normalize_name("a\tb").is_err());
    }
}
