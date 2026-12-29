# Changelog

## [Unreleased]

## [0.9.0] - 2026-12-29

### Added

- Assign an optional group in the TUI and filter `porth list` and `porth names` with `--group GROUP`. Use `--group ''` for ungrouped connections.
- Existing records remain readable. Grouped records require porth 0.9.0 or later.

### Changed

- Update age to 0.13.0 while retaining the existing X25519 command log format.

## [0.8.0] - 2026-12-22

### Added

- Use `porth connect` for interactive SSH and `porth exec` for remote commands. Removes `porth run`.

## [0.7.0] - 2026-12-22

### Added

- Import an explicit OpenSSH host alias without connecting or copying SSH options.

### Fixed

- Include the MIT license in each release archive.
- Correct the documented minimum Rust version to match locked dependencies.
- Publish releases only from version tags.

## [0.6.0] - 2026-11-18

### Added

- `porth remove <id|name>` deletes one saved connection's record file. The argument is resolved like `porth run` (an exact id wins; a name must match one record). Ambiguous names delete nothing and list only ids and names. `d` in the TUI connection list asks before deleting the selected row.

## [0.5.0] - 2026-10-31

### Added

- `porth` with no arguments opens the TUI when stdout is a terminal. Without a terminal it is still a usage error (exit 2).
- `porth help <command>` and `porth <command> -h` / `--help` print that command's usage, options, and examples. For `ssh`, the flag must be the only argument; for `run`, it must come before the id or name. In other places the flag still goes to ssh or the remote command.
- `porth list --no-header` omits the new header line.

### Changed

- `porth -h`, `--help`, and `help` print an overview with a description of each command, the options, and examples instead of the one-line usage. Headings and literals are colored on a terminal unless `NO_COLOR` is set.
- `porth list` prints a header line (`NAME`, `ID`, `CONNECTION`) and puts the name first. Unnamed records show `-`, so every row has three tab-separated columns.

### Compatibility

- Scripts that parse `porth list` must expect the header line (or pass `--no-header`) and the new column order. `porth names` is unchanged and remains the machine-readable interface.

## [0.4.0] - 2026-10-19

### Added

- `porth run <id|name> COMMAND...`: runs a remote command on a saved connection. Command tokens go to ssh unchanged (ssh joins them for the remote shell, like `ssh host cmd...`), and `porth` inserts a `--` when needed so a command starting with `-` is never read as an ssh option. Without `-t` it adds `-T -o BatchMode=yes -o ConnectTimeout=15` so scripts and AI agents fail fast instead of hanging on prompts; `-t` allocates a terminal instead. stdin, stdout, and stderr are inherited directly, `-v` is not added, nothing is saved, and ssh's exit status (the remote status, or 255) is returned.
- `porth run --forward-agent`: forwards the SSH agent for one invocation.
- `porth help`, `-h`, `--help`: print the usage line to stdout and exit 0.
- `porth log`: an opt-in, encrypted command log for `porth run <id|name> COMMAND...`. `porth log init` creates an age X25519 key pair whose private key is sealed with a passphrase; each command is then encrypted to the public key, so logging never asks for the passphrase. `porth log [<id|name>] [-n N]` decrypts and prints entries newest first, and `porth log prune --before YYYY-MM` deletes older month files without decrypting. Entries hold the time, record id and name, command arguments, exit status, and duration; output is never recorded, and secret-looking values are redacted before encryption. `--passphrase-stdin` reads the passphrase from stdin when there is no terminal.
- `porth --name=<name> ssh` warns before starting ssh when the name is already saved, since saving again makes `porth run <name>` ambiguous. The name still labels a new record and never selects a saved one.

### Changed

- `porth run` and the TUI turn agent forwarding off by default with `-o ForwardAgent=no` placed before the saved arguments, overriding `ForwardAgent yes` from `ssh_config`. An explicit `-A` in a record's saved arguments still wins.
- `porth ssh` saves only the connection part of its arguments; a remote command is never saved. When the arguments cannot be analyzed, the save is skipped with a warning instead of storing a possible command.

### Compatibility

- If you relied on agent forwarding after `porth run` or the TUI (for example `git pull` on the remote with local keys), pass `--forward-agent` or add `-A` to that record with `e` in `porth tui`.
- A record saved from now on no longer replays a remote command with `porth run <id|name>`; use `porth run <id|name> COMMAND...` instead. Existing records are not modified. Running a command on an older record that already includes one fails with exit 2 until the command is removed in the TUI.
- `porth --help` now exits 0 instead of 2.

### Dependencies

- Adds the `age` crate (0.12, default features off). It brings about 100 transitive crates and roughly doubles the release binary size.

## [0.3.0] - 2026-10-05

### Added

- `/` in `porth tui`: incremental search over the connection list. Typing narrows the visible rows by a case-insensitive substring match on the displayed text (id, name, and summary), clearing the query restores every row, and run/edit/rsync act on the filtered selection.
- `porth run <name>`: the `run` argument may now be a saved display name instead of a connection ID. An exact ID still wins; a name must match exactly one record (exact comparison — no case folding or substrings). Ambiguous names fail without connecting and list only the matching IDs and names, never the stored arguments.
- `porth names`: prints one JSON object per saved connection with only `id` and `name` (`null` when unnamed) for machine consumers such as AI agents. Connection settings (host, user, port, identity, arguments) are never emitted; names are non-unique and records are distinguished by `id`. An empty registry prints nothing and exits 0.

## [0.2.0] - 2026-10-05

### Added

- `porth --name=<name> ssh [SSH_ARGS...]`: saves the connection with a display name once it authenticates. The name is a non-unique label — every run appends a new record; it never overwrites an existing entry. Named saves use the new `porth-v3` record format.
- `e` in `porth tui`: edit the selected record in place (the id is kept). TUI-created records open the structured name/host/user/port/identity form; `porth ssh` records open a line editor that edits every raw argument losslessly, including empty arguments and non-UTF-8 or control bytes through a `\xNN` escape grammar.
- Editing verifies the connection only when the connection parameters changed: name-only edits save offline. The check runs no remote command (`SessionType=none`), and OpenSSH parses the arguments the same way it would for a real connection. A failed check keeps the old record and the form input.
- If the edited arguments cannot be analyzed at all, the TUI asks once before saving without a check.

### Changed

- The pre-save connection check now proves authentication through a per-probe mux control socket (`ControlMaster=ask` + `SSH_ASKPASS_REQUIRE=never`) instead of remote-command output: it connects to the socket and requires the kernel-reported peer pid (`SO_PEERCRED`) to match the spawned ssh. As a result, saves that change connection parameters currently require Linux; name-only edits work everywhere.
- Writes replace the record file atomically (unique tmp file, file sync, rename, directory sync) after a compare-before-save re-read, so a concurrent change aborts the edit instead of being silently overwritten.

### Compatibility

- `porth-v3` records (written by `--name` and by editing argv records) cannot be read by older `porth` releases: one such record makes their `list`/`tui` fail entirely. `porth-v1`/`porth-v2` records keep working and are upgraded to `porth-v3` when edited.

## [0.1.0] - 2026-10-02

### Added

- `porth ssh [SSH_ARGS...]`: invoke OpenSSH directly with the given argument array (no shell) and record the connection once SSH reports `Authenticated to` (with the `mux_client_request_session` diagnostic as a fallback for ControlMaster reuse). Rejects `porth` itself as the SSH target, sets a recursion guard for child processes, and `PORTH_SSH` can select an explicit executable.
- `porth list` / `porth run <id>`: list saved connections and re-run them; both the raw-argv `porth-v1` records and the structured `porth-v2` records written by the TUI are supported.
- `porth tui`: interactive terminal UI over saved connections with a new-connection form (probed non-interactively with `BatchMode=yes`, short `ConnectTimeout`, and `StrictHostKeyChecking=accept-new` before saving) and an rsync push/pull form that requires confirmation before runs that could overwrite data.
- Connection records under `$XDG_DATA_HOME/porth/connections` (or `$HOME/.local/share/porth/connections`), stored with `0700`/`0600` permissions on Unix; recording is skipped when `SSHPASS` is set or an argument contains an obvious password marker.
