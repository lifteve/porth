# porth

<img src="assets/porth.svg" width="96" height="96" alt="Porth logo">

[![CI](https://github.com/lifteve/porth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lifteve/porth/actions/workflows/ci.yml) [![Release](https://github.com/lifteve/porth/actions/workflows/release.yaml/badge.svg)](https://github.com/lifteve/porth/actions/workflows/release.yaml)

`porth` is a small Unix-oriented CLI that remembers SSH argument arrays after an authenticated connection and can execute them again without a shell.

The name comes from the Greek porthmos (πορθμός), meaning a ferry crossing, strait, or narrow sea.

## Installation

Download a tar.gz archive for your platform from [GitHub Releases](https://github.com/lifteve/porth/releases). porth is not published to crates.io. See [Release](#release) for supported targets and release details.

## Quick start

```sh
porth --name=dev ssh deploy@dev.example.com  # Save on successful authentication
porth list
porth connect dev
```

Already have a `Host dev` entry in your OpenSSH configuration? Use
`porth import ssh-config dev` instead of the first command to save it without
connecting.

## Requirements

- Rust 1.88 or newer (minimum required by the locked dependencies; current stable recommended)
- A stable Rust toolchain with rustfmt and Clippy
- OpenSSH-compatible `ssh`

The repository pins the stable channel in `rust-toolchain.toml`. The crate uses Rust edition 2024.

## Usage

```text
porth
porth [--name=<name>] ssh [SSH_ARGS...]
porth import ssh-config [--config PATH] <alias> [--name NAME]
porth list [--no-header] [--group GROUP]
porth names [--group GROUP]
porth connect [--forward-agent] <id|name>
porth exec [-t] [--forward-agent] <id|name> [--] COMMAND...
porth remove <id|name>
porth log init [--passphrase-stdin]
porth log [--passphrase-stdin] [-n N] [<id|name>]
porth log prune --before YYYY-MM
porth tui
porth help [<command>]
```

`porth` with no arguments opens the TUI, like `porth tui`. Without a terminal on stdout (in a script or a pipe) it prints the usage line to stderr and exits 2 instead, as before.

`porth help`, `porth -h`, and `porth --help` print an overview to stdout and exit 0: the commands with a one-line description, the options, and examples. `porth help <command>` and `porth <command> -h` (or `--help`) print one command's usage, options, and examples. Headings and literals are colored when stdout is a terminal and `NO_COLOR` is unset or empty; otherwise the text is plain. `-h` and `--help` only mean help where they cannot belong to something else: after `ssh` they must be the only argument (`porth ssh -h host` passes `-h` to ssh), and after `exec` they must come before the id or name (`porth exec dev --help` runs `--help` on the remote host). A malformed invocation prints the usage line to stderr and exits 2.

`porth ssh` resolves `ssh` from `PATH` and forwards each argument directly through the process API. It does not rebuild a shell command. `PORTH_SSH=/path/to/ssh` can select an explicit executable, primarily for tests. `porth` rejects its own executable as the SSH target and sets an internal recursion guard for child processes.

`porth --name=<name> ssh ...` records the connection with a display name once it authenticates. The name labels the new record; it does not select a saved connection — use `porth connect <name>` for that. The name is a non-unique label: saving never overwrites an existing record, even for the same name, so every run appends a new entry (in the `porth-v3` record format). When the name is already taken, `porth` warns before starting ssh, because another record with the same name makes `porth connect <name>` ambiguous. Renaming happens in the TUI instead.

Only the connection is saved, never a remote command. For `porth ssh host -p 2222 'uname -a'` the record holds `host -p 2222`; options keep their order and their side of the destination, and a `--` that only separated the command is dropped. When `porth` cannot analyze the arguments (for example an option it does not know), it cannot tell the connection from the command, so it skips the save with a warning; the ssh exit status is unaffected.

### Connection groups

In the TUI, add a connection or press `e` to edit one. Enter a project name in the last field (`Group`), or leave it blank to remove the group. In the argument editor, press `i` on the group row, then `Enter` and `s`. Group-only edits need no SSH check. The list shows groups in brackets and `/` searches them.

Both commands match the entire group, case-sensitively. Omit the filter for all records. Output columns and JSON keys stay the same.

```sh
porth list --group 'Project A'
porth names --group 'Project A'
porth list --group ''  # ungrouped connections, including older records
```

### Saved connections

After a successful authentication, `porth list` shows the record. It prints a header line and then one tab-separated row per record: the name (`-` when unnamed), the generated connection ID, and the saved arguments. `--no-header` omits the header line. `porth list` is meant for reading; scripts should use `porth names`, described below. `porth connect` loads those arguments and invokes SSH directly, without a shell. The argument may be a connection ID or a saved display name: an exact ID match always wins, and a name must match exactly one record — comparison is exact, with no case folding or substring matching. An unknown name exits non-zero; an ambiguous name exits non-zero and lists only the matching IDs and names, never the stored arguments.

`porth remove <id|name>` deletes one saved connection. It resolves the argument the same way as `porth connect`, including an all-digit id that wins when that record file exists, and it does not trim the argument. There is no confirmation prompt. Success prints one tab-separated line — `removed`, the id, and the name, with the name empty when the record has none — and exits 0. Only that `{id}.record` file is deleted. SSH keys, ssh config, and the command log stay. Zero matches and ambiguous names fail like `porth connect` (exit 2) and delete nothing; an ambiguous name lists only the matching ids and names.

### Importing an OpenSSH alias

`porth import ssh-config dev --name work-dev` looks for a literal `Host dev`
in `~/.ssh/config` and stores only the alias and the display name. On macOS and Linux, import does not start SSH, evaluate `Match`, or follow
`Include` directives. This is separate from the Linux-only TUI add/edit
connection probe. If the declaration
lives in an included file, point at that file directly:
`porth import ssh-config --config ~/.ssh/conf.d/work.conf dev --name work-dev`.
`--config` chooses the import source only, not the SSH invocation; that alias
must still be reachable through your regular OpenSSH configuration.

Use `porth connect work-dev` to connect. OpenSSH resolves the usual `HostName`,
`User`, `IdentityFile`, and other settings at that point. Use a local agent
via `SSH_AUTH_SOCK`, or set an `IdentityFile` path in your trusted OpenSSH
configuration. The import does not read or store private key contents.
Do not put private key contents or passphrases in arguments or environment
variables.

### Running a remote command

`porth exec <id|name> COMMAND...` runs a command on a saved connection without an interactive login:

```sh
porth exec dev 'cd /srv/app && git log -1 --oneline'
printf '%s\n' 'uptime' | porth exec dev 'sh -s'
porth exec dev -- -weird-leading-dash
```

- `porth` options (`-t`, `--forward-agent`) go before the id or name. Everything after it is the remote command; one leading `--` is accepted and dropped.
- The command tokens are passed to ssh as they are, and ssh joins them with spaces for the remote login shell, exactly like `ssh host cmd...`. Your local shell parses the line once and the remote shell parses it again, so quoting the whole command in single quotes is the simplest form. `porth` never builds or splits a shell string itself.
- `porth` places a `--` before the command when needed, so a command starting with `-` is never read as an ssh option. A saved record that already includes a remote command (saved by an older `porth`) is refused with exit 2; remove the command with `e` in `porth tui`.
- Without `-t`, `porth` adds `-T -o BatchMode=yes -o ConnectTimeout=15`: no pseudo-terminal, no password, passphrase, or host-key prompts, and a bounded connect time, so callers such as scripts and AI agents fail fast instead of hanging. `-t` instead allocates a terminal and leaves prompts enabled, for commands like `top` or `sudo`.
- stdin, stdout, and stderr are inherited directly; `-v` is not added and nothing is saved. The exit status is ssh's: the remote command's status, or 255 when ssh itself fails. Errors from `porth` itself exit 2 and are prefixed with `porth:` on stderr, which tells them apart from a remote exit status of 2.
- A missing or empty command is a usage error.

### Agent forwarding

`porth connect`, `porth exec` and the TUI connect with agent forwarding off by default: they pass `-o ForwardAgent=no` before the saved arguments, which overrides `ForwardAgent yes` from `ssh_config`. A compromised remote host can otherwise use your local keys through the forwarded agent. To forward the agent when you need it:

- add `--forward-agent` to `porth connect` or `porth exec` for one invocation (it passes `-A` instead), or
- add `-A` to the saved arguments of that record (with `e` in `porth tui`); an explicit `-A` wins over the default.

`porth ssh` forwards your arguments unchanged and behaves like plain ssh here.

### Command log

`porth` can keep an encrypted log of the commands you run with `porth exec <id|name> COMMAND...`, so you can check later what was done on which connection. It is off until you set it up:

```sh
porth log init               # asks for a new passphrase twice
porth exec dev 'uptime'       # logged; no passphrase needed
porth log                    # asks for the passphrase, prints newest first
porth log dev -n 5           # only "dev", at most 5 entries
porth log prune --before 2026-01
```

- `porth log init` creates an [age](https://age-encryption.org) X25519 key pair in `$XDG_CONFIG_HOME/porth` (or `~/.config/porth`): the public key in `log-recipient.txt`, and the private key in `log-identity.age`, encrypted with your passphrase (age scrypt). It refuses to replace existing key files, because earlier entries would become unreadable.
- Each entry is encrypted to the public key alone, so writing never asks for the passphrase and works from scripts and AI agents. Reading needs the passphrase, so a caller without it — an agent, for example — can write the log but not read it.
- Entries go to `$XDG_STATE_HOME/porth/history` (or `~/.local/state/porth/history`), one hex-encoded age ciphertext per line in a per-month file `YYYY-MM.log` (UTC). Directories use mode `0700` and files `0600`. `porth log prune --before YYYY-MM` deletes earlier month files without decrypting anything; the file names reveal only which months had entries and how many.
- An entry holds the time, the record id and name, the command arguments, the exit status, and the duration. stdout and stderr are never recorded. Interactive sessions (`porth connect`, the TUI) are not logged, since `porth` cannot see what you type there.
- Before encryption, values that look like secrets are replaced with `[REDACTED]`: the value of `password=`, `passwd=`, `token=` (including `access_token=`), `secret=`, `api_key=`, `apikey=`, `api-key=`, `Bearer `, the whole value of an `Authorization:` header, the argument after `--password`, and any argument mentioning `sshpass`. Such entries are marked `[redacted]`. Detection is best effort; do not put secrets in commands.
- `porth log` filters like `porth exec`: an exact record id wins, otherwise an exact logged name. `-n` limits the output (default 20). Output columns are tab-separated: time, id, name (`-` when unnamed), exit status, duration, and the command quoted for reading only.
- The passphrase is read from the terminal without echo. Without a terminal, pass `--passphrase-stdin` to read it from the first line of stdin.
- A logging failure is reported as a warning and never changes the `porth exec` exit status. Lines that cannot be decrypted are skipped with a warning.
- Losing the passphrase or `log-identity.age` makes the log unreadable; there is no recovery. To stop logging, remove `log-recipient.txt`. To start over, remove both key files and run `porth log init` again.

`porth names` is the machine-readable counterpart for AI agents and other programmatic callers. It prints one JSON object per record — `{"id":"...","name":"..."}` with `name` set to `null` for unnamed records — and never emits connection settings such as host, user, port, identity, or the saved arguments. Names are non-unique labels, so the same `name` can appear on multiple lines; callers distinguish records by `id`. With no records it prints nothing and exits 0.

## TUI

`porth tui`, or `porth` with no arguments, opens an interactive terminal UI over the saved connections. It requires a terminal (TTY).

Connection list keys:

| Key | Action |
| --- | --- |
| `up`/`k`, `down`/`j` | move the selection |
| `/` | filter the list by a live search query |
| `enter` or `s` | run `ssh` with the saved arguments |
| `r` | open the rsync form for the selected connection |
| `a` or `n` | open the new-connection form |
| `e` | edit the selected connection in place |
| `d` | delete the selected connection after confirmation |
| `q` or `esc` | quit |

`/` opens an incremental search over the list: each typed character narrows the rows to records whose displayed text (id, name, and summary) contains the query case-insensitively, and `backspace` shortens it — clearing the query restores every row. `enter` commits the query and `esc` restores the previous one; while the input is open `up`/`down` still move the selection. With a query committed, the list stays filtered and `enter`, `e`, `r`, and `d` act on the filtered selection, and `/` reopens the input to refine or clear it. `d` asks before deleting that row: `y` or `enter` deletes the record, and `esc` or `n` cancels and leaves the selection where it was. The question shows the row's name and id. An empty list does nothing. In the argument editor, `d` still deletes the current line.

Form keys: `tab`/`down` and `up` move between fields, `left`/`right` move the cursor or change a choice, `enter` submits, `esc` cancels.

Editing keeps the record's id and replaces its contents after the same connection check as the add form — but only when the connection parameters changed; a name-only edit saves without one, and a failed check keeps the old record. TUI-created records open the structured form. Records saved by `porth ssh` open a line editor over the raw argument vector: `j`/`k` moves between lines, `i` or `enter` edits a line, `o` inserts one, `d` deletes it, `J`/`K` reorders, `s` saves, `esc` cancels. Empty arguments stay empty, and arguments containing control bytes or invalid UTF-8 are edited through a `\xNN` escape grammar (`ctrl-x` toggles it) so they round-trip byte-for-byte. If the edited arguments cannot be analyzed at all, the TUI asks once before saving without a check.

Both forms show a live preview of the command they would run at the bottom of the form. Missing required fields appear as `<placeholders>` and the preview is marked `(incomplete)`. The preview is rendered with shell-style quoting only so that spaces and special characters stay visible — execution always passes the argument array directly, never the preview string.

The new-connection form accepts a name, host, user, port, identity-file path, and group; only the host is required. Before saving, `porth` probes the host non-interactively with `BatchMode=yes`, a short `ConnectTimeout`, `StrictHostKeyChecking=accept-new` (new host keys are accepted, changed keys are rejected), and no password prompts. The probe runs no remote command: it starts ssh with `SessionType=none` and `ControlMaster=ask` pointed at a per-probe socket, sets `SSH_ASKPASS_REQUIRE=never` so no mux request can open a session or forwarding, and treats the connection as authenticated only when the kernel-reported peer pid on that socket matches the ssh it spawned. Because peer-pid credentials are only available as `SO_PEERCRED` on Linux, saves that need the check — the add form and connection-changing edits — currently fail on other platforms. On failure the stderr tail is shown and nothing is written.

The rsync form takes a local path, a remote path, a direction (push/pull), and the remote target (prefilled from the record). `rsync` runs as an argument array without a shell and currently always passes `-a`; other rsync flags are not yet supported. Port and identity settings are forwarded through `rsync -e` with every argument single-quoted.

`rsync` never starts directly from the form when it could overwrite data. Push always opens a confirmation screen first; pull opens one only when the local destination is an existing file or a non-empty directory (a missing path or empty directory runs immediately). The confirmation shows what will happen and the command being run. Keys: `y` or `enter` runs, `esc` or `n` returns to the form — cancel is the safe default and any other key does nothing. A local source that does not exist (push) or a destination whose parent directory is missing (pull) is reported as a form error instead.

Before `ssh` or `rsync` runs, the TUI leaves the alternate screen and disables raw mode; it restores them when the command exits. The terminal is also restored on panic.

## Authentication detection and limits

`porth` adds `-v` when it starts SSH and relays SSH's stderr unchanged. It records a connection when OpenSSH prints `Authenticated to ...`. The remote command's exit status is deliberately not used as the authentication result, so an authenticated session whose remote command exits non-zero is still recorded.

OpenSSH may reuse an existing ControlMaster connection without printing `Authenticated to ...`. As an explicit fallback, `porth` also accepts the verbose `mux_client_request_session: master session id:` diagnostic. These diagnostics are OpenSSH text, not a stable machine-readable protocol. Localized, suppressed, redirected, or changed diagnostics can prevent recording even when authentication succeeded. A zero exit status by itself never creates a record.

`porth ssh`, `porth connect`, and the TUI inherit stdin and stdout. They pipe stderr only to inspect authentication diagnostics and write it back immediately; `porth exec` inherits stderr directly. Normal exit codes are preserved. On Unix, signal termination is reported as `128 + signal`, which is the conventional shell representation; `porth` cannot make its own parent observe the original child signal directly.

## Storage and secrets

Records are stored under `$XDG_DATA_HOME/porth/connections`, or `$HOME/.local/share/porth/connections` when `XDG_DATA_HOME` is unset. Each argument is encoded independently and reversibly; `run` reconstructs the original Unix byte strings. Directories use mode `0700` and record files use mode `0600` on Unix.

`porth-v1` stores the raw ssh argument vector captured by `porth ssh`. `porth-v2` stores the structured name/host/user/port/identity fields entered in the TUI and derives the ssh arguments on use. `porth-v3` stores a name line plus the raw argument vector, written by `porth --name` and by edits of argv records (a `porth-v1` record becomes `porth-v3` when edited). Grouped records use `porth-v4` (structured) or `porth-v5` (arguments), with a hex-encoded group before the name. Upgrade all clients to 0.9.0 before sharing grouped records. Clearing the group restores the v2 or v3 format.

History is skipped when `SSHPASS` is present or an argument contains an obvious `sshpass`/password marker. This is intentionally conservative but cannot detect every secret embedded in SSH configuration, environment variables, or arbitrary argument values. Remote commands are never saved, so a secret typed into a command does not end up in a record. Do not put secrets directly in SSH arguments.

`scp`, `sftp`, and richer connection metadata are outside the current scope.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

The CLI integration tests use a stub SSH executable to verify argument boundaries, authentication-based saving (including that remote commands are not saved), remote non-zero exits, `list`/`run`/`remove`, remote commands through `run` (argv, stdin/stdout/stderr, exit status), agent-forwarding defaults, the command log (opt-in, encrypted at rest, redaction, passphrase checks, pruning, and failures that never change the exit status), secret suppression, file permissions, and recursion prevention. They point `XDG_DATA_HOME`, `XDG_CONFIG_HOME`, and `XDG_STATE_HOME` at a temporary directory, so your own records and log keys are never touched.

To see how real OpenSSH resolves the options `porth` builds without connecting anywhere, point `PORTH_SSH` at a wrapper that runs `ssh -G "$@"`, use a throwaway `XDG_DATA_HOME`, and save records whose destination is a reserved `*.invalid` name. `ssh -G` prints the effective `forwardagent`, `batchmode`, `requesttty`, and `connecttimeout` and exits.

## Support and contribution

[Bug reports](https://github.com/lifteve/porth/issues/new/choose) in English are welcome. External pull requests and feature requests are not accepted. You are free to fork and modify porth under its MIT license if you need an immediate fix. See [reporting guidelines](CONTRIBUTING.md).

## Release

CI checks formatting, linting, and tests on branch pushes and pull requests. A push to `main` also checks the release-mode build; no artifacts are published by CI.

Releases are built and published only when a `vX.Y.Z` Git tag is pushed.

1. Update `version = "X.Y.Z"` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and add a matching `## [X.Y.Z] - YYYY-MM-DD` changelog section. Merge the changes into `main`.
2. Create and push a lightweight tag on the versioned commit: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The release workflow verifies the tag/version/changelog, tests and builds for `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`, then creates a GitHub Release with the four archives (including LICENSE) and `checksums.txt`.
4. If a run fails before publishing, fix transient issues and use "Re-run failed jobs". Never move a published tag; cut a new patch version for source changes.
