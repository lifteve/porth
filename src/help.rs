//! Help text for `porth -h` and `porth <command> -h`.
//!
//! The text is written with two kinds of markup that [`render`] turns into
//! ANSI styles on a color terminal and strips otherwise:
//! a line ending in `:` with no indent is a section heading, and text inside
//! backticks is a literal (command, flag, or example).

use std::env;
use std::io::{self, IsTerminal};

/// Commands with their own help page, in the order the overview lists them.
const COMMANDS: &[(&str, &str)] = &[
    (
        "ssh",
        "Run ssh and save the connection once it authenticates",
    ),
    (
        "import",
        "Import a saved connection from a configuration source",
    ),
    ("list", "Show saved connections: name, id, and arguments"),
    (
        "names",
        "Print saved ids and names as JSON lines (for scripts)",
    ),
    ("connect", "Open a saved SSH connection"),
    ("exec", "Execute a remote command on a saved connection"),
    ("remove", "Delete one saved connection's record"),
    ("log", "Read or manage the encrypted command log"),
    ("tui", "Open the interactive terminal UI"),
    ("help", "Show help for porth or for one command"),
];

/// Print the overview, or one command's page, to stdout.
pub(crate) fn print(command: Option<&str>) -> Result<i32, String> {
    let text = match command {
        None => overview(),
        Some(name) => page(name)
            .ok_or_else(|| format!("unknown command {name:?}; run `porth help` for the list"))?
            .to_owned(),
    };
    print!("{}", render(&text, color_enabled()));
    Ok(0)
}

pub(crate) fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "-h" | "--help")
}

fn overview() -> String {
    let mut text = format!(
        "porth {}\n{}\n\n",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_DESCRIPTION")
    );
    text.push_str(
        "Usage:\n  `porth`                    Open the TUI (same as `porth tui`)\n  `porth <command> [args]`\n\nCommands:\n",
    );
    for (name, summary) in COMMANDS {
        let padding = " ".repeat(19 - name.len());
        text.push_str(&format!("  `{name}`{padding}{summary}\n"));
    }
    text.push_str(
        "\nOptions:\n  `-h`, `--help`  Print help; after a command, print that command's help\n\nExamples:\n  `porth --name=dev ssh -p 2222 deploy@dev.example.com`\n  `porth list`\n  `porth connect dev`\n  `porth remove dev`\n  `porth exec dev 'uptime'`\n  `porth log dev -n 5`\n\nRun `porth help <command>` or `porth <command> --help` for details.\n",
    );
    text
}

fn page(command: &str) -> Option<&'static str> {
    Some(match command {
        "ssh" => SSH,
        "import" => IMPORT,
        "import ssh-config" => IMPORT_SSH_CONFIG,
        "list" => LIST,
        "names" => NAMES,
        "connect" => CONNECT,
        "exec" => EXEC,
        "remove" => REMOVE,
        "log" => LOG,
        "tui" => TUI,
        "help" => HELP,
        _ => return None,
    })
}

const SSH: &str = "\
Run ssh with the given arguments and save the connection once it authenticates.

Usage:
  `porth [--name=<name>] ssh [SSH_ARGS...]`

Options:
  `--name=<name>`  Label the new record (goes before `ssh`; never selects a saved one)
  `-h`, `--help`     Print this help (only as the sole argument after `ssh`)

Arguments go to ssh unchanged, without a shell. Only the connection is saved,
never a remote command.

Examples:
  `porth ssh deploy@dev.example.com`
  `porth --name=dev ssh -p 2222 deploy@dev.example.com`
";

const IMPORT: &str = "Import connections from an existing configuration.\n\nUsage:\n  `porth import ssh-config [--config PATH] <alias> [--name NAME]`\n\nRun `porth import ssh-config --help` for details.\n";

const IMPORT_SSH_CONFIG: &str = "\
Save a selected OpenSSH Host alias as a named connection without connecting.

Usage:
  `porth import ssh-config [--config PATH] <alias> [--name NAME]`

Options:
  `--config PATH`  Read this file instead of ~/.ssh/config (before <alias>)
  `--name NAME`    Label the saved connection (defaults to <alias>)
  `-h`, `--help`    Print this help

Reads literal Host declarations from one file; does not follow Include or
evaluate Match. Only the alias and name are stored. OpenSSH still reads its
normal config at connection time.

Example:
  `porth import ssh-config lab --name lab-box`
";

const LIST: &str = "\
Show saved connections as tab-separated columns: NAME, ID, CONNECTION.

Usage:
  `porth list [--no-header] [--group GROUP]`

Options:
  `--group GROUP`  Match the exact group. Use `--group ''` for ungrouped records.
  `--no-header`  Omit the header line
  `-h`, `--help`   Print this help

Unnamed records show `-` as their name. For machine-readable output, use
`porth names`.

Examples:
  `porth list`
  `porth list --no-header | cut -f2`
";

const NAMES: &str = "\
Print one JSON object per saved connection with only its id and name.

Usage:
  `porth names [--group GROUP]`

Options:
  `--group GROUP`  Match the exact group. Use `--group ''` for ungrouped records.
  `-h`, `--help`  Print this help

Output looks like `{\"id\":\"3\",\"name\":\"dev\"}`; `name` is null for unnamed records.
Connection settings are never printed. Names are not unique, so callers tell
records apart by id.
";

const CONNECT: &str = "\
Open an interactive SSH session on a saved connection.

Usage:
  `porth connect [--forward-agent] <id|name>`

Options:
  `--forward-agent`  Forward the SSH agent for this invocation
  `-h`, `--help`     Print this help (before <id|name>)

An exact id wins; otherwise the name must match exactly one record.
For remote commands, use `porth exec`.
";

const EXEC: &str = "\
Execute a remote command on a saved connection.

Usage:
  `porth exec [-t] [--forward-agent] <id|name> [--] COMMAND...`

Options:
  `-t`               Allocate a terminal (keeps prompts enabled)
  `--forward-agent`  Forward the SSH agent for this invocation
  `-h`, `--help`       Print this help (before <id|name>)

An exact id wins; otherwise the name must match exactly one record. Options go
before <id|name>; everything after it is the remote command, except for one
optional `--`. By default SSH runs in batch mode without a terminal.

Examples:
  `porth exec dev uptime`
  `porth exec -t dev top`
";

const REMOVE: &str = "\
Delete one saved connection's record file.

Usage:
  `porth remove <id|name>`

Options:
  `-h`, `--help`  Print this help

An exact id wins; otherwise the name must match exactly one record. There is
no confirmation prompt. Only that connection's `{id}.record` file is deleted.

Examples:
  `porth remove dev`
  `porth remove 7`
";

const LOG: &str = "\
Read or manage the encrypted log of commands run with `porth exec <id|name> COMMAND...`.

Usage:
  `porth log init [--passphrase-stdin]`
  `porth log [--passphrase-stdin] [-n N] [<id|name>]`
  `porth log prune --before YYYY-MM`

Options:
  `--passphrase-stdin`  Read the passphrase from the first line of stdin
  `-n N`                Show at most N entries (default 20)
  `--before YYYY-MM`    With `prune`, delete month files before this month
  `-h`, `--help`          Print this help

Logging is off until `porth log init`. Writing never asks for the passphrase;
reading does.

Examples:
  `porth log init`
  `porth log dev -n 5`
  `porth log prune --before 2026-01`
";

const TUI: &str = "\
Open the interactive terminal UI over the saved connections.

Usage:
  `porth tui`
  `porth`

Options:
  `-h`, `--help`  Print this help

Requires a terminal. Press `q` or `esc` to quit; see the README for keys.
";

const HELP: &str = "\
Show help for porth or for one command.

Usage:
  `porth help [<command>]`
  `porth <command> --help`
";

fn color_enabled() -> bool {
    io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
}

const HEADING: &str = "\x1b[1;4m";
const LITERAL: &str = "\x1b[1;32m";
const RESET: &str = "\x1b[0m";

/// Apply or strip the markup described in the module docs.
fn render(text: &str, color: bool) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches('\n');
        let is_heading = !body.starts_with(' ') && body.ends_with(':') && !body.contains('`');
        if is_heading && color {
            out.push_str(HEADING);
            out.push_str(body);
            out.push_str(RESET);
        } else {
            let mut literal = false;
            for (index, part) in body.split('`').enumerate() {
                if index > 0 {
                    literal = !literal;
                    if color {
                        out.push_str(if literal { LITERAL } else { RESET });
                    }
                }
                out.push_str(part);
            }
        }
        out.push_str(&line[body.len()..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_render_strips_markup() {
        assert_eq!(
            render("Usage:\n  `porth list` shows\n", false),
            "Usage:\n  porth list shows\n"
        );
    }

    #[test]
    fn color_render_styles_headings_and_literals() {
        assert_eq!(
            render("Usage:\n  `porth`\n", true),
            format!("{HEADING}Usage:{RESET}\n  {LITERAL}porth{RESET}\n")
        );
    }

    #[test]
    fn every_listed_command_has_a_page_with_balanced_backticks() {
        for (name, _) in COMMANDS {
            let text = page(name).expect("page");
            assert_eq!(text.matches('`').count() % 2, 0, "{name}");
        }
        assert_eq!(overview().matches('`').count() % 2, 0);
    }
}
