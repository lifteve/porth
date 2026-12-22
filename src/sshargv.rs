//! Strict ssh argv analysis mirroring OpenSSH's option scanning (the `again:`
//! loop in ssh.c), plus the probe transformations built on top of it.

use std::ffi::OsString;

use crate::record::{os_bytes, os_string};

/// Options that take no value (the getopt flag string).
const FLAG_OPTIONS: &[u8] = b"1246ACGKMNTVXYZafgknqstvxy";
/// Options that take a value.
const VALUE_OPTIONS: &[u8] = b"BDEFIJLOPQRSWbceilmopw";

/// Flags dropped for probing: session/exec forms (`-f` `-N` `-s`), logging
/// killers (`-q` `-y`), immediate-exit flags (`-G` `-V` `-Z`), master mode
/// (`-M`, unified through `ControlMaster=ask`), and `-v` noise.
const REMOVE_FLAGS: &[u8] = b"fNsqyGVZMv";
/// Value options dropped for probing: forwardings, the log file, mux control,
/// and queries. `-S` overrides the control path and `-O` steers an existing
/// mux, so both must go.
const REMOVE_VALUES: &[u8] = b"DELOQRSWw";

/// The parser-side role of one argv token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// An `-option` token; a value may be joined inside it.
    Option,
    /// A token consumed as the value of the previous option.
    OptionValue,
    /// A `--` token that ended option scanning.
    Terminator,
    /// The `[user@]host` destination.
    Destination,
    /// Part of the remote command.
    Command,
}

/// Result of scanning an ssh argv the way OpenSSH does.
#[derive(Debug)]
pub(crate) enum Analysis {
    Determined {
        /// Index of the destination token.
        destination: usize,
        /// Index of the first remote-command token (equal to `argv.len()`
        /// when there is no command). The connection region is
        /// `argv[..command_start]`.
        command_start: usize,
        /// Per-token role, same length as the input.
        roles: Vec<Role>,
    },
    /// Unknown option, a missing option value, or no destination.
    Undetermined,
}

/// Parse `args` like OpenSSH's `again:` loop: option scanning continues after
/// the destination, the remote command starts at the first non-option after
/// the destination, and `terminated` is set when the last token a pass
/// consumed is `--` — including a `--` swallowed as an option value.
pub(crate) fn analyze(args: &[OsString]) -> Analysis {
    let tokens: Vec<&[u8]> = args.iter().map(|arg| os_bytes(arg)).collect();
    let n = tokens.len();
    let mut roles = vec![Role::Command; n];
    let mut i = 0;
    let mut destination: Option<usize> = None;
    let mut command_start: Option<usize> = None;

    while i < n {
        // One getopt pass: consume option tokens until a non-option (or the
        // end of argv) stops it.
        let mut last_consumed: Option<usize> = None;
        while i < n {
            let token = tokens[i];
            if token == b"--" {
                roles[i] = Role::Terminator;
                last_consumed = Some(i);
                i += 1;
                break;
            }
            if token.len() < 2 || token[0] != b'-' {
                break;
            }
            roles[i] = Role::Option;
            last_consumed = Some(i);
            let cluster = &token[1..];
            let mut j = 0;
            while j < cluster.len() {
                let c = cluster[j];
                if FLAG_OPTIONS.contains(&c) {
                    j += 1;
                    continue;
                }
                if VALUE_OPTIONS.contains(&c) {
                    if j + 1 == cluster.len() {
                        if i + 1 >= n {
                            return Analysis::Undetermined;
                        }
                        roles[i + 1] = Role::OptionValue;
                        last_consumed = Some(i + 1);
                        i += 1;
                    }
                    break;
                }
                return Analysis::Undetermined;
            }
            i += 1;
        }
        let terminated = last_consumed.is_some_and(|li| tokens[li] == b"--");
        if i >= n {
            if destination.is_none() {
                return Analysis::Undetermined;
            }
            command_start = Some(n);
            break;
        }
        // tokens[i] stopped the pass, so it is a non-option.
        if destination.is_none() {
            destination = Some(i);
            roles[i] = Role::Destination;
            i += 1;
            if i >= n || terminated {
                command_start = Some(i);
                break;
            }
            continue;
        }
        command_start = Some(i);
        break;
    }

    match (destination, command_start) {
        (Some(destination), Some(command_start)) => Analysis::Determined {
            destination,
            command_start,
            roles,
        },
        _ => Analysis::Undetermined,
    }
}

/// Drop probe-unsafe options from the connection region of a Determined argv.
/// Remaining options keep their order and their side of the destination;
/// nothing moves across it. Returns `None` when `analysis` is not Determined.
pub(crate) fn sanitize(args: &[OsString], analysis: &Analysis) -> Option<Vec<OsString>> {
    let Analysis::Determined {
        command_start,
        roles,
        ..
    } = analysis
    else {
        return None;
    };
    let mut out = Vec::new();
    let mut skip_next = false;
    for (i, role) in roles.iter().enumerate().take(*command_start) {
        if skip_next {
            skip_next = false;
            continue;
        }
        match role {
            Role::Destination | Role::Terminator | Role::OptionValue => out.push(args[i].clone()),
            Role::Option => {
                let token = os_bytes(&args[i]);
                let cluster = &token[1..];
                let mut kept: Vec<u8> = Vec::new();
                let mut drop_token = false;
                let mut drop_next = false;
                let mut j = 0;
                while j < cluster.len() {
                    let c = cluster[j];
                    if REMOVE_FLAGS.contains(&c) {
                        j += 1;
                        continue;
                    }
                    if REMOVE_VALUES.contains(&c) {
                        drop_token = true;
                        drop_next = j + 1 == cluster.len();
                        break;
                    }
                    if FLAG_OPTIONS.contains(&c) {
                        kept.push(c);
                        j += 1;
                        continue;
                    }
                    if VALUE_OPTIONS.contains(&c) {
                        kept.push(c);
                        kept.extend_from_slice(&cluster[j + 1..]);
                        break;
                    }
                    kept.push(c); // unreachable in a Determined argv
                    j += 1;
                }
                if drop_token {
                    skip_next = drop_next;
                    continue;
                }
                if !kept.is_empty() {
                    let mut rebuilt = Vec::with_capacity(kept.len() + 1);
                    rebuilt.push(b'-');
                    rebuilt.extend_from_slice(&kept);
                    out.push(os_string(rebuilt));
                }
            }
            Role::Command => {} // unreachable: the region ends at command_start
        }
    }
    Some(out)
}

/// Insert the inert `-n` guard into an already sanitized region, right before
/// the destination — or before a `--` terminator (parser role, not a string
/// compare) that directly precedes it. This keeps option removal from making
/// `--` the last token consumed before the destination, which would falsely
/// terminate option scanning.
pub(crate) fn guard(region: &[OsString]) -> Result<Vec<OsString>, String> {
    let Analysis::Determined {
        destination, roles, ..
    } = analyze(region)
    else {
        return Err("internal error: sanitized arguments are unparseable".into());
    };
    let mut out = region.to_vec();
    let at = if destination > 0 && roles[destination - 1] == Role::Terminator {
        destination - 1
    } else {
        destination
    };
    out.insert(at, OsString::from("-n"));
    Ok(out)
}

/// The connection part of an argv: every token before the remote command,
/// minus a trailing `--` that only separated that command. Options keep
/// their order and their side of the destination. `None` when the argv
/// cannot be analyzed, because the command boundary is then unknown.
pub(crate) fn connection_region(args: &[OsString]) -> Option<Vec<OsString>> {
    let Analysis::Determined {
        command_start,
        roles,
        ..
    } = analyze(args)
    else {
        return None;
    };
    let mut end = command_start;
    if end > 0 && roles[end - 1] == Role::Terminator {
        end -= 1;
    }
    Some(args[..end].to_vec())
}

/// Why a remote command could not be appended. The messages never echo the
/// saved arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppendError {
    /// The saved argv cannot be analyzed, so the command boundary is unknown.
    Unparseable,
    /// The saved argv already carries a remote command.
    SavedCommand,
    /// Neither placement made OpenSSH read the command as the command.
    Unplaceable,
}

impl std::fmt::Display for AppendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unparseable => "the saved connection arguments cannot be analyzed",
            Self::SavedCommand => "the saved connection already includes a remote command",
            Self::Unplaceable => "the remote command cannot be placed after the saved connection",
        })
    }
}

/// Append a remote command to a saved connection argv so that OpenSSH reads
/// every `command` token as the command, even one that starts with `-`.
/// A `--` separator is added unless option scanning already stopped before
/// the end of `saved`.
pub(crate) fn append_command(
    saved: &[OsString],
    command: &[OsString],
) -> Result<Vec<OsString>, AppendError> {
    let Analysis::Determined { command_start, .. } = analyze(saved) else {
        return Err(AppendError::Unparseable);
    };
    if command_start < saved.len() {
        return Err(AppendError::SavedCommand);
    }
    for separator in [true, false] {
        let mut out = saved.to_vec();
        if separator {
            out.push(OsString::from("--"));
        }
        let start = out.len();
        out.extend_from_slice(command);
        if let Analysis::Determined { command_start, .. } = analyze(&out)
            && command_start == start
        {
            return Ok(out);
        }
    }
    Err(AppendError::Unplaceable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn determined(args: &[OsString]) -> (usize, usize, Vec<Role>) {
        match analyze(args) {
            Analysis::Determined {
                destination,
                command_start,
                roles,
            } => (destination, command_start, roles),
            Analysis::Undetermined => panic!("expected a determined parse for {args:?}"),
        }
    }

    #[test]
    fn plain_destination_and_command() {
        let (dest, cmd, roles) = determined(&argv(&["user@host", "echo", "hi"]));
        assert_eq!((dest, cmd), (0, 1));
        assert_eq!(roles[0], Role::Destination);
        assert_eq!(roles[1], Role::Command);
    }

    #[test]
    fn options_after_destination_still_parse() {
        // `ssh host -p 22` keeps -p as an option; the region covers it.
        let (dest, cmd, roles) = determined(&argv(&["host", "-p", "22"]));
        assert_eq!((dest, cmd), (0, 3));
        assert_eq!(roles[1], Role::Option);
        assert_eq!(roles[2], Role::OptionValue);
    }

    #[test]
    fn command_starts_at_first_non_option_after_destination() {
        let (_dest, cmd, roles) = determined(&argv(&["host", "-p", "22", "ls", "-l"]));
        assert_eq!(cmd, 3);
        assert_eq!(roles[3], Role::Command);
        assert_eq!(roles[4], Role::Command);
    }

    #[test]
    fn terminator_makes_everything_after_destination_a_command() {
        // `-- host -p 22`: the terminator is consumed first, so -p 22 is the
        // remote command.
        let (dest, cmd, _) = determined(&argv(&["--", "host", "-p", "22"]));
        assert_eq!((dest, cmd), (1, 2));
        // `host -- -p 22`: destination first, then the terminator puts
        // -p 22 into the command too.
        let (dest, cmd, _) = determined(&argv(&["host", "--", "-p", "22"]));
        assert_eq!((dest, cmd), (0, 2));
        // But without a terminator, post-destination options still parse.
        let (dest, cmd, _) = determined(&argv(&["host", "-p", "22"]));
        assert_eq!((dest, cmd), (0, 3));
    }

    #[test]
    fn option_value_dashdash_also_terminates() {
        // -i consumes "--" as its value; the pass then stops at "host" with
        // "--" as the last consumed token, so -p 22 becomes the command.
        let (dest, cmd, roles) = determined(&argv(&["-i", "--", "host", "-p", "22"]));
        assert_eq!((dest, cmd), (2, 3));
        assert_eq!(roles[0], Role::Option);
        assert_eq!(roles[1], Role::OptionValue);
        assert_eq!(roles[2], Role::Destination);
        assert_eq!(roles[3], Role::Command);
    }

    #[test]
    fn clustered_and_joined_options() {
        let (dest, cmd, roles) = determined(&argv(&["-vp2222", "-4A", "u@h", "-i", "/k", "true"]));
        assert_eq!((dest, cmd), (2, 5));
        assert_eq!(roles[0], Role::Option);
        assert_eq!(roles[1], Role::Option);
        assert_eq!(roles[3], Role::Option);
        assert_eq!(roles[4], Role::OptionValue);
    }

    #[test]
    fn undetermined_on_unknown_option_missing_value_or_no_destination() {
        assert!(matches!(
            analyze(&argv(&["-z", "host"])),
            Analysis::Undetermined
        ));
        assert!(matches!(
            analyze(&argv(&["host", "-p"])),
            Analysis::Undetermined
        ));
        assert!(matches!(analyze(&argv(&["-v"])), Analysis::Undetermined));
        assert!(matches!(analyze(&argv(&[])), Analysis::Undetermined));
        assert!(matches!(analyze(&argv(&["--"])), Analysis::Undetermined));
        assert!(matches!(
            analyze(&argv(&["--long", "host"])),
            Analysis::Undetermined
        ));
    }

    #[test]
    fn lone_dash_and_empty_tokens_are_positional() {
        let (dest, ..) = determined(&argv(&["-"]));
        assert_eq!(dest, 0);
        let (dest, ..) = determined(&argv(&["", "-v", "x"]));
        assert_eq!(dest, 0);
    }

    #[test]
    fn trailing_dashdash_stays_in_the_region() {
        let (dest, cmd, roles) = determined(&argv(&["host", "-v", "--"]));
        assert_eq!((dest, cmd), (0, 3));
        assert_eq!(roles[2], Role::Terminator);
    }

    #[test]
    fn sanitize_drops_flags_and_value_options() {
        let args = argv(&[
            "-f", "-N", "-q", "-v", "-G", "-M", "-D", "8080", "-L", "x", "-E", "log", "-S", "ctl",
            "-O", "check", "-W", "h:1", "-w", "0:0", "-p", "22", "-i", "/k", "-o", "A=b", "u@h",
        ]);
        let analysis = analyze(&args);
        let out = sanitize(&args, &analysis).expect("determined");
        assert_eq!(out, argv(&["-p", "22", "-i", "/k", "-o", "A=b", "u@h"]));
    }

    #[test]
    fn sanitize_keeps_joined_values_and_post_destination_options() {
        let args = argv(&["-vp2222", "host", "-q", "-i", "/k"]);
        let analysis = analyze(&args);
        let out = sanitize(&args, &analysis).expect("determined");
        // -v is stripped from the cluster but the joined -p value stays;
        // post-destination -q is removed and -i /k survives in place.
        assert_eq!(out, argv(&["-p2222", "host", "-i", "/k"]));
    }

    #[test]
    fn sanitize_drops_value_consumed_dashdash() {
        // -i -- : the "--" is -i's value, removed together when -i itself is
        // kept; here -D is dropped and takes its separate value with it.
        let args = argv(&["-D", "--", "host"]);
        let analysis = analyze(&args);
        let out = sanitize(&args, &analysis).expect("determined");
        assert_eq!(out, argv(&["host"]));
    }

    #[test]
    fn sanitize_never_touches_the_command() {
        let args = argv(&["host", "--", "-O", "exit"]);
        let analysis = analyze(&args);
        let out = sanitize(&args, &analysis).expect("determined");
        // -O is in the command region, outside the connection region.
        assert_eq!(out, argv(&["host", "--"]));
    }

    #[test]
    fn guard_inserts_n_before_destination() {
        let out = guard(&argv(&["-p", "22", "u@h", "-i", "/k"])).expect("guard");
        assert_eq!(out, argv(&["-p", "22", "-n", "u@h", "-i", "/k"]));
    }

    #[test]
    fn guard_inserts_before_a_real_terminator() {
        let out = guard(&argv(&["--", "host"])).expect("guard");
        assert_eq!(out, argv(&["-n", "--", "host"]));
    }

    #[test]
    fn guard_goes_before_destination_not_an_option_value_dashdash() {
        // The "--" here is -i's value (role OptionValue), not a terminator.
        let out = guard(&argv(&["-i", "--", "host"])).expect("guard");
        assert_eq!(out, argv(&["-i", "--", "-n", "host"]));
    }

    #[test]
    fn removal_and_guard_keep_command_empty() {
        // The documented regression case: removing -q would otherwise leave
        // "--" (consumed as -i's value) as the last token before host, which
        // would terminate option scanning and turn "-p 22" into a command.
        let args = argv(&["-i", "--", "-q", "host", "-p", "22"]);
        let analysis = analyze(&args);
        let region = sanitize(&args, &analysis).expect("determined");
        assert_eq!(region, argv(&["-i", "--", "host", "-p", "22"]));
        let guarded = guard(&region).expect("guard");
        assert_eq!(guarded, argv(&["-i", "--", "-n", "host", "-p", "22"]));
        match analyze(&guarded) {
            Analysis::Determined {
                destination,
                command_start,
                ..
            } => {
                assert_eq!(guarded[destination], OsString::from("host"));
                assert_eq!(command_start, guarded.len());
            }
            Analysis::Undetermined => panic!("guarded argv must parse"),
        }
    }

    #[test]
    fn connection_region_drops_only_the_command() {
        let cases: &[(&[&str], &[&str])] = &[
            (&["host", "echo", "hi"], &["host"]),
            (&["host", "-p", "22", "ls", "-l"], &["host", "-p", "22"]),
            (&["-p", "22", "u@h", "uname"], &["-p", "22", "u@h"]),
            (&["host", "--", "-v"], &["host"]),
            (&["-p", "22", "host", "--", "ls"], &["-p", "22", "host"]),
            (&["--", "host", "ls"], &["--", "host"]),
            // "--" here is -i's value, not a separator, and must stay.
            (&["-i", "--", "host", "ls"], &["-i", "--", "host"]),
            (&["host", "-p", "22"], &["host", "-p", "22"]),
            (&["host", "-v", "--"], &["host", "-v"]),
        ];
        for (input, expected) in cases {
            assert_eq!(
                connection_region(&argv(input)),
                Some(argv(expected)),
                "{input:?}"
            );
        }
    }

    #[test]
    fn connection_region_is_none_when_undetermined() {
        assert_eq!(connection_region(&argv(&["-z", "host", "ls"])), None);
        assert_eq!(connection_region(&argv(&["-p"])), None);
        assert_eq!(connection_region(&argv(&[])), None);
    }

    #[test]
    fn append_command_separates_with_dashdash() {
        let out =
            append_command(&argv(&["u@h", "-p", "22"]), &argv(&["ls", "-la"])).expect("append");
        assert_eq!(out, argv(&["u@h", "-p", "22", "--", "ls", "-la"]));
        let out = append_command(&argv(&["-p", "22", "u@h"]), &argv(&["-v"])).expect("append");
        assert_eq!(out, argv(&["-p", "22", "u@h", "--", "-v"]));
    }

    #[test]
    fn append_command_skips_the_separator_when_scanning_already_stopped() {
        // A "--" before the destination ends option scanning, so another
        // "--" would become part of the remote command.
        let out = append_command(&argv(&["--", "host"]), &argv(&["-v"])).expect("append");
        assert_eq!(out, argv(&["--", "host", "-v"]));
        let out = append_command(&argv(&["host", "-v", "--"]), &argv(&["ls"])).expect("append");
        assert_eq!(out, argv(&["host", "-v", "--", "ls"]));
        // A "--" consumed as -i's value also stops scanning in OpenSSH.
        let out = append_command(&argv(&["-i", "--", "host"]), &argv(&["ls"])).expect("append");
        assert_eq!(out, argv(&["-i", "--", "host", "ls"]));
    }

    #[test]
    fn append_command_refuses_saved_commands_and_unparseable_argv() {
        assert_eq!(
            append_command(&argv(&["host", "echo"]), &argv(&["ls"])),
            Err(AppendError::SavedCommand)
        );
        assert_eq!(
            append_command(&argv(&["-z", "host"]), &argv(&["ls"])),
            Err(AppendError::Unparseable)
        );
    }

    #[test]
    fn region_then_append_keeps_the_command_position() {
        for input in [
            &["host", "echo", "a b"][..],
            &["-p", "22", "host", "--", "-v", "x"][..],
            &["--", "host", "ls"][..],
            &["-i", "--", "host", "-p", "22", "ls"][..],
        ] {
            let args = argv(input);
            let Analysis::Determined { command_start, .. } = analyze(&args) else {
                panic!("{input:?} must parse");
            };
            let region = connection_region(&args).expect("region");
            let command = args[command_start..].to_vec();
            let rebuilt = append_command(&region, &command).expect("append");
            let Analysis::Determined {
                command_start: rebuilt_start,
                ..
            } = analyze(&rebuilt)
            else {
                panic!("rebuilt {rebuilt:?} must parse");
            };
            assert_eq!(rebuilt[rebuilt_start..].to_vec(), command, "{input:?}");
        }
    }
}
