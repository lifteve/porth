//! Non-interactive SSH connectivity probe.
//!
//! The probe argv is `fixed -o options + sanitized connection region` with no
//! remote command (`SessionType=none`). The spawned ssh authenticates and
//! then listens on a per-probe `ControlPath`; the proof is connecting to that
//! socket and matching the kernel-reported peer pid against the spawned
//! process — never a stderr string. `SSH_ASKPASS_REQUIRE=never` is injected
//! into the child environment so the `ControlMaster=ask` approval path can
//! only refuse.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::record::{Fields, os_bytes, os_string};
use crate::sshargv::{self, Analysis};

/// Result of a non-interactive SSH connectivity probe.
#[derive(Debug)]
pub(crate) struct ProbeOutcome {
    /// True only when the control socket's peer pid matched the spawned ssh.
    pub(crate) authenticated: bool,
    /// Tail of ssh stderr, for display when the probe fails.
    pub(crate) stderr_tail: String,
}

/// Fixed `-o` directives prepended to the user's connection arguments. ssh
/// option processing is first-set-wins for scalars, so these beat both later
/// `-o` flags and config files.
const FIXED_OPTIONS: &[&str] = &[
    "BatchMode=yes",
    "NumberOfPasswordPrompts=0",
    "ConnectionAttempts=1",
    "ConnectTimeout=5",
    "StrictHostKeyChecking=accept-new",
    "LogLevel=VERBOSE",
    // No remote command or subsystem runs.
    "SessionType=none",
    // Clears forwarding requests from config and argv (tun included).
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
    "ForkAfterAuthentication=no",
    // The evidence path: the main process listens here after authentication,
    // and every mux request that could start a new execution path must pass
    // an ask_permission call that `SSH_ASKPASS_REQUIRE=never` always refuses.
    "ControlMaster=ask",
    "ControlPersist=no",
];

/// The connection region for a `Fields` record (its whole argv — it never
/// carries a remote command).
pub(crate) fn fields_region(fields: &Fields) -> Vec<OsString> {
    let argv = fields.ssh_argv();
    let analysis = sshargv::analyze(&argv);
    sshargv::sanitize(&argv, &analysis).unwrap_or(argv)
}

/// The sanitized connection region of a Determined raw argv, for probing.
pub(crate) fn args_region(argv: &[OsString]) -> Option<Vec<OsString>> {
    let analysis = sshargv::analyze(argv);
    sshargv::sanitize(argv, &analysis)
}

/// Build `fixed options + guarded sanitized region` for `control_path`, then
/// re-parse the exact result: the destination token must be unchanged and the
/// command region must be empty. Any drift is an internal error, so the form
/// keeps the input instead of running a probe on wrong arguments.
pub(crate) fn build_probe_argv(
    region: &[OsString],
    control_path: &Path,
) -> Result<Vec<OsString>, String> {
    let destination = match sshargv::analyze(region) {
        Analysis::Determined { destination, .. } => os_bytes(&region[destination]).to_vec(),
        Analysis::Undetermined => {
            return Err("internal error: probe region is unparseable".into());
        }
    };
    let guarded = sshargv::guard(region)?;

    let mut argv: Vec<OsString> = Vec::new();
    for option in FIXED_OPTIONS {
        argv.push("-o".into());
        argv.push((*option).into());
    }
    let mut control = b"ControlPath=".to_vec();
    control.extend_from_slice(os_bytes(control_path.as_os_str()));
    argv.push("-o".into());
    argv.push(os_string(control));
    argv.extend(guarded);

    match sshargv::analyze(&argv) {
        Analysis::Determined {
            destination: found,
            command_start,
            ..
        } if command_start == argv.len() && os_bytes(&argv[found]) == destination.as_slice() => {
            Ok(argv)
        }
        _ => Err("internal error: probe argv lost its destination".into()),
    }
}

static NEXT_PROBE_DIR: AtomicU64 = AtomicU64::new(0);

/// A fresh 0700 directory holding only the control socket, with a short
/// unique name so the socket path (including OpenSSH's `.<16 chars>` staging
/// name) fits inside `sockaddr_un`.
fn socket_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "porth-{}-{}",
        std::process::id(),
        NEXT_PROBE_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            let _ = fs::remove_dir(&dir);
            return Err(format!("failed to secure {}: {error}", dir.display()));
        }
    }
    Ok(dir)
}

/// Probe `region` (already sanitized): build the probe argv, run it, and
/// treat a peer-pid match on the control socket as authentication.
pub(crate) fn probe(ssh: &Path, region: &[OsString]) -> Result<ProbeOutcome, String> {
    let dir = socket_dir()?;
    let socket = dir.join("s");
    let result = if os_bytes(socket.as_os_str()).len() + 17 >= 104 {
        Err("control socket path is too long for sockaddr_un".into())
    } else {
        build_probe_argv(region, &socket).and_then(|argv| run_probe(ssh, &argv, &socket))
    };
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Peer credentials that carry a pid only exist as `SO_PEERCRED` on Linux
/// here; on every other platform the evidence cannot be accepted, so a
/// connection-changing save fails rather than guessing.
#[cfg(not(target_os = "linux"))]
fn run_probe(_ssh: &Path, _argv: &[OsString], _socket: &Path) -> Result<ProbeOutcome, String> {
    Err("cannot verify the connection on this platform: \
         the probe requires Linux SO_PEERCRED peer credentials"
        .into())
}

#[cfg(target_os = "linux")]
fn run_probe(ssh: &Path, argv: &[OsString], socket: &Path) -> Result<ProbeOutcome, String> {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::ACTIVE_ENV;

    /// Mirrors `struct ucred` for `SO_PEERCRED`.
    #[repr(C)]
    struct Ucred {
        pid: i32,
        #[allow(dead_code)]
        uid: u32,
        #[allow(dead_code)]
        gid: u32,
    }

    unsafe extern "C" {
        fn getsockopt(fd: i32, level: i32, name: i32, value: *mut Ucred, len: *mut u32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    const SIGKILL: i32 = 9;
    /// Covers option processing (`Match exec` can block), the connection,
    /// stderr draining, and child reaping.
    const WATCHDOG: Duration = Duration::from_secs(20);
    const JOIN_LIMIT: Duration = Duration::from_secs(2);

    fn peer_pid(stream: &UnixStream) -> Result<i32, String> {
        let mut ucred = Ucred {
            pid: -1,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<Ucred>() as u32;
        let rc = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                SOL_SOCKET,
                SO_PEERCRED,
                &mut ucred,
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<Ucred>() {
            return Err("could not read the control socket peer credentials".into());
        }
        Ok(ucred.pid)
    }

    fn reap(child: &mut Child, rx: &mpsc::Receiver<String>) -> String {
        unsafe {
            kill(-(child.id() as i32), SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        rx.recv_timeout(JOIN_LIMIT).unwrap_or_default()
    }

    // SSH_ASKPASS_REQUIRE=never is set into the child's environment here,
    // before spawn: the mux `ask` approval path is guaranteed to refuse, so
    // no mux request can start a session, forwarding, or command. The env
    // belongs to the child; the parent's is untouched.
    let mut command = Command::new(ssh);
    command
        .args(argv)
        .env(ACTIVE_ENV, "1")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);
    let deadline = Instant::now() + WATCHDOG;
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to start {}: {error}", ssh.display()))?;
    let child_pid = child.id() as i32;

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture ssh stderr".to_owned())?;
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut tail: Vec<String> = Vec::new();
        let mut line = Vec::new();
        while let Ok(n) = reader.read_until(b'\n', &mut line) {
            if n == 0 {
                break;
            }
            tail.push(String::from_utf8_lossy(&line).into_owned());
            if tail.len() > 16 {
                tail.remove(0);
            }
            line.clear();
        }
        let _ = tx.send(tail.join(""));
    });

    let mut outcome: Option<Result<ProbeOutcome, String>> = None;
    while outcome.is_none() {
        match UnixStream::connect(socket) {
            Ok(stream) => {
                let pid = match peer_pid(&stream) {
                    Ok(pid) => pid,
                    Err(error) => {
                        let tail = reap(&mut child, &rx);
                        outcome = Some(Ok(ProbeOutcome {
                            authenticated: false,
                            stderr_tail: format!("{error}\n{tail}"),
                        }));
                        continue;
                    }
                };
                // Compare pids before killing or reaping the child: a match
                // decided after reaping could hit a recycled pid.
                let matched = pid == child_pid;
                let tail = reap(&mut child, &rx);
                outcome = Some(Ok(ProbeOutcome {
                    authenticated: matched,
                    stderr_tail: if matched {
                        tail
                    } else {
                        format!("control socket peer pid does not match the probe\n{tail}")
                    },
                }));
            }
            Err(_) => match child.try_wait() {
                Ok(Some(_)) => {
                    let tail = reap(&mut child, &rx);
                    outcome = Some(Ok(ProbeOutcome {
                        authenticated: false,
                        stderr_tail: tail,
                    }));
                }
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(40));
                }
                Ok(None) => {
                    let tail = reap(&mut child, &rx);
                    outcome = Some(Ok(ProbeOutcome {
                        authenticated: false,
                        stderr_tail: format!("connection check timed out\n{tail}"),
                    }));
                }
                Err(error) => {
                    let _ = reap(&mut child, &rx);
                    outcome = Some(Err(format!("failed to poll ssh: {error}")));
                }
            },
        }
    }
    outcome.expect("probe loop always resolves")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn probe_argv_combines_fixed_options_and_guarded_region() {
        let argv = build_probe_argv(&argv(&["-i", "/k", "u@h", "-p", "22"]), Path::new("/tmp/s"))
            .expect("probe argv");
        let text: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for option in [
            "BatchMode=yes",
            "NumberOfPasswordPrompts=0",
            "ConnectionAttempts=1",
            "ConnectTimeout=5",
            "StrictHostKeyChecking=accept-new",
            "LogLevel=VERBOSE",
            "SessionType=none",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ForkAfterAuthentication=no",
            "ControlMaster=ask",
            "ControlPersist=no",
            "ControlPath=/tmp/s",
        ] {
            assert!(text.iter().any(|arg| arg == option), "missing {option}");
        }
        let suffix: Vec<&str> = argv[argv.len() - 6..]
            .iter()
            .map(|a| a.to_str().expect("ascii"))
            .collect();
        assert_eq!(suffix, ["-i", "/k", "-n", "u@h", "-p", "22"]);
    }

    #[test]
    fn probe_argv_rejects_an_unparseable_region() {
        assert!(build_probe_argv(&argv(&["-o", "x"]), Path::new("/tmp/s")).is_err());
        assert!(build_probe_argv(&argv(&[]), Path::new("/tmp/s")).is_err());
    }

    #[test]
    fn fields_region_sanitizes_to_connection_only() {
        let fields = Fields {
            host: "example.test".into(),
            user: Some("deploy".into()),
            port: Some(2222),
            identity: Some("/keys/id".into()),
        };
        let region = fields_region(&fields);
        assert_eq!(
            region,
            argv(&["-p", "2222", "-i", "/keys/id", "deploy@example.test"])
        );
    }

    #[test]
    fn args_region_strips_the_command_and_dangerous_options() {
        let region = args_region(&argv(&[
            "-v", "-L", "1:2:3", "-p", "2222", "u@h", "echo", "hi",
        ]))
        .expect("determined");
        assert_eq!(region, argv(&["-p", "2222", "u@h"]));
    }

    #[test]
    fn args_region_is_none_when_undetermined() {
        assert!(args_region(&argv(&["host", "-p"])).is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn probe_fails_where_peer_pid_is_unverifiable() {
        // No ssh ever runs: the platform cannot accept the evidence, so a
        // connection-changing save fails closed.
        let result = probe(Path::new("/bin/false"), &argv(&["host"]));
        assert!(result.is_err());
    }
}
