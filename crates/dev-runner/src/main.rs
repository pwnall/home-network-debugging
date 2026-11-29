//! `netdebug-dev-runner` is the blessed capability launcher for this project's tools.
//!
//! It does three things, in this order, and then it is gone:
//!
//! 1. Confines the exec target to the `target/` directory of *its own* workspace, derived from
//!    its own canonicalized location and never from the argument.
//! 2. Refuses unless it is blessed: every capability in [`GRANTED`] must be in its effective set.
//! 3. Raises exactly [`GRANTED`] into the ambient set and `exec`s the target. Ambient is the only
//!    set that survives `execve` into a file with no capabilities of its own.
//!
//! Writing a file strips its capability xattrs, so `setcap` on `nest-check` would cost a `sudo`
//! password after every build. The thing that HOLDS capabilities (this, rarely edited) is kept
//! apart from the things that CHANGE (everything under `target/`). The pattern comes from the
//! sibling projects usb-teleporter (`dev-runner`) and vmcell (`vmcell-test-runner`).
//!
//! # Threat model
//!
//! Anything that can execute the installed copy AND write to this workspace's `target/` gets
//! `CAP_NET_RAW`, with no password. The copy is mode 0700, so that means processes running as the
//! developer. The capability allows sniffing and forging traffic. It does not allow reconfiguring
//! the network or becoming root; keep it that way. This is not a sandbox. Do not install it on a
//! shared machine.

#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use rustix::thread::{
    CapabilitySet, CapabilitySets, capabilities, capability_is_in_ambient_set,
    clear_ambient_capability_set, configure_capability_in_ambient_set, set_capabilities,
};

/// Directory, immediately below the workspace root, that holds the blessed copy. Outside
/// `target/` because cargo rewrites that, which strips capabilities.
const INSTALL_DIR_NAME: &str = ".dev-bin";

/// Cargo's build directory: the confinement root.
const TARGET_DIR_NAME: &str = "target";

/// The one command that installs and blesses this runner.
const BLESS_COMMAND: &str = "just bless-dev-runner";

const USAGE: &str = "usage: netdebug-dev-runner [--] <target-binary> [args...]\n\
     \n\
     Runs <target-binary> with CAP_NET_RAW in its ambient set. The target must live under\n\
     the target/ directory of this runner's own workspace.";

/// A capability this runner grants, and the operation that justifies it.
#[derive(Debug, Clone, Copy)]
struct Granted {
    cap: CapabilitySet,
    /// As `setcap` spells it.
    name: &'static str,
    why: &'static str,
}

/// The whole grant. `justfile`'s `dev_runner_caps` is the same set in `setcap` notation.
const GRANTED: [Granted; 1] = [Granted {
    cap: CapabilitySet::NET_RAW,
    name: "cap_net_raw",
    why: "AF_PACKET sockets: nest-check captures STP, DHCP, mDNS and ARP frames with libpcap",
}];

/// [`GRANTED`] as one set; a test keeps the two spellings equal.
const GRANTED_SET: CapabilitySet = CapabilitySet::NET_RAW;

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Usage,
    Launch {
        /// Untrusted until confined.
        target: OsString,
        forwarded: Vec<OsString>,
    },
}

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        // Only reachable for --help: a successful launch never returns.
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("netdebug-dev-runner: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: Vec<OsString>) -> Result<(), String> {
    match parse(args)? {
        Invocation::Usage => {
            eprintln!("{USAGE}");
            Ok(())
        }
        Invocation::Launch { target, forwarded } => launch(&target, &forwarded),
    }
}

/// Reads the arguments after `argv[0]`. A leading option is refused rather than guessed at.
fn parse(args: Vec<OsString>) -> Result<Invocation, String> {
    let mut rest = args.into_iter();
    let first = rest
        .next()
        .ok_or_else(|| format!("no exec target given\n{USAGE}"))?;
    let target = if first == OsStr::new("--help") || first == OsStr::new("-h") {
        return Ok(Invocation::Usage);
    } else if first == OsStr::new("--") {
        rest.next()
            .ok_or_else(|| format!("`--` with no exec target after it\n{USAGE}"))?
    } else if first.as_encoded_bytes().first() == Some(&b'-') {
        return Err(format!(
            "refusing {}: the first argument is the exec target, not an option\n{USAGE}",
            Path::new(&first).display()
        ));
    } else {
        first
    };
    Ok(Invocation::Launch {
        target,
        forwarded: rest.collect(),
    })
}

/// Confine, check the blessing, deliver the capabilities, exec. Returns only on failure.
///
/// Confinement comes first so that an unblessed copy still proves it refuses outside paths.
fn launch(target: &OsStr, forwarded: &[OsString]) -> Result<(), String> {
    let exe = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|error| format!("cannot resolve this runner's own path: {error}"))?;
    let resolved = confine_target_under(target, &trusted_target_root(&exe)?)?;

    let held = capabilities(None)
        .map_err(|errno| format!("cannot read this process's own capabilities: {errno}"))?;
    ensure_blessed(held.effective)?;
    deliver_capabilities(held)?;

    // Exec the canonicalized path that was checked, never the raw argument: a bare name would
    // trigger a PATH lookup.
    let error = Command::new(&resolved).args(forwarded).exec();
    Err(format!(
        "failed to exec the verified target {}: {error}",
        resolved.display()
    ))
}

fn ensure_blessed(effective: CapabilitySet) -> Result<(), String> {
    let missing: Vec<&str> = GRANTED
        .iter()
        .filter(|granted| !effective.contains(granted.cap))
        .map(|granted| granted.name)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "this copy is not blessed: {} missing from its effective capability set. Writing a binary \
         strips its file capabilities. Install it with: {BLESS_COMMAND}",
        missing.join(", ")
    ))
}

/// Derives the confinement root from the runner's own canonicalized path.
///
/// The blessed copy is `<workspace>/.dev-bin/<profile>/netdebug-dev-runner`, so targets must be
/// under `<workspace>/target`. The second loop covers an unblessed copy still in `target/`.
fn trusted_target_root(exe: &Path) -> Result<PathBuf, String> {
    for ancestor in exe.ancestors() {
        if ancestor.file_name() == Some(OsStr::new(INSTALL_DIR_NAME))
            && let Some(workspace) = ancestor.parent()
        {
            return Ok(workspace.join(TARGET_DIR_NAME));
        }
    }
    for ancestor in exe.ancestors() {
        if ancestor.file_name() == Some(OsStr::new(TARGET_DIR_NAME)) {
            return Ok(ancestor.to_path_buf());
        }
    }
    Err(format!(
        "cannot derive a trusted target root from {}. Install it with: {BLESS_COMMAND}",
        exe.display()
    ))
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

/// Component-wise descendant check. A string prefix would accept `target-evil/`.
fn confine_under(candidate: &Path, target_root: &Path) -> Result<(), String> {
    if has_parent_dir(candidate) {
        return Err(format!(
            "refusing target {}: it contains a `..` component",
            candidate.display()
        ));
    }
    if candidate.starts_with(target_root) {
        return Ok(());
    }
    Err(format!(
        "refusing target {}: it is not a descendant of this workspace's build directory {}",
        candidate.display(),
        target_root.display()
    ))
}

/// Resolves and confines the untrusted target, returning the path to exec.
///
/// `..` is refused on the raw input, because canonicalization would resolve it away.
fn confine_target_under(target: &OsStr, trusted_root: &Path) -> Result<PathBuf, String> {
    let raw = Path::new(target);
    if has_parent_dir(raw) {
        return Err(format!(
            "refusing target {}: it contains a `..` component",
            raw.display()
        ));
    }
    let root = trusted_root.canonicalize().map_err(|error| {
        format!(
            "cannot resolve build directory {}: {error}",
            trusted_root.display()
        )
    })?;
    let resolved = raw
        .canonicalize()
        .map_err(|error| format!("cannot resolve exec target {}: {error}", raw.display()))?;
    confine_under(&resolved, &root)?;
    if !resolved.is_file() {
        return Err(format!(
            "refusing target {}: it is not a regular file",
            resolved.display()
        ));
    }
    Ok(resolved)
}

/// Makes the inheritable and ambient sets exactly [`GRANTED_SET`], and reads them back.
///
/// Ambient is cleared first so that a nested launch can never widen the grant.
fn deliver_capabilities(held: CapabilitySets) -> Result<(), String> {
    clear_ambient_capability_set()
        .map_err(|errno| format!("cannot clear the inherited ambient set: {errno}"))?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: held.effective,
            permitted: held.permitted,
            inheritable: GRANTED_SET,
        },
    )
    .map_err(|errno| format!("cannot set the inheritable capabilities: {errno}"))?;
    for granted in GRANTED {
        configure_capability_in_ambient_set(granted.cap, true).map_err(|errno| {
            format!(
                "cannot raise {} into the ambient set: {errno} (needed for: {})",
                granted.name, granted.why
            )
        })?;
        let present = capability_is_in_ambient_set(granted.cap)
            .map_err(|errno| format!("cannot read the ambient set back: {errno}"))?;
        if !present {
            return Err(format!("{} did not land in the ambient set", granted.name));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_grant_is_exactly_net_raw_with_a_reason() {
        assert_eq!(GRANTED.len(), 1, "the grant grew or shrank: {GRANTED:?}");
        let mut folded = CapabilitySet::empty();
        for granted in GRANTED {
            assert_eq!(granted.cap.bits().count_ones(), 1, "{}", granted.name);
            assert!(granted.name.starts_with("cap_net_"), "{}", granted.name);
            assert!(granted.why.len() > 30, "{} has no reason", granted.name);
            folded = folded.union(granted.cap);
        }
        assert_eq!(folded, GRANTED_SET);
        // No tool needs these. All but the first are root by another name.
        for cap in [
            CapabilitySet::NET_ADMIN,
            CapabilitySet::SYS_ADMIN,
            CapabilitySet::SYS_MODULE,
            CapabilitySet::SETUID,
            CapabilitySet::SETPCAP,
            CapabilitySet::DAC_OVERRIDE,
        ] {
            assert!(!GRANTED_SET.contains(cap), "{cap:?} is in the grant");
        }
    }

    #[test]
    fn an_unblessed_copy_is_refused_by_name_with_the_remedy() {
        let refusal = ensure_blessed(CapabilitySet::empty()).expect_err("not blessed");
        assert!(refusal.contains("cap_net_raw"), "{refusal}");
        assert!(refusal.contains(BLESS_COMMAND), "{refusal}");
        assert!(ensure_blessed(CapabilitySet::NET_ADMIN).is_err());
        assert_eq!(ensure_blessed(GRANTED_SET), Ok(()));
    }

    #[test]
    fn confinement_needs_a_real_descendant() {
        let root = Path::new("/home/u/proj/target");
        assert!(confine_under(Path::new("/home/u/proj/target/debug/nest-check"), root).is_ok());
        assert!(confine_under(Path::new("/home/target/evil"), root).is_err());
        assert!(confine_under(Path::new("/home/u/other/target/debug/x"), root).is_err());
        assert!(confine_under(Path::new("/home/u/proj/target-evil/x"), root).is_err());
        assert!(confine_under(Path::new("/home/u/proj/target/../../bin/sh"), root).is_err());
        assert!(confine_target_under(OsStr::new("relative/../escape"), root).is_err());
    }

    #[test]
    fn the_trusted_root_comes_from_the_runners_own_location() {
        assert_eq!(
            trusted_target_root(Path::new("/p/.dev-bin/release/r")).unwrap(),
            Path::new("/p/target")
        );
        assert_eq!(
            trusted_target_root(Path::new("/p/target/debug/r")).unwrap(),
            Path::new("/p/target")
        );
        let refusal = trusted_target_root(Path::new("/usr/local/bin/r")).unwrap_err();
        assert!(refusal.contains(BLESS_COMMAND), "{refusal}");
    }

    #[test]
    fn the_first_argument_is_the_target_or_is_refused() {
        assert_eq!(
            parse(args(&["target/debug/x", "--flag"])).unwrap(),
            Invocation::Launch {
                target: "target/debug/x".into(),
                forwarded: args(&["--flag"]),
            }
        );
        assert_eq!(
            parse(args(&["--", "-odd"])).unwrap(),
            Invocation::Launch {
                target: "-odd".into(),
                forwarded: Vec::new(),
            }
        );
        assert_eq!(parse(args(&["-h"])).unwrap(), Invocation::Usage);
        assert!(parse(args(&[])).is_err());
        assert!(parse(args(&["--"])).is_err());
        assert!(parse(args(&["--nope", "target/debug/x"])).is_err());
    }
}
