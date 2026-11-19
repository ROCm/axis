// Copyright 2026 Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Landlock LSM filesystem isolation (Linux kernel 5.13+).
//!
//! Applies declarative read-only and read-write path allowlists to the
//! calling process using the Landlock ABI V2+ syscalls. Landlock is a
//! default-deny model: any path not explicitly granted access is blocked.
//!
//! Pathname UNIX `connect()` / addressed `sendmsg()` is filesystem access, not
//! a network-mode exception. Landlock ABI 9+ (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`)
//! is handled and is **not** granted on allow paths, so host sockets created
//! outside the domain (`/var/run/docker.sock`, a credential socket under `/tmp`)
//! are default-denied. Sockets the sandbox itself creates remain connectable.
//! The one exception is the host resolver socket in `network.mode: allow`,
//! granted on the socket file alone (see `resolver.rs`).
//! Named `deny:` entries are not subtracted from allow rules (Landlock cannot
//! do that); they are validated, and Unix connect relies on this default-deny.
//! ABI < 9 cannot enforce pathname Unix connect, so the launcher supervises
//! `connect()` instead under either compatibility mode
//! (`connect_attribution::UnixConnectPolicy::Beneath`). ABI 6+ also scopes
//! abstract Unix connect to the domain.

use super::resolver::{HostResolver, ResolverConfig};
use axis_core::policy::{Compatibility, FilesystemPolicy};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::io::RawFd;
use std::path::{Component, Path, PathBuf};

// ── Landlock syscall numbers (x86_64, also used via asm-generic) ──────────

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

// ── Landlock constants ────────────────────────────────────────────────────

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

// Filesystem access rights (Landlock ABI V1+)
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
// ABI V2+
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI V3+
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
// ABI V9+: pathname UNIX connect(2) / sendmsg(2) to sockets created outside
// the Landlock domain. Not included in path grants. (ABI V5 IOCTL_DEV is 1<<15.)
const LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;

/// Landlock ABI that can deny pathname UNIX connect to host sockets.
const LANDLOCK_ABI_RESOLVE_UNIX: i32 = 9;

// ABI V6+: abstract UNIX connect to sockets created outside the domain.
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_ABI_SCOPE: i32 = 6;

const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const DEV_NULL: &str = "/dev/null";
const SANDBOX_TMPDIR_NAME: &str = ".axis-tmp";
const WORKSPACE_PLACEHOLDER: &str = "{workspace}";
const TMPDIR_PLACEHOLDER: &str = "{tmpdir}";

/// Read-only access rights.
const ACCESS_READ: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

/// Full read-write access rights.
const ACCESS_READ_WRITE: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const ACCESS_FILE: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const ACCESS_DEV_NULL: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;

// ── Landlock structs (must match kernel ABI) ──────────────────────────────

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `landlock_ruleset_attr` size before ABI 6 added `scoped`.
const LANDLOCK_RULESET_ATTR_SIZE_V1: usize = 2 * std::mem::size_of::<u64>();

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: RawFd,
}

// ── Syscall wrappers ──────────────────────────────────────────────────────

unsafe fn landlock_create_ruleset(
    attr: *const LandlockRulesetAttr,
    size: usize,
    flags: u32,
) -> libc::c_long {
    unsafe { libc::syscall(SYS_LANDLOCK_CREATE_RULESET, attr, size, flags) }
}

unsafe fn landlock_add_rule(
    ruleset_fd: RawFd,
    rule_type: u32,
    rule_attr: *const LandlockPathBeneathAttr,
    flags: u32,
) -> libc::c_long {
    unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            rule_type,
            rule_attr,
            flags,
        )
    }
}

unsafe fn landlock_restrict_self(ruleset_fd: RawFd, flags: u32) -> libc::c_long {
    unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, flags) }
}

#[derive(Debug)]
pub(crate) struct PreparedLandlockRuleset {
    fd: RawFd,
    denies_host_unix_connect: bool,
}

impl PreparedLandlockRuleset {
    /// Whether the kernel denies pathname Unix connect to sockets created
    /// outside the sandbox (`RESOLVE_UNIX`, ABI 9+).
    pub(crate) fn denies_host_unix_connect(&self) -> bool {
        self.denies_host_unix_connect
    }

    pub(crate) fn restrict_current_process(&self) -> Result<(), i32> {
        let ret = unsafe { landlock_restrict_self(self.fd, 0) };
        if ret < 0 {
            Err(current_errno())
        } else {
            Ok(())
        }
    }
}

impl Drop for PreparedLandlockRuleset {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Restricts the calling process to a Landlock domain that only scopes
/// abstract Unix connect (ABI 6+), leaving filesystem access to the caller's
/// other layers. The caller must already have set `no_new_privs`.
pub(crate) fn restrict_current_process_to_abstract_unix_scope() -> Result<(), String> {
    let abi = detect_abi_version()?;
    if abi < LANDLOCK_ABI_SCOPE {
        return Err(format!(
            "landlock: ABI {abi} cannot scope abstract Unix sockets (needs ABI >= {LANDLOCK_ABI_SCOPE})"
        ));
    }
    let attr = LandlockRulesetAttr {
        handled_access_fs: 0,
        handled_access_net: 0,
        scoped: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    let ruleset_fd =
        unsafe { landlock_create_ruleset(&attr, std::mem::size_of::<LandlockRulesetAttr>(), 0) };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ruleset = PreparedLandlockRuleset {
        fd: ruleset_fd as RawFd,
        denies_host_unix_connect: false,
    };
    ruleset.restrict_current_process().map_err(|errno| {
        format!(
            "landlock_restrict_self failed: {}",
            std::io::Error::from_raw_os_error(errno)
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TmpdirSetup {
    Create,
    AlreadyPrepared,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpandedPath {
    pub(crate) original: String,
    pub(crate) path: PathBuf,
    pub(crate) mount_path: PathBuf,
    pub(crate) required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpandedFilesystemPolicy {
    pub(crate) read_only: Vec<ExpandedPath>,
    pub(crate) read_write: Vec<ExpandedPath>,
    pub(crate) deny: Vec<ExpandedPath>,
    pub(crate) tmpdir_required: bool,
}

pub(crate) fn sandbox_tmpdir(workspace: &Path) -> PathBuf {
    workspace.join(SANDBOX_TMPDIR_NAME)
}

pub(crate) fn policy_uses_tmpdir(policy: &FilesystemPolicy) -> bool {
    policy
        .read_only
        .iter()
        .chain(policy.read_write.iter())
        .chain(policy.deny.iter())
        .any(|path| path.contains(TMPDIR_PLACEHOLDER))
}

/// One sandbox's hold on its workspace's `{tmpdir}`, from before the tmpdir
/// is created until after it is removed: an exclusive `flock` on the
/// workspace directory, which the kernel releases when the AXIS process that
/// holds it ends, however it ends. The descriptor is close-on-exec, so the
/// sandboxed command never holds it.
#[derive(Debug)]
pub(crate) struct TmpdirClaim {
    _lock: Option<std::fs::File>,
}

/// Takes the workspace's tmpdir for one sandbox. Another sandbox holding it
/// fails the launch. A tmpdir already there while this holds it was left by a
/// sandbox whose AXIS ended without removing it (killed), and every later
/// launch would fail on it, so it is removed when it is a directory, not a
/// link, owned by the uid the sandbox's tmpdir is created for: `identity`'s
/// for `run_as_user`, otherwise this process's. Anything else there is left,
/// and the exclusive create still refuses it.
///
/// With `identity` the workspace is opened without following a symlink in any
/// component, as the `run_as_user` setup requires, so a workspace it would
/// refuse is refused before anything is removed. Everything after the open
/// goes through that descriptor: the lock, the filesystem check, and the
/// removal, which follows no symlink.
///
/// On a filesystem without `flock` no launch there can hold the claim, so
/// none removes anything; any other locking error fails the launch, since a
/// later launch that does get the lock could remove this one's tmpdir.
pub(crate) fn claim_tmpdir(
    workspace: &Path,
    identity: Option<&super::identity::ResolvedIdentity>,
) -> Result<TmpdirClaim, String> {
    match identity {
        Some(identity) => claim_tmpdir_for(workspace, identity.uid, true),
        None => claim_tmpdir_for(workspace, unsafe { libc::geteuid() }, false),
    }
}

fn claim_tmpdir_for(
    workspace: &Path,
    owner: libc::uid_t,
    refuse_symlinks: bool,
) -> Result<TmpdirClaim, String> {
    use std::os::unix::io::AsRawFd;

    let tmpdir = sandbox_tmpdir(workspace);
    let dir = if refuse_symlinks {
        super::identity::open_directory_no_symlinks(workspace)
    } else {
        std::fs::File::open(workspace).map_err(|e| e.to_string())
    }
    .map_err(|e| {
        format!(
            "cannot open workspace {} to lock its tmpdir: {e}",
            workspace.display()
        )
    })?;
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EWOULDBLOCK) => {
                return Err(format!(
                    "cannot create exclusive tmpdir {}: another sandbox in this workspace holds it",
                    tmpdir.display()
                ));
            }
            Some(libc::EOPNOTSUPP | libc::EINVAL) => {
                tracing::debug!(
                    "workspace {} does not support flock ({error}); a tmpdir left there is not removed",
                    workspace.display()
                );
                return Ok(TmpdirClaim { _lock: None });
            }
            _ => {
                return Err(format!(
                    "cannot lock workspace {} for its tmpdir: {error}",
                    workspace.display()
                ));
            }
        }
    }
    remove_leftover_tmpdir(&dir, &tmpdir, owner, filesystem_magic(&dir));
    Ok(TmpdirClaim { _lock: Some(dir) })
}

/// Filesystems where a lock may be local to one host: another host that
/// mounts the same workspace can hold the tmpdir without this host seeing its
/// lock, so a tmpdir found there may be live and is left in place.
const NETWORK_FILESYSTEM_MAGIC: &[u32] = &[
    0x0000_6969, // NFS
    0x0000_517b, // SMB
    0xfe53_4d42, // SMB2
    0xff53_4d42, // CIFS
    0x6573_5546, // FUSE, such as sshfs
    0x0102_1997, // 9P
    0x00c3_6400, // Ceph
    0x5346_414f, // AFS
    0x6b41_4653, // kAFS
    0x7375_7245, // Coda
    0x0bd0_0bd0, // Lustre
];

fn filesystem_magic(dir: &std::fs::File) -> Option<u32> {
    use std::os::unix::io::AsRawFd;

    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // Filesystem magic numbers are 32-bit; f_type is wider on some targets.
    Some(unsafe { stat.assume_init() }.f_type as u32)
}

/// Removes a leftover tmpdir in the locked workspace `dir`. `tmpdir` names it
/// for messages only; every lookup is relative to `dir` and follows no link.
fn remove_leftover_tmpdir(
    dir: &std::fs::File,
    tmpdir: &Path,
    owner: libc::uid_t,
    filesystem: Option<u32>,
) {
    use std::os::unix::io::AsRawFd;

    let name = std::ffi::CString::new(SANDBOX_TMPDIR_NAME).expect("static tmpdir name has no NUL");
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return;
    }
    let stat = unsafe { stat.assume_init() };
    match filesystem {
        Some(magic) if !NETWORK_FILESYSTEM_MAGIC.contains(&magic) => {}
        _ => {
            tracing::warn!(
                "tmpdir {} is on a network or unknown filesystem, where another host may be using it; it is not removed",
                tmpdir.display()
            );
            return;
        }
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR || stat.st_uid != owner {
        tracing::warn!(
            "tmpdir {} is not a directory owned by uid {owner}; it is not removed",
            tmpdir.display()
        );
        return;
    }
    // The magic link resolves to the locked directory itself, not to the
    // workspace path, and remove_dir_all neither follows nor descends into
    // a symlink below it.
    let anchored = Path::new("/proc/self/fd")
        .join(dir.as_raw_fd().to_string())
        .join(SANDBOX_TMPDIR_NAME);
    match std::fs::remove_dir_all(&anchored) {
        Ok(()) => tracing::warn!(
            "removed tmpdir {} left by a sandbox that did not stop cleanly",
            tmpdir.display()
        ),
        Err(e) => tracing::warn!("cannot remove leftover tmpdir {}: {e}", tmpdir.display()),
    }
}

pub(crate) fn create_tmpdir(workspace: &Path) -> Result<(), String> {
    let tmpdir = sandbox_tmpdir(workspace);
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&tmpdir)
        .map_err(|e| format!("cannot create exclusive tmpdir {}: {e}", tmpdir.display()))
}

pub(crate) fn cleanup_tmpdir(workspace: &Path) -> Result<(), String> {
    let tmpdir = sandbox_tmpdir(workspace);
    if tmpdir.exists() {
        std::fs::remove_dir_all(&tmpdir)
            .map_err(|e| format!("cannot remove tmpdir {}: {e}", tmpdir.display()))?;
    }
    Ok(())
}

pub(crate) fn expand_and_validate_filesystem_policy(
    policy: &FilesystemPolicy,
    workspace: &Path,
) -> Result<ExpandedFilesystemPolicy, String> {
    if !workspace.exists() {
        return Err(format!(
            "workspace directory does not exist: {}",
            workspace.display()
        ));
    }
    let expanded = expand_filesystem_policy(policy, workspace)?;
    validate_allow_path_overlaps(&expanded)?;
    validate_workspace_read_only_overlaps(&expanded, workspace)?;
    validate_deny_paths(&expanded, workspace)?;
    Ok(expanded)
}

/// Detect the highest supported Landlock ABI version.
pub(crate) fn detect_abi_version() -> Result<i32, String> {
    let ret =
        unsafe { landlock_create_ruleset(std::ptr::null(), 0, LANDLOCK_CREATE_RULESET_VERSION) };
    if ret < 0 {
        let errno = std::io::Error::last_os_error();
        if errno.raw_os_error() == Some(libc::ENOSYS) {
            return Err("landlock not supported on this kernel".into());
        }
        if errno.raw_os_error() == Some(libc::EOPNOTSUPP) {
            return Err("landlock disabled by boot parameter".into());
        }
        return Err(format!("landlock version check failed: {errno}"));
    }
    Ok(ret as i32)
}

pub(crate) fn prepare_landlock(
    policy: &FilesystemPolicy,
    workspace: &Path,
    resolver: &HostResolver,
) -> Result<PreparedLandlockRuleset, String> {
    prepare_landlock_with_tmpdir_setup(policy, workspace, resolver, TmpdirSetup::Create)
}

pub(crate) fn prepare_landlock_with_tmpdir_setup(
    policy: &FilesystemPolicy,
    workspace: &Path,
    resolver: &HostResolver,
    tmpdir_setup: TmpdirSetup,
) -> Result<PreparedLandlockRuleset, String> {
    let expanded = expand_and_validate_filesystem_policy(policy, workspace)?;

    // Detect ABI version.
    let abi = detect_abi_version()?;
    tracing::info!("landlock: ABI version {abi}");
    let handled = handled_access_for_abi(abi)?;
    let denies_host_unix_connect = kernel_denies_host_unix_connect(abi);

    if expanded.tmpdir_required {
        match tmpdir_setup {
            TmpdirSetup::Create => create_tmpdir(workspace)?,
            TmpdirSetup::AlreadyPrepared => validate_prepared_tmpdir(workspace)?,
        }
    }

    match build_ruleset(
        policy,
        workspace,
        &expanded,
        resolver,
        handled,
        abi >= LANDLOCK_ABI_SCOPE,
    ) {
        Ok(mut ruleset) => {
            ruleset.denies_host_unix_connect = denies_host_unix_connect;
            Ok(ruleset)
        }
        Err(e) => {
            if expanded.tmpdir_required
                && let Err(cleanup) = cleanup_tmpdir(workspace)
            {
                return Err(format!("{e}; tmpdir cleanup failed: {cleanup}"));
            }
            Err(e)
        }
    }
}

/// Returns whether Landlock itself denies pathname Unix connect to host
/// sockets. Below ABI 9 it cannot; the launcher then supervises `connect()`
/// for both compatibility modes and fails the launch if it cannot.
fn kernel_denies_host_unix_connect(abi: i32) -> bool {
    if abi >= LANDLOCK_ABI_RESOLVE_UNIX {
        tracing::info!("landlock: pathname Unix connect is default-denied (RESOLVE_UNIX)");
        true
    } else {
        tracing::info!(
            "landlock: ABI {abi} cannot deny pathname Unix connect (needs ABI >= {LANDLOCK_ABI_RESOLVE_UNIX}); the launcher supervises connect() instead"
        );
        false
    }
}

/// What the running kernel's Landlock denies for Unix connect to sockets created
/// outside the sandbox. Matches what `prepare_landlock` applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelUnixConnectScope {
    pub(crate) pathname: bool,
    pub(crate) abstract_namespace: bool,
}

pub(crate) fn kernel_unix_connect_scope() -> Result<KernelUnixConnectScope, String> {
    let abi = detect_abi_version()?;
    Ok(KernelUnixConnectScope {
        pathname: abi >= LANDLOCK_ABI_RESOLVE_UNIX,
        abstract_namespace: abi >= LANDLOCK_ABI_SCOPE,
    })
}

/// Directories beneath which a supervised pathname Unix connect may reach a
/// socket: the policy's read-write grants and a writable workspace. Missing
/// paths are skipped.
pub(crate) fn unix_connect_roots(
    policy: &FilesystemPolicy,
    workspace: &Path,
) -> Result<Vec<PathBuf>, String> {
    let expanded = expand_filesystem_policy(policy, workspace)?;
    let mut roots: Vec<PathBuf> = expanded
        .read_write
        .iter()
        .map(|path| path.path.clone())
        .collect();
    if !policy.workspace_read_only {
        roots.push(workspace.to_path_buf());
    }
    roots.retain(|path| path.exists());
    Ok(roots)
}

fn validate_prepared_tmpdir(workspace: &Path) -> Result<(), String> {
    let tmpdir = sandbox_tmpdir(workspace);
    let metadata = std::fs::symlink_metadata(&tmpdir).map_err(|e| {
        format!(
            "prepared tmpdir {} cannot be inspected: {e}",
            tmpdir.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "prepared tmpdir {} must be a real directory",
            tmpdir.display()
        ));
    }
    Ok(())
}

fn handled_access_for_abi(abi: i32) -> Result<u64, String> {
    if abi < 3 {
        return Err(format!(
            "Landlock ABI {abi} cannot enforce the AXIS filesystem contract; require Landlock ABI >= 3"
        ));
    }
    let mut handled = ACCESS_READ_WRITE;
    if abi >= LANDLOCK_ABI_RESOLVE_UNIX {
        handled |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
    Ok(handled)
}

/// Rights granted on allow paths. Never includes `RESOLVE_UNIX`: host sockets
/// stay default-denied even when their parent directory is not in `deny:`.
/// The one exception, the host resolver socket in `network.mode: allow`, is a
/// separate rule (`add_resolver_rules`).
fn grant_access(handled: u64) -> u64 {
    handled & ACCESS_READ_WRITE
}

fn build_ruleset(
    policy: &FilesystemPolicy,
    workspace: &Path,
    expanded: &ExpandedFilesystemPolicy,
    resolver: &HostResolver,
    handled: u64,
    scope_abstract_unix: bool,
) -> Result<PreparedLandlockRuleset, String> {
    // 1. Create ruleset.
    let (scoped, attr_size) = if scope_abstract_unix {
        (
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
            std::mem::size_of::<LandlockRulesetAttr>(),
        )
    } else {
        (0, LANDLOCK_RULESET_ATTR_SIZE_V1)
    };
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
        handled_access_net: 0,
        scoped,
    };
    let ruleset_fd = unsafe { landlock_create_ruleset(&attr, attr_size, 0) };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ruleset = PreparedLandlockRuleset {
        fd: ruleset_fd as RawFd,
        denies_host_unix_connect: false,
    };
    set_close_on_exec(ruleset.fd)?;

    // 2. Add rules for read-only paths.
    let granted = grant_access(handled);
    let read_access = ACCESS_READ & granted;
    for path in &expanded.read_only {
        add_policy_path_rule(
            ruleset.fd,
            path,
            read_access,
            &policy.compatibility,
            "read-only",
        )?;
    }

    // 3. Add rules for read-write paths (including workspace).
    // Do not grant RESOLVE_UNIX here: write_access used to be `handled`, which
    // would allow connect() to host sockets under a granted directory.
    let write_access = granted;
    for path in &expanded.read_write {
        add_policy_path_rule(
            ruleset.fd,
            path,
            write_access,
            &policy.compatibility,
            "read-write",
        )?;
    }

    // Add the workspace grant. Default is read-write (the agent's cwd); an opt-in
    // `workspace_read_only` policy grants it READ-ONLY instead, so a read-only
    // lease can read its code without modifying it. A nested `{tmpdir}` read-write
    // rule still applies (Landlock unions the more-specific grant), leaving a
    // writable scratch under the read-only workspace.
    let workspace = normalize_existing_or_absolute_path(workspace)?;
    let ws_str = workspace.to_string_lossy().to_string();
    let (ws_access, ws_label) = if policy.workspace_read_only {
        (read_access, "workspace (read-only)")
    } else {
        (write_access, "workspace")
    };
    add_required_path_rule(ruleset.fd, &ws_str, ws_access, ws_label)?;

    if grants_dev_null(expanded)
        && let Err(e) = add_path_rule(
            ruleset.fd,
            DEV_NULL,
            ACCESS_DEV_NULL & handled,
            &Compatibility::BestEffort,
        )
    {
        tracing::warn!("landlock: skipping {DEV_NULL}: {e}");
    }
    add_resolver_rules(ruleset.fd, resolver, handled);

    let ro = policy.read_only.len();
    let rw = policy.read_write.len() + if policy.workspace_read_only { 0 } else { 1 };
    tracing::info!("landlock: prepared ruleset — {ro} read-only, {rw} read-write paths");
    Ok(ruleset)
}

/// What happened to one host resolver rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolverRuleOutcome {
    Added,
    /// This ABI does not handle the right, so Landlock does not restrict it
    /// (below ABI 9, `RESOLVE_UNIX`: the `connect()` supervisor decides).
    NotHandled,
    /// The rule could not be added; its path stays denied.
    Failed(String),
}

/// Rules for the host resolver that `network.mode: allow` implies (see
/// `resolver.rs`), each logged with its outcome:
/// - the resolver configuration: `READ_FILE` on the resolver's runtime
///   directory, which keeps a file the resolver replaces by rename readable,
///   or on the one file elsewhere, which stays readable only until it is
///   replaced (Landlock rules attach to inodes);
/// - on ABI 9+, `RESOLVE_UNIX` on the resolver socket file alone. The rule
///   attaches to the socket's inode, so it lasts until the resolver restarts
///   and recreates the socket; sandboxes launched after that get the new one.
///   Below ABI 9 Landlock does not handle Unix connect, and the `connect()`
///   supervisor admits the socket by name instead.
///
/// Each path must still be the expected file type, without following a
/// symlink. A rule that cannot be added leaves its path denied; the launch
/// goes on, since that grants nothing.
fn add_resolver_rules(
    ruleset_fd: RawFd,
    resolver: &HostResolver,
    handled: u64,
) -> Vec<(PathBuf, ResolverRuleOutcome)> {
    resolver_rules(resolver)
        .into_iter()
        .map(|(path, access, file_type)| {
            let outcome = if access & handled == 0 {
                tracing::info!(
                    "landlock: this ABI does not restrict access to host resolver path '{}'; the connect() supervisor decides",
                    path.display()
                );
                ResolverRuleOutcome::NotHandled
            } else {
                match add_typed_rule(ruleset_fd, path, access, file_type) {
                    Ok(()) => {
                        tracing::info!(
                            "landlock: network.mode allow: host resolver path '{}' granted",
                            path.display()
                        );
                        ResolverRuleOutcome::Added
                    }
                    Err(e) => {
                        tracing::warn!(
                            "landlock: host resolver path '{}' stays denied: {e}",
                            path.display()
                        );
                        ResolverRuleOutcome::Failed(e)
                    }
                }
            };
            (path.to_path_buf(), outcome)
        })
        .collect()
}

/// The rules `add_resolver_rules` adds: path, access, and required file type.
fn resolver_rules(resolver: &HostResolver) -> Vec<(&Path, u64, libc::mode_t)> {
    let mut rules = Vec::new();
    match resolver.config() {
        Some(ResolverConfig::Directory { dir, .. }) => {
            rules.push((dir.as_path(), LANDLOCK_ACCESS_FS_READ_FILE, libc::S_IFDIR));
        }
        Some(ResolverConfig::File(file)) => {
            rules.push((file.as_path(), LANDLOCK_ACCESS_FS_READ_FILE, libc::S_IFREG));
        }
        None => {}
    }
    if let Some(socket) = resolver.socket() {
        rules.push((socket, LANDLOCK_ACCESS_FS_RESOLVE_UNIX, libc::S_IFSOCK));
    }
    rules
}

/// Adds a rule on `path` only if it is, without following a symlink, of
/// `file_type` (`S_IFDIR`, `S_IFREG` or `S_IFSOCK`).
fn add_typed_rule(
    ruleset_fd: RawFd,
    path: &Path,
    access: u64,
    file_type: libc::mode_t,
) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| format!("invalid path: {e}"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("cannot open: {}", std::io::Error::last_os_error()));
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        Err(format!(
            "cannot inspect: {}",
            std::io::Error::last_os_error()
        ))
    } else if unsafe { stat.assume_init() }.st_mode & libc::S_IFMT != file_type {
        Err("unexpected file type".to_string())
    } else {
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        if unsafe { landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) } < 0 {
            Err(format!(
                "landlock_add_rule failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    };
    unsafe { libc::close(fd) };
    result
}

/// Apply Landlock filesystem restrictions to the current process.
pub fn apply_landlock(policy: &FilesystemPolicy, workspace: &Path) -> Result<(), String> {
    let ruleset = prepare_landlock(policy, workspace, &HostResolver::default())?;
    ruleset.restrict_current_process().map_err(|errno| {
        format!(
            "landlock_restrict_self failed: {}",
            std::io::Error::from_raw_os_error(errno)
        )
    })?;
    tracing::info!("landlock: applied");
    Ok(())
}

fn current_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

fn add_policy_path_rule(
    ruleset_fd: RawFd,
    path: &ExpandedPath,
    access: u64,
    compat: &Compatibility,
    label: &str,
) -> Result<(), String> {
    let path_str = path.path.to_string_lossy();
    let effective_compat = if path.required {
        Compatibility::HardRequirement
    } else {
        compat.clone()
    };

    match add_path_rule(ruleset_fd, &path_str, access, &effective_compat) {
        Ok(()) => Ok(()),
        Err(e) => match effective_compat {
            Compatibility::BestEffort => {
                tracing::warn!(
                    "landlock: skipping {label} path '{}' expanded to '{}': {e}",
                    path.original,
                    path.path.display()
                );
                Ok(())
            }
            Compatibility::HardRequirement => Err(format!(
                "landlock: hard-required {label} path '{}' expanded to '{}' cannot be added: {e}",
                path.original,
                path.path.display()
            )),
        },
    }
}

fn add_required_path_rule(
    ruleset_fd: RawFd,
    path: &str,
    access: u64,
    label: &str,
) -> Result<(), String> {
    add_path_rule(ruleset_fd, path, access, &Compatibility::HardRequirement)
        .map_err(|e| format!("landlock: required {label} path '{path}' cannot be added: {e}"))
}

/// Add a path-beneath rule to the ruleset.
fn add_path_rule(
    ruleset_fd: RawFd,
    path: &str,
    access: u64,
    compat: &Compatibility,
) -> Result<(), String> {
    let c_path = std::ffi::CString::new(path).map_err(|e| format!("invalid path '{path}': {e}"))?;

    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };

    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match compat {
            Compatibility::BestEffort => Err(format!(
                "cannot open '{path}': {err} (skipped, best-effort)"
            )),
            Compatibility::HardRequirement => {
                Err(format!("cannot open '{path}': {err} (hard requirement)"))
            }
        };
    }

    let access = match access_for_open_path(fd, access) {
        Ok(access) => access,
        Err(err) => {
            unsafe { libc::close(fd) };
            return Err(format!("cannot inspect '{path}': {err}"));
        }
    };

    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };

    let ret = unsafe { landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) };

    unsafe { libc::close(fd) };

    if ret < 0 {
        let err = std::io::Error::last_os_error();
        // EINVAL can mean the access rights aren't supported — best-effort skip.
        if err.raw_os_error() == Some(libc::EINVAL) {
            return Err(format!("unsupported access for '{path}': {err}"));
        }
        return Err(format!("landlock_add_rule for '{path}' failed: {err}"));
    }

    Ok(())
}

fn access_for_open_path(fd: RawFd, requested: u64) -> Result<u64, std::io::Error> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
        Ok(requested)
    } else {
        Ok(requested & ACCESS_FILE)
    }
}

fn set_close_on_exec(fd: RawFd) -> Result<(), String> {
    let ret = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    if ret < 0 {
        Err(format!(
            "fcntl(FD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn expand_filesystem_policy(
    policy: &FilesystemPolicy,
    workspace: &Path,
) -> Result<ExpandedFilesystemPolicy, String> {
    let read_only = expand_policy_paths(&policy.read_only, workspace)?;
    let read_write = expand_policy_paths(&policy.read_write, workspace)?;
    let deny = expand_policy_paths(&policy.deny, workspace)?;
    let tmpdir_required = read_only
        .iter()
        .chain(read_write.iter())
        .chain(deny.iter())
        .any(|path| path.required);

    Ok(ExpandedFilesystemPolicy {
        read_only,
        read_write,
        deny,
        tmpdir_required,
    })
}

fn expand_policy_paths(paths: &[String], workspace: &Path) -> Result<Vec<ExpandedPath>, String> {
    paths
        .iter()
        .map(|path| expand_policy_path(path, workspace))
        .collect()
}

fn expand_policy_path(path: &str, workspace: &Path) -> Result<ExpandedPath, String> {
    let required = path.contains(TMPDIR_PLACEHOLDER);
    let mount_path = expand_mount_path(path, workspace)?;
    let expanded = normalize_existing_or_absolute_path(&mount_path)?;
    Ok(ExpandedPath {
        original: path.to_string(),
        path: expanded,
        mount_path,
        required,
    })
}

fn validate_deny_paths(policy: &ExpandedFilesystemPolicy, workspace: &Path) -> Result<(), String> {
    let workspace = normalize_existing_or_absolute_path(workspace)?;
    for deny in &policy.deny {
        if path_contains_or_equal(&workspace, &deny.path)
            || path_contains_or_equal(&deny.path, &workspace)
        {
            return Err(format!(
                "deny path '{}' expanded to '{}' conflicts with the sandbox workspace '{}'",
                deny.original,
                deny.path.display(),
                workspace.display()
            ));
        }

        for allow in policy
            .read_only
            .iter()
            .map(|path| ("read-only", path))
            .chain(policy.read_write.iter().map(|path| ("read-write", path)))
        {
            let (label, allowed) = allow;
            if path_contains_or_equal(&allowed.path, &deny.path) {
                return Err(format!(
                    "deny path '{}' expanded to '{}' is under allowed {label} path '{}' expanded to '{}'; Landlock cannot subtract deny paths from broad allows",
                    deny.original,
                    deny.path.display(),
                    allowed.original,
                    allowed.path.display()
                ));
            }
            if path_contains_or_equal(&deny.path, &allowed.path) {
                return Err(format!(
                    "deny path '{}' expanded to '{}' contains allowed {label} path '{}' expanded to '{}'; this filesystem policy is ambiguous under Landlock",
                    deny.original,
                    deny.path.display(),
                    allowed.original,
                    allowed.path.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_allow_path_overlaps(policy: &ExpandedFilesystemPolicy) -> Result<(), String> {
    for read_only in &policy.read_only {
        for read_write in &policy.read_write {
            if path_contains_or_equal(&read_write.path, &read_only.path) {
                return Err(format!(
                    "read-only path '{}' expanded to '{}' is under read-write path '{}' expanded to '{}'; Landlock unions overlapping allow rules",
                    read_only.original,
                    read_only.path.display(),
                    read_write.original,
                    read_write.path.display()
                ));
            }
            if path_contains_or_equal(&read_only.path, &read_write.path) {
                return Err(format!(
                    "read-write path '{}' expanded to '{}' is under read-only path '{}' expanded to '{}'; overlapping allow rules would make the policy ambiguous",
                    read_write.original,
                    read_write.path.display(),
                    read_only.original,
                    read_only.path.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_workspace_read_only_overlaps(
    policy: &ExpandedFilesystemPolicy,
    workspace: &Path,
) -> Result<(), String> {
    let workspace = normalize_existing_or_absolute_path(workspace)?;
    for read_only in &policy.read_only {
        if path_contains_or_equal(&workspace, &read_only.path) {
            return Err(format!(
                "read-only path '{}' expanded to '{}' is under the implicit read-write workspace '{}'",
                read_only.original,
                read_only.path.display(),
                workspace.display()
            ));
        }
        if path_contains_or_equal(&read_only.path, &workspace) {
            return Err(format!(
                "read-only path '{}' expanded to '{}' contains the implicit read-write workspace '{}'",
                read_only.original,
                read_only.path.display(),
                workspace.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn path_contains_or_equal(parent: &Path, child: &Path) -> bool {
    child == parent || child.starts_with(parent)
}

/// Every policy gets `/dev/null` read-write, because shell idioms such as
/// `2>/dev/null` fail without it and writes to it are discarded. A deny path
/// that covers it still wins. A read-only listing of `/dev/null` or `/dev`
/// does not skip the grant.
fn grants_dev_null(policy: &ExpandedFilesystemPolicy) -> bool {
    let dev_null = Path::new(DEV_NULL);
    !policy
        .deny
        .iter()
        .any(|deny| path_contains_or_equal(&deny.path, dev_null))
}

/// Expand Linux policy paths to absolute sandbox host paths.
#[cfg(test)]
fn expand_path(path: &str, workspace: &Path) -> Result<PathBuf, String> {
    expand_path_with_home(path, workspace, None)
}

#[cfg(test)]
fn expand_path_with_home(
    path: &str,
    workspace: &Path,
    home_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let mount_path = expand_mount_path_with_home(path, workspace, home_override)?;
    normalize_existing_or_absolute_path(&mount_path)
}

fn expand_mount_path(path: &str, workspace: &Path) -> Result<PathBuf, String> {
    expand_mount_path_with_home(path, workspace, None)
}

fn expand_mount_path_with_home(
    path: &str,
    workspace: &Path,
    home_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let mut expanded = if path == "~" {
        home_path(home_override)?.to_string_lossy().into_owned()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home_path(home_override)?
            .join(rest)
            .to_string_lossy()
            .into_owned()
    } else if path.starts_with('~') {
        return Err(format!(
            "unsupported home path '{path}': only '~' and '~/' are supported"
        ));
    } else {
        path.to_string()
    };

    expanded = expanded.replace(WORKSPACE_PLACEHOLDER, &workspace.to_string_lossy());
    expanded = expanded.replace(
        TMPDIR_PLACEHOLDER,
        &sandbox_tmpdir(workspace).to_string_lossy(),
    );

    let expanded = PathBuf::from(expanded);
    normalize_absolute_path(&expanded)
}

fn home_path(home_override: Option<&Path>) -> Result<PathBuf, String> {
    let home = match home_override {
        Some(home) => home.to_path_buf(),
        None => std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "HOME is not set for '~' path expansion".to_string())?,
    };
    if !home.is_absolute() {
        return Err(format!("HOME path is not absolute: {}", home.display()));
    }
    Ok(home)
}

fn normalize_absolute_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!(
            "policy path '{}' must be absolute after expansion",
            path.display()
        ));
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => {
                return Err(format!(
                    "linux policy path '{}' must not contain a non-linux prefix",
                    path.display()
                ));
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        Ok(PathBuf::from("/"))
    } else {
        Ok(normalized)
    }
}

fn normalize_existing_or_absolute_path(path: &Path) -> Result<PathBuf, String> {
    let normalized = normalize_absolute_path(path)?;
    if let Ok(canonical) = std::fs::canonicalize(&normalized) {
        return normalize_absolute_path(&canonical);
    }

    let mut existing_prefix = PathBuf::from("/");
    let mut probe = PathBuf::from("/");
    let mut missing_suffix = Vec::new();
    let mut missing = false;

    for component in normalized.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) if !missing => {
                probe.push(part);
                if probe.exists() {
                    existing_prefix = probe.clone();
                } else {
                    missing = true;
                    missing_suffix.push(part.to_os_string());
                }
            }
            Component::Normal(part) => missing_suffix.push(part.to_os_string()),
            Component::CurDir | Component::ParentDir => {}
            Component::Prefix(_) => {
                return Err(format!(
                    "linux policy path '{}' must not contain a non-linux prefix",
                    path.display()
                ));
            }
        }
    }

    let mut resolved = std::fs::canonicalize(&existing_prefix).unwrap_or(existing_prefix);
    for part in missing_suffix {
        resolved.push(part);
    }
    normalize_absolute_path(&resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn detect_landlock_abi() {
        match detect_abi_version() {
            Ok(v) => {
                assert!(v >= 1, "expected ABI v1+, got {v}");
                eprintln!("Landlock ABI version: {v}");
            }
            Err(e) => {
                eprintln!("Landlock not available: {e} (test skipped)");
            }
        }
    }

    fn contract_landlock_available() -> bool {
        match detect_abi_version() {
            Ok(v) if v >= 3 => true,
            Ok(v) => {
                eprintln!(
                    "Landlock ABI {v} cannot enforce the AXIS filesystem contract (test skipped)"
                );
                false
            }
            Err(e) => {
                eprintln!("Landlock not available: {e} (test skipped)");
                false
            }
        }
    }

    #[test]
    fn handled_access_requires_abi_three_for_contract_semantics() {
        let err = handled_access_for_abi(2).unwrap_err();
        assert!(err.contains("require Landlock ABI >= 3"));
        assert_eq!(handled_access_for_abi(3).unwrap(), ACCESS_READ_WRITE);
        assert_eq!(handled_access_for_abi(8).unwrap(), ACCESS_READ_WRITE);
        assert_eq!(
            handled_access_for_abi(9).unwrap(),
            ACCESS_READ_WRITE | LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        );
        assert_eq!(
            grant_access(handled_access_for_abi(9).unwrap()),
            ACCESS_READ_WRITE
        );
        assert_eq!(
            grant_access(handled_access_for_abi(9).unwrap()) & LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
            0
        );
    }

    const PROBE_CONNECT_DENIED: i32 = 0;
    const PROBE_CONNECT_ALLOWED: i32 = 1;
    const PROBE_CONNECT_SETUP: i32 = 2;
    const PROBE_CONNECT_OTHER: i32 = 3;

    fn wait_child_code(pid: libc::pid_t) -> i32 {
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid, "waitpid failed");
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            panic!("child did not exit normally: {status}");
        }
    }

    fn probe_unix_connect_after_landlock(
        policy: &FilesystemPolicy,
        workspace: &Path,
        socket_path: &Path,
    ) -> i32 {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    libc::_exit(PROBE_CONNECT_SETUP);
                }
            }
            if apply_landlock(policy, workspace).is_err() {
                unsafe {
                    libc::_exit(PROBE_CONNECT_SETUP);
                }
            }
            match std::os::unix::net::UnixStream::connect(socket_path) {
                Ok(_) => unsafe { libc::_exit(PROBE_CONNECT_ALLOWED) },
                Err(err) if err.raw_os_error() == Some(libc::EACCES) => unsafe {
                    libc::_exit(PROBE_CONNECT_DENIED)
                },
                Err(_) => unsafe { libc::_exit(PROBE_CONNECT_OTHER) },
            }
        }
        wait_child_code(pid)
    }

    fn bind_host_unix_socket(dir: &Path) -> (std::os::unix::net::UnixListener, PathBuf) {
        let path = dir.join("host.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        (listener, path)
    }

    #[test]
    fn host_pathname_unix_connect_is_denied_when_abi_supports_resolve_unix() {
        let abi = match detect_abi_version() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Landlock not available: {e} (test skipped)");
                return;
            }
        };
        if abi < LANDLOCK_ABI_RESOLVE_UNIX {
            eprintln!(
                "Landlock ABI {abi} cannot deny pathname Unix connect (need >= {LANDLOCK_ABI_RESOLVE_UNIX}); test skipped"
            );
            return;
        }

        let workspace = tempfile::tempdir().unwrap();
        let host_dir = tempfile::tempdir().unwrap();
        let (_listener, socket_path) = bind_host_unix_socket(host_dir.path());
        let policy = FilesystemPolicy {
            deny: vec![host_dir.path().to_string_lossy().into_owned()],
            compatibility: Compatibility::BestEffort,
            ..Default::default()
        };

        let code = probe_unix_connect_after_landlock(&policy, workspace.path(), &socket_path);
        assert_eq!(
            code, PROBE_CONNECT_DENIED,
            "connect() to a host Unix socket under deny: must be EACCES on ABI {abi}"
        );
    }

    #[test]
    fn host_unix_socket_outside_allow_list_is_denied_without_being_in_deny() {
        let abi = match detect_abi_version() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Landlock not available: {e} (test skipped)");
                return;
            }
        };
        if abi < LANDLOCK_ABI_RESOLVE_UNIX {
            eprintln!(
                "Landlock ABI {abi} cannot deny pathname Unix connect (need >= {LANDLOCK_ABI_RESOLVE_UNIX}); test skipped"
            );
            return;
        }

        let workspace = tempfile::tempdir().unwrap();
        let host_dir = tempfile::tempdir().unwrap();
        let (_listener, socket_path) = bind_host_unix_socket(host_dir.path());
        let policy = FilesystemPolicy {
            compatibility: Compatibility::BestEffort,
            ..Default::default()
        };

        let code = probe_unix_connect_after_landlock(&policy, workspace.path(), &socket_path);
        assert_eq!(
            code, PROBE_CONNECT_DENIED,
            "connect() to an unlisted host Unix socket must be EACCES on ABI {abi} (ticket-socket class)"
        );
    }

    /// A host resolver runtime directory like systemd-resolved's.
    struct ResolverHost {
        dir: tempfile::TempDir,
        config: PathBuf,
        sibling: PathBuf,
        socket: PathBuf,
        other_socket: PathBuf,
        _listeners: [std::os::unix::net::UnixListener; 2],
    }

    impl ResolverHost {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let config = root.join("stub-resolv.conf");
            let sibling = root.join("resolv.conf");
            std::fs::write(&config, "nameserver 127.0.0.53\n").unwrap();
            std::fs::write(&sibling, "nameserver 192.0.2.1\n").unwrap();
            let socket = root.join("io.systemd.Resolve");
            let other_socket = root.join("io.systemd.Resolve.Monitor");
            let listeners = [
                std::os::unix::net::UnixListener::bind(&socket).unwrap(),
                std::os::unix::net::UnixListener::bind(&other_socket).unwrap(),
            ];
            Self {
                dir,
                config,
                sibling,
                socket,
                other_socket,
                _listeners: listeners,
            }
        }

        fn root(&self) -> PathBuf {
            std::fs::canonicalize(self.dir.path()).unwrap()
        }

        /// Replaces the configuration the way systemd-resolved does: write a
        /// new file, then rename it over the old one.
        fn replace_config(&self) {
            let temp = self.root().join(".#stub-resolv.conf.new");
            std::fs::write(&temp, "nameserver 127.0.0.53\nsearch example\n").unwrap();
            std::fs::rename(&temp, &self.config).unwrap();
        }
    }

    const CHILD_OK: i32 = 0;
    const CHILD_SETUP_FAILED: i32 = 1;
    const CHILD_PANICKED: i32 = 100;
    const CHILD_PARENT_GONE: i32 = 101;

    /// Runs `before` in a child restricted by `ruleset`, lets the parent run
    /// `between`, then runs `after` in the child. Returns the child's exit
    /// code: the first non-zero code of `before` and `after`.
    fn run_restricted(
        ruleset: &PreparedLandlockRuleset,
        before: impl FnOnce() -> i32,
        between: impl FnOnce(),
        after: impl FnOnce() -> i32,
    ) -> i32 {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        // Each side closes the ends it does not use, so a side that exits
        // early shows up as end-of-file instead of a hang.
        let mut ready = [0; 2];
        let mut resume = [0; 2];
        assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(resume.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        let signal = |fd: i32| unsafe { libc::write(fd, [0u8].as_ptr().cast(), 1) } == 1;
        let wait = |fd: i32| {
            let mut byte = [0u8; 1];
            unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) == 1 }
        };
        if pid == 0 {
            let exit = |code: i32| -> ! { unsafe { libc::_exit(code) } };
            unsafe {
                libc::close(ready[0]);
                libc::close(resume[1]);
            }
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0
                || ruleset.restrict_current_process().is_err()
            {
                exit(CHILD_SETUP_FAILED);
            }
            let code = catch_unwind(AssertUnwindSafe(before)).unwrap_or(CHILD_PANICKED);
            if code != CHILD_OK {
                exit(code);
            }
            if !signal(ready[1]) || !wait(resume[0]) {
                exit(CHILD_PARENT_GONE);
            }
            exit(catch_unwind(AssertUnwindSafe(after)).unwrap_or(CHILD_PANICKED));
        }
        unsafe {
            libc::close(ready[1]);
            libc::close(resume[0]);
        }
        if wait(ready[0]) {
            between();
            signal(resume[1]);
        }
        unsafe {
            libc::close(ready[0]);
            libc::close(resume[1]);
        }
        wait_child_code(pid)
    }

    fn errno_of<T>(result: std::io::Result<T>) -> Option<i32> {
        result.err().map(|e| e.raw_os_error().unwrap_or(-1))
    }

    /// The Landlock ABI, if it can enforce the AXIS filesystem contract;
    /// otherwise the test is skipped with a message.
    fn landlock_abi_or_skip() -> Option<i32> {
        contract_landlock_available().then(|| detect_abi_version().unwrap())
    }

    #[test]
    fn host_resolver_rules_grant_read_and_resolve_unix_only() {
        let dir = PathBuf::from("/run/resolver");
        let socket = dir.join("io.systemd.Resolve");
        let file = dir.join("stub-resolv.conf");
        let directory = HostResolver::for_test(
            Some(socket.clone()),
            Some(ResolverConfig::Directory {
                dir: dir.clone(),
                file: file.clone(),
            }),
        );
        assert_eq!(
            resolver_rules(&directory),
            vec![
                (dir.as_path(), LANDLOCK_ACCESS_FS_READ_FILE, libc::S_IFDIR),
                (
                    socket.as_path(),
                    LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
                    libc::S_IFSOCK
                ),
            ]
        );
        let single = HostResolver::for_test(None, Some(ResolverConfig::File(file.clone())));
        assert_eq!(
            resolver_rules(&single),
            vec![(file.as_path(), LANDLOCK_ACCESS_FS_READ_FILE, libc::S_IFREG)]
        );
        assert!(resolver_rules(&HostResolver::default()).is_empty());
    }

    #[test]
    fn host_resolver_directory_grant_reads_files_including_a_replaced_one() {
        let Some(_) = landlock_abi_or_skip() else {
            return;
        };
        let host = ResolverHost::new();
        let workspace = tempfile::tempdir().unwrap();
        let resolver = HostResolver::for_test(
            None,
            Some(ResolverConfig::Directory {
                dir: host.root(),
                file: host.config.clone(),
            }),
        );
        let ruleset =
            prepare_landlock(&FilesystemPolicy::default(), workspace.path(), &resolver).unwrap();

        const UNREADABLE: i32 = 2;
        const WRITABLE: i32 = 3;
        const LISTABLE: i32 = 4;
        const REPLACED_UNREADABLE: i32 = 5;
        let code = run_restricted(
            &ruleset,
            || {
                if std::fs::read(&host.config).is_err() || std::fs::read(&host.sibling).is_err() {
                    return UNREADABLE;
                }
                if errno_of(std::fs::OpenOptions::new().append(true).open(&host.config))
                    != Some(libc::EACCES)
                {
                    return WRITABLE;
                }
                if std::fs::read_dir(host.root()).is_ok() {
                    return LISTABLE;
                }
                CHILD_OK
            },
            || host.replace_config(),
            || {
                if std::fs::read(&host.config).is_err() {
                    return REPLACED_UNREADABLE;
                }
                CHILD_OK
            },
        );
        assert_eq!(code, CHILD_OK);
    }

    #[test]
    fn host_resolver_file_grant_lasts_until_the_file_is_replaced() {
        let Some(_) = landlock_abi_or_skip() else {
            return;
        };
        let host = ResolverHost::new();
        let workspace = tempfile::tempdir().unwrap();
        let resolver =
            HostResolver::for_test(None, Some(ResolverConfig::File(host.config.clone())));
        let ruleset =
            prepare_landlock(&FilesystemPolicy::default(), workspace.path(), &resolver).unwrap();

        const UNREADABLE: i32 = 2;
        const SIBLING_READABLE: i32 = 3;
        const REPLACED_READABLE: i32 = 4;
        let code = run_restricted(
            &ruleset,
            || {
                if std::fs::read(&host.config).is_err() {
                    return UNREADABLE;
                }
                if std::fs::read(&host.sibling).is_ok() {
                    return SIBLING_READABLE;
                }
                CHILD_OK
            },
            || host.replace_config(),
            || {
                // Landlock rules attach to the inode: the new file is not covered.
                if errno_of(std::fs::read(&host.config)) != Some(libc::EACCES) {
                    return REPLACED_READABLE;
                }
                CHILD_OK
            },
        );
        assert_eq!(code, CHILD_OK);
    }

    #[test]
    fn host_resolver_socket_rule_admits_only_the_resolver_socket_on_abi_9() {
        let Some(abi) = landlock_abi_or_skip() else {
            return;
        };
        if abi < LANDLOCK_ABI_RESOLVE_UNIX {
            eprintln!(
                "Landlock ABI {abi} cannot restrict pathname Unix connect (need >= {LANDLOCK_ABI_RESOLVE_UNIX}); host resolver socket rule test skipped"
            );
            return;
        }
        let host = ResolverHost::new();
        let workspace = tempfile::tempdir().unwrap();
        let resolver = HostResolver::for_test(Some(host.socket.clone()), None);
        let ruleset =
            prepare_landlock(&FilesystemPolicy::default(), workspace.path(), &resolver).unwrap();

        const SOCKET_REFUSED: i32 = 2;
        const OTHER_SOCKET_REACHABLE: i32 = 3;
        let code = run_restricted(
            &ruleset,
            || {
                if std::os::unix::net::UnixStream::connect(&host.socket).is_err() {
                    return SOCKET_REFUSED;
                }
                if errno_of(std::os::unix::net::UnixStream::connect(&host.other_socket))
                    != Some(libc::EACCES)
                {
                    return OTHER_SOCKET_REACHABLE;
                }
                CHILD_OK
            },
            || {},
            || CHILD_OK,
        );
        assert_eq!(code, CHILD_OK, "Landlock ABI {abi}");
    }

    #[test]
    fn host_resolver_rules_report_each_outcome_and_never_fail_the_launch() {
        let Some(abi) = landlock_abi_or_skip() else {
            return;
        };
        let host = ResolverHost::new();
        let handled = handled_access_for_abi(abi).unwrap();
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
            handled_access_net: 0,
            scoped: 0,
        };
        let fd = unsafe { landlock_create_ruleset(&attr, LANDLOCK_RULESET_ATTR_SIZE_V1, 0) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        let ruleset = PreparedLandlockRuleset {
            fd: fd as RawFd,
            denies_host_unix_connect: false,
        };
        let outcomes = |resolver: &HostResolver| add_resolver_rules(ruleset.fd, resolver, handled);
        let failed =
            |outcome: &ResolverRuleOutcome| matches!(outcome, ResolverRuleOutcome::Failed(_));

        let socket_outcome = if abi >= LANDLOCK_ABI_RESOLVE_UNIX {
            ResolverRuleOutcome::Added
        } else {
            ResolverRuleOutcome::NotHandled
        };
        assert_eq!(
            outcomes(&HostResolver::for_test(
                Some(host.socket.clone()),
                Some(ResolverConfig::Directory {
                    dir: host.root(),
                    file: host.config.clone(),
                }),
            )),
            vec![
                (host.root(), ResolverRuleOutcome::Added),
                (host.socket.clone(), socket_outcome),
            ]
        );

        // A missing path, a path of another type, and a symlink each fail.
        let link = host.root().join("link");
        std::os::unix::fs::symlink(&host.config, &link).unwrap();
        for config in [
            ResolverConfig::File(host.root().join("missing")),
            ResolverConfig::Directory {
                dir: host.config.clone(),
                file: host.config.clone(),
            },
            ResolverConfig::File(host.root()),
            ResolverConfig::File(link),
        ] {
            let result = outcomes(&HostResolver::for_test(None, Some(config.clone())));
            assert_eq!(result.len(), 1, "{config:?}");
            assert!(failed(&result[0].1), "{config:?}: {result:?}");
        }
        if abi >= LANDLOCK_ABI_RESOLVE_UNIX {
            let result = outcomes(&HostResolver::for_test(Some(host.config.clone()), None));
            assert!(
                failed(&result[0].1),
                "a regular file is not a socket: {result:?}"
            );
        }

        // The launch goes on, and the missing path stays denied.
        let workspace = tempfile::tempdir().unwrap();
        let vanished = host.root().join("vanished.conf");
        let resolver = HostResolver::for_test(None, Some(ResolverConfig::File(vanished.clone())));
        let ruleset =
            prepare_landlock(&FilesystemPolicy::default(), workspace.path(), &resolver).unwrap();
        std::fs::write(&vanished, "nameserver 192.0.2.1\n").unwrap();
        const VANISHED_READABLE: i32 = 2;
        let code = run_restricted(
            &ruleset,
            || {
                if errno_of(std::fs::read(&vanished)) != Some(libc::EACCES) {
                    return VANISHED_READABLE;
                }
                CHILD_OK
            },
            || {},
            || CHILD_OK,
        );
        assert_eq!(code, CHILD_OK);
    }

    #[test]
    fn same_domain_unix_socket_connect_still_works() {
        if !contract_landlock_available() {
            return;
        }

        let workspace = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            compatibility: Compatibility::BestEffort,
            ..Default::default()
        };
        let socket_path = workspace.path().join("in-domain.sock");
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    libc::_exit(PROBE_CONNECT_SETUP);
                }
            }
            if apply_landlock(&policy, workspace.path()).is_err() {
                unsafe {
                    libc::_exit(PROBE_CONNECT_SETUP);
                }
            }
            let _listener = match std::os::unix::net::UnixListener::bind(&socket_path) {
                Ok(listener) => listener,
                Err(_) => unsafe { libc::_exit(PROBE_CONNECT_SETUP) },
            };
            match std::os::unix::net::UnixStream::connect(&socket_path) {
                Ok(_) => unsafe { libc::_exit(PROBE_CONNECT_ALLOWED) },
                Err(_) => unsafe { libc::_exit(PROBE_CONNECT_OTHER) },
            }
        }
        let code = wait_child_code(pid);
        assert_eq!(
            code, PROBE_CONNECT_ALLOWED,
            "connect() to a Unix socket created inside the Landlock domain must still work"
        );
    }

    #[test]
    fn links_and_fchdir_cannot_reach_read_only_or_denied_files() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        if !contract_landlock_available() {
            return;
        }

        let workspace = tempfile::tempdir().unwrap();
        let read_only = tempfile::tempdir().unwrap();
        let denied = tempfile::tempdir().unwrap();
        let read_only_file = read_only.path().join("config");
        let denied_file = denied.path().join("key");
        std::fs::write(&read_only_file, "config").unwrap();
        std::fs::write(&denied_file, "secret").unwrap();
        let policy = FilesystemPolicy {
            read_only: vec![read_only.path().to_string_lossy().into_owned()],
            deny: vec![denied.path().to_string_lossy().into_owned()],
            compatibility: Compatibility::BestEffort,
            ..Default::default()
        };
        let c_path = |path: &Path| CString::new(path.as_os_str().as_bytes()).unwrap();
        let read_only_file_c = c_path(&read_only_file);
        let denied_file_c = c_path(&denied_file);
        let denied_dir_c = c_path(denied.path());
        let links: Vec<PathBuf> = (0..5)
            .map(|i| workspace.path().join(format!("link{i}")))
            .collect();
        let links_c: Vec<CString> = links.iter().map(|path| c_path(path)).collect();

        // Before Linux 6.10 the kernel itself refuses an unprivileged
        // `AT_EMPTY_PATH` link with `ENOENT`, so those probes would test nothing.
        let source = std::fs::File::create(workspace.path().join("source")).unwrap();
        let source_link_c = c_path(&workspace.path().join("source-link"));
        let empty_path_links = unsafe {
            libc::linkat(
                source.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_FDCWD,
                source_link_c.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        } == 0;
        if !empty_path_links {
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ENOENT),
                "AT_EMPTY_PATH link inside the workspace failed: {err}"
            );
            eprintln!(
                "kernel refuses unprivileged AT_EMPTY_PATH links (AT_EMPTY_PATH probes skipped)"
            );
        }

        const ALL_REFUSED: i32 = 0;
        const SETUP_FAILED: i32 = 1;
        const OPEN_OR_FCHDIR_FAILED: i32 = 2;
        const UNEXPECTED_ERRNO: i32 = 3;
        const READ_ONLY_HARD_LINK: i32 = 4;
        const DENIED_EMPTY_PATH_LINK: i32 = 5;
        const DENIED_PROC_FD_LINK: i32 = 6;
        const DENIED_FCHDIR_OPEN: i32 = 7;

        /// Exits with `bypass` if the call succeeded, or with `UNEXPECTED_ERRNO`
        /// unless it failed the way Landlock refuses it.
        fn expect_refused(succeeded: bool, bypass: i32) {
            if succeeded {
                unsafe { libc::_exit(bypass) }
            }
            let errno = std::io::Error::last_os_error().raw_os_error();
            if !matches!(errno, Some(libc::EXDEV | libc::EACCES)) {
                unsafe { libc::_exit(UNEXPECTED_ERRNO) }
            }
        }

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                    || apply_landlock(&policy, workspace.path()).is_err()
                {
                    libc::_exit(SETUP_FAILED);
                }
                expect_refused(
                    libc::linkat(
                        libc::AT_FDCWD,
                        read_only_file_c.as_ptr(),
                        libc::AT_FDCWD,
                        links_c[0].as_ptr(),
                        0,
                    ) == 0,
                    READ_ONLY_HARD_LINK,
                );
                for (flags, links) in [
                    (libc::O_PATH, &links_c[1..3]),
                    (libc::O_ACCMODE, &links_c[3..5]),
                ] {
                    let fd = libc::open(denied_file_c.as_ptr(), flags | libc::O_CLOEXEC);
                    if fd < 0 {
                        libc::_exit(OPEN_OR_FCHDIR_FAILED);
                    }
                    if empty_path_links {
                        expect_refused(
                            libc::linkat(
                                fd,
                                c"".as_ptr(),
                                libc::AT_FDCWD,
                                links[0].as_ptr(),
                                libc::AT_EMPTY_PATH,
                            ) == 0,
                            DENIED_EMPTY_PATH_LINK,
                        );
                    }
                    let mut proc_fd_path = [0u8; 32];
                    expect_refused(
                        libc::linkat(
                            libc::AT_FDCWD,
                            super::super::proc_self_fd_path(fd, &mut proc_fd_path),
                            libc::AT_FDCWD,
                            links[1].as_ptr(),
                            libc::AT_SYMLINK_FOLLOW,
                        ) == 0,
                        DENIED_PROC_FD_LINK,
                    );
                }
                let dir = libc::open(
                    denied_dir_c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                );
                if dir < 0 || libc::fchdir(dir) != 0 {
                    libc::_exit(OPEN_OR_FCHDIR_FAILED);
                }
                expect_refused(
                    libc::open(c"key".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) >= 0,
                    DENIED_FCHDIR_OPEN,
                );
                libc::_exit(ALL_REFUSED);
            }
        }
        let code = wait_child_code(pid);
        assert_ne!(code, SETUP_FAILED, "Landlock setup failed in the child");
        assert_ne!(
            code, OPEN_OR_FCHDIR_FAILED,
            "opening or entering a denied path failed, so the probes did not run"
        );
        assert_ne!(
            code, UNEXPECTED_ERRNO,
            "a probe failed with an errno other than EXDEV or EACCES"
        );
        assert_eq!(
            code, ALL_REFUSED,
            "a link or fchdir reached a read_only or denied file (probe {code})"
        );
        for link in &links {
            assert!(!link.exists(), "{} must not exist", link.display());
        }
    }

    #[test]
    fn abstract_unix_scope_only_denies_host_abstract_connect() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

        match detect_abi_version() {
            Ok(abi) if abi >= LANDLOCK_ABI_SCOPE => {}
            Ok(abi) => {
                eprintln!("Landlock ABI {abi} cannot scope abstract Unix sockets; test skipped");
                return;
            }
            Err(e) => {
                eprintln!("Landlock not available: {e} (test skipped)");
                return;
            }
        }
        let name = format!("axis-scope-test-{}-{}", std::process::id(), line!());
        let host_addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let _host = UnixListener::bind_addr(&host_addr).unwrap();
        let readable = tempfile::NamedTempFile::new().unwrap();

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    libc::_exit(PROBE_CONNECT_SETUP);
                }
            }
            if restrict_current_process_to_abstract_unix_scope().is_err()
                || std::fs::read(readable.path()).is_err()
            {
                unsafe { libc::_exit(PROBE_CONNECT_SETUP) };
            }
            let own_addr =
                SocketAddr::from_abstract_name(format!("{name}-own").as_bytes()).unwrap();
            let own_reachable = UnixListener::bind_addr(&own_addr)
                .and_then(|_own| UnixStream::connect_addr(&own_addr))
                .is_ok();
            if !own_reachable {
                unsafe { libc::_exit(PROBE_CONNECT_OTHER) };
            }
            match UnixStream::connect_addr(&host_addr) {
                Ok(_) => unsafe { libc::_exit(PROBE_CONNECT_ALLOWED) },
                Err(err) if err.raw_os_error() == Some(libc::EPERM) => unsafe {
                    libc::_exit(PROBE_CONNECT_DENIED)
                },
                Err(_) => unsafe { libc::_exit(PROBE_CONNECT_OTHER) },
            }
        }
        assert_eq!(
            wait_child_code(pid),
            PROBE_CONNECT_DENIED,
            "the scope must deny the host abstract socket, keep the sandbox's own, and leave files alone"
        );
    }

    #[test]
    fn file_rules_exclude_directory_only_access_rights() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("file");
        std::fs::write(&file_path, b"data").unwrap();
        let directory = std::fs::File::open(dir.path()).unwrap();
        let file = std::fs::File::open(&file_path).unwrap();
        let null = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();

        assert_eq!(
            access_for_open_path(directory.as_raw_fd(), ACCESS_READ_WRITE).unwrap(),
            ACCESS_READ_WRITE
        );
        assert_eq!(
            access_for_open_path(file.as_raw_fd(), ACCESS_READ_WRITE).unwrap(),
            ACCESS_FILE
        );
        assert_eq!(
            access_for_open_path(null.as_raw_fd(), ACCESS_READ_WRITE).unwrap(),
            ACCESS_FILE
        );
        assert_eq!(
            access_for_open_path(file.as_raw_fd(), ACCESS_READ).unwrap(),
            ACCESS_READ & ACCESS_FILE
        );
        assert_eq!(
            access_for_open_path(-1, ACCESS_READ_WRITE)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn expand_path_supports_absolute_workspace_tmpdir_and_home() {
        let ws = Path::new("/home/user/sandbox");
        assert_eq!(
            expand_path("/usr/bin", ws).unwrap(),
            PathBuf::from("/usr/bin")
        );
        assert_eq!(
            expand_path("{workspace}/data", ws).unwrap(),
            PathBuf::from("/home/user/sandbox/data")
        );
        assert_eq!(
            expand_path("{tmpdir}/axis", ws).unwrap(),
            PathBuf::from("/home/user/sandbox/.axis-tmp/axis")
        );
        assert_eq!(
            expand_path_with_home("~/keys", ws, Some(Path::new("/home/user"))).unwrap(),
            PathBuf::from("/home/user/keys")
        );
    }

    #[test]
    fn expand_path_rejects_relative_and_unsupported_home_forms() {
        let ws = Path::new("/home/user/sandbox");

        let relative = expand_path("relative/path", ws).unwrap_err();
        assert!(relative.contains("must be absolute"));

        let unsupported_home =
            expand_path_with_home("~other/.ssh", ws, Some(Path::new("/home/user"))).unwrap_err();
        assert!(unsupported_home.contains("unsupported home path"));
    }

    #[test]
    fn expand_path_normalizes_dot_and_parent_components() {
        let ws = Path::new("/home/user/sandbox");

        assert_eq!(
            expand_path("{workspace}/a/../b/./c", ws).unwrap(),
            PathBuf::from("/home/user/sandbox/b/c")
        );
    }

    #[test]
    fn expand_path_canonicalizes_existing_symlink_targets() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert_eq!(
            expand_path(&link.to_string_lossy(), dir.path()).unwrap(),
            target
        );
    }

    #[test]
    fn expanded_policy_preserves_mount_alias_for_symlink_path() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let policy = FilesystemPolicy {
            read_only: vec![link.to_string_lossy().into_owned()],
            ..Default::default()
        };

        let expanded = expand_filesystem_policy(&policy, dir.path()).unwrap();

        assert_eq!(expanded.read_only[0].path, target);
        assert_eq!(expanded.read_only[0].mount_path, link);
    }

    #[test]
    fn expand_path_canonicalizes_existing_symlink_parent_for_missing_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert_eq!(
            expand_path(&link.join("future").to_string_lossy(), dir.path()).unwrap(),
            target.join("future")
        );
    }

    #[test]
    fn tmpdir_placeholder_marks_path_required() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_write: vec!["{tmpdir}".into()],
            ..Default::default()
        };

        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        assert!(expanded.tmpdir_required);
        assert!(expanded.read_write[0].required);
        assert_eq!(
            expanded.read_write[0].path,
            PathBuf::from("/home/user/sandbox/.axis-tmp")
        );
    }

    #[test]
    fn deny_outside_allows_is_valid() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["/usr".into()],
            deny: vec!["/home/user/.ssh".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        validate_deny_paths(&expanded, ws).unwrap();
    }

    #[test]
    fn read_write_parent_cannot_widen_read_only_child() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["/home/user/secrets".into()],
            read_write: vec!["/home/user".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_allow_path_overlaps(&expanded).unwrap_err();

        assert!(err.contains("is under read-write path"));
    }

    #[test]
    fn read_write_child_under_read_only_parent_is_rejected_as_ambiguous() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["/home/user".into()],
            read_write: vec!["/home/user/cache".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_allow_path_overlaps(&expanded).unwrap_err();

        assert!(err.contains("overlapping allow rules"));
    }

    #[test]
    fn read_only_child_under_implicit_workspace_is_rejected() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["{workspace}/secrets".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_workspace_read_only_overlaps(&expanded, ws).unwrap_err();

        assert!(err.contains("implicit read-write workspace"));
    }

    #[test]
    fn read_only_parent_containing_implicit_workspace_is_rejected() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["/home/user".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_workspace_read_only_overlaps(&expanded, ws).unwrap_err();

        assert!(err.contains("contains the implicit read-write workspace"));
    }

    #[test]
    fn deny_under_allowed_path_is_rejected() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_only: vec!["/usr".into()],
            deny: vec!["/usr/share/secret".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_deny_paths(&expanded, ws).unwrap_err();

        assert!(err.contains("under allowed read-only path"));
    }

    #[test]
    fn deny_under_symlink_resolved_allow_path_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let target = dir.path().join("home-target");
        let link = dir.path().join("cache-link");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(target.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let policy = FilesystemPolicy {
            read_write: vec![link.to_string_lossy().into()],
            deny: vec![target.join(".ssh").to_string_lossy().into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, &workspace).unwrap();

        let err = validate_deny_paths(&expanded, &workspace).unwrap_err();

        assert!(err.contains("under allowed read-write path"));
    }

    #[test]
    fn deny_containing_allowed_path_is_rejected() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            read_write: vec!["/opt/project".into()],
            deny: vec!["/opt".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_deny_paths(&expanded, ws).unwrap_err();

        assert!(err.contains("contains allowed read-write path"));
    }

    #[test]
    fn deny_under_symlink_resolved_workspace_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_target = dir.path().join("workspace-target");
        let workspace_link = dir.path().join("workspace-link");
        std::fs::create_dir_all(workspace_target.join("secret")).unwrap();
        std::os::unix::fs::symlink(&workspace_target, &workspace_link).unwrap();
        let policy = FilesystemPolicy {
            deny: vec![workspace_target.join("secret").to_string_lossy().into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, &workspace_link).unwrap();

        let err = validate_deny_paths(&expanded, &workspace_link).unwrap_err();

        assert!(err.contains("conflicts with the sandbox workspace"));
    }

    #[test]
    fn deny_under_symlink_resolved_workspace_with_missing_leaf_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_target = dir.path().join("workspace-target");
        let workspace_link = dir.path().join("workspace-link");
        std::fs::create_dir_all(&workspace_target).unwrap();
        std::os::unix::fs::symlink(&workspace_target, &workspace_link).unwrap();
        let policy = FilesystemPolicy {
            deny: vec![
                workspace_link
                    .join("future-secret")
                    .to_string_lossy()
                    .into(),
            ],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, &workspace_link).unwrap();

        let err = validate_deny_paths(&expanded, &workspace_link).unwrap_err();

        assert!(err.contains("conflicts with the sandbox workspace"));
    }

    #[test]
    fn deny_workspace_path_is_rejected() {
        let ws = Path::new("/home/user/sandbox");
        let policy = FilesystemPolicy {
            deny: vec!["{workspace}/secret".into()],
            ..Default::default()
        };
        let expanded = expand_filesystem_policy(&policy, ws).unwrap();

        let err = validate_deny_paths(&expanded, ws).unwrap_err();

        assert!(err.contains("conflicts with the sandbox workspace"));
    }

    #[test]
    fn cleanup_tmpdir_removes_sandbox_owned_tmpdir() {
        let dir = tempfile::tempdir().unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());
        create_tmpdir(dir.path()).unwrap();
        std::fs::write(tmpdir.join("scratch"), b"scratch").unwrap();

        cleanup_tmpdir(dir.path()).unwrap();

        assert!(!tmpdir.exists());
        cleanup_tmpdir(dir.path()).unwrap();
    }

    #[test]
    fn create_tmpdir_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());

        create_tmpdir(dir.path()).unwrap();

        let mode = std::fs::metadata(&tmpdir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn create_tmpdir_rejects_preexisting_path() {
        let dir = tempfile::tempdir().unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());
        std::fs::create_dir_all(&tmpdir).unwrap();

        let err = create_tmpdir(dir.path()).unwrap_err();

        assert!(err.contains("cannot create exclusive tmpdir"));
    }

    #[test]
    fn claim_tmpdir_removes_a_leftover_only_while_no_other_sandbox_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());

        let held = claim_tmpdir(dir.path(), None).unwrap();
        create_tmpdir(dir.path()).unwrap();
        std::fs::write(tmpdir.join("scratch"), b"scratch").unwrap();
        let err = claim_tmpdir(dir.path(), None).unwrap_err();
        assert!(
            err.contains("another sandbox in this workspace holds it"),
            "{err}"
        );
        assert!(tmpdir.join("scratch").exists());

        // The holder ended without removing it, as a killed AXIS does.
        drop(held);
        let _claim = reclaim_tmpdir(dir.path(), unsafe { libc::geteuid() }, false).unwrap();
        assert!(!tmpdir.exists());
        create_tmpdir(dir.path()).unwrap();
    }

    #[test]
    fn claim_tmpdir_leaves_a_link_or_another_owners_directory_for_the_create_to_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"keep").unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());
        let owner = unsafe { libc::geteuid() };

        std::os::unix::fs::symlink(outside.path(), &tmpdir).unwrap();
        let claim = claim_tmpdir(dir.path(), None).unwrap();
        assert!(
            std::fs::symlink_metadata(&tmpdir)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(outside.path().join("keep").exists());
        assert!(
            create_tmpdir(dir.path())
                .unwrap_err()
                .contains("cannot create exclusive tmpdir")
        );
        drop(claim);

        std::fs::remove_file(&tmpdir).unwrap();
        std::fs::create_dir(&tmpdir).unwrap();
        let _claim = reclaim_tmpdir(dir.path(), owner.wrapping_add(1), false).unwrap();
        assert!(tmpdir.is_dir());
        assert!(
            create_tmpdir(dir.path())
                .unwrap_err()
                .contains("cannot create exclusive tmpdir")
        );
    }

    #[test]
    fn claim_tmpdir_removes_nothing_below_a_link_inside_the_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"keep").unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());
        std::fs::create_dir(&tmpdir).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmpdir.join("link")).unwrap();

        let _claim = claim_tmpdir(dir.path(), None).unwrap();
        assert!(!tmpdir.exists());
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn claim_tmpdir_for_run_as_user_refuses_a_linked_workspace_before_removing_anything() {
        let parent = tempfile::tempdir().unwrap();
        let real = parent.path().join("real");
        let link = parent.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let leftover = sandbox_tmpdir(&real);
        std::fs::create_dir(&leftover).unwrap();

        let err = claim_tmpdir_for(&link, unsafe { libc::geteuid() }, true).unwrap_err();
        assert!(err.contains("cannot open workspace"), "{err}");
        assert!(leftover.is_dir());
        // Without run_as_user a linked workspace is still the workspace.
        let _claim = claim_tmpdir(&link, None).unwrap();
        assert!(!leftover.exists());
    }

    #[test]
    fn claim_tmpdir_leaves_a_leftover_on_a_network_or_unknown_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let tmpdir = sandbox_tmpdir(dir.path());
        std::fs::create_dir(&tmpdir).unwrap();
        let workspace = std::fs::File::open(dir.path()).unwrap();
        let owner = unsafe { libc::geteuid() };

        for filesystem in [Some(0x6969), Some(0xff53_4d42), Some(0x6573_5546), None] {
            remove_leftover_tmpdir(&workspace, &tmpdir, owner, filesystem);
            assert!(tmpdir.is_dir(), "{filesystem:?}");
        }
        remove_leftover_tmpdir(&workspace, &tmpdir, owner, Some(0x0102_1994)); // tmpfs
        assert!(!tmpdir.exists());
    }

    #[test]
    fn claim_tmpdir_is_free_once_only_a_spawned_command_has_descriptors() {
        let dir = tempfile::tempdir().unwrap();
        for identity in [false, true] {
            let claim = reclaim_tmpdir(dir.path(), unsafe { libc::geteuid() }, identity).unwrap();
            let mut command = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            drop(claim);
            // Only an inherited lock descriptor could keep the workspace locked
            // past the retry deadline.
            let reclaimed = reclaim_tmpdir(dir.path(), unsafe { libc::geteuid() }, false);
            let _ = command.kill();
            let _ = command.wait();
            assert!(reclaimed.is_ok(), "{identity}: {reclaimed:?}");
        }
    }

    /// Takes a claim on a workspace whose earlier claim this test dropped.
    /// Tests share one process, so a command another test forks while that
    /// claim was held keeps its lock until the command's exec closes the
    /// descriptor. Retrying briefly rides that out.
    fn reclaim_tmpdir(
        workspace: &Path,
        owner: libc::uid_t,
        refuse_symlinks: bool,
    ) -> Result<TmpdirClaim, String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let reclaimed = claim_tmpdir_for(workspace, owner, refuse_symlinks);
            if reclaimed.is_ok() || std::time::Instant::now() >= deadline {
                return reclaimed;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn policy_uses_tmpdir_detects_all_filesystem_sections() {
        for policy in [
            FilesystemPolicy {
                read_only: vec!["{tmpdir}/ro".into()],
                ..Default::default()
            },
            FilesystemPolicy {
                read_write: vec!["{tmpdir}/rw".into()],
                ..Default::default()
            },
            FilesystemPolicy {
                deny: vec!["{tmpdir}/deny".into()],
                ..Default::default()
            },
        ] {
            assert!(policy_uses_tmpdir(&policy));
        }
        assert!(!policy_uses_tmpdir(&FilesystemPolicy::default()));
    }

    #[test]
    fn apply_landlock_with_valid_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            read_only: vec!["/usr".into(), "/lib".into()],
            read_write: vec![dir.path().to_string_lossy().into()],
            deny: vec!["~/.ssh".into()],
            ..Default::default()
        };
        // This may fail on kernels without Landlock — that's OK in CI.
        // We only call this from pre_exec in real sandboxes.
        let result = apply_landlock(&policy, dir.path());
        match result {
            Ok(()) => eprintln!("Landlock applied successfully"),
            Err(e) => eprintln!("Landlock not applied (expected in some CI): {e}"),
        }
    }

    #[test]
    fn hard_requirement_prepare_fails_when_required_path_missing() {
        if !contract_landlock_available() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            read_only: vec!["/axis/definitely/missing/landlock/path".into()],
            compatibility: Compatibility::HardRequirement,
            ..Default::default()
        };

        let err = prepare_landlock(&policy, dir.path(), &HostResolver::default()).unwrap_err();

        assert!(err.contains("hard-required read-only path"));
    }

    #[test]
    fn kernel_denies_host_unix_connect_from_resolve_unix_abi() {
        assert!(kernel_denies_host_unix_connect(9));
        assert!(kernel_denies_host_unix_connect(10));
        for abi in [1, 3, 6, 7, 8] {
            assert!(!kernel_denies_host_unix_connect(abi));
        }
    }

    #[test]
    fn prepare_reports_whether_kernel_denies_host_unix_connect_in_both_modes() {
        if !contract_landlock_available() {
            return;
        }
        let expected = detect_abi_version().unwrap() >= LANDLOCK_ABI_RESOLVE_UNIX;
        for compatibility in [Compatibility::BestEffort, Compatibility::HardRequirement] {
            let dir = tempfile::tempdir().unwrap();
            let policy = FilesystemPolicy {
                compatibility,
                ..Default::default()
            };
            let ruleset = prepare_landlock(&policy, dir.path(), &HostResolver::default()).unwrap();

            assert_eq!(ruleset.denies_host_unix_connect(), expected);
        }
    }

    #[test]
    fn unix_connect_roots_cover_read_write_grants_and_writable_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let shared = dir.path().join("shared");
        let read_only = dir.path().join("read-only");
        for path in [&workspace, &shared, &read_only] {
            std::fs::create_dir(path).unwrap();
        }
        let mut policy = FilesystemPolicy {
            read_only: vec![read_only.to_string_lossy().into_owned()],
            read_write: vec![
                shared.to_string_lossy().into_owned(),
                dir.path().join("missing").to_string_lossy().into_owned(),
            ],
            ..Default::default()
        };

        let roots = unix_connect_roots(&policy, &workspace).unwrap();
        assert!(roots.contains(&std::fs::canonicalize(&shared).unwrap()));
        assert!(roots.contains(&workspace));
        assert!(!roots.iter().any(|root| root.ends_with("read-only")));
        assert!(!roots.iter().any(|root| root.ends_with("missing")));

        policy.workspace_read_only = true;
        let roots = unix_connect_roots(&policy, &workspace).unwrap();
        assert!(!roots.contains(&workspace));
    }

    #[test]
    fn best_effort_prepare_skips_missing_policy_path() {
        if !contract_landlock_available() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            read_only: vec!["/axis/definitely/missing/landlock/path".into()],
            compatibility: Compatibility::BestEffort,
            ..Default::default()
        };

        let ruleset = prepare_landlock(&policy, dir.path(), &HostResolver::default()).unwrap();
        drop(ruleset);
    }

    #[test]
    fn hard_requirement_prepare_accepts_file_and_character_device_rules() {
        if !contract_landlock_available() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let read_only = dir.path().join("read-only");
        let read_write = dir.path().join("read-write");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(&read_only, b"read-only").unwrap();
        std::fs::write(&read_write, b"read-write").unwrap();
        let policy = FilesystemPolicy {
            read_only: vec![read_only.to_string_lossy().into_owned()],
            read_write: vec![
                read_write.to_string_lossy().into_owned(),
                "/dev/null".into(),
            ],
            compatibility: Compatibility::HardRequirement,
            ..Default::default()
        };

        let ruleset = prepare_landlock(&policy, &workspace, &HostResolver::default()).unwrap();
        drop(ruleset);
    }

    #[test]
    fn dev_null_grant_yields_to_a_covering_deny_path() {
        let workspace = tempfile::tempdir().unwrap();
        let grants = |deny: &[&str]| {
            let policy = FilesystemPolicy {
                deny: deny.iter().map(|path| path.to_string()).collect(),
                ..Default::default()
            };
            grants_dev_null(&expand_filesystem_policy(&policy, workspace.path()).unwrap())
        };

        assert!(grants(&[]));
        assert!(grants(&["/dev/shm", "/dev/null-not"]));
        assert!(!grants(&["/dev/null"]));
        assert!(!grants(&["/dev"]));
    }

    #[test]
    fn dev_null_grant_ignores_read_only_listings() {
        let workspace = tempfile::tempdir().unwrap();
        let grants = |read_only: &[&str]| {
            let policy = FilesystemPolicy {
                read_only: read_only.iter().map(|path| path.to_string()).collect(),
                ..Default::default()
            };
            grants_dev_null(&expand_filesystem_policy(&policy, workspace.path()).unwrap())
        };

        assert!(grants(&["/dev/null"]));
        assert!(grants(&["/dev"]));
    }

    #[test]
    fn prepare_landlock_creates_sandbox_tmpdir_when_placeholder_is_used() {
        if !contract_landlock_available() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            read_write: vec!["{tmpdir}".into()],
            compatibility: Compatibility::HardRequirement,
            ..Default::default()
        };

        let ruleset = prepare_landlock(&policy, dir.path(), &HostResolver::default()).unwrap();
        drop(ruleset);

        assert!(sandbox_tmpdir(dir.path()).is_dir());
    }

    #[test]
    fn prepare_landlock_cleans_tmpdir_after_later_rule_failure() {
        if !contract_landlock_available() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let policy = FilesystemPolicy {
            read_write: vec![
                "{tmpdir}".into(),
                "/axis/definitely/missing/landlock/path".into(),
            ],
            compatibility: Compatibility::HardRequirement,
            ..Default::default()
        };

        let err = prepare_landlock(&policy, dir.path(), &HostResolver::default()).unwrap_err();

        assert!(err.contains("hard-required read-write path"));
        assert!(!sandbox_tmpdir(dir.path()).exists());
    }
}
