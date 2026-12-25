//! Sandbox of one isolated browser session (ADR-0013), Linux only.
//!
//! [`run`] turns the calling process, which must have a single thread and
//! an ordinary account, into the guardian of a sandbox:
//!
//! - new user, network, mount, PID, IPC and UTS namespaces, no capability,
//!   `no_new_privs`, and no memory both writable and executable;
//! - a root that holds `/usr`, the fonts, the program, five inert devices
//!   and the policy, all read-only; the former root is detached;
//! - the loopback as only network, with one way out: [`PROXY`], relayed to
//!   the Unix socket of the perimeter proxy of the agent;
//! - a private `tmpfs`, the only place to write, gone with the session.
//!
//! The program talks on the descriptors 3 (it reads) and 4 (it writes): the
//! standard input and output of the caller. When it ends, or when the
//! caller dies, everything in the sandbox dies with it.

#![allow(
    unsafe_code,
    reason = "namespaces, mounts and process attributes; documented and tested"
)]

use std::ffi::{CString, OsString};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Where the program of a sandbox finds its proxy.
pub const PROXY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128);
/// The only directory where the program writes.
pub const HOME: &str = "/s";

/// Connections relayed to the perimeter proxy at once, one more than it
/// serves.
const MAX_RELAYED: usize = 65;
/// Stack of the threads of the relay.
const STACK: usize = 128 * 1024;
/// Where the program finds the socket of the perimeter proxy.
const EGRESS: &str = "/run/egress.sock";
/// Where the new root is built, a directory of any Linux system.
const NEW_ROOT: &str = "/mnt";
/// Descriptors of the program.
const READS: RawFd = 3;
const WRITES: RawFd = 4;

/// What runs in a sandbox.
#[derive(Debug, Clone)]
pub struct Jail {
    /// Absolute path of the program. Its directory is part of the root.
    pub program: PathBuf,
    /// Its arguments.
    pub arguments: Vec<OsString>,
    /// Read-only files of the root: absolute path and content.
    pub files: Vec<(PathBuf, String)>,
    /// Unix socket of the perimeter proxy.
    pub egress: PathBuf,
    /// Size of the private `tmpfs`, in MiB.
    pub home_mib: u32,
    /// Lets memory be writable and executable (`webiso.allow_jit`).
    pub executable_memory: bool,
}

/// The result of a system call, or its error with what was attempted.
fn check(rc: libc::c_int, what: &str) -> io::Result<libc::c_int> {
    if rc == -1 {
        return Err(named(&io::Error::last_os_error(), what));
    }
    Ok(rc)
}

fn named(error: &io::Error, what: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{what} : {error}"))
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chemin avec un octet nul"))
}

/// Runs `jail` and waits for the end of its program; gives its exit code.
///
/// Returns in two processes, the caller and the first process of the
/// sandbox: both must then exit, with that code.
///
/// # Errors
///
/// A caller with several threads or without an ordinary account, a kernel
/// that refuses unprivileged namespaces, any step of the sandbox: the
/// program is then never started.
pub fn run(jail: &Jail) -> io::Result<i32> {
    if fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other("le processus a plusieurs fils"));
    }
    // SAFETY: no argument, always succeeds.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err(io::Error::other("jamais sous le compte root"));
    }
    take_pipes()?;
    dies_with_parent()?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, "no_new_privs")?;
    no_core_dump()?;
    // SAFETY: flags only. The process has one thread, checked above, which
    // CLONE_NEWUSER requires.
    let rc = unsafe {
        libc::unshare(
            libc::CLONE_NEWUSER
                | libc::CLONE_NEWNET
                | libc::CLONE_NEWNS
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS,
        )
    };
    check(rc, "espaces de noms")?;
    // The account keeps its number: nobody else exists in the sandbox.
    fs::write("/proc/self/setgroups", "deny").map_err(|e| named(&e, "setgroups"))?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).map_err(|e| named(&e, "uid_map"))?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).map_err(|e| named(&e, "gid_map"))?;
    // SAFETY: the process has one thread, checked above: the child may use
    // the whole library, no lock is held by a thread that it lacks.
    let child = check(unsafe { libc::fork() }, "fork")?;
    if child == 0 {
        // First process of the new PID namespace: its end is the end of all
        // the others.
        return inside(jail);
    }
    close_pipes();
    loop {
        if let Some((_, code)) = wait_for(child)? {
            return Ok(code);
        }
    }
}

/// The first process of the sandbox.
fn inside(jail: &Jail) -> io::Result<i32> {
    dies_with_parent()?;
    let host = b"ostena-web";
    // SAFETY: a live buffer and its length.
    let rc = unsafe { libc::sethostname(host.as_ptr().cast(), host.len()) };
    check(rc, "nom de machine")?;
    build_root(jail)?;
    loopback_up()?;
    drop_capabilities()?;
    if !jail.executable_memory {
        prctl(
            libc::PR_SET_MDWE,
            libc::c_ulong::from(libc::PR_MDWE_REFUSE_EXEC_GAIN),
            "mémoire inscriptible et exécutable",
        )?;
    }
    relay(TcpListener::bind(PROXY).map_err(|e| named(&e, "relais"))?)?;
    for fd in [READS, WRITES] {
        // SAFETY: flags of a descriptor of this process.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
        check(rc, "descripteurs du programme")?;
    }
    let child = Command::new(&jail.program)
        .args(&jail.arguments)
        .env_clear()
        .envs([
            ("HOME", HOME),
            ("TMPDIR", HOME),
            ("PATH", "/usr/bin"),
            ("LANG", "C.UTF-8"),
            ("LANGUAGE", "fr"),
            ("TZ", "UTC"),
        ])
        .current_dir(HOME)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        // What a page makes the browser say is not for our journal.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| named(&e, "lancement du programme"))?;
    close_pipes();
    let program = i32::try_from(child.id()).map_err(io::Error::other)?;
    // The orphans of the sandbox end here too.
    loop {
        if let Some((pid, code)) = wait_for(-1)?
            && pid == program
        {
            return Ok(code);
        }
    }
}

/// Moves the standard input and output to the descriptors of the program.
fn take_pipes() -> io::Result<()> {
    for fd in [READS, WRITES] {
        // SAFETY: asks for the flags of a descriptor, open or not.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1 {
            return Err(io::Error::other("descripteurs 3 et 4 déjà pris"));
        }
    }
    let opened = fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    // SAFETY: gives a new descriptor, above those of the program.
    let rc = unsafe { libc::fcntl(opened.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    let null = check(rc, "/dev/null")?;
    // SAFETY: just created, owned by nobody else.
    let null = unsafe { OwnedFd::from_raw_fd(null) };
    // The free descriptors are given in order: `opened` may be 3, which its
    // end would close under the program.
    drop(opened);
    for (from, to) in [
        (0, READS),
        (1, WRITES),
        (null.as_raw_fd(), 0),
        (null.as_raw_fd(), 1),
    ] {
        // SAFETY: `from` is open, `to` is a standard descriptor or was
        // checked free above: no owner loses it.
        check(unsafe { libc::dup2(from, to) }, "descripteurs du programme")?;
    }
    for fd in [READS, WRITES] {
        // SAFETY: flags of a descriptor of this process.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        check(rc, "descripteurs du programme")?;
    }
    Ok(())
}

/// Leaves the descriptors of the program to the program alone, so that each
/// side sees the end of the other.
fn close_pipes() {
    for fd in [READS, WRITES] {
        // SAFETY: opened by `take_pipes`, never owned by a Rust object,
        // closed once by each process.
        unsafe { libc::close(fd) };
    }
}

fn prctl(option: libc::c_int, value: libc::c_ulong, what: &str) -> io::Result<()> {
    let zero: libc::c_ulong = 0;
    // SAFETY: the options used here take integers only.
    let rc = unsafe { libc::prctl(option, value, zero, zero, zero) };
    check(rc, what).map(drop)
}

/// Killed when the parent dies.
fn dies_with_parent() -> io::Result<()> {
    #[allow(clippy::cast_sign_loss, reason = "SIGKILL is 9")]
    prctl(
        libc::PR_SET_PDEATHSIG,
        libc::SIGKILL as libc::c_ulong,
        "lien avec le parent",
    )
}

/// No memory of a session on the disk.
fn no_core_dump() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads one live structure.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) };
    check(rc, "image mémoire").map(drop)
}

/// Waits for a child, any with -1: its pid and exit code once it ended.
fn wait_for(pid: libc::pid_t) -> io::Result<Option<(libc::pid_t, i32)>> {
    let mut status = 0;
    // SAFETY: writes one live integer.
    let ended = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    if ended == -1 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(named(&error, "attente du programme"));
    }
    if libc::WIFEXITED(status) {
        return Ok(Some((ended, libc::WEXITSTATUS(status))));
    }
    Ok(Some((ended, 128 + libc::WTERMSIG(status))))
}

fn mount(
    source: &Path,
    target: &Path,
    kind: &str,
    flags: libc::c_ulong,
    data: &str,
) -> io::Result<()> {
    let what = format!("montage de {}", target.display());
    let (source, target) = (c_path(source)?, c_path(target)?);
    let (kind, data) = (CString::new(kind)?, CString::new(data)?);
    // SAFETY: four live strings ended by a zero, which the call only reads.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    check(rc, &what).map(drop)
}

/// `struct mount_attr` of `linux/mount.h`.
#[repr(C)]
struct MountAttributes {
    set: u64,
    clear: u64,
    propagation: u64,
    user_namespace: u64,
}

/// `MOUNT_ATTR_RDONLY`, `MOUNT_ATTR_NOSUID` and `MOUNT_ATTR_NODEV`.
const READ_ONLY: u64 = 0x1 | 0x2 | 0x4;

/// Makes `source` appear in `root` under the same path, read-only with all
/// that is mounted below.
fn show(source: &Path, root: &Path) -> io::Result<()> {
    let below = source
        .strip_prefix("/")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chemin relatif"))?;
    let target = root.join(below);
    fs::create_dir_all(&target)?;
    mount(source, &target, "", libc::MS_BIND | libc::MS_REC, "")?;
    let attributes = MountAttributes {
        set: READ_ONLY,
        clear: 0,
        propagation: 0,
        user_namespace: 0,
    };
    let path = c_path(&target)?;
    // SAFETY: a live path, and a live structure laid out as the kernel
    // reads it (repr(C), four `u64`), with its size.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_RECURSIVE,
            &raw const attributes,
            size_of::<MountAttributes>(),
        )
    };
    if rc == -1 {
        return Err(named(&io::Error::last_os_error(), "lecture seule"));
    }
    Ok(())
}

/// The devices that only give or swallow bytes.
fn show_devices(root: &Path) -> io::Result<()> {
    fs::create_dir(root.join("dev"))?;
    for name in ["null", "zero", "full", "random", "urandom"] {
        let target = root.join("dev").join(name);
        fs::write(&target, "")?;
        mount(
            &Path::new("/dev").join(name),
            &target,
            "",
            libc::MS_BIND,
            "",
        )?;
    }
    Ok(())
}

/// Builds the root of the sandbox and enters it.
fn build_root(jail: &Jail) -> io::Result<()> {
    let none = Path::new("none");
    let root = Path::new(NEW_ROOT);
    // Nothing done here is seen outside.
    mount(
        none,
        Path::new("/"),
        "",
        libc::MS_REC | libc::MS_PRIVATE,
        "",
    )?;
    let inert = libc::MS_NOSUID | libc::MS_NODEV;
    // The socket may be below the directory that the new root hides.
    let egress = locate(&jail.egress)?;
    mount(none, root, "tmpfs", inert, "mode=755,size=8m")?;
    let program = jail
        .program
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "programme sans dossier"))?;
    for path in [Path::new("/usr"), Path::new("/etc/fonts")] {
        if path.exists() {
            show(path, root)?;
        }
    }
    if !program.starts_with("/usr") {
        show(program, root)?;
    }
    for name in ["bin", "sbin", "lib", "lib64"] {
        let host = Path::new("/").join(name);
        if fs::symlink_metadata(&host).is_ok() {
            symlink(Path::new("usr").join(name), root.join(name))?;
        }
    }
    fs::create_dir_all(root.join("etc"))?;
    if let Ok(cache) = fs::read("/etc/ld.so.cache") {
        fs::write(root.join("etc/ld.so.cache"), cache)?;
    }
    for (path, content) in &jail.files {
        let below = path
            .strip_prefix("/")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chemin relatif"))?;
        let path = root.join(below);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)?;
    }
    show_devices(root)?;
    fs::create_dir(root.join("run"))?;
    let socket = root.join(EGRESS.trim_start_matches('/'));
    fs::write(&socket, "")?;
    mount(
        &PathBuf::from(format!("/proc/self/fd/{}", egress.as_raw_fd())),
        &socket,
        "",
        libc::MS_BIND,
        "",
    )?;
    drop(egress);
    fs::create_dir(root.join("proc"))?;
    mount(
        none,
        &root.join("proc"),
        "proc",
        inert | libc::MS_NOEXEC,
        "",
    )?;
    let home = root.join(HOME.trim_start_matches('/'));
    fs::create_dir(&home)?;
    mount(
        none,
        &home,
        "tmpfs",
        inert | libc::MS_NOEXEC,
        &format!("mode=700,size={}m", jail.home_mib),
    )?;
    enter_root(root)?;
    mount(
        none,
        Path::new("/"),
        "",
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | inert,
        "",
    )
}

/// Makes `root` the root, and detaches the former one.
fn enter_root(root: &Path) -> io::Result<()> {
    std::env::set_current_dir(root)?;
    let here = c".";
    // SAFETY: two live strings; the current directory is a mount point.
    // The former root then lies over the new one, and goes just below.
    let rc = unsafe {
        libc::c_int::try_from(libc::syscall(
            libc::SYS_pivot_root,
            here.as_ptr(),
            here.as_ptr(),
        ))
        .unwrap_or(-1)
    };
    check(rc, "changement de racine")?;
    // SAFETY: a live string.
    let rc = unsafe { libc::umount2(here.as_ptr(), libc::MNT_DETACH) };
    check(rc, "ancienne racine")?;
    std::env::set_current_dir("/")
}

/// A handle on the socket of the perimeter proxy: a path, not a connection.
fn locate(socket: &Path) -> io::Result<OwnedFd> {
    let path = c_path(socket)?;
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // Not `fs::OpenOptions`: with musl, it takes `O_PATH` for an access mode
    // and drops it, and a socket cannot be opened without.
    // SAFETY: a live string; no mode, as nothing is created.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    check(fd, "socket du proxy de périmètre")?;
    // SAFETY: just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Raises the loopback interface of the new network namespace.
fn loopback_up() -> io::Result<()> {
    // SAFETY: plain integers; the descriptor is owned at once.
    let socket = unsafe {
        OwnedFd::from_raw_fd(check(
            libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0),
            "boucle locale",
        )?)
    };
    // SAFETY: an all-zero `ifreq` is valid: a name, and integers.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(b"lo\0") {
        *to = libc::c_char::from_ne_bytes([*from]);
    }
    request.ifr_ifru.ifru_flags = libc::c_short::try_from(libc::IFF_UP).unwrap_or(1);
    // SAFETY: reads one live `ifreq` whose name ends with a zero.
    let rc = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &raw const request,
        )
    };
    check(rc, "boucle locale").map(drop)
}

/// No capability left, and none to regain.
fn drop_capabilities() -> io::Result<()> {
    for capability in 0..64 {
        // The kernel refuses the numbers that it does not know.
        if prctl(libc::PR_CAPBSET_DROP, capability, "capacités").is_err() {
            if capability <= 40 {
                return Err(io::Error::last_os_error());
            }
            break;
        }
    }
    if !crate::worm::caps::set(&[crate::worm::caps::Data::default(); 2]) {
        return Err(named(&io::Error::last_os_error(), "capacités"));
    }
    Ok(())
}

/// Relays the connections to [`PROXY`] to the perimeter proxy.
fn relay(listener: TcpListener) -> io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            for browser in listener.incoming().flatten() {
                if open.fetch_add(1, Ordering::AcqRel) >= MAX_RELAYED {
                    open.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let place = Arc::clone(&open);
                let started = std::thread::Builder::new()
                    .stack_size(STACK)
                    .spawn(move || {
                        // The browser sees a closed connection.
                        let _ = relay_one(&browser);
                        place.fetch_sub(1, Ordering::AcqRel);
                    });
                if started.is_err() {
                    open.fetch_sub(1, Ordering::AcqRel);
                }
            }
        })
        .map(drop)
}

fn relay_one(browser: &TcpStream) -> io::Result<()> {
    browser.set_nodelay(true)?;
    let agent = UnixStream::connect(EGRESS)?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                let _ = io::copy(&mut &agent, &mut &*browser);
                let _ = browser.shutdown(Shutdown::Write);
                // The application closed: nobody reads any more.
                let _ = agent.shutdown(Shutdown::Read);
            })?;
        let _ = io::copy(&mut &*browser, &mut &agent);
        agent.shutdown(Shutdown::Write)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rest needs a process of its own: `crates/ostena-cli/tests/webiso.rs`.
    #[test]
    fn a_socket_is_located_without_a_connection() {
        let dir = std::env::temp_dir().join(format!("ostena-jail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("way");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(locate(&path).is_ok());
        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        // The link itself is located, never followed.
        let located = locate(&link).unwrap();
        let found = fs::read_link(format!("/proc/self/fd/{}", located.as_raw_fd()));
        assert_eq!(found.unwrap(), link);
        assert!(locate(&dir.join("absent")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
