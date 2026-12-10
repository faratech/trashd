//! trashd — system-wide deletion monitor using fanotify.
//!
//! Watches all real filesystems for FAN_DELETE events and logs them.
//! Detection only — cannot intercept or prevent deletions.
//!
//! Requires CAP_SYS_ADMIN (or root) and Linux 5.9+.
//!
//! Usage: trashd [--foreground]

mod logger;

use logger::{DeletionEvent, escape_path, process_name};
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use trashd_common::Config;
use trashd_common::mounts;

// fanotify constants (from linux/fanotify.h)
const FAN_CLASS_NOTIF: libc::c_uint = 0;
const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
const FAN_REPORT_FID: libc::c_uint = 0x0000_0200;
const FAN_REPORT_DFID_NAME: libc::c_uint = 0x0000_0C00;
const FAN_REPORT_TARGET_FID: libc::c_uint = 0x0000_1000;

const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

const FAN_DELETE: u64 = 0x0000_0200;
// Without FAN_ONDIR in the mark mask the kernel drops every event carrying
// FS_ISDIR — including on FAN_MARK_FILESYSTEM marks — so directory deletions
// (rmdir, rm -rf of a dir-only tree) would never reach the audit log.
const FAN_ONDIR: u64 = 0x4000_0000;
// Delete events carry fd = FAN_NOFD (-1) with FAN_REPORT_FID groups — there
// is no fd to close for them.
// FAN_MOVED_FROM deliberately NOT watched: without pairing logic every
// rename logged a bogus DELETE record (#31). This is an audit log — false
// entries are worse than missing rename coverage.
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;

// FAN_DELETE_SELF deliberately NOT watched: FAN_DELETE already records each
// removed name, and the extra event carried only the dead inode's own handle,
// which no longer resolves, plus whichever pid dropped the last reference
// (#228).

/// The object's own handle. On a delete it names the removed inode, which
/// cannot be opened once gone, so only DFID_NAME records are resolved.
const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

/// fanotify event metadata (struct fanotify_event_metadata).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

/// Extended info header (struct fanotify_event_info_header).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FanotifyEventInfoHeader {
    info_type: u8,
    pad: u8,
    len: u16,
}

/// FID info (struct fanotify_event_info_fid) — header only, followed by fsid + file_handle.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FanotifyEventInfoFid {
    hdr: FanotifyEventInfoHeader,
    fsid_val0: i32,
    fsid_val1: i32,
    // Followed by: struct file_handle { handle_bytes, handle_type, f_handle[] }
}

const FANOTIFY_METADATA_VERSION: u8 = 3;
const META_SIZE: usize = std::mem::size_of::<FanotifyEventMetadata>();

/// statfs/fanotify filesystem identity: statfs's f_fsid as a comparable pair.
type Fsid = Option<(i32, i32)>;

/// A mount that file handles can be resolved against: its path and fsid (#97).
/// No descriptor is kept: an open fd pins the mount, so `umount` would fail
/// with EBUSY for as long as trashd runs (#197).
type WatchedMount = (PathBuf, Fsid);

fn main() {
    // Die quietly on a closed stderr/journal pipe instead of panicking on a
    // broken pipe (Rust ignores SIGPIPE by default) (#129).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("trashd {}", env!("TRASHD_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("Usage: trashd [--foreground]");
        eprintln!();
        eprintln!("Monitor filesystem deletions using fanotify.");
        eprintln!("Requires CAP_SYS_ADMIN or root, and Linux 5.9+.");
        eprintln!("Logs detected deletions to stderr/journald.");
        std::process::exit(0);
    }

    match run() {
        Ok(()) => {}
        Err(e) => {
            eprintln!("trashd: fatal: {e}");
            std::process::exit(1);
        }
    }
}

/// Exit status for a host that cannot run fanotify at all (EX_CONFIG).
/// install/systemd/trashd.service lists it in RestartPreventExitStatus=.
const EXIT_UNSUPPORTED: i32 = 78;

/// fanotify_init errors that no restart can fix — a kernel without
/// FAN_REPORT_DFID_NAME (EINVAL, before 5.9), no CAP_SYS_ADMIN (EPERM), no
/// fanotify (ENOSYS) — map to [`EXIT_UNSUPPORTED`]; anything else to 1.
fn fanotify_init_exit_code(error: &io::Error) -> i32 {
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::EPERM | libc::ENOSYS) => EXIT_UNSUPPORTED,
        _ => 1,
    }
}

fn run() -> io::Result<()> {
    let config = Config::load();

    // Initialize fanotify with FAN_REPORT_FID | FAN_REPORT_DFID_NAME
    // so FAN_DELETE events include the directory + filename (Linux 5.9+).
    // FAN_REPORT_TARGET_FID (5.17+) adds the removed object's own handle,
    // which lets a removed directory's path resolve its entries' records
    // after the directory itself is gone (#344).
    let init_flags =
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID | FAN_REPORT_DFID_NAME;
    let fan_fd = match fanotify_init(init_flags | FAN_REPORT_TARGET_FID).or_else(|e| {
        if e.raw_os_error() == Some(libc::EINVAL) {
            fanotify_init(init_flags)
        } else {
            Err(e)
        }
    }) {
        Ok(fd) => fd,
        Err(e) => {
            if e.raw_os_error() == Some(libc::EINVAL) {
                eprintln!("trashd: fanotify_init failed (kernel too old? need 5.9+)");
            }
            let code = fanotify_init_exit_code(&e);
            if code != EXIT_UNSUPPORTED {
                return Err(e);
            }
            // Restarting cannot help here: exit with the status the unit's
            // RestartPreventExitStatus= names instead of being relaunched
            // every RestartSec forever (daemon-4).
            eprintln!(
                "trashd: fanotify is unavailable on this system; exiting {code} (not restarted)"
            );
            eprintln!("trashd: fatal: {e}");
            std::process::exit(code);
        }
    };
    eprintln!("trashd: fanotify initialized (fd {})", fan_fd);

    // The mount table reports changes as POLLPRI on /proc/self/mounts, so
    // mounts appearing after startup (#37), remounts (#98, #122) and
    // unmounts are seen as they happen. Rescanning every second instead
    // statfs'ed and re-marked every mount (a hung FUSE/NFS mount stalled the
    // daemon each time) and re-read the table for nothing (#326). Without
    // the file the timed rescan remains. Opened before the first scan, so a
    // mount added while it runs is reported too (#344).
    let mount_table = std::fs::File::open("/proc/self/mounts").ok();

    // Mark all real mount points
    let mount_list = mounts::list_mounts_uncached();
    let mut marked = 0;
    // Each entry carries the filesystem identity (statfs f_fsid) it was
    // marked for: a remount at the same path is a NEW superblock whose old
    // fanotify mark died with the unmount (#98).
    let mut marked_paths: Vec<(PathBuf, Fsid)> = Vec::new();
    // btrfs subvolume mounts the kernel refused, named once in one warning.
    let mut subvolumes: Vec<PathBuf> = Vec::new();
    for mount in &mount_list {
        if never_marked(&mount.fstype) {
            continue;
        }

        match fanotify_mark(
            fan_fd,
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_DELETE | FAN_ONDIR,
            &mount.path,
        ) {
            Ok(()) => {
                eprintln!(
                    "trashd: watching \"{}\" ({})",
                    escape_path(&mount.path),
                    mount.fstype,
                );
                marked += 1;
                marked_paths.push((mount.path.clone(), fsid_of_path(&mount.path)));
            }
            Err(e) if refused_subvolume(&mount.fstype, &e) => subvolumes.push(mount.path.clone()),
            Err(e) => {
                eprintln!(
                    "trashd: failed to mark \"{}\": {e}",
                    escape_path(&mount.path),
                );
            }
        }
    }
    if let Some(warning) = unmonitored_subvolumes_warning(&subvolumes) {
        eprintln!("{warning}");
    }

    // Exiting here made Restart=always relaunch the daemon forever (#228).
    // Idle instead: the mount refresh below marks filesystems that become
    // markable later.
    if marked == 0 {
        eprintln!(
            "trashd: no filesystem could be monitored (need CAP_SYS_ADMIN); waiting for a filesystem to mark"
        );
    }

    // Open O_PATH fds to each watched mount point for open_by_handle_at.
    // open_by_handle_at requires a mount fd on the same filesystem as the
    // handle; the fsid recorded beside each fd is what events are matched
    // against so a handle is never decoded against the WRONG filesystem (#97).
    // Only marked mounts carry events, and their fsids are already known:
    // statfs'ing every other mount again could block on a dead server
    // (daemon-2), as refresh_mounts already avoids.
    let mut mount_fds: Vec<WatchedMount> = marked_paths.clone();
    order_for_resolution(&mut mount_fds);

    eprintln!("{}", monitoring_status(marked, subvolumes.len()));

    let mount_table_changed = |timeout: libc::c_int| {
        mount_table.as_ref().is_some_and(|table| {
            let mut pfd = libc::pollfd {
                fd: table.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            };
            (unsafe { libc::poll(&mut pfd, 1, timeout) }) > 0
                && pfd.revents & (libc::POLLPRI | libc::POLLERR) != 0
        })
    };
    let mut handles = HandleCache::default();

    // Event loop. One read drains every queued event that fits, and only
    // records read together resolve through each other: a removed
    // directory's own record (after its entries) names the path their stale
    // parent handle had. 8 KiB held fewer than one directory of 100 entries,
    // so a removal the daemon read behind lost nearly every path. The
    // zeroed buffer is only paged in as far as a burst fills it (#344).
    let mut buf = vec![0u8; 1 << 20];
    let mut last_refresh = std::time::Instant::now();
    let mut deferred: Vec<Deferred> = Vec::new();
    let mut log = String::new();

    loop {
        let n = unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };

        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN) {
                // Drained: nothing still queued can name a held record's
                // directory.
                begin_batch(&[], &deferred, &mount_fds, &mut handles);
                for held in deferred.drain(..) {
                    let path = held.resolved.or_else(|| {
                        resolve_event_path(&held.record, &held.event, &mount_fds, &mut handles)
                    });
                    log_deletion(&mut log, &config, path, held.event.pid as u32, held.process);
                }
                flush_log(&mut log);
                let mut pfds = [
                    libc::pollfd {
                        fd: fan_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: mount_table.as_ref().map_or(-1, |table| table.as_raw_fd()),
                        events: libc::POLLPRI,
                        revents: 0,
                    },
                ];
                let timeout = if mount_table.is_some() { -1 } else { 1000 };
                unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout) };
                let now = std::time::Instant::now();
                let changed = pfds[1].revents & (libc::POLLPRI | libc::POLLERR) != 0;
                if changed || (mount_table.is_none() && mount_refresh_due(last_refresh, now)) {
                    refresh_mounts(fan_fd, &mut marked_paths, &mut mount_fds, &mut subvolumes);
                    last_refresh = now;
                }
                continue;
            }
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        let events = parse_events(&buf[..n as usize]);
        begin_batch(&events, &deferred, &mount_fds, &mut handles);
        // The previous batch's held records, now that this batch's
        // directories are known.
        for held in deferred.drain(..) {
            let path = held.resolved.or_else(|| {
                resolve_event_path(&held.record, &held.event, &mount_fds, &mut handles)
            });
            log_deletion(&mut log, &config, path, held.event.pid as u32, held.process);
        }
        // Once a record is held, so are the later ones, keeping the log in
        // event order (#352).
        let mut holding = false;
        // One rm removes many entries: name its process once per batch, not
        // with a readlink per record.
        let mut named: Option<(i32, std::ffi::OsString)> = None;
        for (event, record) in events {
            // Queue overflow: events were DROPPED by the kernel — say so
            // loudly instead of silently producing an incomplete audit log
            // (#32).
            if event.mask & FAN_Q_OVERFLOW != 0 {
                log.push_str(
                    "[trashd] WARNING: fanotify queue overflow — deletion events were lost\n",
                );
            }

            if event.mask & FAN_DELETE != 0 {
                let path = resolve_event_path(record, &event, &mount_fds, &mut handles);
                let process = match &named {
                    Some((pid, name)) if *pid == event.pid => name.clone(),
                    _ => {
                        let name = process_name(event.pid as u32);
                        named = Some((event.pid, name.clone()));
                        name
                    }
                };
                // The directory's own record may be in the next read: hold
                // this one for one more batch (#344).
                holding |= path.as_ref().is_some_and(|name| !name.is_absolute());
                if holding {
                    deferred.push(Deferred {
                        event,
                        record: record.to_vec(),
                        process,
                        resolved: path.filter(|name| name.is_absolute()),
                    });
                } else {
                    log_deletion(&mut log, &config, path, event.pid as u32, process);
                }
            }

            // Always close the fd if one was provided (even for unmatched events)
            if event.fd >= 0 {
                unsafe { libc::close(event.fd) };
            }
        }

        flush_log(&mut log);

        // Also check after a busy batch: under a continuous delete stream
        // read() never returns EAGAIN, so the idle-branch check alone
        // starved and mounts appearing after startup were never marked
        // until an idle gap (#253).
        let now = std::time::Instant::now();
        let changed = if mount_table.is_some() {
            mount_table_changed(0)
        } else {
            mount_refresh_due(last_refresh, now)
        };
        if changed {
            refresh_mounts(fan_fd, &mut marked_paths, &mut mount_fds, &mut subvolumes);
            last_refresh = now;
        }
    }
}

/// A deletion record held for the next batch: its directory did not
/// resolve in its own batch, or an earlier record of that batch was held.
struct Deferred {
    event: FanotifyEventMetadata,
    record: Vec<u8>,
    process: std::ffi::OsString,
    /// The path already resolved, kept: the next batch's decodes may no
    /// longer reach a directory removed since (#355).
    resolved: Option<PathBuf>,
}

/// Start a batch: the `events` just read, and the records `deferred` holds
/// from the batch before, which are older and so follow them (#352).
///
/// rm -rf removes a directory right after its entries, so their records
/// arrive with a parent handle that is already stale. The directory's own
/// record carries that handle (FID) and a parent that still exists: learn
/// each removed directory's path first, outermost first (the newest record
/// first), so its entries resolve afterwards (#326).
fn begin_batch(
    events: &[(FanotifyEventMetadata, &[u8])],
    deferred: &[Deferred],
    mount_fds: &[WatchedMount],
    handles: &mut HandleCache,
) {
    handles.new_batch();
    let newest_first = events
        .iter()
        .rev()
        .map(|(event, record)| (event, *record))
        .chain(
            deferred
                .iter()
                .rev()
                .map(|held| (&held.event, held.record.as_slice())),
        );
    for (event, record) in newest_first {
        if event.mask & FAN_DELETE != 0
            && event.mask & FAN_ONDIR != 0
            && let Some(key) = deleted_object_key(record)
        {
            // The directory is gone, so its handle no longer decodes: record
            // that without trying, whether or not its path is known yet. A
            // decode opens the handle's mount, and for that moment `umount`
            // fails with EBUSY. A removal read behind tried once per removed
            // directory in each batch, for its entries, so `rm -rf` of a
            // large tree followed at once by `umount` could fail (daemon-7).
            handles.record_decode(key.clone(), None);
            if let Some(path) = resolve_event_path(record, event, mount_fds, handles)
                && path.is_absolute()
            {
                handles.remember(key, &path);
            }
        }
    }
}

/// Log one deletion; an unresolved path is logged with what is known
/// through the same byte-safe, single-line formatter.
fn log_deletion(
    out: &mut String,
    config: &Config,
    path: Option<PathBuf>,
    pid: u32,
    process: std::ffi::OsString,
) {
    let skipped = path.as_deref().is_some_and(|p| audit_skipped(config, p));
    DeletionEvent { path, pid, process }.log_to(out, skipped);
    // A long batch (or one stalled decoding on a hung mount) still shows
    // its lines as it goes.
    if out.len() >= 1 << 16 {
        flush_log(out);
    }
}

/// Write a batch's log lines at once.
fn flush_log(out: &mut String) {
    use std::io::Write;
    if !out.is_empty() {
        let _ = std::io::stderr().lock().write_all(out.as_bytes());
        out.clear();
    }
}

/// Split one read() of the fanotify fd into (header, record) pairs. Headers
/// are copied out with read_unaligned, since a byte buffer promises no
/// alignment, and a record that claims more bytes than were read ends the
/// batch instead of being sliced out of bounds (#228).
fn parse_events(buf: &[u8]) -> Vec<(FanotifyEventMetadata, &[u8])> {
    let mut events = Vec::new();
    let mut offset = 0;
    while offset + META_SIZE <= buf.len() {
        let event = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const FanotifyEventMetadata)
        };
        if event.vers != FANOTIFY_METADATA_VERSION {
            eprintln!("trashd: unexpected fanotify version {}", event.vers);
            break;
        }
        let event_len = event.event_len as usize;
        if event_len < META_SIZE || event_len > buf.len() - offset {
            eprintln!("trashd: corrupt event (event_len={event_len})");
            break;
        }
        events.push((event, &buf[offset..offset + event_len]));
        offset += event_len;
    }
    events
}

/// Whether an audited delete is annotated "(skipped)". Only configured policy
/// counts: the daemon runs as root for every user's deletes, and a
/// `.trashd.toml` beside a deleted file is untrusted input it must never read
/// (a symlink to /etc/shadow leaked through parse errors, #198).
fn audit_skipped(config: &Config, path: &std::path::Path) -> bool {
    config.should_skip_configured(path)
}

/// Mounts that appear after startup are picked up at most this often.
const MOUNT_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

fn mount_refresh_due(last: std::time::Instant, now: std::time::Instant) -> bool {
    now.saturating_duration_since(last) >= MOUNT_REFRESH_INTERVAL
}

/// Resolve the full path from a fanotify event.
///
/// With FAN_REPORT_DFID_NAME, FAN_DELETE events include extended info
/// containing the parent directory's file handle and the deleted filename.
/// We resolve the parent via open_by_handle_at and join with the filename.
fn resolve_event_path(
    event_buf: &[u8],
    _event: &FanotifyEventMetadata,
    mount_fds: &[WatchedMount],
    handles: &mut HandleCache,
) -> Option<PathBuf> {
    // No fd-based fallback: with FAN_REPORT_FID groups delete events always
    // carry fd=FAN_NOFD, so it was dead code (#29).
    extract_dfid_name_path(event_buf, mount_fds, handles)
}

/// A handle's path, the batch that last remembered it and, when a decode
/// gave the path, the time of that batch.
type Remembered = (PathBuf, u64, Option<Instant>);

/// Directory handle -> path last resolved for it. `rm -rf` removes a
/// directory right after its entries, so by the time their events are read
/// the parent's handle is stale (ESTALE): a third of a large removal's
/// records lost their directory. A stale handle uses its last known path.
#[derive(Default)]
struct HandleCache {
    paths: std::collections::HashMap<(Fsid, Vec<u8>), Remembered>,
    /// Handles in the order they were remembered, with that batch; an older
    /// batch than the handle's own marks a superseded position.
    order: std::collections::VecDeque<((Fsid, Vec<u8>), u64)>,
    /// What decoding each handle found during the current batch. The
    /// records of one batch share few directories, and decoding (a mount
    /// open, fstatfs, open_by_handle_at, readlink and two closes) gives the
    /// path at processing time for any record of the batch alike (#344).
    batch: std::collections::HashMap<(Fsid, Vec<u8>), Option<PathBuf>>,
    generation: u64,
    /// When the current batch started.
    now: Option<Instant>,
}

impl HandleCache {
    const CAPACITY: usize = 4096;

    /// How long a decoded directory's path is used without decoding it
    /// again. A decode opens the handle's mount, and until it is closed
    /// again `umount` fails with EBUSY. A stream of deletions arrives as
    /// thousands of small batches, and decoding their surviving directory
    /// once in each had the mount open for much of the daemon's running
    /// time: preempted there on a busy host, the daemon kept it busy for
    /// milliseconds, and `rm -rf` followed at once by `umount` failed
    /// (daemon-7). The price: a rename can take this long to show in the
    /// paths logged for the renamed directory's entries.
    const FRESH_FOR: Duration = Duration::from_millis(20);

    fn new_batch(&mut self) {
        self.new_batch_at(Instant::now());
    }

    fn new_batch_at(&mut self, now: Instant) {
        self.batch.clear();
        self.generation += 1;
        self.now = Some(now);
        self.evict();
    }

    /// The path a decode gave for this handle less than FRESH_FOR ago.
    fn fresh(&self, key: &(Fsid, Vec<u8>)) -> Option<&PathBuf> {
        let (path, _, decoded) = self.paths.get(key)?;
        let age = self.now?.saturating_duration_since((*decoded)?);
        (age < Self::FRESH_FOR).then_some(path)
    }

    fn decoded(&self, key: &(Fsid, Vec<u8>)) -> Option<&Option<PathBuf>> {
        self.batch.get(key)
    }

    fn record_decode(&mut self, key: (Fsid, Vec<u8>), decoded: Option<PathBuf>) {
        self.batch.insert(key, decoded);
    }

    /// Remember a path learned from a removed directory's own record.
    fn remember(&mut self, key: (Fsid, Vec<u8>), path: &std::path::Path) {
        self.store(key, path, None);
    }

    /// Remember the path this batch decoded for a directory.
    fn remember_decoded(&mut self, key: (Fsid, Vec<u8>), path: &std::path::Path) {
        self.store(key, path, self.now);
    }

    fn store(&mut self, key: (Fsid, Vec<u8>), path: &std::path::Path, decoded: Option<Instant>) {
        let generation = self.generation;
        match self
            .paths
            .insert(key.clone(), (path.to_path_buf(), generation, decoded))
        {
            Some((_, previous, _)) if previous == generation => {}
            _ => self.order.push_back((key, generation)),
        }
        self.evict();
    }

    /// Drop the least recently remembered paths beyond CAPACITY, but never
    /// one remembered in the current batch: the batch's entries resolve
    /// through it, and FIFO eviction dropped a large batch's outermost
    /// directories before their entries were logged (daemon-8). The cache
    /// exceeds CAPACITY by at most one batch's directories, until the next.
    fn evict(&mut self) {
        while self.order.len() > Self::CAPACITY
            && self
                .order
                .front()
                .is_some_and(|(_, generation)| *generation != self.generation)
            && let Some((key, generation)) = self.order.pop_front()
        {
            if self
                .paths
                .get(&key)
                .is_some_and(|(_, current, _)| *current == generation)
            {
                self.paths.remove(&key);
            }
        }
    }

    fn get(&self, key: &(Fsid, Vec<u8>)) -> Option<&PathBuf> {
        self.paths.get(key).map(|(path, _, _)| path)
    }
}

/// The removed object's own handle (the FID record), keyed like a parent
/// directory handle.
fn deleted_object_key(event_buf: &[u8]) -> Option<(Fsid, Vec<u8>)> {
    let info_hdr_size = std::mem::size_of::<FanotifyEventInfoHeader>();
    let fid_hdr_size = std::mem::size_of::<FanotifyEventInfoFid>();
    let mut offset = META_SIZE;
    while offset + info_hdr_size <= event_buf.len() {
        let hdr = unsafe {
            std::ptr::read_unaligned(
                event_buf.as_ptr().add(offset) as *const FanotifyEventInfoHeader
            )
        };
        let info_len = hdr.len as usize;
        if info_len < info_hdr_size || offset + info_len > event_buf.len() {
            return None;
        }
        if hdr.info_type == FAN_EVENT_INFO_TYPE_FID {
            let fh_offset = offset + fid_hdr_size;
            let handle_bytes =
                u32::from_ne_bytes(event_buf.get(fh_offset..fh_offset + 4)?.try_into().ok()?)
                    as usize;
            let handle = event_buf.get(fh_offset..fh_offset + 8 + handle_bytes)?;
            if fh_offset + 8 + handle_bytes > offset + info_len {
                return None;
            }
            return Some((event_fsid(event_buf, fh_offset), handle.to_vec()));
        }
        offset += info_len;
    }
    None
}

/// Order mounts for handle resolution: whole-filesystem mounts before binds
/// of a subdirectory, then the earliest mount. The longest-path-first order
/// of list_mounts() let a bind (WSL's /mnt/wslg/distro, a service's private
/// /var/tmp) win over "/", so audit records named the bind's path (#326).
fn order_for_resolution(watched: &mut [WatchedMount]) {
    let mut priorities = std::collections::HashMap::new();
    if let Ok(info) = std::fs::read("/proc/self/mountinfo") {
        for line in info.split(|&b| b == b'\n') {
            // mount_id parent_id major:minor root mount_point ...
            let mut fields = line.split(|&b| b == b' ');
            let (Some(id), _, _, Some(root), Some(point)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let Some(id) = std::str::from_utf8(id)
                .ok()
                .and_then(|id| id.parse::<u64>().ok())
            else {
                continue;
            };
            // An overmount at the same point is the visible one.
            let entry = (root != b"/", id);
            priorities
                .entry(mounts::unescape_mount_path(point))
                .and_modify(|seen: &mut (bool, u64)| {
                    if id > seen.1 {
                        *seen = entry;
                    }
                })
                .or_insert(entry);
        }
    }
    watched.sort_by_key(|(path, _)| priorities.get(path).copied().unwrap_or((true, u64::MAX)));
}

/// Filesystem types the daemon never marks or statfs's. FUSE reports no
/// fsid, so a whole-filesystem mark of it always fails, but only after the
/// kernel asked its server for statfs: a server that never answers
/// (another user's allow_other mount, a dead sshfs) blocked the
/// single-threaded event loop for good on every mount change (daemon-2).
fn never_marked(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs" | "ramfs" | "devtmpfs" | "overlay" | "squashfs"
    ) || mounts::is_fuse(fstype)
}

/// statfs f_fsid of the filesystem at `path` — the identity fanotify events
/// carry, used to decode file handles against the RIGHT mount (#97).
fn fsid_of_path(path: &std::path::Path) -> Fsid {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    // libc keeps fsid_t.__val private; the type is repr(C) [c_int; 2].
    const _: () = assert!(std::mem::size_of::<libc::fsid_t>() == std::mem::size_of::<[i32; 2]>());
    let fsid: [i32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
    Some((fsid[0], fsid[1]))
}

/// Read the event's fsid (two native-endian i32 words that sit between the
/// info header and the file_handle).
fn event_fsid(event_buf: &[u8], fh_offset: usize) -> Fsid {
    if fh_offset < 8 {
        return None;
    }
    let b = event_buf.get(fh_offset - 8..fh_offset)?;
    if b.len() != 8 {
        return None;
    }
    Some((
        i32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
        i32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
    ))
}

/// Parse extended FID info to get a path from the DFID_NAME record: the parent
/// directory's handle plus the deleted filename. Other records, such as the
/// removed inode's own FID, are skipped (#228).
fn extract_dfid_name_path(
    event_buf: &[u8],
    mount_fds: &[WatchedMount],
    handles: &mut HandleCache,
) -> Option<PathBuf> {
    let info_hdr_size = std::mem::size_of::<FanotifyEventInfoHeader>();
    let mut offset = META_SIZE;

    while offset + info_hdr_size <= event_buf.len() {
        let hdr = unsafe {
            std::ptr::read_unaligned(
                event_buf.as_ptr().add(offset) as *const FanotifyEventInfoHeader
            )
        };

        let info_len = hdr.len as usize;
        if info_len < info_hdr_size || offset + info_len > event_buf.len() {
            break;
        }

        if hdr.info_type == FAN_EVENT_INFO_TYPE_FID {
            offset += info_len;
            continue;
        }

        if hdr.info_type == FAN_EVENT_INFO_TYPE_DFID_NAME {
            // Layout: FanotifyEventInfoFid header (hdr + fsid) + file_handle + name
            let fid_hdr_size = std::mem::size_of::<FanotifyEventInfoFid>();
            if info_len < fid_hdr_size + 8 {
                // Too small for file_handle + name
                break;
            }

            let fh_offset = offset + fid_hdr_size;

            // struct file_handle { handle_bytes(u32), handle_type(i32), f_handle[] }
            if fh_offset + 8 > event_buf.len() {
                break;
            }
            let handle_bytes = u32::from_ne_bytes([
                event_buf[fh_offset],
                event_buf[fh_offset + 1],
                event_buf[fh_offset + 2],
                event_buf[fh_offset + 3],
            ]) as usize;
            let fsid = event_fsid(event_buf, fh_offset);

            // The name follows the file_handle
            let name_offset = fh_offset + 8 + handle_bytes;
            if name_offset >= offset + info_len {
                break;
            }

            let name_bytes = &event_buf[name_offset..offset + info_len];
            // Name is NUL-terminated
            let name_len = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            if name_len == 0 {
                break;
            }
            let filename = OsStr::from_bytes(&name_bytes[..name_len]);

            // Try to resolve the parent directory via open_by_handle_at,
            // or recall it when the directory is already gone.
            let file_handle_ptr = event_buf[fh_offset..].as_ptr();
            let key = (
                fsid,
                event_buf[fh_offset..fh_offset + 8 + handle_bytes].to_vec(),
            );
            let parent_dir = match handles.decoded(&key) {
                Some(Some(dir)) => Some(dir.clone()),
                Some(None) => handles.get(&key).cloned(),
                None => {
                    let fresh = handles.fresh(&key).cloned();
                    let known = fresh.is_some();
                    let decoded =
                        fresh.or_else(|| resolve_handle_to_path(file_handle_ptr, fsid, mount_fds));
                    handles.record_decode(key.clone(), decoded.clone());
                    match decoded {
                        Some(dir) => {
                            if !known {
                                handles.remember_decoded(key, &dir);
                            }
                            Some(dir)
                        }
                        None => handles.get(&key).cloned(),
                    }
                }
            };

            if let Some(dir) = parent_dir {
                return Some(dir.join(filename));
            }

            // Fallback: return just the filename
            return Some(PathBuf::from(filename));
        }

        offset += info_len;
    }

    None
}

#[cfg(test)]
thread_local! {
    /// Mounts opened to decode a handle: each open pins its mount.
    static MOUNT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Try to resolve a file_handle to a path via open_by_handle_at + /proc/self/fd.
///
/// `expected_fsid` is the filesystem identity the event was emitted for. When
/// known, ONLY a cached mount fd with a matching statfs f_fsid is used: the
/// kernel does not verify that a handle originated on the given mount, so
/// trial-decoding against every mount could resolve identical
/// inode/generation pairs on the wrong filesystem (#97). When unknown, fall
/// back to the historical trial order.
fn resolve_handle_to_path(
    file_handle_ptr: *const u8,
    expected_fsid: Fsid,
    mounts: &[WatchedMount],
) -> Option<PathBuf> {
    let candidates: Vec<&WatchedMount> = mounts
        .iter()
        .filter(|(_, fsid)| expected_fsid.is_none() || *fsid == expected_fsid)
        .collect();

    // Several mounts of one filesystem (a service's private binds of the
    // root filesystem, a container's) were each opened for every decode to
    // compare their devices, all of them held open at once: the window in
    // which an umount of any of them reports busy. Once their devices are
    // known to agree, the first one alone is opened, and checked to be the
    // device it was.
    if expected_fsid.is_some() && candidates.len() > 1 {
        let agreed = MOUNT_DEVICES.with_borrow(|known| {
            let mut devices = candidates.iter().map(|(path, fsid)| {
                known
                    .get(path)
                    .filter(|(known_fsid, _)| known_fsid == fsid)
                    .map(|(_, device)| *device)
            });
            let first = devices.next().flatten()?;
            devices.all(|device| device == Some(first)).then_some(first)
        });
        if let Some(device) = agreed
            && let Some((mount_fd, opened_device)) = open_mount(candidates[0])
            && opened_device == device
        {
            match decode_on(mount_fd.as_raw_fd(), file_handle_ptr) {
                Decoded::Path(path) => return path,
                Decoded::Stale => return None,
                // Not from this mount: ask them all, as below.
                Decoded::Unknown => {}
            }
        }
    }

    let mut opened: Vec<(std::os::fd::OwnedFd, u64)> = Vec::new();
    for mount in candidates {
        if let Some((mount_fd, device)) = open_mount(mount) {
            MOUNT_DEVICES.with_borrow_mut(|known| {
                known.insert(mount.0.clone(), (mount.1, device));
            });
            opened.push((mount_fd, device));
        }
    }
    decode_among(file_handle_ptr, expected_fsid, &opened)
}

thread_local! {
    /// The device each watched mount had when a decode last opened it, with
    /// the fsid it was watched under. Forgotten when the mount table changes.
    static MOUNT_DEVICES: std::cell::RefCell<std::collections::HashMap<PathBuf, (Fsid, u64)>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn forget_mount_devices() {
    MOUNT_DEVICES.with_borrow_mut(|known| known.clear());
}

/// Open a watched mount for one lookup, with its device.
///
/// open_by_handle_at requires a mount fd on the same filesystem as the
/// handle. It is opened for this lookup only and its fsid re-checked: the
/// path may have been remounted since the last refresh. Not O_PATH: current
/// kernels reject O_PATH mount descriptors here with EBADF, which left
/// every audited path unresolved (#240).
fn open_mount((path, fsid): &WatchedMount) -> Option<(std::os::fd::OwnedFd, u64)> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    #[cfg(test)]
    MOUNT_OPENS.with(|opens| opens.set(opens.get() + 1));
    let mount_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if mount_fd < 0 {
        return None;
    }
    let mount_fd =
        unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(mount_fd) };
    if fsid.is_some() && fsid_of_fd(mount_fd.as_raw_fd()) != *fsid {
        return None;
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(mount_fd.as_raw_fd(), &mut stat) } != 0 {
        return None;
    }
    Some((mount_fd, stat.st_dev))
}

/// What one mount made of a handle.
enum Decoded {
    /// The object's path, where its link could be read.
    Path(Option<PathBuf>),
    /// The object is gone from its filesystem: every other mount of that
    /// filesystem would say the same (#326).
    Stale,
    /// This mount does not know the handle.
    Unknown,
}

fn decode_on(mount_fd: RawFd, file_handle_ptr: *const u8) -> Decoded {
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount_fd as libc::c_long,
            file_handle_ptr as libc::c_long,
            libc::O_RDONLY as libc::c_long | libc::O_PATH as libc::c_long,
        )
    };
    if fd >= 0 {
        let path = std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .ok()
            .map(strip_deleted_suffix);
        unsafe { libc::close(fd as i32) };
        return Decoded::Path(path);
    }
    // Only an attempted decode has an errno worth reading (#344).
    if io::Error::last_os_error().raw_os_error() == Some(libc::ESTALE) {
        Decoded::Stale
    } else {
        Decoded::Unknown
    }
}

/// Decode a handle on the first of `opened` (mount descriptors whose fsid
/// matched the event's, each with its device) that knows it.
///
/// Filesystems can share an fsid: an ext4 clone or snapshot keeps its
/// UUID, and a user can mount an image made with another's. A handle is
/// just an inode and generation, so decoding it on the wrong one of them
/// logged a path there (an image could forge `/etc/shadow`), and that one's
/// ESTALE ended the search before the right one. Events carry no device,
/// so an fsid on two devices is not decoded at all: the event keeps its
/// bare name, and the ambiguity is reported once (daemon-6).
fn decode_among(
    file_handle_ptr: *const u8,
    expected_fsid: Fsid,
    opened: &[(std::os::fd::OwnedFd, u64)],
) -> Option<PathBuf> {
    if expected_fsid.is_some()
        && let Some((_, first)) = opened.first()
        && opened.iter().any(|(_, device)| device != first)
    {
        warn_ambiguous_fsid(expected_fsid);
        return None;
    }
    for (mount_fd, _) in opened {
        match decode_on(mount_fd.as_raw_fd(), file_handle_ptr) {
            Decoded::Path(path) => return path,
            Decoded::Stale => break,
            Decoded::Unknown => {}
        }
    }
    None
}

/// Report once per fsid that several mounted filesystems share it.
fn warn_ambiguous_fsid(fsid: Fsid) {
    static WARNED: std::sync::Mutex<Vec<Fsid>> = std::sync::Mutex::new(Vec::new());
    let mut warned = WARNED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if warned.contains(&fsid) {
        return;
    }
    warned.push(fsid);
    eprintln!(
        "trashd: WARNING: several mounted filesystems share fsid {fsid:?} (a cloned or \
         snapshotted filesystem keeps its UUID); deletions on them are logged by name only"
    );
}

/// fstatfs f_fsid of an open descriptor (see `fsid_of_path`).
fn fsid_of_fd(fd: RawFd) -> Fsid {
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd, &mut st) } != 0 {
        return None;
    }
    let fsid: [i32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
    Some((fsid[0], fsid[1]))
}

/// Strip the kernel's ` (deleted)` marker from a `/proc/self/fd` link
/// (#438). d_path appends it when the entry or one of its parent directories
/// was unlinked while the inode is still open — a shell whose cwd an
/// `rm -rf` removed — and the marker would otherwise reach the audit log as
/// a literal path component and poison the handle cache. The only
/// false positive is a directory literally named `x (deleted)`, which the
/// kernel cannot be distinguished from at this point.
fn strip_deleted_suffix(path: PathBuf) -> PathBuf {
    const MARKER: &[u8] = b" (deleted)";
    let bytes = path.as_os_str().as_bytes();
    match bytes.strip_suffix(MARKER) {
        Some(stripped) if !stripped.is_empty() => PathBuf::from(OsStr::from_bytes(stripped)),
        _ => path,
    }
}

/// Whether a failed whole-filesystem mark is the kernel refusing a btrfs
/// subvolume mount: with FID reporting, a mount whose root has another fsid
/// than its superblock's root (every subvolume) fails with EXDEV, and no
/// other mark type reports the deletions under it (daemon-3).
fn refused_subvolume(fstype: &str, error: &io::Error) -> bool {
    fstype == "btrfs" && error.raw_os_error() == Some(libc::EXDEV)
}

/// One prominent line naming btrfs subvolume mounts that are not audited.
fn unmonitored_subvolumes_warning(paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let paths: Vec<String> = paths
        .iter()
        .map(|path| format!("\"{}\"", escape_path(path)))
        .collect();
    Some(format!(
        "trashd: WARNING: deletions on btrfs subvolume mount(s) {} are NOT audited: \
         the kernel refuses whole-filesystem fanotify marks on subvolumes (EXDEV); \
         the other layers still protect them",
        paths.join(", ")
    ))
}

/// The startup status: only mounts actually marked count as monitored.
fn monitoring_status(marked: usize, unmonitored_subvolumes: usize) -> String {
    let mut status = format!("trashd: monitoring {marked} filesystem(s) for deletions");
    if unmonitored_subvolumes > 0 {
        status.push_str(&format!(
            "; {unmonitored_subvolumes} btrfs subvolume mount(s) are NOT monitored"
        ));
    }
    status
}

/// Diff a fresh /proc/mounts scan against the marked set; mark anything new
/// (#37) and record it for handle resolution, and RE-mark anything whose
/// filesystem identity changed: a remount at the same path is a new
/// superblock whose old mark died with the unmount (#98). A btrfs subvolume
/// mount the kernel refuses is warned about once (daemon-3).
fn refresh_mounts(
    fan_fd: RawFd,
    marked: &mut Vec<(PathBuf, Fsid)>,
    watched: &mut Vec<WatchedMount>,
    subvolumes: &mut Vec<PathBuf>,
) {
    let fresh = mounts::list_mounts_uncached();
    let live_paths: Vec<PathBuf> = fresh.iter().map(|m| m.path.clone()).collect();

    // Drop state for mounts that vanished entirely (the fanotify mark died
    // with the superblock).
    marked.retain(|(p, _)| live_paths.contains(p));
    watched.retain(|(p, _)| live_paths.contains(p));
    subvolumes.retain(|p| live_paths.contains(p));

    forget_mount_devices();
    for mount in &fresh {
        if never_marked(&mount.fstype) {
            continue;
        }
        // A network filesystem is marked when it appears and not again
        // while it stays mounted: marking it and reading its fsid ask its
        // server, and every change of the mount table (a container
        // starting, an automount) did so for each of them. One dead
        // hard-mounted server then stopped this single-threaded loop, and
        // with it the audit of every other filesystem. What that gives up
        // is the re-arming below for a network filesystem remounted at the
        // same path between two refreshes.
        if mounts::served_remotely(&mount.fstype)
            && marked.iter().any(|(path, _)| path == &mount.path)
        {
            continue;
        }

        // Re-mark EVERY other live mount on every refresh tick: f_fsid is stable
        // across unmount/remount of the SAME filesystem, so an identity
        // comparison cannot see a same-fs umount+mount cycle at one path —
        // yet the old fanotify mark died with the old superblock (#122).
        // FAN_MARK_ADD is idempotent for an already-marked superblock, so the
        // unconditional re-mark is cheap and re-arms the current one.
        match fanotify_mark(
            fan_fd,
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_DELETE | FAN_ONDIR,
            &mount.path,
        ) {
            Ok(()) => match marked.iter_mut().find(|(p, _)| p == &mount.path) {
                // statfs only what could be marked: unmarkable mounts (9p,
                // fuse.portal) failed every time and still cost a statfs.
                Some(entry) => {
                    let fsid = fsid_of_path(&mount.path);
                    if entry.1 != fsid && fsid.is_some() {
                        eprintln!(
                            "trashd: re-marking \"{}\" ({}) [filesystem changed]",
                            escape_path(&mount.path),
                            mount.fstype
                        );
                        entry.1 = fsid;
                    }
                }
                None => {
                    eprintln!(
                        "trashd: watching \"{}\" ({}) [new mount]",
                        escape_path(&mount.path),
                        mount.fstype
                    );
                    marked.push((mount.path.clone(), fsid_of_path(&mount.path)));
                }
            },
            Err(e) => {
                if refused_subvolume(&mount.fstype, &e) && !subvolumes.contains(&mount.path) {
                    subvolumes.push(mount.path.clone());
                    if let Some(warning) =
                        unmonitored_subvolumes_warning(std::slice::from_ref(&mount.path))
                    {
                        eprintln!("{warning}");
                    }
                }
                continue;
            }
        }
        subvolumes.retain(|p| p != &mount.path);

        // Record the current identity for handle resolution; descriptors are
        // opened per lookup, so a remount needs nothing else.
        let fsid = marked
            .iter()
            .find(|(p, _)| p == &mount.path)
            .and_then(|(_, fsid)| *fsid);
        match watched.iter_mut().find(|(p, _)| p == &mount.path) {
            Some(entry) => entry.1 = fsid,
            None => watched.push((mount.path.clone(), fsid)),
        }
    }
    order_for_resolution(watched);
}

fn fanotify_init(flags: libc::c_uint) -> io::Result<RawFd> {
    let fd = unsafe { libc::syscall(libc::SYS_fanotify_init, flags as libc::c_long, 0i64) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd as RawFd)
    }
}

fn fanotify_mark(
    fan_fd: RawFd,
    flags: libc::c_uint,
    mask: u64,
    path: &std::path::Path,
) -> io::Result<()> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid path"))?;

    let ret = unsafe {
        libc::syscall(
            libc::SYS_fanotify_mark,
            fan_fd as libc::c_long,
            flags as libc::c_long,
            mask as libc::c_long,
            libc::AT_FDCWD as libc::c_long,
            c_path.as_ptr() as libc::c_long,
        )
    };

    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // daemon-4: a kernel without FAN_REPORT_DFID_NAME (EINVAL, < 5.9), a
    // container without CAP_SYS_ADMIN (EPERM) or a kernel without fanotify
    // (ENOSYS) never starts working on a restart. Those exit with the status
    // the unit's RestartPreventExitStatus= names, so Restart=always does not
    // relaunch the daemon every 5 s forever; transient failures still retry.
    #[test]
    fn unsupported_fanotify_exits_without_restart() {
        let unit = include_str!("../../../install/systemd/trashd.service");
        let prevent = format!("RestartPreventExitStatus={EXIT_UNSUPPORTED}");
        assert!(unit.lines().any(|line| line == prevent), "{prevent}");
        for errno in [libc::EINVAL, libc::EPERM, libc::ENOSYS] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(fanotify_init_exit_code(&error), EXIT_UNSUPPORTED, "{error}");
        }
        for errno in [libc::EMFILE, libc::ENOMEM] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(fanotify_init_exit_code(&error), 1, "{error}");
        }
    }

    // Regression (daemon-3): with FID reporting the kernel refuses a
    // whole-filesystem mark on a btrfs subvolume mount (EXDEV), and the
    // default Fedora, openSUSE and Ubuntu-on-btrfs layouts mount / and /home
    // as subvolumes. One "failed to mark" line per mount was all the daemon
    // said, while it reported itself as monitoring.
    #[test]
    fn btrfs_subvolume_refusals_are_reported_prominently() {
        let exdev = io::Error::from_raw_os_error(libc::EXDEV);
        assert!(refused_subvolume("btrfs", &exdev));
        assert!(!refused_subvolume(
            "btrfs",
            &io::Error::from_raw_os_error(libc::EPERM)
        ));
        assert!(!refused_subvolume("ext4", &exdev));

        assert_eq!(unmonitored_subvolumes_warning(&[]), None);
        let warning = unmonitored_subvolumes_warning(&[
            PathBuf::from("/"),
            PathBuf::from(OsStr::from_bytes(b"/home\n")),
        ])
        .unwrap();
        assert!(warning.starts_with("trashd: WARNING: "), "{warning}");
        assert!(warning.contains("\"/\", \"/home\\x0a\""), "{warning}");
        assert!(warning.contains("NOT audited"), "{warning}");
        assert!(!warning.contains('\n'), "one line: {warning:?}");

        assert_eq!(
            monitoring_status(1, 2),
            "trashd: monitoring 1 filesystem(s) for deletions; \
             2 btrfs subvolume mount(s) are NOT monitored"
        );
        assert_eq!(
            monitoring_status(3, 0),
            "trashd: monitoring 3 filesystem(s) for deletions"
        );
    }

    // #438: a resolved audit path must not keep the kernel's
    // ` (deleted)` suffix from a /proc/self/fd readlink of an inode whose
    // directory was unlinked while open. d_path appends the marker once at
    // the end; the cached directory path must be clean before children are
    // joined, or every entry below reads `<dir> (deleted)/child`.
    #[test]
    fn resolved_paths_lose_the_deleted_suffix() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/home/u/tree (deleted)")),
            PathBuf::from("/home/u/tree"),
            "suffix on the resolved directory is stripped"
        );
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/home/u/tree/file (deleted)")),
            PathBuf::from("/home/u/tree/file"),
            "suffix on an entry inside the deleted directory is stripped"
        );
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/home/u/normal")),
            PathBuf::from("/home/u/normal"),
            "clean paths pass through unchanged"
        );
        assert_eq!(
            strip_deleted_suffix(PathBuf::from(OsString::from_vec(
                b"/home/u/raw\xff (deleted)".to_vec()
            ))),
            PathBuf::from(OsString::from_vec(b"/home/u/raw\xff".to_vec())),
            "raw bytes survive the strip"
        );
        // Only the marker itself would leave nothing — keep the original.
        assert_eq!(
            strip_deleted_suffix(PathBuf::from(" (deleted)")),
            PathBuf::from(" (deleted)")
        );
    }

    // #381: mount discovery preserves raw Unix paths. Converting them to
    // lossy UTF-8 before statfs/fanotify_mark queried a different pathname,
    // leaving a filesystem mounted only there completely unmonitored.
    #[test]
    fn mount_wrappers_preserve_non_utf8_paths() {
        use std::os::fd::FromRawFd;
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let base = Fixture(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join(format!("raw-mount-{}", std::process::id())),
        );
        std::fs::create_dir_all(&base.0).unwrap();
        let raw = base.0.join(OsStr::from_bytes(b"mount-\xff"));
        std::fs::create_dir(&raw).unwrap();
        let expected = fsid_of_path(&base.0).expect("statfs of fixture parent");
        assert_eq!(fsid_of_path(&raw), Some(expected));

        let fan = match fanotify_init(
            FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID | FAN_REPORT_DFID_NAME,
        ) {
            Ok(fd) => unsafe { std::fs::File::from_raw_fd(fd) },
            Err(error) => {
                eprintln!("SKIP: fanotify mark check unavailable: {error}");
                return;
            }
        };
        // A filesystem without handle support (e.g. tmpfs), or a host that
        // denies marks, cannot exercise either spelling. Establish that the
        // control works before asking the raw-path wrapper to do the same.
        if let Err(error) = fanotify_mark(
            fan.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_DELETE | FAN_ONDIR,
            &base.0,
        ) {
            eprintln!("SKIP: filesystem mark check unavailable: {error}");
            return;
        }
        fanotify_mark(
            fan.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_DELETE | FAN_ONDIR,
            &raw,
        )
        .unwrap();
    }

    // Regression (#197): holding an O_PATH descriptor per watched mount kept
    // every mount busy, so `umount` failed with EBUSY while trashd ran.
    // Handles resolve through a descriptor opened for that one lookup.
    #[test]
    fn handles_resolve_without_held_mount_descriptors() {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: open_by_handle_at needs CAP_DAC_READ_SEARCH");
            return;
        }
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("handle-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("victim");
        std::fs::write(&file, b"x").unwrap();
        let mut handle = vec![0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id: libc::c_int = 0;
        let name = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        let encoded = unsafe {
            libc::syscall(
                libc::SYS_name_to_handle_at,
                libc::AT_FDCWD,
                name.as_ptr(),
                handle.as_mut_ptr(),
                &mut mount_id,
                0,
            )
        };
        assert_eq!(encoded, 0, "{}", io::Error::last_os_error());
        let canonical = std::fs::canonicalize(&file).unwrap();
        let mount = mounts::list_mounts()
            .into_iter()
            .map(|m| m.path)
            .filter(|path| canonical.starts_with(path))
            .max_by_key(|path| path.as_os_str().len())
            .unwrap();
        let fsid = fsid_of_path(&mount);
        let watched: Vec<WatchedMount> = vec![(mount, fsid)];
        let resolved = resolve_handle_to_path(handle.as_ptr(), fsid, &watched);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(resolved, Some(canonical));
    }

    // Several mounts of one filesystem: once their devices are known to
    // agree, a decode opens one of them, until the mount table changes.
    #[test]
    fn a_decode_opens_one_mount_of_a_filesystem_mounted_several_times() {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: open_by_handle_at needs CAP_DAC_READ_SEARCH");
            return;
        }
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("handle-binds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let file = dir.join("victim");
        std::fs::write(&file, b"x").unwrap();
        let mut handle = vec![0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id: libc::c_int = 0;
        let name = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        let encoded = unsafe {
            libc::syscall(
                libc::SYS_name_to_handle_at,
                libc::AT_FDCWD,
                name.as_ptr(),
                handle.as_mut_ptr(),
                &mut mount_id,
                0,
            )
        };
        assert_eq!(encoded, 0, "{}", io::Error::last_os_error());
        let mount = mounts::list_mounts()
            .into_iter()
            .map(|m| m.path)
            .filter(|path| file.starts_with(path))
            .max_by_key(|path| path.as_os_str().len())
            .unwrap();
        let fsid = fsid_of_path(&mount);
        // A directory of the filesystem stands in for a second mount of it.
        let watched: Vec<WatchedMount> = vec![(mount, fsid), (dir.clone(), fsid)];
        let opens = |count: usize| {
            MOUNT_OPENS.with(|opens| opens.set(0));
            let resolved = resolve_handle_to_path(handle.as_ptr(), fsid, &watched);
            assert_eq!(resolved, Some(file.clone()));
            assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), count);
        };
        forget_mount_devices();
        opens(2);
        opens(1);
        opens(1);
        forget_mount_devices();
        opens(2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Regression (#198): the daemon runs as root for every user's deletes; a
    // .trashd.toml beside a deleted file is attacker-controlled input and must
    // never be read (a symlink to /etc/shadow leaked through parse errors).
    #[test]
    fn audit_annotation_ignores_local_policies() {
        let dir = std::env::temp_dir().join(format!("trashd-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".trashd.toml"), "never_trash = [\"*\"]\n").unwrap();
        let mut config = Config::default();
        config.never_trash.clear();
        let skipped = audit_skipped(&config, &dir.join("deleted"));
        std::fs::remove_file(dir.join(".trashd.toml")).unwrap();
        assert!(!skipped);
    }

    // The queue drains after every batch of events, not only when idle: a
    // full mount re-scan per batch multiplied CPU under steady deletes.
    #[test]
    fn mount_refresh_runs_at_most_once_per_interval() {
        let last = std::time::Instant::now();
        assert!(!mount_refresh_due(last, last));
        assert!(!mount_refresh_due(
            last,
            last + std::time::Duration::from_millis(999)
        ));
        assert!(mount_refresh_due(
            last,
            last + std::time::Duration::from_secs(1)
        ));
    }

    fn event_header(event_len: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&event_len.to_ne_bytes());
        buf.push(FANOTIFY_METADATA_VERSION);
        buf.push(0);
        buf.extend_from_slice(&(META_SIZE as u16).to_ne_bytes());
        buf.extend_from_slice(&FAN_DELETE.to_ne_bytes());
        buf.extend_from_slice(&(-1i32).to_ne_bytes());
        buf.extend_from_slice(&42i32.to_ne_bytes());
        buf
    }

    fn info_record(info_type: u8, name: &[u8]) -> Vec<u8> {
        let mut record = vec![info_type, 0, 0, 0];
        record.extend_from_slice(&[0; 8]); // fsid
        record.extend_from_slice(&8u32.to_ne_bytes()); // handle_bytes
        record.extend_from_slice(&1i32.to_ne_bytes()); // handle_type
        record.extend_from_slice(&[0; 8]); // f_handle
        record.extend_from_slice(name);
        record.push(0);
        while record.len() % 4 != 0 {
            record.push(0);
        }
        let len = record.len() as u16;
        record[2..4].copy_from_slice(&len.to_ne_bytes());
        record
    }

    // A record whose event_len runs past the bytes read must end the batch,
    // not slice out of bounds (#228).
    #[test]
    fn event_records_never_overrun_the_read() {
        let mut buf = event_header(META_SIZE as u32);
        buf.extend(event_header(META_SIZE as u32 + 64));
        let events = parse_events(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.pid, 42);
        assert_eq!(events[0].1.len(), META_SIZE);
    }

    // Headers are copied out of a byte buffer, which promises no alignment.
    #[test]
    fn event_headers_parse_at_any_alignment() {
        let mut storage = vec![0u8];
        storage.extend(event_header(META_SIZE as u32));
        let events = parse_events(&storage[1..]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.mask, FAN_DELETE);
    }

    // Type 1 is the deleted inode's own FID (named DFID before), which cannot
    // be opened once it is gone; it must not hide the DFID_NAME record that
    // names the deleted entry (#228).
    #[test]
    fn fid_records_do_not_hide_the_name_record() {
        let mut buf = event_header(0);
        buf.extend(info_record(FAN_EVENT_INFO_TYPE_FID, b""));
        buf.extend(info_record(FAN_EVENT_INFO_TYPE_DFID_NAME, b"victim"));
        let len = buf.len() as u32;
        buf[..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(
            extract_dfid_name_path(&buf, &[], &mut HandleCache::default()),
            Some(PathBuf::from("victim"))
        );
    }

    // #326: a directory removed before its entries' events are read (rm -rf)
    // still names their parent, from the path last resolved for its handle.
    #[test]
    fn stale_directory_handles_recall_their_last_path() {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: open_by_handle_at needs CAP_DAC_READ_SEARCH");
            return;
        }
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("stale-handle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        let mut handle = vec![0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id: libc::c_int = 0;
        let name = std::ffi::CString::new(canonical.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_name_to_handle_at,
                    libc::AT_FDCWD,
                    name.as_ptr(),
                    handle.as_mut_ptr(),
                    &mut mount_id,
                    0,
                )
            },
            0
        );
        let handle_bytes = u32::from_ne_bytes(handle[..4].try_into().unwrap()) as usize;
        let mount = mounts::list_mounts()
            .into_iter()
            .map(|m| m.path)
            .filter(|path| canonical.starts_with(path))
            .max_by_key(|path| path.as_os_str().len())
            .unwrap();
        let fsid = fsid_of_path(&mount);
        let (a, b) = fsid.unwrap();
        let mut record = vec![FAN_EVENT_INFO_TYPE_DFID_NAME, 0, 0, 0];
        record.extend_from_slice(&a.to_ne_bytes());
        record.extend_from_slice(&b.to_ne_bytes());
        record.extend_from_slice(&handle[..8 + handle_bytes]);
        record.extend_from_slice(b"entry\0");
        while record.len() % 4 != 0 {
            record.push(0);
        }
        let len = record.len() as u16;
        record[2..4].copy_from_slice(&len.to_ne_bytes());
        let mut buf = event_header(0);
        buf.extend(record);
        let total = buf.len() as u32;
        buf[..4].copy_from_slice(&total.to_ne_bytes());
        // The same filesystem reachable twice: a stale handle stops at once.
        let watched: Vec<WatchedMount> = vec![(mount.clone(), fsid), (mount, fsid)];
        let mut handles = HandleCache::default();
        let live = extract_dfid_name_path(&buf, &watched, &mut handles);
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(live, Some(canonical.join("entry")));
        assert_eq!(
            extract_dfid_name_path(&buf, &watched, &mut handles),
            Some(canonical.join("entry"))
        );
        assert_eq!(
            extract_dfid_name_path(&buf, &watched, &mut HandleCache::default()),
            Some(PathBuf::from("entry"))
        );
    }

    /// A DFID_NAME record naming `name` in the directory with handle `handle`
    /// on filesystem `fsid`, and the cache key that handle decodes to.
    fn entry_record(fsid: (i32, i32), handle: u64, name: &[u8]) -> (Vec<u8>, (Fsid, Vec<u8>)) {
        let mut file_handle = 8u32.to_ne_bytes().to_vec(); // handle_bytes
        file_handle.extend_from_slice(&1i32.to_ne_bytes()); // handle_type
        file_handle.extend_from_slice(&handle.to_ne_bytes()); // f_handle
        let mut record = vec![FAN_EVENT_INFO_TYPE_DFID_NAME, 0, 0, 0];
        record.extend_from_slice(&fsid.0.to_ne_bytes());
        record.extend_from_slice(&fsid.1.to_ne_bytes());
        record.extend_from_slice(&file_handle);
        record.extend_from_slice(name);
        record.push(0);
        while record.len() % 4 != 0 {
            record.push(0);
        }
        let len = record.len() as u16;
        record[2..4].copy_from_slice(&len.to_ne_bytes());
        let mut event = event_header(0);
        event.extend(record);
        let total = event.len() as u32;
        event[..4].copy_from_slice(&total.to_ne_bytes());
        (event, (Some(fsid), file_handle))
    }

    // Regression (daemon-8): one read can carry more removed directories
    // than the cache holds. They are learned outermost first, so FIFO
    // eviction dropped this batch's outermost directories before its entries
    // were logged, and those entries were logged as bare names.
    #[test]
    fn a_batch_keeps_every_directory_it_learned() {
        let directories = HandleCache::CAPACITY + 1000;
        let fsid = (7, 9);
        let mut cache = HandleCache::default();
        // Older batches filled the cache.
        for i in 0..HandleCache::CAPACITY {
            cache.new_batch();
            cache.remember(
                (None, i.to_ne_bytes().to_vec()),
                std::path::Path::new("/old"),
            );
        }
        // This batch's learning pass, outermost directory first.
        cache.new_batch();
        for i in 0..directories {
            let (_, key) = entry_record(fsid, i as u64, b"");
            cache.remember(key, &PathBuf::from(format!("/tree/d{i}")));
        }
        // Its logging pass: entries of the outermost and innermost
        // directories, whose handles no longer decode.
        for i in [0, 1, directories / 2, directories - 1] {
            let (event, _) = entry_record(fsid, i as u64, b"entry");
            assert_eq!(
                extract_dfid_name_path(&event, &[], &mut cache),
                Some(PathBuf::from(format!("/tree/d{i}/entry"))),
                "directory {i} was evicted within its own batch"
            );
        }
        // The next batch trims the cache back to its capacity, newest kept.
        cache.new_batch();
        assert_eq!(cache.paths.len(), HandleCache::CAPACITY);
        let (event, _) = entry_record(fsid, directories as u64 - 1, b"entry");
        assert!(extract_dfid_name_path(&event, &[], &mut cache).is_some_and(|p| p.is_absolute()));
    }

    /// The record of a removed directory: `name` under the directory with
    /// handle `parent` (DFID_NAME), then its own handle `own` (FID), as a
    /// FAN_REPORT_TARGET_FID group reads it.
    fn removal_record(fsid: (i32, i32), parent: u64, name: &[u8], own: u64) -> Vec<u8> {
        let (mut event, _) = entry_record(fsid, parent, name);
        let mut record = vec![FAN_EVENT_INFO_TYPE_FID, 0, 0, 0];
        record.extend_from_slice(&fsid.0.to_ne_bytes());
        record.extend_from_slice(&fsid.1.to_ne_bytes());
        record.extend_from_slice(&8u32.to_ne_bytes()); // handle_bytes
        record.extend_from_slice(&1i32.to_ne_bytes()); // handle_type
        record.extend_from_slice(&own.to_ne_bytes()); // f_handle
        let len = record.len() as u16;
        record[2..4].copy_from_slice(&len.to_ne_bytes());
        event.extend(record);
        let total = event.len() as u32;
        event[..4].copy_from_slice(&total.to_ne_bytes());
        event[8..16].copy_from_slice(&(FAN_DELETE | FAN_ONDIR).to_ne_bytes());
        event
    }

    // Regression (daemon-7): decoding a handle opens its mount, and for that
    // moment `umount` fails with EBUSY. A removal read behind (`rm -rf` of
    // a large tree, then `umount` at once) decoded every removed directory
    // once per batch for its entries, though the directory's own record in
    // that batch had already given its path and its handle was stale: one
    // such moment per directory instead of one per batch.
    #[test]
    fn a_batch_never_decodes_the_directories_it_removed() {
        let fsid = (7, 9);
        // Any directory stands in for the handles' mount: opens are counted.
        let watched: Vec<WatchedMount> = vec![(PathBuf::from("/"), Some(fsid))];
        let mut cache = HandleCache::default();
        // An earlier batch resolved the directory that survives.
        cache.new_batch();
        let (_, tree) = entry_record(fsid, 1, b"");
        cache.remember(tree, std::path::Path::new("/mnt/tree"));

        // `rm -rf /mnt/tree/*`: each directory's entries, then the
        // directory, and one of them holds a directory of its own.
        let directories = 100u64;
        let mut batch = entry_record(fsid, 1000, b"f0").0;
        batch.extend(removal_record(fsid, 100, b"sub", 1000));
        for d in 0..directories {
            for name in [b"f0", b"f1"] {
                batch.extend(entry_record(fsid, 100 + d, name).0);
            }
            batch.extend(removal_record(fsid, 1, format!("d{d}").as_bytes(), 100 + d));
        }
        let events = parse_events(&batch);
        assert_eq!(events.len(), 2 + 3 * directories as usize);

        MOUNT_OPENS.with(|opens| opens.set(0));
        begin_batch(&events, &[], &watched, &mut cache);
        let logged: Vec<PathBuf> = events
            .iter()
            .filter_map(|(event, record)| resolve_event_path(record, event, &watched, &mut cache))
            .collect();
        assert_eq!(logged[0], PathBuf::from("/mnt/tree/d0/sub/f0"));
        assert_eq!(logged[1], PathBuf::from("/mnt/tree/d0/sub"));
        for d in 0..directories as usize {
            assert_eq!(
                logged[2 + 3 * d],
                PathBuf::from(format!("/mnt/tree/d{d}/f0"))
            );
            assert_eq!(logged[4 + 3 * d], PathBuf::from(format!("/mnt/tree/d{d}")));
        }
        assert_eq!(
            MOUNT_OPENS.with(|opens| opens.get()),
            1,
            "only the surviving directory's handle needs its mount"
        );

        // The next batch decodes again: a handle is only known to be stale
        // within the batch that removed its directory.
        cache.new_batch();
        let (event, _) = entry_record(fsid, 100, b"late");
        assert_eq!(
            extract_dfid_name_path(&event, &watched, &mut cache),
            Some(PathBuf::from("/mnt/tree/d0/late"))
        );
        assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), 2);
    }

    /// Hold `events` as the event loop does for the next batch.
    fn held(events: &[(FanotifyEventMetadata, &[u8])]) -> Vec<Deferred> {
        events
            .iter()
            .map(|(event, record)| Deferred {
                event: *event,
                record: record.to_vec(),
                process: "rm".into(),
                resolved: None,
            })
            .collect()
    }

    // Regression (daemon-7): a backlog longer than one read ends its first
    // batch before the record of the tree's top directory, so no path in
    // that batch is known yet. Its removed directories are known to be gone
    // all the same; decoding each of them for its entries opened the mount
    // once per directory, in that batch and again in the next.
    #[test]
    fn removed_directories_are_not_decoded_before_their_paths_are_known() {
        let fsid = (7, 9);
        let watched: Vec<WatchedMount> = vec![(PathBuf::from("/"), Some(fsid))];
        let resolve = |record: &[u8], event: &FanotifyEventMetadata, cache: &mut HandleCache| {
            resolve_event_path(record, event, &watched, cache).unwrap()
        };
        let mut cache = HandleCache::default();
        cache.new_batch();
        let (_, mount_root) = entry_record(fsid, 1, b"");
        cache.remember(mount_root, std::path::Path::new("/mnt"));

        // The first read: fifty directories of `tree` (handle 2), which is
        // gone as well; its own record is still queued.
        let mut first = Vec::new();
        for d in 0..50u64 {
            first.extend(entry_record(fsid, 100 + d, b"f0").0);
            first.extend(removal_record(fsid, 2, format!("d{d}").as_bytes(), 100 + d));
        }
        let first = parse_events(&first);
        MOUNT_OPENS.with(|opens| opens.set(0));
        begin_batch(&first, &[], &watched, &mut cache);
        for (event, record) in &first {
            assert!(!resolve(record, event, &mut cache).is_absolute());
        }
        assert_eq!(
            MOUNT_OPENS.with(|opens| opens.get()),
            1,
            "only `tree`, which no record has shown removed yet"
        );

        // The second read: the last directory, then `tree` itself.
        let deferred = held(&first);
        let mut second = entry_record(fsid, 150, b"f0").0;
        second.extend(removal_record(fsid, 2, b"d50", 150));
        second.extend(removal_record(fsid, 1, b"tree", 2));
        let second = parse_events(&second);
        begin_batch(&second, &deferred, &watched, &mut cache);
        for (d, pair) in deferred.chunks(2).enumerate() {
            assert_eq!(
                resolve(&pair[0].record, &pair[0].event, &mut cache),
                PathBuf::from(format!("/mnt/tree/d{d}/f0"))
            );
            assert_eq!(
                resolve(&pair[1].record, &pair[1].event, &mut cache),
                PathBuf::from(format!("/mnt/tree/d{d}"))
            );
        }
        let logged: Vec<PathBuf> = second
            .iter()
            .map(|(event, record)| resolve(record, event, &mut cache))
            .collect();
        assert_eq!(
            logged,
            ["/mnt/tree/d50/f0", "/mnt/tree/d50", "/mnt/tree"].map(PathBuf::from)
        );
        assert_eq!(
            MOUNT_OPENS.with(|opens| opens.get()),
            2,
            "and the mount's own directory, which survives"
        );

        // Drained with records still held: the record that would name their
        // directory was lost (a queue overflow). They are logged by name,
        // and their removed directory is not decoded then either.
        let mut orphaned = entry_record(fsid, 900, b"f0").0;
        orphaned.extend(removal_record(fsid, 800, b"lost", 900));
        let deferred = held(&parse_events(&orphaned));
        begin_batch(&[], &deferred, &watched, &mut cache);
        let logged: Vec<PathBuf> = deferred
            .iter()
            .map(|held| resolve(&held.record, &held.event, &mut cache))
            .collect();
        assert_eq!(logged, ["f0", "lost"].map(PathBuf::from));
        assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), 3);
    }

    // Regression (daemon-7): a stream of deletions is read as thousands of
    // small batches, and each of them decoded the directory that survives
    // (`rm -rf` works under one), opening its mount every time. A path a
    // decode gave moments ago is used as it is.
    #[test]
    fn a_directory_decoded_moments_ago_is_not_decoded_again() {
        let fsid = (7, 9);
        let watched: Vec<WatchedMount> = vec![(PathBuf::from("/"), Some(fsid))];
        let (event, key) = entry_record(fsid, 1, b"f0");
        let named = Some(PathBuf::from("/mnt/tree/f0"));
        let mut cache = HandleCache::default();
        let start = Instant::now();
        cache.new_batch_at(start);
        cache.remember_decoded(key, std::path::Path::new("/mnt/tree"));

        MOUNT_OPENS.with(|opens| opens.set(0));
        for batch in 1..50 {
            cache.new_batch_at(start + HandleCache::FRESH_FOR / 50 * batch);
            assert_eq!(extract_dfid_name_path(&event, &watched, &mut cache), named);
        }
        assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), 0);

        // Not for longer: the directory may have been renamed.
        cache.new_batch_at(start + HandleCache::FRESH_FOR);
        assert_eq!(extract_dfid_name_path(&event, &watched, &mut cache), named);
        assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), 1);
    }

    // The same with a real directory: the path a decode gave is kept for
    // FRESH_FOR, through a rename, and decoded again after that.
    #[test]
    fn decoded_paths_follow_a_rename_once_they_are_stale() {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: open_by_handle_at needs CAP_DAC_READ_SEARCH");
            return;
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("fresh-handle-{}", std::process::id()));
        let dir = base.join("before");
        std::fs::create_dir_all(&dir).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let mut handle = vec![0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id: libc::c_int = 0;
        let name = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_name_to_handle_at,
                    libc::AT_FDCWD,
                    name.as_ptr(),
                    handle.as_mut_ptr(),
                    &mut mount_id,
                    0,
                )
            },
            0
        );
        let handle_bytes = u32::from_ne_bytes(handle[..4].try_into().unwrap()) as usize;
        let mount = mounts::list_mounts()
            .into_iter()
            .map(|m| m.path)
            .filter(|path| base.starts_with(path))
            .max_by_key(|path| path.as_os_str().len())
            .unwrap();
        let fsid = fsid_of_path(&mount);
        let (a, b) = fsid.unwrap();
        let mut record = vec![FAN_EVENT_INFO_TYPE_DFID_NAME, 0, 0, 0];
        record.extend_from_slice(&a.to_ne_bytes());
        record.extend_from_slice(&b.to_ne_bytes());
        record.extend_from_slice(&handle[..8 + handle_bytes]);
        record.extend_from_slice(b"entry\0");
        while record.len() % 4 != 0 {
            record.push(0);
        }
        let len = record.len() as u16;
        record[2..4].copy_from_slice(&len.to_ne_bytes());
        let mut event = event_header(0);
        event.extend(record);
        let total = event.len() as u32;
        event[..4].copy_from_slice(&total.to_ne_bytes());
        let watched: Vec<WatchedMount> = vec![(mount, fsid)];

        let mut cache = HandleCache::default();
        let start = Instant::now();
        MOUNT_OPENS.with(|opens| opens.set(0));
        cache.new_batch_at(start);
        let first = extract_dfid_name_path(&event, &watched, &mut cache);
        std::fs::rename(&dir, base.join("after")).unwrap();
        cache.new_batch_at(start + HandleCache::FRESH_FOR / 2);
        let fresh = extract_dfid_name_path(&event, &watched, &mut cache);
        let opened_while_fresh = MOUNT_OPENS.with(|opens| opens.get());
        cache.new_batch_at(start + HandleCache::FRESH_FOR);
        let stale = extract_dfid_name_path(&event, &watched, &mut cache);
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(first, Some(base.join("before/entry")));
        assert_eq!(fresh, Some(base.join("before/entry")));
        assert_eq!(opened_while_fresh, 1);
        assert_eq!(stale, Some(base.join("after/entry")));
        assert_eq!(MOUNT_OPENS.with(|opens| opens.get()), 2);
    }

    #[test]
    fn handle_cache_is_bounded() {
        let mut cache = HandleCache::default();
        for i in 0..HandleCache::CAPACITY + 10 {
            cache.new_batch();
            cache.remember((None, i.to_ne_bytes().to_vec()), std::path::Path::new("/x"));
        }
        assert_eq!(cache.paths.len(), HandleCache::CAPACITY);
        assert!(cache.get(&(None, 0usize.to_ne_bytes().to_vec())).is_none());
        assert!(
            cache
                .get(&(None, (HandleCache::CAPACITY + 9).to_ne_bytes().to_vec()))
                .is_some()
        );
    }

    // daemon-2: FUSE filesystems are never marked or statfs'ed. A FUSE
    // filesystem reports no fsid, so a mark always failed, yet the kernel
    // asked its server for statfs first, and a server that never answers
    // (another user's allow_other mount) stalled the event loop for good.
    #[test]
    fn fuse_filesystems_are_never_marked() {
        for fstype in [
            "fuse",
            "fuseblk",
            "fuse.sshfs",
            "fuse.rclone",
            "tmpfs",
            "overlay",
        ] {
            assert!(never_marked(fstype), "{fstype}");
        }
        for fstype in ["ext4", "xfs", "btrfs", "fusectl"] {
            assert!(!never_marked(fstype), "{fstype}");
        }
    }

    // daemon-6: two filesystems sharing an fsid (an ext4 clone or snapshot
    // keeps its UUID; a user can mount an image made with another's) make a
    // handle ambiguous. It was decoded on whichever sorted first, logging a
    // path on the wrong filesystem, or that one's ESTALE ended the search.
    // Such an event now keeps its bare name.
    #[test]
    fn handles_shared_by_two_filesystems_are_not_decoded() {
        use std::os::fd::{FromRawFd, OwnedFd};
        // open_by_handle_at needs CAP_DAC_READ_SEARCH: unprivileged, even
        // the unambiguous decode fails with EPERM.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: decoding a file handle requires root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("trashd-ambiguous-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("victim");
        std::fs::write(&file, b"x").unwrap();
        let mut handle = vec![0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id: libc::c_int = 0;
        let name = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        let encoded = unsafe {
            libc::syscall(
                libc::SYS_name_to_handle_at,
                libc::AT_FDCWD,
                name.as_ptr(),
                handle.as_mut_ptr(),
                &mut mount_id,
                0,
            )
        };
        let canonical = std::fs::canonicalize(&file).unwrap();
        let mount = mounts::list_mounts()
            .into_iter()
            .map(|m| m.path)
            .filter(|path| canonical.starts_with(path))
            .max_by_key(|path| path.as_os_str().len())
            .unwrap();
        let open = |path: &std::path::Path| {
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(fd >= 0);
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0);
            (unsafe { OwnedFd::from_raw_fd(fd) }, stat.st_dev)
        };
        let fsid = fsid_of_path(&mount);
        let here = || open(&mount);
        // Another filesystem, standing in for one that shares the fsid.
        let elsewhere = || open(std::path::Path::new("/proc"));
        let alone = decode_among(handle.as_ptr(), fsid, &[here()]);
        let first = decode_among(handle.as_ptr(), fsid, &[here(), elsewhere()]);
        let second = decode_among(handle.as_ptr(), fsid, &[elsewhere(), here()]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(encoded, 0, "{}", io::Error::last_os_error());
        assert_eq!(alone, Some(canonical));
        assert_eq!(
            first, None,
            "decoded on one of two filesystems sharing an fsid"
        );
        assert_eq!(
            second, None,
            "decoded on one of two filesystems sharing an fsid"
        );
    }

    // #326: handles resolve through whole-filesystem mounts before binds and
    // unknown paths, not through whichever mount has the longest path.
    #[test]
    fn resolution_prefers_whole_filesystem_mounts() {
        let mut watched: Vec<WatchedMount> = vec![
            (PathBuf::from("/nonexistent/bind/of/root"), None),
            (PathBuf::from("/"), None),
        ];
        order_for_resolution(&mut watched);
        assert_eq!(watched[0].0, PathBuf::from("/"));
    }

    // Regression (#97): the fsid recorded in a fanotify FID record must be
    // extracted from the bytes between the info header and the file_handle,
    // so handle decoding can be pinned to the originating filesystem.
    #[test]
    fn event_fsid_is_read_from_the_record() {
        // header (4 bytes) + fsid (8 bytes) + file_handle prefix (8 bytes)
        let mut buf = Vec::new();
        buf.push(2u8); // FAN_EVENT_INFO_TYPE_DFID_NAME
        buf.push(0); // pad
        buf.extend_from_slice(&32u16.to_ne_bytes()); // len
        buf.extend_from_slice(&0x1111_2222i32.to_ne_bytes());
        buf.extend_from_slice(&0x3333_4444i32.to_ne_bytes());
        buf.extend_from_slice(&8u32.to_ne_bytes()); // handle_bytes
        buf.extend_from_slice(&1i32.to_ne_bytes()); // handle_type

        assert_eq!(event_fsid(&buf, 12), Some((0x1111_2222, 0x3333_4444)));
        assert_eq!(event_fsid(&buf[..8], 12), None, "truncated record");
        assert_eq!(event_fsid(&buf, 4), None, "offset before the fsid");
    }
}
