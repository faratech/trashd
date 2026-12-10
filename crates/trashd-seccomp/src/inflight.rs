//! The notifications a supervisor has received and not yet answered, in
//! memory its watchdog shares.
//!
//! A notification is dequeued by `NOTIF_RECV`: when the supervisor that
//! read it dies before it answers (SIGKILL, the OOM killer, a stack
//! overflow), neither the watchdog nor a replacement can receive it again,
//! and its target stayed blocked in its delete until it was killed. An
//! answer only needs the notification's id and a descriptor of the
//! listener, which the watchdog holds. Each supervisor worker therefore
//! records the notification it is handling here, and whether the entry was
//! already moved to the trash, and the watchdog answers what a dead
//! supervisor left behind: success for an entry that was moved, and
//! otherwise what a supervisor that cannot handle a delete answers
//! (`supervisor::decline`).
//!
//! The record is written by one worker per slot and read by the watchdog
//! only after the supervisor process is gone, so there is no concurrent
//! reader of a slot being written.

use crate::supervisor::SeccompNotif;
use std::io;
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

/// One slot per supervisor worker.
pub const SLOTS: usize = 4;

const IDLE: u32 = 0;
/// Received: nothing of the target's delete has taken effect yet, as far as
/// the record goes.
const RECEIVED: u32 = 1;
/// The entry is in the trash; only the answer is outstanding.
const MOVED: u32 = 2;

#[repr(C)]
struct Slot {
    state: AtomicU32,
    notif: std::cell::UnsafeCell<SeccompNotif>,
}

struct Table(NonNull<Slot>);

// The mapping is shared memory used through atomics, and each slot's
// notification is written only by the worker that owns the slot.
unsafe impl Send for Table {}
unsafe impl Sync for Table {}

impl Table {
    fn new() -> io::Result<Self> {
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<Slot>() * SLOTS,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // Anonymous memory is zeroed: every slot is IDLE.
        Ok(Self(NonNull::new(mapping.cast::<Slot>()).unwrap()))
    }

    fn slot(&self, index: usize) -> Option<&Slot> {
        (index < SLOTS).then(|| unsafe { &*self.0.as_ptr().add(index) })
    }
}

static TABLE: OnceLock<Table> = OnceLock::new();

/// Allocate where the landlock state is: after the target was forked,
/// before either worker is, so that targets never inherit the mapping and
/// the watchdog and every supervisor share it. Without it nothing is
/// recorded and the watchdog has nothing to answer, as before.
pub fn initialize() -> io::Result<()> {
    TABLE
        .set(Table::new()?)
        .map_err(|_| io::Error::other("in-flight table already initialized"))
}

/// Record that the worker owning `slot` handles `notif` from now on.
pub fn begin(slot: usize, notif: &SeccompNotif) {
    let Some(slot) = TABLE.get().and_then(|table| table.slot(slot)) else {
        return;
    };
    unsafe { slot.notif.get().write(*notif) };
    slot.state.store(RECEIVED, Ordering::Release);
}

/// Record that the delete of `slot`'s notification has taken effect: its
/// entry is in the trash.
pub fn moved(slot: usize) {
    if let Some(slot) = TABLE.get().and_then(|table| table.slot(slot)) {
        // Only from RECEIVED: a slot nobody began stays idle.
        let _ = slot
            .state
            .compare_exchange(RECEIVED, MOVED, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Record that `slot`'s notification was answered.
pub fn end(slot: usize) {
    if let Some(slot) = TABLE.get().and_then(|table| table.slot(slot)) {
        slot.state.store(IDLE, Ordering::Release);
    }
}

/// What a supervisor that no longer exists left unanswered: each
/// notification, and whether its entry was moved. The slots are idle
/// afterwards, for the replacement. Only for the watchdog, once the
/// supervisor process has been reaped.
pub fn take_abandoned() -> Vec<(SeccompNotif, bool)> {
    let Some(table) = TABLE.get() else {
        return Vec::new();
    };
    (0..SLOTS)
        .filter_map(|index| table.slot(index))
        .filter_map(|slot| {
            let state = slot.state.swap(IDLE, Ordering::AcqRel);
            (state != IDLE).then(|| (unsafe { slot.notif.get().read() }, state == MOVED))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::SeccompData;

    fn notif(id: u64) -> SeccompNotif {
        SeccompNotif {
            id,
            pid: 7,
            flags: 0,
            data: SeccompData {
                nr: 87,
                arch: 0,
                instruction_pointer: 0,
                args: [1, 2, 3, 4, 5, 6],
            },
        }
    }

    // A forked process sees what another wrote, as the watchdog sees its
    // supervisor's record: what was begun and not ended is abandoned, with
    // whether it was moved, exactly once.
    #[test]
    fn a_dead_workers_notifications_are_left_for_the_watchdog() {
        // One table per process: every case of this module shares it.
        let _ = initialize();
        assert!(take_abandoned().is_empty());
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            begin(0, &notif(11));
            end(0);
            begin(1, &notif(22));
            begin(2, &notif(33));
            moved(2);
            // Nothing began in slot 3, and no slot is out of range.
            moved(3);
            begin(SLOTS, &notif(44));
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        let mut abandoned = take_abandoned();
        abandoned.sort_by_key(|(notif, _)| notif.id);
        assert_eq!(abandoned.len(), 2);
        assert_eq!((abandoned[0].0.id, abandoned[0].1), (22, false));
        assert_eq!((abandoned[1].0.id, abandoned[1].1), (33, true));
        assert_eq!(abandoned[1].0.data.args, [1, 2, 3, 4, 5, 6]);
        assert!(take_abandoned().is_empty());
    }
}
