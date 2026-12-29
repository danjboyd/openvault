//! What the operator should do about a disk error.
//!
//! A full or read-only disk is not damage: nothing acknowledged is lost
//! (the write that hit it was refused whole), and the vault works again
//! once the disk does. The OS's own text ("No space left on device") says
//! what happened; [`hint`] adds what to do, for every place that logs an
//! I/O error from the data directory.

use std::io::{Error, ErrorKind};

/// The runbook section for both cases.
const SEE: &str = "docs/runbooks/restore.md, \"A full or read-only disk\"";

/// A sentence to append to the log line for `e`, or "" if it isn't a
/// full or read-only disk.
#[must_use]
pub fn hint(e: &Error) -> String {
    match e.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => format!(
            ". The data directory's disk is full: free space on it (or raise the quota). \
             Nothing acknowledged is lost, and writes work again once there is room ({SEE})"
        ),
        ErrorKind::ReadOnlyFilesystem => format!(
            ". The data directory's disk is read-only: make it writable (check the mount \
             and the disk's health), then start vaultd again. Nothing was changed ({SEE})"
        ),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_or_read_only_disk_says_what_to_do_and_others_say_nothing_more() {
        let full = hint(&Error::from(ErrorKind::StorageFull));
        assert!(full.contains("free space") && full.contains("restore.md"));
        let quota = hint(&Error::from(ErrorKind::QuotaExceeded));
        assert_eq!(quota, full);
        let ro = hint(&Error::from(ErrorKind::ReadOnlyFilesystem));
        assert!(ro.contains("writable") && ro.contains("restore.md"));
        assert_eq!(hint(&Error::from(ErrorKind::PermissionDenied)), "");
        // The OS's own codes map to these kinds (ENOSPC, EROFS are 28 and
        // 30 on Linux and OpenBSD alike).
        assert_eq!(hint(&Error::from_raw_os_error(28)), full);
        assert_eq!(hint(&Error::from_raw_os_error(30)), ro);
    }
}
