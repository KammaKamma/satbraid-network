//! File-backed rollback and trusted-time anchors for a real host process.
//!
//! Until this module, [`satbraid_core::RollbackAnchor`] and
//! [`satbraid_core::TrustedTimeAnchor`] had **no implementation anywhere in the project except
//! in-memory test doubles**. A test double loses its state when the process exits, which is
//! precisely the situation both traits exist to detect, so a daemon could not have used one.
//!
//! # What these anchors are, stated plainly
//!
//! Each anchor is one small file holding one value, replaced atomically (write a temporary file in
//! the same directory, `fsync` it, `rename` it over the target, `fsync` the directory). Both refuse
//! to operate inside the kernel's own state directory: an anchor that shares a rollback domain with
//! the journal it anchors detects nothing, because a snapshot restore would roll both back
//! together. [`AnchorDirectory::open`] enforces that separation rather than documenting it.
//!
//! # What they are not
//!
//! They are **not** independently durable in the sense ADR-0024 ultimately wants. A separate
//! directory on the same machine — often the same filesystem — is a weaker assumption than a
//! remote or hardware-backed monotone counter. What it does buy is real and worth having:
//!
//! - an ordinary restore of the state directory from a backup, without the anchor directory, is
//!   detected as a conflict rather than silently replaying spent exposure;
//! - a clock rewound between runs is refused by [`satbraid_core::TrustedTimeError::Rewind`].
//!
//! What it does not survive is an adversary with write access to both directories, or a
//! whole-machine snapshot restore. Deployments that need more must supply their own
//! implementations of the two traits; both are public and take no part of this module.
//! `docs/security/DEPLOYMENT_BOUNDARY_REVIEW.md`'s anchor-independence gate is a deployment
//! obligation, and this module does not discharge it.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use satbraid_core::{
    AnchorError, JournalCheckpoint, RollbackAnchor, TrustedTimeAnchor, TrustedTimeError,
};

/// File name of the journal rollback checkpoint inside an [`AnchorDirectory`].
pub const JOURNAL_ANCHOR_FILE_NAME: &str = "journal.anchor";
/// File name of the trusted-time high-water mark inside an [`AnchorDirectory`].
pub const TIME_ANCHOR_FILE_NAME: &str = "time.anchor";

/// Why an anchor directory could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AnchorDirectoryError {
    /// The anchor directory is the state directory, or sits inside it (or vice versa). An anchor
    /// inside the domain it anchors cannot detect that domain being rolled back.
    #[error("the anchor directory must not share a path with the kernel state directory")]
    NotSeparated,
    /// The directory could not be created, or is not a private (0700) directory owned by this
    /// process's user.
    #[error("the anchor directory is missing or not private to this user")]
    NotPrivate,
    /// The platform does not provide the Unix permission model these checks rely on.
    #[error("anchor directories are only supported on Unix")]
    UnsupportedPlatform,
}

/// A validated private directory holding this kernel's two anchor files.
#[derive(Debug, Clone)]
pub struct AnchorDirectory {
    path: PathBuf,
}

impl AnchorDirectory {
    /// Creates or validates `path` as a 0700 directory separate from `state_dir`.
    ///
    /// # Errors
    ///
    /// See [`AnchorDirectoryError`].
    pub fn open(path: &Path, state_dir: &Path) -> Result<Self, AnchorDirectoryError> {
        #[cfg(not(unix))]
        {
            let _ = (path, state_dir);
            Err(AnchorDirectoryError::UnsupportedPlatform)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

            // Compare canonical paths where possible so `a/../a` and symlinks cannot smuggle the
            // anchor back inside the state directory. A path that does not exist yet cannot be
            // canonicalized, so its parent is used.
            let anchor_key = canonical_enough(path);
            let state_key = canonical_enough(state_dir);
            if anchor_key.starts_with(&state_key) || state_key.starts_with(&anchor_key) {
                return Err(AnchorDirectoryError::NotSeparated);
            }

            if !path.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)
                    .map_err(|_| AnchorDirectoryError::NotPrivate)?;
            }
            let metadata = fs::metadata(path).map_err(|_| AnchorDirectoryError::NotPrivate)?;
            if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(AnchorDirectoryError::NotPrivate);
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// The validated directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The journal rollback anchor stored in this directory.
    #[must_use]
    pub fn journal_anchor(&self) -> FileJournalAnchor {
        FileJournalAnchor {
            path: self.path.join(JOURNAL_ANCHOR_FILE_NAME),
        }
    }

    /// The trusted-time anchor stored in this directory.
    #[must_use]
    pub fn time_anchor(&self) -> FileTimeAnchor {
        FileTimeAnchor {
            path: self.path.join(TIME_ANCHOR_FILE_NAME),
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn canonical_enough(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| {
        match (path.parent(), path.file_name()) {
            // The directory itself may not exist yet; its parent normally does.
            (Some(parent), Some(name)) => parent
                .canonicalize()
                .map_or_else(|_| path.to_path_buf(), |base| base.join(name)),
            _ => path.to_path_buf(),
        }
    })
}

/// Durable journal rollback checkpoint in one file.
#[derive(Debug, Clone)]
pub struct FileJournalAnchor {
    path: PathBuf,
}

impl FileJournalAnchor {
    fn read(&self) -> Result<Option<JournalCheckpoint>, AnchorError> {
        let Some(bytes) = read_anchor_file(&self.path).map_err(|()| AnchorError::Unavailable)?
        else {
            return Ok(None);
        };
        // Fixed 40-byte record: 8-byte big-endian record count, 32-byte chain digest. A short,
        // long or torn file is `Unavailable`, never a guessed-at checkpoint — guessing low would
        // re-admit already-spent exposure.
        if bytes.len() != 40 {
            return Err(AnchorError::Unavailable);
        }
        let mut count = [0_u8; 8];
        count.copy_from_slice(bytes.get(..8).ok_or(AnchorError::Unavailable)?);
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(bytes.get(8..40).ok_or(AnchorError::Unavailable)?);
        Ok(Some(JournalCheckpoint::from_parts(
            u64::from_be_bytes(count),
            digest,
        )))
    }
}

impl RollbackAnchor for FileJournalAnchor {
    fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError> {
        self.read()
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<JournalCheckpoint>,
        next: JournalCheckpoint,
    ) -> Result<(), AnchorError> {
        if self.read()? != expected {
            return Err(AnchorError::Conflict);
        }
        let mut bytes = Vec::with_capacity(40);
        bytes.extend_from_slice(&next.record_count().to_be_bytes());
        bytes.extend_from_slice(&next.chain_digest());
        write_anchor_file(&self.path, &bytes).map_err(|()| AnchorError::Unavailable)
    }
}

/// Durable trusted-time high-water mark in one file.
#[derive(Debug, Clone)]
pub struct FileTimeAnchor {
    path: PathBuf,
}

impl FileTimeAnchor {
    fn read(&self) -> Result<Option<u64>, TrustedTimeError> {
        let Some(bytes) =
            read_anchor_file(&self.path).map_err(|()| TrustedTimeError::AnchorUnavailable)?
        else {
            return Ok(None);
        };
        if bytes.len() != 8 {
            return Err(TrustedTimeError::AnchorUnavailable);
        }
        let mut value = [0_u8; 8];
        value.copy_from_slice(bytes.get(..8).ok_or(TrustedTimeError::AnchorUnavailable)?);
        Ok(Some(u64::from_be_bytes(value)))
    }
}

impl TrustedTimeAnchor for FileTimeAnchor {
    fn load(&mut self) -> Result<Option<u64>, TrustedTimeError> {
        self.read()
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<u64>,
        next: u64,
    ) -> Result<(), TrustedTimeError> {
        if self.read()? != expected {
            return Err(TrustedTimeError::AnchorConflict);
        }
        write_anchor_file(&self.path, &next.to_be_bytes())
            .map_err(|()| TrustedTimeError::AnchorUnavailable)
    }
}

fn read_anchor_file(path: &Path) -> Result<Option<Vec<u8>>, ()> {
    match File::open(path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            // Bounded by the fixed record sizes above; a caller rejects any other length.
            file.take(64)
                .read_to_end(&mut bytes)
                .map_err(|_| ())
                .map(|_| Some(bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// Replaces the anchor file atomically: same-directory temporary, fsync, rename, fsync directory.
///
/// The final `fsync` of the directory is what makes the rename itself durable; without it a crash
/// can leave the old value in place after a successful-looking advance.
fn write_anchor_file(path: &Path, bytes: &[u8]) -> Result<(), ()> {
    let directory = path.parent().ok_or(())?;
    let temporary = path.with_extension("tmp");
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|_| ())?;
        file.write_all(bytes).map_err(|_| ())?;
        file.sync_all().map_err(|_| ())?;
    }
    fs::rename(&temporary, path).map_err(|_| ())?;
    File::open(directory)
        .and_then(|handle| handle.sync_all())
        .map_err(|_| ())
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{AnchorDirectory, AnchorDirectoryError};
    use satbraid_core::{AnchorError, JournalCheckpoint, RollbackAnchor, TrustedTimeAnchor};
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "satbraid-anchor-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn an_anchor_directory_inside_the_state_directory_is_refused() {
        let state = scratch("nested");
        let inside = state.join("anchors");
        assert_eq!(
            AnchorDirectory::open(&inside, &state).map(|_| ()),
            Err(AnchorDirectoryError::NotSeparated)
        );
        // And the reverse nesting, which is just as useless.
        let outer = state.clone();
        let deeper = state.join("child");
        std::fs::create_dir_all(&deeper).unwrap();
        assert_eq!(
            AnchorDirectory::open(&outer, &deeper).map(|_| ()),
            Err(AnchorDirectoryError::NotSeparated)
        );
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn a_journal_checkpoint_survives_reopening_the_directory() {
        let state = scratch("state");
        let anchors = scratch("anchors").join("slot");
        let checkpoint = JournalCheckpoint::from_parts(3, [7; 32]);

        {
            let mut anchor = AnchorDirectory::open(&anchors, &state)
                .unwrap()
                .journal_anchor();
            assert_eq!(anchor.load(), Ok(None));
            anchor.compare_and_advance(None, checkpoint).unwrap();
        }
        // A separate handle, as a restarted process would have.
        let mut reopened = AnchorDirectory::open(&anchors, &state)
            .unwrap()
            .journal_anchor();
        assert_eq!(reopened.load(), Ok(Some(checkpoint)));

        // The compare half really compares: advancing from a stale expectation changes nothing.
        let stale = JournalCheckpoint::from_parts(1, [0; 32]);
        assert_eq!(
            reopened.compare_and_advance(Some(stale), JournalCheckpoint::from_parts(9, [9; 32])),
            Err(AnchorError::Conflict)
        );
        assert_eq!(reopened.load(), Ok(Some(checkpoint)));

        std::fs::remove_dir_all(&state).unwrap();
        std::fs::remove_dir_all(anchors.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_truncated_anchor_file_is_unavailable_not_an_empty_slot() {
        // Reading a torn file as "no checkpoint yet" would re-admit every already-spent
        // reservation in the journal. It must be an error instead.
        let state = scratch("state-torn");
        let anchors = scratch("anchors-torn").join("slot");
        let directory = AnchorDirectory::open(&anchors, &state).unwrap();
        let mut anchor = directory.journal_anchor();
        anchor
            .compare_and_advance(None, JournalCheckpoint::from_parts(5, [1; 32]))
            .unwrap();

        std::fs::write(
            directory.path().join(super::JOURNAL_ANCHOR_FILE_NAME),
            [0_u8; 7],
        )
        .unwrap();
        assert_eq!(anchor.load(), Err(AnchorError::Unavailable));

        std::fs::remove_dir_all(&state).unwrap();
        std::fs::remove_dir_all(anchors.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_time_high_water_mark_survives_reopening() {
        let state = scratch("state-time");
        let anchors = scratch("anchors-time").join("slot");
        {
            let mut anchor = AnchorDirectory::open(&anchors, &state)
                .unwrap()
                .time_anchor();
            assert_eq!(anchor.load(), Ok(None));
            anchor.compare_and_advance(None, 1_700_000_000).unwrap();
        }
        let mut reopened = AnchorDirectory::open(&anchors, &state)
            .unwrap()
            .time_anchor();
        assert_eq!(reopened.load(), Ok(Some(1_700_000_000)));
        assert!(reopened.compare_and_advance(Some(1), 2).is_err());
        assert_eq!(reopened.load(), Ok(Some(1_700_000_000)));

        std::fs::remove_dir_all(&state).unwrap();
        std::fs::remove_dir_all(anchors.parent().unwrap()).unwrap();
    }
}
