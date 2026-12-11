//! Replay protection for client-asserted proofs.
//!
//! # This is the replay protection, not a cache
//!
//! The handshake is client-asserted: the holder picks its own nonce and the
//! verifier never issued anything. So the only thing standing between a
//! captured proof and a successful replay is this store remembering that the
//! nonce has been seen.
//!
//! That is a sharper requirement than a server-issued challenge had. There,
//! losing state was harmless, because a forgotten challenge simply means the
//! user tries again. Here, **a forgotten nonce is a replay window** lasting as
//! long as the proof's validity. A store that is per-process, or that empties
//! on restart, is not a correct deployment of this crate. It is a test double.

use core::future::Future;

use crate::error::StoreError;

/// Remembers which nonces have been spent.
///
/// # Implementors must make [`claim`](NonceStore::claim) atomic
///
/// The whole contract is in one operation: insert the nonce **and** report
/// whether it was already there, indivisibly. A implementation that reads and
/// then writes lets two concurrent requests carrying the same proof both
/// observe "not present" and both succeed, which is precisely the replay this
/// exists to stop.
///
/// In SQL that is an `INSERT ... ON CONFLICT DO NOTHING` and checking the rows
/// affected. In Redis it is `SET key value NX EX ttl` and checking for nil.
/// Neither is a read followed by a write.
pub trait NonceStore: Send + Sync {
    /// Claim `nonce` until `expires_at` (unix seconds).
    ///
    /// Returns `Ok(true)` if this call claimed it, `Ok(false)` if it was
    /// already spent. An `Err` means the store could not answer, which is not
    /// the same as a rejection and must not be reported to the client as one.
    ///
    /// `expires_at` lets the store drop the entry once the proof it protects
    /// could no longer be valid anyway. A store is free to keep it longer;
    /// keeping it for less is a replay window.
    fn claim(
        &self,
        nonce: &[u8; 32],
        expires_at: u64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// In-process nonce store.
///
/// # Reference implementation. Not for a real deployment
///
/// State lives in one process's memory, so it is wrong in the two ways that
/// matter: a second instance of your service shares none of it, and a restart
/// forgets all of it. Either one reopens the replay window this type exists to
/// close.
///
/// It is here so the tests in this crate, and a consumer's own tests, have
/// something to run against. A deployment needs a store that every instance
/// sees and that survives a restart.
pub struct InMemoryNonceStore {
    seen: std::sync::Mutex<std::collections::HashMap<[u8; 32], u64>>,
}

impl Default for InMemoryNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryNonceStore {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            seen: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Drop entries that can no longer protect anything. A real store does
    /// this with a TTL; here it is manual so a long-lived test process does
    /// not grow without bound.
    pub fn evict_expired(&self, now: u64) {
        self.seen
            .lock()
            .expect("nonce store mutex poisoned")
            .retain(|_, expires_at| *expires_at > now);
    }

    /// How many nonces are currently remembered. Tests only.
    pub fn len(&self) -> usize {
        self.seen.lock().expect("nonce store mutex poisoned").len()
    }

    /// Whether nothing is currently remembered. Tests only.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl NonceStore for InMemoryNonceStore {
    async fn claim(&self, nonce: &[u8; 32], expires_at: u64) -> Result<bool, StoreError> {
        let mut seen = self.seen.lock().expect("nonce store mutex poisoned");
        // `entry` is the atomic read-and-write. Checking `contains_key` first
        // and inserting after would be the race this trait's contract forbids.
        match seen.entry(*nonce) {
            std::collections::hash_map::Entry::Occupied(_) => Ok(false),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(expires_at);
                Ok(true)
            }
        }
    }
}

// ── Persistent crash-safe atomic file-journal NonceStore ─────────────────────

const JOURNAL_MAGIC: &[u8; 8] = b"AETNONC2";
/// Magic, then a generation that every compaction increments. A replica that
/// sees another generation rereads the whole file: its offset belongs to a file
/// that no longer exists, whatever the new one's length.
const JOURNAL_HEADER_LEN: usize = 8 + 8;

fn journal_header(generation: u64) -> [u8; JOURNAL_HEADER_LEN] {
    let mut header = [0u8; JOURNAL_HEADER_LEN];
    header[..8].copy_from_slice(JOURNAL_MAGIC);
    header[8..].copy_from_slice(&generation.to_be_bytes());
    header
}
const JOURNAL_RECORD_LEN: usize = 32 + 8 + 8;

fn journal_record_tag(nonce: &[u8; 32], expires_at: u64) -> [u8; 8] {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::Shake256;

    let mut h = Shake256::default();
    h.update(b"aethel-auth/nonce-journal-rec/v1");
    h.update(nonce);
    h.update(&expires_at.to_be_bytes());
    let mut tag = [0u8; 8];
    h.finalize_xof().read(&mut tag);
    tag
}

/// An exclusive operating-system lock on `<path>.lock`. The system releases it
/// when the holder exits, however it exits, so a crash cannot leave the journal
/// locked. The file itself stays: removing it would let two holders lock two
/// different files.
struct FileLockGuard {
    _file: std::fs::File,
}

impl FileLockGuard {
    fn acquire(lock_path: std::path::PathBuf) -> Result<Self, StoreError> {
        let fail = |what: &str, e: &dyn core::fmt::Display| {
            StoreError(format!(
                "{what} nonce journal lock {}: {e}",
                lock_path.display()
            ))
        };
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| fail("failed to open", &e))?;
        for attempt in 0..400u32 {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if attempt < 40 {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(fail("failed to acquire", &e)),
            }
        }
        Err(StoreError(format!(
            "timed out acquiring nonce journal lock {}",
            lock_path.display()
        )))
    }
}

struct JournalState {
    seen: std::collections::HashMap<[u8; 32], u64>,
    offset: u64,
    generation: u64,
}

/// Persistent, crash-safe, cross-replica atomic file-backed [`NonceStore`].
///
/// Appends 48-byte integrity-tagged records (`nonce ‖ expires_at_be ‖ shake256_tag8`)
/// under an exclusive `<path>.lock` cross-process guard and flushes to stable storage
/// via `File::sync_data()` before returning `Ok(true)`. Replays across concurrent
/// threads, sibling replica instances sharing the journal path, and process restarts
/// are deterministically rejected.
pub struct FileJournalNonceStore {
    path: std::path::PathBuf,
    lock_path: std::path::PathBuf,
    state: std::sync::Mutex<JournalState>,
}

impl FileJournalNonceStore {
    /// Open (or create) a persistent nonce journal at `path`, loading all nonces
    /// with `expires_at > now` and repairing any torn crash tail record.
    pub fn open(path: impl Into<std::path::PathBuf>, now: u64) -> Result<Self, StoreError> {
        let path = path.into();
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = std::path::PathBuf::from(lock_os);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| StoreError(format!("create nonce dir: {e}")))?;
            }
        }

        let _guard = FileLockGuard::acquire(lock_path.clone())?;
        let mut state = JournalState {
            seen: std::collections::HashMap::new(),
            offset: 0,
            generation: 0,
        };
        Self::sync_from_disk_locked(&path, &mut state, Some(now), true)?;

        Ok(Self {
            path,
            lock_path,
            state: std::sync::Mutex::new(state),
        })
    }

    fn sync_from_disk_locked(
        path: &std::path::Path,
        state: &mut JournalState,
        evict_before: Option<u64>,
        repair_torn_tail: bool,
    ) -> Result<std::fs::File, StoreError> {
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| StoreError(format!("open nonce journal {}: {e}", path.display())))?;

        let len = file
            .metadata()
            .map_err(|e| StoreError(format!("stat nonce journal: {e}")))?
            .len();

        if len == 0 {
            if state.offset != 0 {
                // A journal this replica had read is now empty: nonces were lost.
                return Err(StoreError("nonce journal was truncated".into()));
            }
            file.write_all(&journal_header(0))
                .and_then(|()| file.sync_data())
                .map_err(|e| StoreError(format!("init nonce journal header: {e}")))?;
            state.offset = JOURNAL_HEADER_LEN as u64;
            return Ok(file);
        }

        if len < JOURNAL_HEADER_LEN as u64 {
            return Err(StoreError("corrupt nonce journal header".into()));
        }
        let mut header = [0u8; JOURNAL_HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|e| StoreError(format!("read nonce journal header: {e}")))?;
        if header[..8] != JOURNAL_MAGIC[..] {
            return Err(StoreError("invalid nonce journal magic header".into()));
        }
        let generation = u64::from_be_bytes(header[8..].try_into().unwrap());

        if state.offset == 0 || generation != state.generation {
            // First read, or compaction replaced the file: read all of it.
            state.seen.clear();
            state.offset = JOURNAL_HEADER_LEN as u64;
            state.generation = generation;
        }
        if len < state.offset {
            return Err(StoreError("nonce journal was truncated".into()));
        }

        let unread = (len - state.offset) as usize;
        let full_records = unread / JOURNAL_RECORD_LEN;
        let rem = unread % JOURNAL_RECORD_LEN;

        file.seek(SeekFrom::Start(state.offset))
            .map_err(|e| StoreError(format!("seek nonce journal: {e}")))?;

        let mut rec = [0u8; JOURNAL_RECORD_LEN];
        for i in 0..full_records {
            file.read_exact(&mut rec)
                .map_err(|e| StoreError(format!("read nonce record: {e}")))?;
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&rec[..32]);
            let expires_at = u64::from_be_bytes(rec[32..40].try_into().unwrap());
            let tag: [u8; 8] = rec[40..48].try_into().unwrap();
            if tag != journal_record_tag(&nonce, expires_at) {
                let is_last = i + 1 == full_records && rem == 0;
                if repair_torn_tail && is_last {
                    let valid_end = state.offset;
                    file.set_len(valid_end)
                        .and_then(|()| file.sync_data())
                        .map_err(|e| StoreError(format!("truncate torn record: {e}")))?;
                    return Ok(file);
                }
                return Err(StoreError("corrupt record in nonce journal".into()));
            }
            state.offset += JOURNAL_RECORD_LEN as u64;
            if evict_before.is_none_or(|cutoff| expires_at > cutoff) {
                state
                    .seen
                    .entry(nonce)
                    .and_modify(|e| *e = (*e).max(expires_at))
                    .or_insert(expires_at);
            }
        }

        if rem != 0 {
            if repair_torn_tail {
                file.set_len(state.offset)
                    .and_then(|()| file.sync_data())
                    .map_err(|e| StoreError(format!("truncate partial tail: {e}")))?;
            } else {
                return Err(StoreError(
                    "partial record observed in nonce journal".into(),
                ));
            }
        }

        if let Some(cutoff) = evict_before {
            state.seen.retain(|_, exp| *exp > cutoff);
        }

        Ok(file)
    }

    /// Compact the on-disk journal by dropping entries with `expires_at <= now`
    /// via atomic temp-file write + `sync_data()` + rename.
    pub fn compact(&self, now: u64) -> Result<usize, StoreError> {
        use std::io::Write;

        let _guard = FileLockGuard::acquire(self.lock_path.clone())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| StoreError("nonce store mutex poisoned".into()))?;
        let _ = Self::sync_from_disk_locked(&self.path, &mut state, Some(now), true)?;

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".compact.tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);

        {
            let mut tmp = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| StoreError(format!("open compact temp: {e}")))?;
            tmp.write_all(&journal_header(state.generation + 1))
                .map_err(|e| StoreError(format!("write compact magic: {e}")))?;
            for (nonce, &expires_at) in &state.seen {
                let tag = journal_record_tag(nonce, expires_at);
                let mut rec = [0u8; JOURNAL_RECORD_LEN];
                rec[..32].copy_from_slice(nonce);
                rec[32..40].copy_from_slice(&expires_at.to_be_bytes());
                rec[40..48].copy_from_slice(&tag);
                tmp.write_all(&rec)
                    .map_err(|e| StoreError(format!("write compact record: {e}")))?;
            }
            tmp.sync_data()
                .map_err(|e| StoreError(format!("sync compact journal: {e}")))?;
        }

        std::fs::rename(&tmp_path, &self.path)
            .map_err(|e| StoreError(format!("rename compacted journal: {e}")))?;
        state.generation += 1;
        state.offset = (JOURNAL_HEADER_LEN + state.seen.len() * JOURNAL_RECORD_LEN) as u64;
        Ok(state.seen.len())
    }

    /// Count of active nonces currently loaded in memory.
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .expect("nonce store mutex poisoned")
            .seen
            .len()
    }

    /// Whether no active nonces are currently loaded in memory.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl NonceStore for FileJournalNonceStore {
    async fn claim(&self, nonce: &[u8; 32], expires_at: u64) -> Result<bool, StoreError> {
        use std::io::{Seek, SeekFrom, Write};

        let _guard = FileLockGuard::acquire(self.lock_path.clone())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| StoreError("nonce store mutex poisoned".into()))?;
        let mut file = Self::sync_from_disk_locked(&self.path, &mut state, None, true)?;

        if state.seen.contains_key(nonce) {
            return Ok(false);
        }

        let tag = journal_record_tag(nonce, expires_at);
        let mut rec = [0u8; JOURNAL_RECORD_LEN];
        rec[..32].copy_from_slice(nonce);
        rec[32..40].copy_from_slice(&expires_at.to_be_bytes());
        rec[40..48].copy_from_slice(&tag);

        file.seek(SeekFrom::Start(state.offset))
            .and_then(|_| file.write_all(&rec))
            .and_then(|()| file.sync_data())
            .map_err(|e| StoreError(format!("append nonce journal: {e}")))?;

        state.offset += JOURNAL_RECORD_LEN as u64;
        state.seen.insert(*nonce, expires_at);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: Future>(f: F) -> F::Output {
        // A one-shot executor. The crate has no runtime dependency and these
        // futures never actually yield, so polling once is sufficient.
        use core::task::{Context, Poll, Waker};
        let mut cx = Context::from_waker(Waker::noop());
        let mut f = Box::pin(f);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future parked; this store does not yield"),
        }
    }

    #[test]
    fn a_nonce_can_be_claimed_exactly_once() {
        let store = InMemoryNonceStore::new();
        let nonce = [9u8; 32];

        assert!(
            block_on(store.claim(&nonce, 1_000)).unwrap(),
            "first claim wins"
        );
        assert!(
            !block_on(store.claim(&nonce, 1_000)).unwrap(),
            "the same nonce must not be claimable twice: that is the replay"
        );
    }

    #[test]
    fn distinct_nonces_do_not_interfere() {
        let store = InMemoryNonceStore::new();
        assert!(block_on(store.claim(&[1u8; 32], 1_000)).unwrap());
        assert!(block_on(store.claim(&[2u8; 32], 1_000)).unwrap());
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn eviction_drops_only_what_can_no_longer_protect_anything() {
        let store = InMemoryNonceStore::new();
        block_on(store.claim(&[1u8; 32], 100)).unwrap();
        block_on(store.claim(&[2u8; 32], 900)).unwrap();

        store.evict_expired(500);

        assert_eq!(store.len(), 1, "the entry expiring at 900 must survive");
        assert!(
            !block_on(store.claim(&[2u8; 32], 900)).unwrap(),
            "a surviving entry still blocks its replay"
        );
        assert!(
            block_on(store.claim(&[1u8; 32], 900)).unwrap(),
            "an evicted entry is claimable again, which is why eviction must \
             never run ahead of the proof's own expiry"
        );
    }
}
