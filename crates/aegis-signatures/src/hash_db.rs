use memmap2::Mmap;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// Magic header for the pure-Rust memory-mapped sorted SHA-256 hash store.
const MAGIC: &[u8; 8] = b"AEGISHSH";
const HEADER_LEN: usize = 16; // 8-byte magic + 8-byte u64 LE count
const DIGEST_LEN: usize = 32;

/// Memory-mapped, zero-heap-allocation sorted SHA-256 hash database.
/// Lookups run in O(log N) directly against the OS page cache.
pub struct MmapHashDb {
    mmap: Mmap,
    count: usize,
}

impl MmapHashDb {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        // Safety: database files are immutable once atomically swapped in place.
        let mmap = unsafe { Mmap::map(&file)? };
        if mmap.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database header too short",
            ));
        }
        if &mmap[..8] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid hash database magic",
            ));
        }
        let mut count_bytes = [0u8; 8];
        count_bytes.copy_from_slice(&mmap[8..16]);
        let count = u64::from_le_bytes(count_bytes) as usize;
        let expected_len = HEADER_LEN
            .checked_add(
                count
                    .checked_mul(DIGEST_LEN)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "count overflow"))?,
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "size overflow"))?;
        if mmap.len() < expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database truncated",
            ));
        }
        Ok(Self { mmap, count })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Binary search over sorted 32-byte SHA-256 records inside the mmap.
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = HEADER_LEN + mid * DIGEST_LEN;
            let record = &self.mmap[start..start + DIGEST_LEN];
            match record.cmp(digest.as_slice()) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// Build a compact sorted hash database file atomically from hex SHA-256 strings.
    pub fn build_from_digests(path: &Path, mut digests: Vec<[u8; 32]>) -> io::Result<usize> {
        digests.sort_unstable();
        digests.dedup();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("tmp");
        {
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::new(file);
            writer.write_all(MAGIC)?;
            writer.write_all(&(digests.len() as u64).to_le_bytes())?;
            for d in &digests {
                writer.write_all(d)?;
            }
            writer.flush()?;
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(digests.len())
    }
}

/// Unified hash store supporting pure-Rust `memmap2` (default) and optional `heed` LMDB.
pub struct HashDatabase {
    mmap: Option<MmapHashDb>,
    builtin: HashSet<[u8; 32]>,
    #[cfg(feature = "lmdb")]
    lmdb: Option<lmdb_backend::LmdbHashStore>,
}

impl Default for HashDatabase {
    fn default() -> Self {
        Self::new_default()
    }
}

impl HashDatabase {
    pub fn new_default() -> Self {
        let mut builtin = HashSet::new();
        // EICAR standard test file SHA-256 (harmless AV verification signature).
        if let Ok(bytes) =
            hex::decode("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            builtin.insert(arr);
        }
        Self {
            mmap: None,
            builtin,
            #[cfg(feature = "lmdb")]
            lmdb: None,
        }
    }

    pub fn open_mmap(mut self, path: &Path) -> io::Result<Self> {
        if path.exists() {
            self.mmap = Some(MmapHashDb::open(path)?);
        }
        Ok(self)
    }

    #[cfg(feature = "lmdb")]
    pub fn open_lmdb(mut self, dir: &Path) -> anyhow::Result<Self> {
        self.lmdb = Some(lmdb_backend::LmdbHashStore::open(dir)?);
        Ok(self)
    }

    pub fn insert_runtime_hash(&mut self, digest: [u8; 32]) {
        self.builtin.insert(digest);
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        if self.builtin.contains(digest) {
            return true;
        }
        if let Some(db) = &self.mmap {
            if db.contains(digest) {
                return true;
            }
        }
        #[cfg(feature = "lmdb")]
        if let Some(db) = &self.lmdb {
            if db.contains(digest) {
                return true;
            }
        }
        false
    }

    pub fn count(&self) -> usize {
        self.builtin.len() + self.mmap.as_ref().map(|d| d.len()).unwrap_or(0)
    }
}

#[cfg(feature = "lmdb")]
mod lmdb_backend {
    use heed::types::{Bytes, Unit};
    use heed::{Database, Env, EnvOpenOptions};
    use std::path::Path;

    pub struct LmdbHashStore {
        env: Env,
        db: Database<Bytes, Unit>,
    }

    impl LmdbHashStore {
        pub fn open(dir: &Path) -> anyhow::Result<Self> {
            std::fs::create_dir_all(dir)?;
            let env = unsafe {
                EnvOpenOptions::new()
                    .map_size(64 * 1024 * 1024)
                    .max_dbs(2)
                    .open(dir)?
            };
            let mut wtxn = env.write_txn()?;
            let db = env.create_database(&mut wtxn, Some("sha256"))?;
            wtxn.commit()?;
            Ok(Self { env, db })
        }

        pub fn contains(&self, digest: &[u8; 32]) -> bool {
            let Ok(rtxn) = self.env.read_txn() else {
                return false;
            };
            self.db.get(&rtxn, digest.as_slice()).ok().flatten().is_some()
        }
    }
}
