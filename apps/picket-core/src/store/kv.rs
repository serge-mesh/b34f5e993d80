//! The key-set file (`PKKV0001`, decision 0003): an immutable, checksummed file of keys in byte
//! order, each with a value or a tombstone. A bundle's compiled keys are a base file and the
//! delta files after it, and its address runs one more ([`super::keys`] says what the keys and
//! values are).
//!
//! ```text
//! "PKKV0001"
//! blocks          back to back; each is a unit: its stored length (u32), then a part holding
//!                 the block's mark, record count and records
//! index block     per block: length, records, first key
//! key filter      over every key, tombstones too
//! footer          format, kind, counts, where every part is
//! trailer         footer offset and length with their CRC, then BLAKE3 of everything before it
//! ```
//!
//! A record is its key front-coded against the record before it in the block (bytes shared,
//! then the rest), a tag (0: tombstone, 1: value) and, after tag 1, the value with its length.
//! Every part is framed by [`codec::pack`], as in a segment: nothing is read without its CRC
//! check, and the BLAKE3 at the end, which the control store also records, covers the whole file
//! for the scrub.
//!
//! A [`KvWriter`] takes records in key order and writes the file to the path it is given,
//! synced; moving it into place is the publication's job. A [`KvFile`] is an open file: its
//! footer and block index in memory, its filter loaded on first use, a few decoded blocks kept
//! for point reads, everything else read on demand.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as Atomic};
use std::sync::{Arc, Mutex, MutexGuard};

use super::codec::{self, Reader, put_bytes, put_var};
use super::filter::{self, Filter};
use super::fs::{self, FileRead, FileWrite, FsRef};
use super::sort::{SpoolWriter, temp_name};
use super::stats;
use super::{Result, StoreError, corrupt, misuse};

const KV_RAW_SCRATCH_RETAIN_CAP: usize = 256 << 10;

thread_local! {
    /// Reusable compressed-read buffer for single-`pread` key-set block reads.
    static KV_RAW_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_raw_scratch<T>(f: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    KV_RAW_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut buf) => {
            let out = f(&mut buf);
            if buf.capacity() > KV_RAW_SCRATCH_RETAIN_CAP {
                *buf = Vec::new();
            } else {
                buf.clear();
            }
            out
        }
        Err(_) => {
            let mut buf = Vec::new();
            f(&mut buf)
        }
    })
}

const MAGIC: &[u8; 8] = b"PKKV0001";
/// Record bytes a block holds before it is cut.
const BLOCK_BYTES: usize = 8 * 1024;
/// Key bytes a block holds decoded before it is cut: front coding makes a block's keys longer
/// than its bytes, and a reader refuses a block whose keys come to more than this and one key.
const BLOCK_KEY_BYTES: usize = 1 << 20;
/// Bytes after the footer: its offset, its length, the CRC of both, the file's BLAKE3.
const TRAILER: usize = 8 + 4 + 4 + 32;
/// Bytes before a unit's part: its stored length.
const UNIT_HEAD: u64 = 4;
/// The first payload byte of a block.
const UNIT_BLOCK: u8 = 0x20;
/// Filter hashes a writer holds before they go to a temporary file.
const HASHES_IN_MEMORY: usize = 1 << 20;
/// Decoded blocks an open file keeps for point reads.
const CACHED_BLOCKS: usize = 8;
/// The longest key.
pub const MAX_KEY: usize = 64 * 1024;
const FORMAT: u64 = 1;
const TAG_TOMBSTONE: u8 = 0;
const TAG_VALUE: u8 = 1;

/// What a key-set file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvKind {
    /// Every key of a bundle's head as of one build.
    Base,
    /// The keys one build changed: a value, or a tombstone for a key it removed.
    Delta,
    /// A bundle's address runs.
    Runs,
}

impl KvKind {
    fn code(self) -> u64 {
        match self {
            KvKind::Base => 1,
            KvKind::Delta => 2,
            KvKind::Runs => 3,
        }
    }

    fn of(code: u64) -> Option<KvKind> {
        match code {
            1 => Some(KvKind::Base),
            2 => Some(KvKind::Delta),
            3 => Some(KvKind::Runs),
            _ => None,
        }
    }

    /// The letter of the kind in a file name (`<seq>-b.kv`, `-d`, `-i`).
    pub fn letter(self) -> char {
        match self {
            KvKind::Base => 'b',
            KvKind::Delta => 'd',
            KvKind::Runs => 'i',
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KvKind::Base => "base",
            KvKind::Delta => "delta",
            KvKind::Runs => "runs",
        }
    }

    pub fn parse(s: &str) -> Option<KvKind> {
        match s {
            "base" => Some(KvKind::Base),
            "delta" => Some(KvKind::Delta),
            "runs" => Some(KvKind::Runs),
            _ => None,
        }
    }

    /// The file name of this kind with number `seq`.
    pub fn file_name(self, seq: u64) -> String {
        format!("{seq}-{}.kv", self.letter())
    }
}

/// What the control store records about a key-set file (`bundle_store.files_json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvMeta {
    pub kind: KvKind,
    /// Records, tombstones included.
    pub records: u64,
    pub tombstones: u64,
    /// The file's length.
    pub bytes: u64,
    pub blake3: [u8; 32],
}

#[derive(Clone, Debug)]
struct BlockRef {
    /// Where the block's length prefix is.
    off: u64,
    /// The stored length of its part.
    len: u32,
    records: u32,
    first: Box<[u8]>,
}

// --- writer ------------------------------------------------------------------------------------

/// Writes one key-set file.
pub struct KvWriter {
    fs: FsRef,
    staging: PathBuf,
    path: PathBuf,
    out: Option<Box<dyn FileWrite>>,
    hasher: blake3::Hasher,
    pos: u64,
    kind: KvKind,
    block: Vec<u8>,
    block_records: u32,
    /// The decoded bytes of the block's keys.
    block_keys: usize,
    block_first: Vec<u8>,
    last: Vec<u8>,
    any: bool,
    payload: Vec<u8>,
    packed: Vec<u8>,
    index: Vec<BlockRef>,
    /// Pre-sized filter when the exact record count is known upfront (avoids `kvhash` spills).
    direct_filter: Option<Filter>,
    hashes: Vec<u64>,
    spill: Option<SpoolWriter>,
    records: u64,
    tombstones: u64,
}

impl KvWriter {
    /// Starts a file of `kind` at `path` (a name under `staging/`); temporary files go to
    /// `staging`.
    pub fn create(fs: &FsRef, path: &Path, staging: &Path, kind: KvKind) -> Result<KvWriter> {
        Self::create_with_hint(fs, path, staging, kind, None)
    }

    /// Starts a file of `kind` with an optional exact `expected_keys` count. When provided and
    /// larger than [`HASHES_IN_MEMORY`], hashes insert straight into the final [`Filter`],
    /// avoiding temporary `kvhash` spills while producing identical output when the count matches.
    pub fn create_with_hint(
        fs: &FsRef,
        path: &Path,
        staging: &Path,
        kind: KvKind,
        expected_keys: Option<u64>,
    ) -> Result<KvWriter> {
        let out = fs.create(path)?;
        let direct_filter = expected_keys
            .filter(|&n| n > HASHES_IN_MEMORY as u64)
            .map(Filter::for_keys);
        let mut w = KvWriter {
            fs: fs.clone(),
            staging: staging.to_path_buf(),
            path: path.to_path_buf(),
            out: Some(out),
            hasher: blake3::Hasher::new(),
            pos: 0,
            kind,
            block: Vec::with_capacity(BLOCK_BYTES + 1024),
            block_records: 0,
            block_keys: 0,
            block_first: Vec::new(),
            last: Vec::new(),
            any: false,
            payload: Vec::new(),
            packed: Vec::new(),
            index: Vec::new(),
            direct_filter,
            hashes: Vec::new(),
            spill: None,
            records: 0,
            tombstones: 0,
        };
        w.emit(MAGIC)?;
        Ok(w)
    }

    /// Records added so far.
    pub fn records(&self) -> u64 {
        self.records
    }

    fn emit(&mut self, b: &[u8]) -> Result<()> {
        if let Some(out) = self.out.as_mut() {
            out.write_all(b)?;
        }
        self.hasher.update(b);
        self.pos += b.len() as u64;
        Ok(())
    }

    /// Frames `raw` and writes it; returns the stored length.
    fn emit_part(&mut self, raw: &[u8], compress: bool) -> Result<u64> {
        let mut packed = std::mem::take(&mut self.packed);
        let r = codec::pack(raw, compress, &mut packed).and_then(|()| self.emit(&packed));
        let len = packed.len() as u64;
        self.packed = packed;
        r.map(|()| len)
    }

    fn cut(&mut self) -> Result<()> {
        if self.block_records == 0 {
            return Ok(());
        }
        let off = self.pos;
        let mut payload = std::mem::take(&mut self.payload);
        payload.clear();
        payload.push(UNIT_BLOCK);
        put_var(&mut payload, u64::from(self.block_records));
        payload.extend_from_slice(&self.block);
        let mut packed = std::mem::take(&mut self.packed);
        let r = codec::pack(&payload, true, &mut packed).and_then(|()| match u32::try_from(packed.len()) {
            Ok(len) => {
                self.emit(&len.to_le_bytes())?;
                self.emit(&packed)?;
                Ok(len)
            }
            Err(_) => misuse("key-set block too large"),
        });
        self.packed = packed;
        self.payload = payload;
        let len = r?;
        self.index.push(BlockRef {
            off,
            len,
            records: self.block_records,
            first: std::mem::take(&mut self.block_first).into_boxed_slice(),
        });
        self.block.clear();
        self.block_records = 0;
        self.block_keys = 0;
        Ok(())
    }

    fn add_hash(&mut self, h: u64) -> Result<()> {
        if let Some(f) = self.direct_filter.as_mut() {
            f.insert(h);
            return Ok(());
        }
        if self.spill.is_none() && self.hashes.len() >= HASHES_IN_MEMORY {
            let path = self.staging.join(temp_name("kvhash"));
            let mut w = SpoolWriter::create(&self.fs, path, false)?;
            for h in self.hashes.drain(..) {
                w.push(&h.to_le_bytes())?;
            }
            self.hashes = Vec::new();
            self.spill = Some(w);
        }
        match self.spill.as_mut() {
            Some(w) => w.push(&h.to_le_bytes()),
            None => {
                self.hashes.push(h);
                Ok(())
            }
        }
    }

    /// Adds the next record: keys ascending, no two alike; `None` is a tombstone.
    pub fn add(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if key.len() > MAX_KEY {
            return misuse("key-set key too long");
        }
        if self.any && self.last.as_slice() >= key {
            return misuse("key-set records out of order");
        }
        self.add_hash(filter::key_hash(key))?;
        let shared = if self.block_records == 0 {
            self.block_first.clear();
            self.block_first.extend_from_slice(key);
            0
        } else {
            self.last.iter().zip(key).take_while(|(a, b)| a == b).count()
        };
        put_var(&mut self.block, shared as u64);
        put_bytes(&mut self.block, &key[shared..]);
        match value {
            Some(v) => {
                self.block.push(TAG_VALUE);
                put_bytes(&mut self.block, v);
            }
            None => {
                self.block.push(TAG_TOMBSTONE);
                self.tombstones += 1;
            }
        }
        self.last.clear();
        self.last.extend_from_slice(key);
        self.any = true;
        self.block_records += 1;
        self.block_keys += key.len();
        self.records += 1;
        if self.block.len() >= BLOCK_BYTES || self.block_keys >= BLOCK_KEY_BYTES {
            self.cut()?;
        }
        Ok(())
    }

    /// Writes the rest of the file and syncs it. The file is complete at its path; it is not yet
    /// part of any key set.
    pub fn finish(mut self) -> Result<KvMeta> {
        self.cut()?;
        let index_off = self.pos;
        let mut part = Vec::new();
        put_var(&mut part, self.index.len() as u64);
        for b in &self.index {
            put_var(&mut part, u64::from(b.len));
            put_var(&mut part, u64::from(b.records));
            put_bytes(&mut part, &b.first);
        }
        let index_len = self.emit_part(&part, true)?;

        let f = match self.direct_filter.take() {
            Some(f) if self.records > 0 => f,
            Some(_) => Filter::for_keys(0),
            None => {
                let mut f = Filter::for_keys(self.records);
                for h in self.hashes.drain(..) {
                    f.insert(h);
                }
                if let Some(w) = self.spill.take() {
                    let spool = w.finish()?;
                    let mut rd = spool.reader()?;
                    while let Some(rec) = rd.pull()? {
                        f.insert(u64::from_le_bytes(Reader::new(rec).array()?));
                    }
                }
                f
            }
        };
        let filter_off = self.pos;
        let filter_len = self.emit_part(f.as_bytes(), false)?;

        part.clear();
        for v in [
            FORMAT,
            self.kind.code(),
            self.records,
            self.tombstones,
            index_off,
            index_len,
            filter_off,
            filter_len,
        ] {
            put_var(&mut part, v);
        }
        let footer_off = self.pos;
        let Ok(footer_len) = u32::try_from(self.emit_part(&part, false)?) else {
            return misuse("key-set footer too large");
        };
        let mut tail = Vec::with_capacity(16);
        tail.extend_from_slice(&footer_off.to_le_bytes());
        tail.extend_from_slice(&footer_len.to_le_bytes());
        let crc = codec::crc32(&tail);
        tail.extend_from_slice(&crc.to_le_bytes());
        self.emit(&tail)?;
        let hash = *self.hasher.finalize().as_bytes();
        if let Some(out) = self.out.as_mut() {
            out.write_all(&hash)?;
            out.sync()?;
        }
        self.out = None;
        Ok(KvMeta {
            kind: self.kind,
            records: self.records,
            tombstones: self.tombstones,
            bytes: self.pos + 32,
            blake3: hash,
        })
    }
}

impl Drop for KvWriter {
    fn drop(&mut self) {
        // Not finished: the partial file goes with the writer.
        if self.out.take().is_some() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.unlink(&self.path);
        }
    }
}

// --- reader ------------------------------------------------------------------------------------

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Where a key or a value is in a decoded block: its offset and its length.
type Span = (u32, u32);

/// A record of a file: its key, and its value (`None`: a tombstone).
pub type KvRecord = (Vec<u8>, Option<Vec<u8>>);

/// One decoded block: its keys and values back to back in `data`.
#[derive(Debug, Default)]
pub struct Block {
    data: Vec<u8>,
    /// Per record: where its key is, and where its value is (`None`: a tombstone).
    ents: Vec<(Span, Option<Span>)>,
}

impl Block {
    pub fn len(&self) -> usize {
        self.ents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ents.is_empty()
    }

    fn slice(&self, (at, len): (u32, u32)) -> &[u8] {
        let (at, len) = (at as usize, len as usize);
        self.data.get(at..at + len).unwrap_or(&[])
    }

    /// Record `i`'s key.
    pub fn key(&self, i: usize) -> &[u8] {
        self.ents.get(i).map_or(&[], |e| self.slice(e.0))
    }

    /// Record `i`'s value; `None` for a tombstone.
    pub fn value(&self, i: usize) -> Option<&[u8]> {
        self.ents.get(i).and_then(|e| e.1.map(|v| self.slice(v)))
    }

    /// The index of the first record whose key is at least `key`.
    fn lower_bound(&self, key: &[u8]) -> usize {
        self.ents.partition_point(|e| self.slice(e.0) < key)
    }
}

fn offset(n: usize) -> Result<u32> {
    u32::try_from(n).or_else(|_| corrupt("key-set block too large"))
}

/// Decodes a block's payload (after the mark and count) of `records` records. What it allocates
/// follows from the payload's bytes, never from the count alone: a record takes at least three
/// bytes (its shared length, its key's length and its tag), and the keys a block decodes to are
/// at most what a writer cuts a block at ([`BLOCK_KEY_BYTES`]) and one key more.
fn decode_block(r: &mut Reader<'_>, records: u32) -> Result<Block> {
    let records_n = usize::try_from(records).unwrap_or(usize::MAX);
    if records_n > r.remaining() / 3 {
        return corrupt("key-set block counts more records than its bytes hold");
    }
    let mut b = Block {
        data: Vec::with_capacity(r.pos() + BLOCK_BYTES),
        ents: Vec::with_capacity(records_n),
    };
    let mut prev: (u32, u32) = (0, 0);
    let mut keys = 0usize;
    for i in 0..records {
        let shared = r.var_usize()?;
        let rest = r.len_bytes()?;
        if shared > prev.1 as usize || (i == 0 && shared != 0) || shared + rest.len() > MAX_KEY {
            return corrupt("key-set key shares more than the key before it");
        }
        keys += shared + rest.len();
        if keys > BLOCK_KEY_BYTES + MAX_KEY {
            return corrupt("key-set block decodes to more key bytes than a block holds");
        }
        let at = b.data.len();
        let from = prev.0 as usize;
        b.data.extend_from_within(from..from + shared);
        b.data.extend_from_slice(rest);
        let key = (offset(at)?, offset(shared + rest.len())?);
        if i > 0 && b.slice(key) <= b.slice(prev) {
            return corrupt("key-set block out of order");
        }
        let value = match r.u8()? {
            TAG_TOMBSTONE => None,
            TAG_VALUE => {
                let v = r.len_bytes()?;
                let at = b.data.len();
                b.data.extend_from_slice(v);
                Some((offset(at)?, offset(v.len())?))
            }
            _ => return corrupt("key-set record tag unknown"),
        };
        b.ents.push((key, value));
        prev = key;
    }
    Ok(b)
}

fn read_part(file: &dyn FileRead, off: u64, len: u64, raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<()> {
    let Ok(len) = usize::try_from(len) else {
        return corrupt("part length out of range");
    };
    if len > codec::MAX_PART {
        return corrupt("part length out of range");
    }
    fs::read_exact_at(file, off, len, raw)?;
    codec::unpack(raw, out)
}

/// What the control store says a key-set file is: an open that is given one refuses a file
/// that is not it.
#[derive(Clone, Copy, Debug)]
pub struct KvExpect<'a> {
    pub kind: KvKind,
    pub bytes: u64,
    pub records: u64,
    pub blake3: &'a [u8],
}

/// An open key-set file.
pub struct KvFile {
    fs: FsRef,
    file: Arc<dyn FileRead>,
    path: PathBuf,
    meta: KvMeta,
    index: Vec<BlockRef>,
    filter_off: u64,
    filter_len: u64,
    filter: Mutex<Option<Arc<Filter>>>,
    /// Recently read blocks, most recent last.
    cache: Mutex<Vec<(usize, Arc<Block>)>>,
    /// Set once a publication replaced the file: it is unlinked with its last reader.
    doomed: AtomicBool,
    /// Set when the whole key set went (its bundle retired): its directory goes
    /// with its last file.
    doomed_dir: AtomicBool,
}

impl Drop for KvFile {
    fn drop(&mut self) {
        if !self.doomed.load(Atomic::Relaxed) {
            return;
        }
        if let Err(e) = self.fs.unlink(&self.path) {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot remove a replaced key-set file");
        } else if self.doomed_dir.load(Atomic::Relaxed)
            && let Some(dir) = self.path.parent()
        {
            // Only an empty directory goes: the set's last file takes it.
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.remove_dir(dir);
        }
    }
}

impl std::fmt::Debug for KvFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl KvFile {
    /// Opens a key-set file: its trailer, footer and block index are read and checked against
    /// one another, and against `expect` when the caller has the file's row.
    pub fn open(fs: &FsRef, path: &Path, expect: Option<KvExpect<'_>>) -> Result<Arc<KvFile>> {
        let file = fs.open(path)?;
        let size = file.size()?;
        if expect.is_some_and(|e| e.bytes != size) {
            return corrupt("key-set file is not as long as its row says");
        }
        if size < (MAGIC.len() + TRAILER) as u64 {
            return corrupt("key-set file shorter than its trailer");
        }
        let mut magic = [0u8; 8];
        file.read_at(0, &mut magic)?;
        if &magic != MAGIC {
            if magic[..4] == MAGIC[..4] && magic[4..].iter().all(u8::is_ascii_digit) {
                return Err(StoreError::Unsupported(format!(
                    "key-set magic {}",
                    String::from_utf8_lossy(&magic)
                )));
            }
            return corrupt("not a key-set file");
        }
        let mut tail = [0u8; TRAILER];
        file.read_at(size - TRAILER as u64, &mut tail)?;
        let mut t = Reader::new(&tail);
        let footer_off = t.u64_le()?;
        let footer_len = u64::from(t.u32_le()?);
        if t.u32_le()? != codec::crc32(&tail[..12]) {
            return corrupt("key-set trailer checksum mismatch");
        }
        let hash: [u8; 32] = t.array()?;
        if footer_off.checked_add(footer_len) != Some(size - TRAILER as u64) {
            return corrupt("key-set footer is not where the trailer says");
        }
        if expect.is_some_and(|e| e.blake3 != hash) {
            return corrupt("key-set file is not the file its row names");
        }
        let (mut raw, mut part) = (Vec::new(), Vec::new());
        read_part(file.as_ref(), footer_off, footer_len, &mut raw, &mut part)?;
        let mut f = Reader::new(&part);
        let format = f.var()?;
        if format != FORMAT {
            return Err(StoreError::Unsupported(format!("key-set format {format}")));
        }
        let Some(kind) = KvKind::of(f.var()?) else {
            return corrupt("key-set kind unknown");
        };
        let records = f.var()?;
        let tombstones = f.var()?;
        let index_off = f.var()?;
        let index_len = f.var()?;
        let filter_off = f.var()?;
        let filter_len = f.var()?;
        if !f.is_empty() {
            return corrupt("key-set footer has trailing bytes");
        }
        let tiles = index_off >= MAGIC.len() as u64
            && index_off.checked_add(index_len) == Some(filter_off)
            && filter_off.checked_add(filter_len) == Some(footer_off)
            && tombstones <= records;
        if !tiles {
            return corrupt("key-set footer contradicts itself");
        }
        if let Some(e) = expect
            && (e.records != records || e.kind != kind)
        {
            return corrupt("key-set file does not hold what its row says");
        }
        read_part(file.as_ref(), index_off, index_len, &mut raw, &mut part)?;
        let mut r = Reader::new(&part);
        let n = r.var_usize()?;
        if n > part.len() {
            return corrupt("key-set index count past its bytes");
        }
        let mut index: Vec<BlockRef> = Vec::with_capacity(n);
        let mut off = MAGIC.len() as u64;
        let mut total = 0u64;
        for _ in 0..n {
            let len = r.var_u32()?;
            let recs = r.var_u32()?;
            let first = r.len_bytes()?;
            if recs == 0 || index.last().is_some_and(|b| &*b.first >= first) {
                return corrupt("key-set index out of order");
            }
            index.push(BlockRef {
                off,
                len,
                records: recs,
                first: first.into(),
            });
            off = off.saturating_add(UNIT_HEAD + u64::from(len));
            total = total.saturating_add(u64::from(recs));
        }
        if off != index_off || total != records || !r.is_empty() {
            return corrupt("key-set index does not cover its blocks");
        }
        Ok(Arc::new(KvFile {
            fs: fs.clone(),
            file,
            path: path.to_path_buf(),
            meta: KvMeta {
                kind,
                records,
                tombstones,
                bytes: size,
                blake3: hash,
            },
            index,
            filter_off,
            filter_len,
            filter: Mutex::new(None),
            cache: Mutex::new(Vec::new()),
            doomed: AtomicBool::new(false),
            doomed_dir: AtomicBool::new(false),
        }))
    }

    pub fn meta(&self) -> &KvMeta {
        &self.meta
    }

    #[cfg(test)]
    pub(crate) fn block_count(&self) -> usize {
        self.index.len()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Marks the file replaced: it is unlinked when the last reader of it is gone.
    pub fn doom(&self) {
        self.doomed.store(true, Atomic::Relaxed);
    }

    /// Marks the file and its key set gone: it is unlinked when the last reader of it is gone,
    /// and its directory with the set's last file.
    pub fn doom_with_dir(&self) {
        self.doomed_dir.store(true, Atomic::Relaxed);
        self.doomed.store(true, Atomic::Relaxed);
    }

    /// The key filter, loaded and checked on first use.
    pub fn filter(&self) -> Result<Arc<Filter>> {
        if let Some(f) = lock(&self.filter).as_ref() {
            return Ok(f.clone());
        }
        let (mut raw, mut part) = (Vec::new(), Vec::new());
        read_part(
            self.file.as_ref(),
            self.filter_off,
            self.filter_len,
            &mut raw,
            &mut part,
        )?;
        let Some(f) = Filter::from_bytes(part) else {
            return corrupt("key filter is not whole blocks");
        };
        Ok(lock(&self.filter).get_or_insert(Arc::new(f)).clone())
    }

    /// Reads and decodes block `n`; `cache`: keep it for the point reads after this one.
    fn block(&self, n: usize, cache: bool) -> Result<Arc<Block>> {
        {
            let mut c = lock(&self.cache);
            if let Some(i) = c.iter().position(|(b, _)| *b == n) {
                let hit = c.remove(i);
                let block = hit.1.clone();
                c.push(hit);
                stats::inc_kv_block_cache_hit();
                return Ok(block);
            }
        }
        stats::inc_kv_block_cache_miss();
        let Some(b) = self.index.get(n) else {
            return corrupt("block past the index");
        };
        let Ok(len_usize) = usize::try_from(b.len) else {
            return corrupt("part length out of range");
        };
        if len_usize > codec::MAX_PART {
            return corrupt("part length out of range");
        }
        let Some(total) = len_usize.checked_add(4) else {
            return corrupt("part length out of range");
        };
        let mut payload = Vec::new();
        with_raw_scratch(|raw| -> Result<()> {
            fs::read_exact_at(self.file.as_ref(), b.off, total, raw)?;
            let head = <[u8; 4]>::try_from(&raw[..4]).or_else(|_| corrupt("short unit header"))?;
            if u32::from_le_bytes(head) != b.len {
                return corrupt("unit length differs from the index");
            }
            codec::unpack(&raw[4..], &mut payload)
        })?;
        stats::inc_kv_block_read();
        let mut r = Reader::new(&payload);
        if r.u8()? != UNIT_BLOCK || r.var()? != u64::from(b.records) {
            return corrupt("block differs from the index");
        }
        let block = decode_block(&mut r, b.records)?;
        if !r.is_empty() {
            return corrupt("block has bytes past its records");
        }
        // The block holds the keys from its first up to the next block's first.
        let next = self.index.get(n + 1).map(|b| &*b.first);
        if block.key(0) != &*b.first || next.is_some_and(|nx| block.key(block.len() - 1) >= nx) {
            return corrupt("block keys differ from the index");
        }
        let block = Arc::new(block);
        if cache {
            let mut c = lock(&self.cache);
            if c.len() >= CACHED_BLOCKS {
                c.remove(0);
            }
            c.push((n, block.clone()));
        }
        Ok(block)
    }

    /// The block that may hold `key`.
    fn block_of(&self, key: &[u8]) -> Option<usize> {
        self.index.partition_point(|b| &*b.first <= key).checked_sub(1)
    }

    /// Uncompressed RAM size of this file's Bloom filter once loaded.
    ///
    /// Returns the exact loaded filter size when resident, and otherwise accounts for the stored
    /// filter payload size (`KvWriter` stores filters uncompressed as 1-byte tag + payload + 4-byte
    /// CRC) so oversized hinted filters never undercount against RAM budgets.
    pub fn filter_ram_bytes(&self) -> u64 {
        if let Some(f) = lock(&self.filter).as_ref() {
            return f.as_bytes().len() as u64;
        }
        self.filter_len
            .saturating_sub(5)
            .max(filter::blocks_for(self.meta.records).saturating_mul(filter::BLOCK as u64))
    }

    /// True while the Bloom filter is resident in memory.
    pub fn has_filter_loaded(&self) -> bool {
        lock(&self.filter).is_some()
    }

    /// Drops any resident Bloom filter so scratch stages can cap filter RAM.
    pub fn clear_filter(&self) {
        *lock(&self.filter) = None;
    }

    /// Point lookup for `key` starting at the block index without consulting or loading the key
    /// filter (used both after an external filter check and for filter-capped scratch probes).
    pub fn get_after_filter(&self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        if self.meta.records == 0 {
            return Ok(None);
        }
        let Some(n) = self.block_of(key) else {
            return Ok(None);
        };
        let b = self.block(n, true)?;
        let i = b.lower_bound(key);
        if i < b.len() && b.key(i) == key {
            return Ok(Some(b.value(i).map(<[u8]>::to_vec)));
        }
        Ok(None)
    }

    /// What the file says of `key` with precomputed filter hash `hash`: `None` when it has no
    /// record of it, `Some(None)` for a tombstone, else its value.
    pub fn get_hashed(&self, key: &[u8], hash: u64) -> Result<Option<Option<Vec<u8>>>> {
        if self.meta.records == 0 {
            return Ok(None);
        }
        stats::inc_filter_probe();
        if !self.filter()?.may_contain(hash) {
            return Ok(None);
        }
        stats::inc_filter_hit();
        self.get_after_filter(key)
    }

    /// What the file says of `key`: `None` when it has no record of it, `Some(None)` for a
    /// tombstone, else its value.
    pub fn get(&self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        self.get_hashed(key, filter::key_hash(key))
    }

    /// The file's key filter (alias for [`Self::filter`]).
    pub fn key_filter(&self) -> Result<Arc<Filter>> {
        self.filter()
    }

    /// A cursor before the first record.
    pub fn cursor(self: &Arc<Self>) -> KvCursor {
        KvCursor {
            file: self.clone(),
            next_block: 0,
            block: None,
            at: 0,
            on: false,
            ended: false,
        }
    }

    /// Reads the whole file and compares its BLAKE3 with `want`.
    pub fn verify(self: &Arc<Self>, want: &[u8]) -> Result<()> {
        let mut scrub = KvScrub::new(self.clone());
        while !scrub.step(u64::MAX, want)? {}
        Ok(())
    }
}

/// Where a file's parts are (tests: damage put in one of them).
#[cfg(any(test, feature = "testkit"))]
impl KvFile {
    /// The offset and length of the key filter.
    pub fn filter_part(&self) -> (u64, u64) {
        (self.filter_off, self.filter_len)
    }

    /// The offset and length of the unit of the block that would hold `key`.
    pub fn block_part(&self, key: &[u8]) -> Option<(u64, u64)> {
        let b = self.index.get(self.block_of(key)?)?;
        Some((b.off, UNIT_HEAD + u64::from(b.len)))
    }
}

/// A forward cursor over a key-set file.
pub struct KvCursor {
    file: Arc<KvFile>,
    next_block: usize,
    block: Option<Arc<Block>>,
    at: usize,
    on: bool,
    ended: bool,
}

impl KvCursor {
    /// The file the cursor reads.
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// The record the cursor is on: `None` before the first [`Self::advance`] and at the end.
    pub fn key(&self) -> Option<&[u8]> {
        match (&self.block, self.on) {
            (Some(b), true) => Some(b.key(self.at)),
            _ => None,
        }
    }

    /// The value of the record the cursor is on; `None` for a tombstone (or no record).
    pub fn value(&self) -> Option<&[u8]> {
        match (&self.block, self.on) {
            (Some(b), true) => b.value(self.at),
            _ => None,
        }
    }

    /// True at the end.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Moves to the next record; false at the end.
    pub fn advance(&mut self) -> Result<bool> {
        if self.ended {
            return Ok(false);
        }
        if self.on
            && let Some(b) = &self.block
            && self.at + 1 < b.len()
        {
            self.at += 1;
            return Ok(true);
        }
        if self.next_block >= self.file.index.len() {
            self.on = false;
            self.block = None;
            self.ended = true;
            return Ok(false);
        }
        self.block = Some(self.file.block(self.next_block, false)?);
        self.next_block += 1;
        self.at = 0;
        self.on = true;
        Ok(true)
    }

    /// Moves to the first record whose key is at least `target`; false when there is none.
    pub fn seek(&mut self, target: &[u8]) -> Result<bool> {
        if self.key().is_some_and(|k| k >= target) {
            // Seeking back: start over.
            self.next_block = 0;
            self.block = None;
            self.on = false;
        }
        self.ended = false;
        // Within the block the cursor is on, or the next.
        let in_reach = self.key().is_some_and(|k| k < target)
            && self
                .file
                .index
                .get(self.next_block)
                .is_none_or(|b| &*b.first > target);
        if !in_reach {
            if self.file.index.is_empty() {
                self.on = false;
                self.block = None;
                self.ended = true;
                return Ok(false);
            }
            let n = self.file.block_of(target).unwrap_or(0);
            self.block = Some(self.file.block(n, false)?);
            self.next_block = n + 1;
        }
        if let Some(b) = &self.block {
            let i = b.lower_bound(target);
            if i < b.len() {
                self.at = i;
                self.on = true;
                return Ok(true);
            }
        }
        // Past the block: the next record is the next block's first.
        self.on = false;
        self.advance()
    }

    /// Positions the cursor on `target` if present without reading the following block when
    /// `target` falls in the gap between two blocks. Reuses the already-decoded block when
    /// `target` maps to it; returns `true` iff `self.key() == Some(target)`.
    pub fn seek_exact(&mut self, target: &[u8]) -> Result<bool> {
        let Some(n) = self.file.block_of(target) else {
            self.on = false;
            return Ok(false);
        };
        if !(self.block.is_some() && self.next_block == n + 1) {
            self.block = Some(self.file.block(n, false)?);
            self.next_block = n + 1;
        }
        self.ended = false;
        let Some(b) = &self.block else {
            self.on = false;
            return Ok(false);
        };
        let i = b.lower_bound(target);
        if i < b.len() {
            self.at = i;
            self.on = true;
            return Ok(b.key(i) == target);
        }
        self.on = false;
        Ok(false)
    }
}

// --- scrub ---------------------------------------------------------------------------------------

/// Reads a key-set file through in bounded steps and compares its content with the hash its row
/// records (decision 0003, Scrub).
pub struct KvScrub {
    file: Arc<KvFile>,
    hasher: blake3::Hasher,
    off: u64,
    buf: Vec<u8>,
}

impl KvScrub {
    pub fn new(file: Arc<KvFile>) -> KvScrub {
        KvScrub {
            file,
            hasher: blake3::Hasher::new(),
            off: 0,
            buf: vec![0u8; 256 * 1024],
        }
    }

    /// Reads up to `bytes` more. True once the whole file was read and is the file `want`
    /// names; a file that is not is an error.
    pub fn step(&mut self, bytes: u64, want: &[u8]) -> Result<bool> {
        let body = self.file.meta.bytes - 32;
        let stop = self.off.saturating_add(bytes).min(body);
        while self.off < stop {
            let n = usize::try_from(stop - self.off)
                .unwrap_or(usize::MAX)
                .min(self.buf.len());
            self.file.file.read_at(self.off, &mut self.buf[..n])?;
            self.hasher.update(&self.buf[..n]);
            self.off += n as u64;
        }
        if self.off < body {
            return Ok(false);
        }
        let mut stored = [0u8; 32];
        self.file.file.read_at(body, &mut stored)?;
        if self.hasher.finalize().as_bytes() != &stored || &stored[..] != want {
            return corrupt("key-set file content does not match its hash");
        }
        Ok(true)
    }
}

/// Opens a file and reads every record, as a fuzz target or a check does: the first error is
/// returned, nothing panics.
pub fn read_all(fs: &FsRef, path: &Path) -> Result<Vec<KvRecord>> {
    let f = KvFile::open(fs, path, None)?;
    let mut out = Vec::new();
    let mut c = f.cursor();
    while c.advance()? {
        out.push((c.key().unwrap_or(&[]).to_vec(), c.value().map(<[u8]>::to_vec)));
    }
    for (k, v) in out.iter().step_by(97) {
        if f.get(k)? != Some(v.clone()) {
            return corrupt("key-set point read differs from the walk");
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::fs::MemFs;
    use super::super::segment::tests::mem;
    use super::*;

    pub(crate) fn write_kv(
        fs: &FsRef,
        path: &str,
        kind: KvKind,
        recs: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> KvMeta {
        let mut w = KvWriter::create(fs, Path::new(path), Path::new("/d/staging"), kind).unwrap();
        for (k, v) in recs {
            w.add(k, v.as_deref()).unwrap();
        }
        w.finish().unwrap()
    }

    fn sample(n: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let mut out: Vec<(Vec<u8>, Option<Vec<u8>>)> = (0..n)
            .map(|i| {
                let k = format!("host{i:06}.example{}.com", i % 13).into_bytes();
                let v = (i % 17 != 0).then(|| format!("v{}", i * 7).into_bytes());
                (k, v)
            })
            .collect();
        out.sort();
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }

    #[test]
    fn a_key_set_file_reads_back_every_record_in_order() {
        let (fs, _m) = mem();
        let recs = sample(20_000);
        let meta = write_kv(&fs, "/d/staging/a.kv", KvKind::Delta, &recs);
        assert_eq!(meta.records, recs.len() as u64);
        assert_eq!(
            meta.tombstones,
            recs.iter().filter(|r| r.1.is_none()).count() as u64
        );
        let f = KvFile::open(
            &fs,
            Path::new("/d/staging/a.kv"),
            Some(KvExpect {
                kind: KvKind::Delta,
                bytes: meta.bytes,
                records: meta.records,
                blake3: &meta.blake3,
            }),
        )
        .unwrap();
        assert!(f.index.len() > 10, "several blocks");
        assert_eq!(read_all(&fs, Path::new("/d/staging/a.kv")).unwrap(), recs);
        for (k, v) in recs.iter().step_by(7) {
            assert_eq!(f.get(k).unwrap(), Some(v.clone()));
        }
        assert_eq!(f.get(b"absent.example").unwrap(), None);
        assert_eq!(f.get(b"").unwrap(), None);
        assert_eq!(f.get(b"zzzz").unwrap(), None);
        f.verify(&meta.blake3).unwrap();
        assert!(f.verify(&[0; 32]).is_err());
    }

    #[test]
    fn a_seek_finds_the_first_key_at_or_after_its_target() {
        let (fs, _m) = mem();
        let recs = sample(5000);
        write_kv(&fs, "/d/staging/a.kv", KvKind::Base, &recs);
        let f = KvFile::open(&fs, Path::new("/d/staging/a.kv"), None).unwrap();
        let mut c = f.cursor();
        for (i, (k, _)) in recs.iter().enumerate().step_by(53) {
            assert!(c.seek(k).unwrap());
            assert_eq!(c.key().unwrap(), &k[..]);
            // Just past a key: the next one.
            let mut past = k.clone();
            past.push(0);
            let found = c.seek(&past).unwrap();
            assert_eq!(found, i + 1 < recs.len());
            if found {
                assert_eq!(c.key().unwrap(), &recs[i + 1].0[..]);
            }
        }
        // Back to the front, and past the end.
        assert!(c.seek(b"").unwrap());
        assert_eq!(c.key().unwrap(), &recs[0].0[..]);
        assert!(!c.seek(b"\xff").unwrap());
        assert!(c.ended());
    }

    #[test]
    fn an_empty_file_is_a_file() {
        let (fs, _m) = mem();
        let meta = write_kv(&fs, "/d/staging/e.kv", KvKind::Runs, &[]);
        assert_eq!(meta.records, 0);
        let f = KvFile::open(&fs, Path::new("/d/staging/e.kv"), None).unwrap();
        assert_eq!(f.meta().kind, KvKind::Runs);
        assert!(!f.cursor().advance().unwrap());
        assert_eq!(f.get(b"x").unwrap(), None);
        assert!(!f.cursor().seek(b"x").unwrap());
    }

    #[test]
    fn a_writer_refuses_records_out_of_order() {
        let (fs, m) = mem();
        let mut w = KvWriter::create(
            &fs,
            Path::new("/d/staging/o.kv"),
            Path::new("/d/staging"),
            KvKind::Base,
        )
        .unwrap();
        w.add(b"b", Some(b"1")).unwrap();
        assert!(matches!(w.add(b"a", None), Err(StoreError::Misuse(_))));
        assert!(matches!(w.add(b"b", None), Err(StoreError::Misuse(_))));
        drop(w);
        assert!(
            m.read(Path::new("/d/staging/o.kv")).is_none(),
            "an unfinished file goes"
        );
    }

    #[test]
    fn every_damaged_byte_is_an_error_not_a_panic() {
        let (fs, m) = mem();
        let recs = sample(400);
        let meta = write_kv(&fs, "/d/staging/a.kv", KvKind::Base, &recs);
        let good = m.read(Path::new("/d/staging/a.kv")).unwrap();
        let bad_path = Path::new("/d/staging/bad.kv");
        {
            let mut w = fs.create(bad_path).unwrap();
            w.write_all(&good).unwrap();
            w.sync().unwrap();
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x41;
            m.overwrite(bad_path, &bad);
            // Only the stored hash (or unwalked filter) may change without the walk seeing it;
            // the full-file verify catches every byte.
            match read_all(&fs, bad_path) {
                Ok(got) => {
                    assert_eq!(got, recs, "byte {i}");
                    let f = KvFile::open(&fs, bad_path, None).unwrap();
                    assert!(f.verify(&meta.blake3).is_err(), "byte {i}");
                }
                Err(e) => assert!(
                    e.is_corrupt() || matches!(e, StoreError::Unsupported(_)),
                    "byte {i}: {e}"
                ),
            }
        }
        // Cut short anywhere.
        let short_path = Path::new("/d/staging/short.kv");
        {
            let mut w = fs.create(short_path).unwrap();
            w.write_all(&good).unwrap();
            w.sync().unwrap();
        }
        for n in (0..good.len()).step_by(37) {
            m.overwrite(short_path, &good[..n]);
            let e = read_all(&fs, short_path).unwrap_err();
            assert!(
                e.is_corrupt() || matches!(e, StoreError::Unsupported(_)),
                "len {n}: {e}"
            );
        }
    }

    #[test]
    fn a_large_file_spools_its_filter_hashes() {
        let m = MemFs::new();
        use super::super::fs::Fs;
        m.create_dir_all(Path::new("/d/staging")).unwrap();
        let fs: FsRef = Arc::new(m.clone());
        let mut w = KvWriter::create(
            &fs,
            Path::new("/d/staging/big.kv"),
            Path::new("/d/staging"),
            KvKind::Base,
        )
        .unwrap();
        let n = HASHES_IN_MEMORY as u64 + 10;
        for i in 0..n {
            w.add(format!("{i:012}").as_bytes(), Some(b"")).unwrap();
        }
        let meta = w.finish().unwrap();
        assert_eq!(meta.records, n);
        let f = KvFile::open(&fs, Path::new("/d/staging/big.kv"), None).unwrap();
        assert_eq!(
            f.get(format!("{:012}", n - 1).as_bytes()).unwrap(),
            Some(Some(Vec::new()))
        );
        assert_eq!(f.get(b"000000000000").unwrap(), Some(Some(Vec::new())));
        assert_eq!(m.files().len(), 1, "the spool went: {:?}", m.files());
    }

    /// Merge B review: a block's record count and its front coding are checked against its bytes
    /// before they size anything, so a count that passes its checksum is an error, not an abort
    /// on an allocation that cannot be made, also for a file opened without its row.
    #[test]
    fn a_block_allocates_by_its_bytes_not_by_its_count() {
        // Three records of one byte keys, and a count of four billion.
        let mut payload = Vec::new();
        for k in [b"a", b"b", b"c"] {
            put_var(&mut payload, 0);
            put_bytes(&mut payload, k);
            payload.push(TAG_TOMBSTONE);
        }
        assert!(
            decode_block(&mut Reader::new(&payload), u32::MAX)
                .unwrap_err()
                .is_corrupt()
        );
        assert_eq!(decode_block(&mut Reader::new(&payload), 3).unwrap().len(), 3);

        // Keys of nearly the longest length, each the one before and a byte more: a few bytes
        // each that decode to 64 KiB.
        let mut payload = Vec::new();
        let first = vec![b'k'; MAX_KEY - 200];
        put_var(&mut payload, 0);
        put_bytes(&mut payload, &first);
        payload.push(TAG_TOMBSTONE);
        let n = 100u32;
        for i in 1..n {
            put_var(&mut payload, (MAX_KEY - 200 + i as usize - 1) as u64);
            put_bytes(&mut payload, b"k");
            payload.push(TAG_TOMBSTONE);
        }
        assert!(
            decode_block(&mut Reader::new(&payload), n)
                .unwrap_err()
                .is_corrupt()
        );

        // A writer given such keys cuts its blocks by their decoded keys too (a block's first
        // key is whole, so only keys longer than a few hundred bytes get there), and a reader
        // takes every block it writes.
        let (fs, _m) = mem();
        let recs: Vec<(Vec<u8>, Option<Vec<u8>>)> = (0..1000)
            .map(|i| (vec![b'k'; 4000 + i], Some(b"v".to_vec())))
            .collect();
        write_kv(&fs, "/d/staging/long.kv", KvKind::Base, &recs);
        assert_eq!(read_all(&fs, Path::new("/d/staging/long.kv")).unwrap(), recs);
        let f = KvFile::open(&fs, Path::new("/d/staging/long.kv"), None).unwrap();
        assert!(f.index.len() > 4, "{} blocks", f.index.len());
    }

    #[test]
    fn a_replaced_file_goes_with_its_last_reader() {
        let (fs, m) = mem();
        write_kv(&fs, "/d/staging/a.kv", KvKind::Base, &sample(10));
        let f = KvFile::open(&fs, Path::new("/d/staging/a.kv"), None).unwrap();
        let reader = f.clone();
        f.doom();
        drop(f);
        assert!(m.read(Path::new("/d/staging/a.kv")).is_some());
        drop(reader);
        assert!(m.read(Path::new("/d/staging/a.kv")).is_none());

        // A set that went whole takes its directory with its last file.
        use super::super::fs::Fs;
        m.create_dir_all(Path::new("/d/bundles/7")).unwrap();
        write_kv(&fs, "/d/bundles/7/1-b.kv", KvKind::Base, &sample(10));
        write_kv(&fs, "/d/bundles/7/1-i.kv", KvKind::Runs, &[]);
        let a = KvFile::open(&fs, Path::new("/d/bundles/7/1-b.kv"), None).unwrap();
        let b = KvFile::open(&fs, Path::new("/d/bundles/7/1-i.kv"), None).unwrap();
        a.doom_with_dir();
        b.doom_with_dir();
        drop(a);
        assert!(
            m.list(Path::new("/d/bundles"))
                .unwrap()
                .contains(&"7".to_string())
        );
        drop(b);
        assert_eq!(m.list(Path::new("/d/bundles")).unwrap(), Vec::<String>::new());
    }

    /// One record of every shape a key set holds: a key's record hot and cold, with a tier by
    /// code and by text, a rank time as micros and as text, a tombstone, an address run.
    fn golden_records() -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        use super::super::keys::{KeyRec, encode_rec, run_key, run_value};
        use picket_rules::compile::Part;
        let rec = |part, value, tier: Option<&str>, rank: Option<&str>| {
            let mut b = Vec::new();
            let r = KeyRec {
                part,
                value,
                tier: tier.map(str::to_string),
                rank_at: rank.map(str::to_string),
            };
            encode_rec(&r, &mut b);
            Some(b)
        };
        let mut run = Vec::new();
        run_value(0x0000_0000_0000_0000_0000_ffff_0aff_ffff, 1 << 40, &mut run);
        vec![
            (b"com.example".to_vec(), rec(Part::Hot, 1, None, None)),
            (
                b"com.example.ads".to_vec(),
                rec(Part::Cold, 300, Some("cold"), Some("2026-11-03T10:00:00.123456Z")),
            ),
            (b"com.example.gone".to_vec(), None),
            (
                b"com.example.it".to_vec(),
                rec(Part::Hot, 2, Some("auto"), Some("2026-11-03T10:00:00Z")),
            ),
            (b"org.other".to_vec(), rec(Part::Hot, 5, Some("glacier"), None)),
            (
                run_key("v4/10", 0x0000_0000_0000_0000_0000_ffff_0a00_0000),
                Some(run),
            ),
        ]
    }

    /// The golden file: [`golden_records`] as format `PKKV0001` writes them. A change to the
    /// format is a new format, never this one changed.
    const GOLDEN: &str = "504b4b56303030318d0000000191015588310e82301440ff6f1095322aae5c80daa261f01c4e6e0d369504aca9c43832 \
        7b13131327172fe271be32195e5edef0d21078e91a61aeba39d50619200f84de9f91cf1facbbbf5fb7cf338c03eb8e06 \
        6256b5b828d82c9779912995c9d556c98decddc1d4792b5c7b301ea3c9686c6b5d56c64372592f95843f44d1af980c0e \
        11753de91759b1adce00018d01060b636f6d2e6578616d706c658c85fcc2000040001042000000118410000400010000 \
        000100004800800820005000000840002000008008000180000010000240a000000000000000400000000804000000b4 \
        cdd4060001010601990115ae014500f1a35ff3000000000000000f000000ddeaa5106c05c1659f8ceb7942d846ab1f90 \
        f7ac8cf0d7edf0486b31d166f4fa2c005032";

    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| u8::try_from(char::from(b).to_digit(16).unwrap()).unwrap())
            .collect();
        digits.chunks(2).map(|p| p[0] * 16 + p[1]).collect()
    }

    #[test]
    fn the_golden_file_still_reads() {
        let (fs, m) = mem();
        let path = Path::new("/d/staging/golden.kv");
        let mut file = fs.create(path).unwrap();
        file.write_all(&unhex(GOLDEN)).unwrap();
        file.sync().unwrap();
        let want = golden_records();
        let f = KvFile::open(&fs, path, None).unwrap();
        assert_eq!(f.meta().kind, KvKind::Base);
        assert_eq!((f.meta().records, f.meta().tombstones), (6, 1));
        f.verify(&f.meta().blake3).unwrap();
        assert_eq!(read_all(&fs, path).unwrap(), want);
        for (k, v) in &want {
            assert_eq!(f.get(k).unwrap().as_ref(), Some(v));
        }
        // The values decode as they were made.
        use super::super::keys::{decode_rec, decode_run};
        let ads = decode_rec(want[1].1.as_deref().unwrap()).unwrap();
        assert_eq!(ads.rank_at.as_deref(), Some("2026-11-03T10:00:00.123456Z"));
        assert_eq!(
            decode_rec(want[4].1.as_deref().unwrap()).unwrap().tier.as_deref(),
            Some("glacier")
        );
        let (shard, run) = decode_run(&want[5].0, want[5].1.as_deref().unwrap()).unwrap();
        assert_eq!(shard.to_string(), "v4/10");
        assert_eq!(run.last, 0x0000_0000_0000_0000_0000_ffff_0aff_ffff);
        // Written again, it is the same file.
        write_kv(&fs, "/d/staging/again.kv", KvKind::Base, &want);
        assert_eq!(m.read(Path::new("/d/staging/again.kv")), Some(unhex(GOLDEN)));
    }

    #[test]
    fn hinted_kv_writer_matches_spilled_writer_and_sync_failure_unlinks() {
        use super::super::fs::{Fault, Op};
        let (fs, m) = mem();
        // Verify exact byte identity for create_with_hint below HASHES_IN_MEMORY.
        let want = golden_records();
        let hinted = Path::new("/d/staging/hinted.kv");
        let mut w = KvWriter::create_with_hint(
            &fs,
            hinted,
            Path::new("/d/staging"),
            KvKind::Base,
            Some(want.len() as u64),
        )
        .unwrap();
        for (k, v) in &want {
            w.add(k, v.as_deref()).unwrap();
        }
        w.finish().unwrap();
        assert_eq!(m.read(hinted), Some(unhex(GOLDEN)));

        // Above HASHES_IN_MEMORY: create_with_hint streams directly into the Filter with zero
        // kvhash spool files and produces byte-identical output to the spilled writer.
        let n = HASHES_IN_MEMORY as u64 + 10;
        let spilled_path = Path::new("/d/staging/big-spilled.kv");
        let hinted_big_path = Path::new("/d/staging/big-hinted.kv");
        let mut ws = KvWriter::create(&fs, spilled_path, Path::new("/d/staging"), KvKind::Base).unwrap();
        for i in 0..n {
            ws.add(format!("{i:012}").as_bytes(), Some(b"")).unwrap();
        }
        ws.finish().unwrap();

        let log_before = m.log().len();
        let mut wh = KvWriter::create_with_hint(
            &fs,
            hinted_big_path,
            Path::new("/d/staging"),
            KvKind::Base,
            Some(n),
        )
        .unwrap();
        for i in 0..n {
            wh.add(format!("{i:012}").as_bytes(), Some(b"")).unwrap();
        }
        wh.finish().unwrap();
        assert_eq!(m.read(hinted_big_path), m.read(spilled_path));
        let created_spools: Vec<_> = m.log()[log_before..]
            .iter()
            .filter(|(op, p)| *op == Op::Create && p.to_string_lossy().contains("kvhash"))
            .map(|(_, p)| p.clone())
            .collect();
        assert!(
            created_spools.is_empty(),
            "hinted writer spilled kvhash: {created_spools:?}"
        );

        // Mismatched hints above HASHES_IN_MEMORY: zero records emits an empty filter, and
        // under/over-hinted non-empty files still find every inserted key without false negatives.
        let zero_hinted = Path::new("/d/staging/zero-hinted.kv");
        let wz = KvWriter::create_with_hint(&fs, zero_hinted, Path::new("/d/staging"), KvKind::Base, Some(n))
            .unwrap();
        let zm = wz.finish().unwrap();
        assert_eq!(zm.records, 0);
        assert!(
            zm.bytes < 512,
            "zero records with large hint should emit tiny empty filter, got {}",
            zm.bytes
        );

        let over_hinted = Path::new("/d/staging/over-hinted.kv");
        let mut wo =
            KvWriter::create_with_hint(&fs, over_hinted, Path::new("/d/staging"), KvKind::Base, Some(n))
                .unwrap();
        for i in 0..100u64 {
            wo.add(format!("{i:012}").as_bytes(), Some(b"v")).unwrap();
        }
        wo.finish().unwrap();
        let fo = KvFile::open(&fs, over_hinted, None).unwrap();
        let hinted_est = fo.filter_ram_bytes();
        let actual_filter_bytes = fo.filter().unwrap().as_bytes().len() as u64;
        assert_eq!(
            hinted_est, actual_filter_bytes,
            "unloaded filter_ram_bytes must match actual oversized hinted filter size"
        );
        assert_eq!(fo.filter_ram_bytes(), actual_filter_bytes);
        assert!(
            actual_filter_bytes > filter::blocks_for(100) * filter::BLOCK as u64,
            "oversized hint should build a filter larger than the 100-record default"
        );
        for i in 0..100u64 {
            assert_eq!(
                fo.get(format!("{i:012}").as_bytes()).unwrap(),
                Some(Some(b"v".to_vec()))
            );
        }

        // Inject a sync failure on KvWriter::finish and confirm the partial file is unlinked.
        let fail_path = Path::new("/d/staging/fail-sync.kv");
        let mut w2 = KvWriter::create(&fs, fail_path, Path::new("/d/staging"), KvKind::Base).unwrap();
        w2.add(b"com.a", Some(b"v")).unwrap();
        m.count_only(&[Op::Sync]);
        m.fail_at(0, Fault::Error);
        assert!(w2.finish().is_err());
        assert!(
            m.read(fail_path).is_none(),
            "sync failure must unlink partial kv file"
        );
    }
}
