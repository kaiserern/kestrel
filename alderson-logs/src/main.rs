//! Append-only log archive: DIR/YYYY-MM-DD/<agent>.alog, one file per UTC day and agent.
//!
//! A file is a sequence of blocks:
//!   "ALG1" | header length u32 LE | header JSON | zstd data | block length u32 LE | "1GLA"
//! The data is JSON lines, one per event. The header carries the SHA-256 of the unpacked data
//! and of the previous header, so an edited or removed block shows up in `verify`.
//! Nothing here deletes logs: a half-written tail is copied aside before the file is repaired.
//!
//! Next to it, <agent>.idx holds one bloom filter per block, so a search can skip most blocks.
//! It is only a shortcut: blocks without a valid entry are read, and it is rebuilt when missing.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"ALG1";
const END: &[u8; 4] = b"1GLA";
const INDEX: &[u8; 4] = b"ALX1";
const BLOCK_RAW: usize = 4 << 20; // a block is closed once it holds this much
const MAX_RAW: u64 = 64 << 20; // no valid block unpacks to more
const LEVEL: i32 = 9;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Head {
    agent: String,
    day: String,
    rows: u64,
    first_id: i64,
    last_id: i64,
    min_ts: i64,
    max_ts: i64,
    raw_len: u64,
    len: u64,
    sha256: String,
    prev: String,
}

struct Block {
    head: Head,
    head_hash: String,
    data_at: u64,
    next: u64,
}

#[derive(Debug)]
enum Fail {
    Torn, // the file ends inside this block: a write that never finished
    Bad(String),
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::Bad(e.to_string())
    }
}

fn hash(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn block_at(f: &File, at: u64, end: u64) -> Result<Block, Fail> {
    let left = end - at;
    if left < 8 {
        return Err(Fail::Torn);
    }
    let mut fixed = [0u8; 8];
    f.read_exact_at(&mut fixed, at)?;
    if &fixed[..4] != MAGIC {
        return Err(Fail::Bad(format!("no block at byte {at}")));
    }
    let hlen = u32::from_le_bytes(fixed[4..].try_into().unwrap()) as u64;
    if hlen > 1 << 20 {
        return Err(Fail::Bad(format!("bad header length at byte {at}")));
    }
    if 8 + hlen > left {
        return Err(Fail::Torn);
    }
    let mut raw = vec![0u8; hlen as usize];
    f.read_exact_at(&mut raw, at + 8)?;
    let head: Head =
        serde_json::from_slice(&raw).map_err(|e| Fail::Bad(format!("bad header at byte {at}: {e}")))?;
    if head.len > MAX_RAW * 2 || head.raw_len > MAX_RAW {
        return Err(Fail::Bad(format!("bad block size at byte {at}")));
    }
    let total = 8 + hlen + head.len + 8;
    if total > left {
        return Err(Fail::Torn);
    }
    f.read_exact_at(&mut fixed, at + total - 8)?;
    if &fixed[4..] != END || u32::from_le_bytes(fixed[..4].try_into().unwrap()) as u64 != total {
        return Err(Fail::Bad(format!("bad block end at byte {at}")));
    }
    Ok(Block { head, head_hash: hash(&raw), data_at: at + 8 + hlen, next: at + total })
}

/// The block that ends exactly at `end`, found from its trailer, with its start.
fn block_before(f: &File, end: u64) -> Option<(u64, Block)> {
    if end < 16 {
        return None;
    }
    let mut tail = [0u8; 8];
    f.read_exact_at(&mut tail, end - 8).ok()?;
    let total = u32::from_le_bytes(tail[..4].try_into().unwrap()) as u64;
    if &tail[4..] != END || total > end {
        return None;
    }
    let block = block_at(f, end - total, end).ok()?;
    (block.next == end).then_some((end - total, block))
}

fn unpack(f: &File, b: &Block) -> Result<Vec<u8>, Fail> {
    let mut packed = vec![0u8; b.head.len as usize];
    f.read_exact_at(&mut packed, b.data_at)?;
    let raw = zstd::bulk::decompress(&packed, b.head.raw_len as usize)?;
    if raw.len() as u64 != b.head.raw_len || hash(&raw) != b.head.sha256 {
        return Err(Fail::Bad(format!("checksum mismatch at byte {}", b.data_at)));
    }
    if raw.iter().filter(|c| **c == b'\n').count() as u64 != b.head.rows {
        return Err(Fail::Bad(format!("row count mismatch at byte {}", b.data_at)));
    }
    Ok(raw)
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o640).open(path)
}

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Open a file for appending; returns it with the offset where the next block goes.
fn open_tail(path: &Path) -> io::Result<(File, u64)> {
    let f = create(path)?;
    let end = f.metadata()?.len();
    if end == 0 || block_before(&f, end).is_some() {
        return Ok((f, end));
    }
    let mut at = 0;
    loop {
        match block_at(&f, at, end) {
            Ok(b) if b.next < end => at = b.next,
            Ok(b) => return Ok((f, b.next)),
            Err(Fail::Torn) => {
                // never acknowledged to the manager, so it is sent again; keep the bytes anyway
                let mut rest = vec![0u8; (end - at) as usize];
                f.read_exact_at(&mut rest, at)?;
                let aside = create(&path.with_extension(format!("torn-{at}-{}", now())))?;
                aside.write_all_at(&rest, 0)?;
                aside.sync_all()?;
                f.set_len(at)?;
                drop_index(path)?;
                return Ok((f, at));
            }
            Err(Fail::Bad(why)) => {
                let aside = path.with_extension(format!("damaged-{}.alog", now()));
                eprintln!("{}: {why}; kept as {}", path.display(), aside.display());
                fs::rename(path, aside)?;
                drop_index(path)?;
                return Ok((create(path)?, 0));
            }
        }
    }
}

/// The index belongs to the exact file it was made from; `index` makes it again.
fn drop_index(path: &Path) -> io::Result<()> {
    match fs::remove_file(path.with_extension("idx")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn now() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

/// Agent id as a safe file name.
fn file_name(agent: &str) -> String {
    let mut out = String::new();
    for (i, b) in agent.bytes().enumerate() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || (b == b'.' && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() { "%".into() } else { out }
}

fn valid_day(day: &str) -> bool {
    day.len() == 10
        && day.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
}

/// Undo the escaping of PostgreSQL's COPY text format.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut it = field.iter();
    while let Some(&b) = it.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match it.next() {
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'r') => out.push(b'\r'),
            Some(b'b') => out.push(8),
            Some(b'f') => out.push(12),
            Some(b'v') => out.push(11),
            Some(&c) => out.push(c),
            None => out.push(b'\\'),
        }
    }
    out
}

struct Chunk {
    raw: Vec<u8>,
    rows: u64,
    ids: (i64, i64),
    ts: (i64, i64),
}

/// Input: COPY text rows of day, epoch, id, agent, event as JSON; ordered by id.
/// ponytail: one batch is held in memory; the manager keeps batches at 50,000 rows.
fn append(dir: &Path, input: impl BufRead) -> Res<serde_json::Value> {
    let mut groups: BTreeMap<(String, String), Vec<Chunk>> = BTreeMap::new();
    for line in input.split(b'\n') {
        let line = line?;
        let f: Vec<&[u8]> = line.splitn(5, |b| *b == b'\t').collect();
        if f.len() != 5 {
            return Err("input row does not have 5 fields".into());
        }
        let day = std::str::from_utf8(f[0])?.to_string();
        if !valid_day(&day) {
            return Err(format!("bad day {day:?}").into());
        }
        let ts: i64 = std::str::from_utf8(f[1])?.parse()?;
        let id: i64 = std::str::from_utf8(f[2])?.parse()?;
        let json = unescape(f[4]);
        if json.contains(&b'\n') {
            return Err(format!("event {id} is not one line").into());
        }
        let chunks = groups.entry((day, String::from_utf8(unescape(f[3]))?)).or_default();
        if chunks.last().map_or(true, |c| c.raw.len() >= BLOCK_RAW) {
            chunks.push(Chunk { raw: Vec::new(), rows: 0, ids: (id, id), ts: (ts, ts) });
        }
        let c = chunks.last_mut().unwrap();
        c.raw.extend_from_slice(&json);
        c.raw.push(b'\n');
        c.rows += 1;
        c.ids = (c.ids.0.min(id), c.ids.1.max(id));
        c.ts = (c.ts.0.min(ts), c.ts.1.max(ts));
    }

    let (mut rows, mut skipped, mut raw_bytes, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    for ((day, agent), chunks) in groups {
        let folder = dir.join(&day);
        if !folder.is_dir() {
            fs::DirBuilder::new().recursive(true).mode(0o750).create(&folder)?;
            sync_dir(dir)?;
        }
        let path = folder.join(file_name(&agent) + ".alog");
        let (f, mut end) = open_tail(&path)?;
        // A batch that was cut off is sent again unchanged: its blocks are the last ones here.
        let mut have = HashSet::new();
        let mut prev = String::new();
        let mut at = end;
        for i in 0..chunks.len() {
            let Some((start, b)) = block_before(&f, at) else { break };
            if i == 0 {
                prev = b.head_hash;
            }
            have.insert(b.head.sha256);
            at = start;
        }
        for c in chunks {
            let sha256 = hash(&c.raw);
            if have.contains(&sha256) {
                skipped += c.rows;
                continue;
            }
            let packed = zstd::bulk::compress(&c.raw, LEVEL)?;
            let head = serde_json::to_vec(&Head {
                agent: agent.clone(),
                day: day.clone(),
                rows: c.rows,
                first_id: c.ids.0,
                last_id: c.ids.1,
                min_ts: c.ts.0,
                max_ts: c.ts.1,
                raw_len: c.raw.len() as u64,
                len: packed.len() as u64,
                sha256,
                prev,
            })?;
            prev = hash(&head);
            let total = 8 + head.len() + packed.len() + 8;
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(MAGIC);
            out.extend_from_slice(&(head.len() as u32).to_le_bytes());
            out.extend_from_slice(&head);
            out.extend_from_slice(&packed);
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(END);
            f.write_all_at(&out, end)?;
            end += total as u64;
            rows += c.rows;
            raw_bytes += c.raw.len() as u64;
            bytes += total as u64;
        }
        f.sync_all()?;
        if let Err(e) = index(&path) {
            eprintln!("{}: not indexed, searches read it in full: {e:?}", path.display());
        }
        sync_dir(&folder)?;
    }
    Ok(serde_json::json!({"rows": rows, "skipped": skipped, "raw_bytes": raw_bytes, "bytes": bytes}))
}

fn sorted(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = fs::read_dir(dir)?.map(|e| e.map(|e| e.path())).collect::<io::Result<Vec<_>>>()?;
    out.sort();
    Ok(out)
}

/// Archive files, oldest day first; one day only when `day` is given.
fn files(dir: &Path, day: Option<&str>) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for folder in sorted(dir)? {
        let name = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if folder.is_dir() && valid_day(&name) && day.map_or(true, |d| d == name) {
            out.extend(sorted(&folder)?.into_iter().filter(|p| p.extension().map_or(false, |e| e == "alog")));
        }
    }
    Ok(out)
}

/// Read every block of a file, checking checksums and the chain, and hand each to `each`.
fn walk(path: &Path, mut each: impl FnMut(&Head, &[u8]) -> io::Result<()>) -> Result<(), Fail> {
    let f = File::open(path)?;
    let end = f.metadata()?.len();
    let (mut at, mut prev) = (0, String::new());
    while at < end {
        let b = block_at(&f, at, end)?;
        if b.head.prev != prev {
            return Err(Fail::Bad(format!("a block before byte {at} was changed or removed")));
        }
        let raw = unpack(&f, &b)?;
        each(&b.head, &raw)?;
        prev = b.head_hash;
        at = b.next;
    }
    Ok(())
}

fn verify(dir: &Path, day: Option<&str>) -> Res<serde_json::Value> {
    let mut counts: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut bad = Vec::new();
    let (mut n, mut rows, mut bytes) = (0u64, 0u64, 0u64);
    for path in files(dir, day)? {
        n += 1;
        bytes += path.metadata()?.len();
        let done = walk(&path, |h, _| {
            rows += h.rows;
            *counts.entry(h.day.clone()).or_default().entry(h.agent.clone()).or_default() += h.rows;
            Ok(())
        });
        if let Err(e) = done {
            let why = match e {
                Fail::Torn => "the file ends inside a block".to_string(),
                Fail::Bad(why) => why,
            };
            let name = path.strip_prefix(dir).unwrap_or(&path).display().to_string();
            bad.push(serde_json::json!({"file": name, "error": why}));
        }
    }
    Ok(serde_json::json!({"files": n, "rows": rows, "bytes": bytes, "bad": bad, "counts": counts}))
}

fn cat(dir: &Path, day: &str, agent: Option<&str>, out: &mut impl Write) -> Res<()> {
    let mut failed = false;
    for path in files(dir, Some(day))? {
        let done = walk(&path, |h, raw| {
            if agent.map_or(true, |a| a == h.agent) { out.write_all(raw) } else { Ok(()) }
        });
        if let Err(e) = done {
            eprintln!("{}: {e:?}", path.display());
            failed = true;
        }
    }
    out.flush()?;
    if failed { Err("some blocks could not be read".into()) } else { Ok(()) }
}

/// The parts of an archived event that a search looks at or shows.
#[derive(Deserialize)]
struct Event {
    id: i64,
    ts: String,
    agent_id: Option<String>,
    source: Option<String>,
    category: Option<String>,
    entity_id: Option<String>,
    raw: Option<String>,
}

impl Event {
    /// ponytail: only A-Z is folded; other letters must be typed as they were logged.
    fn text(&self) -> String {
        let (raw, entity) = (self.raw.as_deref().unwrap_or(""), self.entity_id.as_deref().unwrap_or(""));
        format!("{raw}\n{entity}").to_ascii_lowercase()
    }
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80
}

fn key(word: &[u8]) -> u64 {
    let mut h = word.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3));
    h = (h ^ (h >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ (h >> 29)
}

/// What the index knows about a text: words of 3 characters or more, and four numbers joined by
/// dots, because the numbers of an IPv4 address say little one by one.
fn keys(text: &[u8], out: &mut HashSet<u64>) {
    let mut starts = [0usize; 4];
    let (mut numbers, mut prev_end, mut i) = (0, usize::MAX, 0);
    while i < text.len() {
        if !is_word(text[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && is_word(text[i]) {
            i += 1;
        }
        if i - start >= 3 {
            out.insert(key(&text[start..i]));
        }
        starts = [starts[1], starts[2], starts[3], start];
        let joined = start > 0 && prev_end == start - 1 && text[start - 1] == b'.';
        numbers = match text[start..i].iter().all(|b| b.is_ascii_digit()) {
            true if joined => numbers + 1,
            true => 1,
            false => 0,
        };
        if numbers >= 4 {
            out.insert(key(&text[starts[0]..i]));
        }
        prev_end = i;
    }
}

/// The six bits of a key in a filter of `len` bytes.
fn bits(key: u64, len: usize) -> impl Iterator<Item = (usize, u8)> {
    let (a, b) = (key as u32, (key >> 32) as u32 | 1);
    (0..6u32).map(move |i| {
        let bit = a.wrapping_add(i.wrapping_mul(b)) as usize % (len * 8);
        (bit / 8, 1 << (bit % 8))
    })
}

/// A block as a search sees it; an empty filter means "read it".
struct Part {
    at: u64,
    next: u64,
    min_ts: i64,
    max_ts: i64,
    bloom: Vec<u8>,
}

/// One index entry: "ALX1" | body length u32 | at, next, min_ts, max_ts, filter | checksum | body length u32
fn entry(p: &Part) -> Vec<u8> {
    let mut body = Vec::with_capacity(32 + p.bloom.len());
    for n in [p.at, p.next, p.min_ts as u64, p.max_ts as u64] {
        body.extend_from_slice(&n.to_le_bytes());
    }
    body.extend_from_slice(&p.bloom);
    let len = (body.len() as u32).to_le_bytes();
    [&INDEX[..], &len[..], &body[..], &Sha256::digest(&body)[..8], &len[..]].concat()
}

/// The entry at the start of `data` and its size.
fn parse_entry(data: &[u8]) -> Option<(Part, usize)> {
    let len = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    let body = data.get(8..8 + len)?;
    let sum = data.get(8 + len..16 + len)?;
    if &data[..4] != INDEX || len < 33 || data.len() < len + 20 || &Sha256::digest(body)[..8] != sum {
        return None;
    }
    let n = |i: usize| u64::from_le_bytes(body[i * 8..i * 8 + 8].try_into().unwrap());
    let part = Part { at: n(0), next: n(1), min_ts: n(2) as i64, max_ts: n(3) as i64, bloom: body[32..].to_vec() };
    Some((part, len + 20))
}

/// Valid index entries from the start of the file, and the bytes they take.
fn read_index(path: &Path, end: u64) -> (Vec<Part>, u64) {
    let data = fs::read(path.with_extension("idx")).unwrap_or_default();
    let (mut parts, mut used, mut at) = (Vec::new(), 0, 0);
    while let Some((p, size)) = parse_entry(&data[used..]) {
        if p.at != at || p.next <= at || p.next > end {
            break;
        }
        at = p.next;
        used += size;
        parts.push(p);
    }
    (parts, used as u64)
}

/// Last entry of an index, without reading the rest: (archive offset it covers, index size).
fn index_tail(path: &Path, end: u64) -> Option<(u64, u64)> {
    let f = File::open(path.with_extension("idx")).ok()?;
    let size = f.metadata().ok()?.len();
    let mut len = [0u8; 4];
    f.read_exact_at(&mut len, size.checked_sub(4)?).ok()?;
    let total = u32::from_le_bytes(len) as u64 + 20;
    let mut data = vec![0u8; total.min(size) as usize];
    f.read_exact_at(&mut data, size.checked_sub(total)?).ok()?;
    let (p, _) = parse_entry(&data)?;
    (p.next <= end).then_some((p.next, size))
}

/// Add the blocks that are not in the index yet.
fn index(path: &Path) -> Result<(), Fail> {
    let f = File::open(path)?;
    let end = f.metadata()?.len();
    let (mut at, used) = index_tail(path, end).unwrap_or_else(|| {
        let (parts, used) = read_index(path, end);
        (parts.last().map_or(0, |p| p.next), used)
    });
    if at == end {
        return Ok(());
    }
    let mut out = Vec::new();
    while at < end {
        let b = block_at(&f, at, end)?;
        let mut found = HashSet::new();
        for line in unpack(&f, &b)?.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
            let e: Event = serde_json::from_slice(line).map_err(|e| Fail::Bad(e.to_string()))?;
            keys(e.text().as_bytes(), &mut found);
        }
        let mut bloom = vec![0u8; found.len() * 10 / 8 + 1]; // 10 bits per key: about 1% false hits
        let len = bloom.len();
        for k in found {
            bits(k, len).for_each(|(byte, bit)| bloom[byte] |= bit);
        }
        out.extend(entry(&Part { at, next: b.next, min_ts: b.head.min_ts, max_ts: b.head.max_ts, bloom }));
        at = b.next;
    }
    let idx = create(&path.with_extension("idx"))?;
    idx.set_len(used)?;
    idx.write_all_at(&out, used)?;
    idx.sync_all()?;
    Ok(())
}

/// Blocks of a file; those the index does not cover come from their headers. False: unreadable part.
fn parts(path: &Path) -> io::Result<(Vec<Part>, bool)> {
    let f = File::open(path)?;
    let end = f.metadata()?.len();
    let (mut out, _) = read_index(path, end);
    let mut at = out.last().map_or(0, |p| p.next);
    while at < end {
        match block_at(&f, at, end) {
            Ok(b) => {
                out.push(Part { at, next: b.next, min_ts: b.head.min_ts, max_ts: b.head.max_ts, bloom: Vec::new() });
                at = b.next;
            }
            Err(Fail::Torn) => break, // being written right now
            Err(Fail::Bad(_)) => return Ok((out, false)),
        }
    }
    Ok((out, true))
}

/// Something to look for: whole words, or with a trailing * the start of one.
struct Term {
    text: String,
    open: bool,
}

impl Term {
    fn new(term: &str) -> Term {
        let text = term.to_ascii_lowercase();
        let short = text.trim_end_matches('*');
        Term { open: short.len() < text.len(), text: short.to_string() }
    }

    fn keys(&self, out: &mut HashSet<u64>) {
        let t = self.text.as_bytes();
        // the unfinished last word can be any word in the log, so the index cannot help with it
        let cut = if self.open { t.iter().rposition(|b| !is_word(*b)).map_or(0, |p| p + 1) } else { t.len() };
        keys(&t[..cut], out);
    }

    fn is_in(&self, text: &str) -> bool {
        let (t, all) = (self.text.as_bytes(), text.as_bytes());
        let (Some(first), Some(last)) = (t.first(), t.last()) else { return true };
        let mut from = 0;
        while let Some(p) = text[from..].find(&self.text) {
            let (start, end) = (from + p, from + p + t.len());
            let left = start == 0 || !is_word(*first) || !is_word(all[start - 1]);
            let right = self.open || end == all.len() || !is_word(*last) || !is_word(all[end]);
            if left && right {
                return true;
            }
            from = start + text[start..].chars().next().map_or(1, char::len_utf8);
        }
        false
    }
}

/// `days`: UTC day and its last second, newest first. `before`: (second, id) where the last page ended.
#[derive(Deserialize)]
struct Query {
    days: Vec<(String, i64)>,
    from: i64,
    before: (i64, i64),
    agents: Vec<String>,
    category: String,
    terms: Vec<String>,
    limit: usize,
    seconds: u64,
}

struct Hits<'a> {
    q: &'a Query,
    terms: Vec<Term>,
    rows: BTreeMap<(i64, i64), Event>, // keyed, so an event that is both live and archived counts once
    dropped: bool,
}

impl Hits<'_> {
    fn oldest(&self) -> (i64, i64) {
        self.rows.keys().next().copied().unwrap_or((i64::MIN, 0))
    }

    fn full(&self) -> bool {
        self.rows.len() >= self.q.limit
    }

    fn offer(&mut self, ts: i64, e: Event) {
        let (q, at) = (self.q, (ts, e.id));
        if ts < q.from || at >= q.before || (self.full() && at < self.oldest()) {
            self.dropped |= ts >= q.from && at < q.before;
            return;
        }
        if !q.category.is_empty() && e.category.as_deref() != Some(q.category.as_str()) {
            return;
        }
        let text = e.text();
        if self.terms.iter().all(|t| t.is_in(&text)) {
            self.rows.insert(at, e);
            if self.rows.len() > q.limit {
                self.rows.pop_first();
                self.dropped = true;
            }
        }
    }
}

fn second_of_day(ts: &str) -> Option<i64> {
    let n = |from: usize| ts.get(from..from + 2)?.parse::<i64>().ok();
    Some(n(11)? * 3600 + n(14)? * 60 + n(17)?)
}

/// Newest matches first. `live`: events not archived yet, as "epoch TAB event JSON" lines.
/// `next` in the answer is where the following page starts; everything newer has been searched.
/// ponytail: one thread, one block in memory; add threads when the VM has cores to spare.
fn search(dir: &Path, q: &Query, live: impl BufRead) -> Res<serde_json::Value> {
    let terms: Vec<Term> = q.terms.iter().map(|t| Term::new(t)).collect();
    let mut want = HashSet::new();
    terms.iter().for_each(|t| t.keys(&mut want));
    let names: Vec<String> = q.agents.iter().map(|a| file_name(a)).collect();
    let mut hits = Hits { q, terms, rows: BTreeMap::new(), dropped: false };
    for line in live.lines() {
        let line = line?;
        let (ts, json) = line.split_once('\t').ok_or("bad live row")?;
        hits.offer(ts.parse()?, serde_json::from_str(json)?);
    }
    let started = Instant::now();
    let late = || started.elapsed() >= Duration::from_secs(q.seconds);
    let (mut read, mut skipped, mut unreadable) = (0u64, 0u64, 0u64);
    let mut stopped = None;
    'days: for (day, last) in &q.days {
        if !valid_day(day) || !dir.join(day).is_dir() {
            continue;
        }
        if hits.full() && *last < hits.oldest().0 {
            hits.dropped = true;
            break;
        }
        if read > 0 && late() {
            stopped = Some((*last + 1, 0));
            break;
        }
        let mut todo = Vec::new();
        for path in files(dir, Some(day))? {
            let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
            if !names.is_empty() && !names.iter().any(|n| name == *n || name.starts_with(&format!("{n}.damaged-"))) {
                continue;
            }
            let (found, whole) = parts(&path)?;
            unreadable += !whole as u64;
            for p in found {
                let len = p.bloom.len();
                let maybe = len == 0 || want.iter().all(|k| bits(*k, len).all(|(byte, bit)| p.bloom[byte] & bit != 0));
                if maybe && p.min_ts <= q.before.0 && p.max_ts >= q.from {
                    todo.push((p.max_ts, p.at, path.clone()));
                } else {
                    skipped += 1;
                }
            }
        }
        todo.sort_by_key(|t| Reverse(t.0));
        for (max_ts, at, path) in todo {
            if hits.full() && max_ts < hits.oldest().0 {
                hits.dropped = true;
                break 'days;
            }
            if read > 0 && late() {
                stopped = Some((max_ts + 1, 0));
                break 'days;
            }
            read += 1;
            let raw = File::open(&path).map_err(Fail::from).and_then(|f| {
                let end = f.metadata()?.len();
                unpack(&f, &block_at(&f, at, end)?)
            });
            let Ok(raw) = raw else {
                unreadable += 1;
                continue;
            };
            for line in raw.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
                let Ok(e) = serde_json::from_slice::<Event>(line) else { continue };
                if let Some(s) = second_of_day(&e.ts) {
                    hits.offer(last - 86_399 + s, e);
                }
            }
        }
    }
    let full = hits.dropped.then(|| hits.oldest());
    // Out of time: keep only what is newer than the point reached, the next page goes on from there.
    // When not even one second was finished there is no such point, and the answer stays partial.
    let reached = stopped.filter(|s| *s < q.before);
    if let Some(s) = reached {
        hits.rows.retain(|at, _| *at >= s);
    }
    let next = if stopped.is_some() && reached.is_none() { None } else { reached.max(full) };
    let rows: Vec<_> = hits.rows.into_iter().rev().map(|((ts, id), e)| {
        serde_json::json!({"ts": ts, "id": id, "agent_id": e.agent_id, "source": e.source,
                           "category": e.category, "entity_id": e.entity_id, "raw": e.raw})
    }).collect();
    Ok(serde_json::json!({"rows": rows, "next": next, "timed_out": stopped.is_some(),
                          "read": read, "skipped": skipped, "unreadable": unreadable}))
}

fn run() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["append", dir] => println!("{}", append(Path::new(dir), io::stdin().lock())?),
        ["verify", dir] => println!("{}", verify(Path::new(dir), None)?),
        ["verify", dir, day] => println!("{}", verify(Path::new(dir), Some(day))?),
        ["cat", dir, day] => cat(Path::new(dir), day, None, &mut io::stdout().lock())?,
        ["cat", dir, day, agent] => cat(Path::new(dir), day, Some(agent), &mut io::stdout().lock())?,
        ["index", dir] => {
            for path in files(Path::new(dir), None)? {
                if let Err(e) = index(&path) {
                    eprintln!("{}: not indexed: {e:?}", path.display());
                }
            }
        }
        ["search", dir, query] => {
            println!("{}", search(Path::new(dir), &serde_json::from_str(query)?, io::stdin().lock())?)
        }
        _ => {
            return Err("usage: alderson-logs append DIR | verify DIR [DAY] | cat DIR DAY [AGENT] | index DIR | search DIR QUERY".into())
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("alderson-logs: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("alderson-logs-{name}-{}", now()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn batch(ids: std::ops::Range<i64>, agent: &str) -> Vec<u8> {
        ids.map(|i| format!("2026-12-30\t{}\t{i}\t{agent}\t{{\"id\":{i},\"ts\":\"2026-12-30T00:16:40+00:00\",\"raw\":\"a \\\\\"b\\\\\" c\"}}\n", 1000 + i))
            .collect::<String>()
            .into_bytes()
    }

    fn rows(dir: &Path) -> (u64, usize) {
        let v = verify(dir, None).unwrap();
        (v["rows"].as_u64().unwrap(), v["bad"].as_array().unwrap().len())
    }

    #[test]
    fn round_trip_and_resend() {
        let dir = folder("round");
        append(&dir, &batch(1..100, "web-1")[..]).unwrap();
        append(&dir, &batch(100..200, "web-1")[..]).unwrap();
        append(&dir, &batch(200..210, "../x")[..]).unwrap();
        let again = append(&dir, &batch(100..200, "web-1")[..]).unwrap();
        assert_eq!((again["rows"].as_u64(), again["skipped"].as_u64()), (Some(0), Some(100)));
        // the same ids with other content are new events (a database restored from a backup)
        append(&dir, String::from_utf8(batch(100..101, "web-1")).unwrap().replace("a ", "z ").as_bytes()).unwrap();
        assert_eq!(rows(&dir), (210, 0));
        let mut out = Vec::new();
        cat(&dir, "2026-12-30", Some("../x"), &mut out).unwrap();
        let first: serde_json::Value = serde_json::from_slice(out.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!((first["id"].as_i64(), first["raw"].as_str()), (Some(200), Some("a \"b\" c")));
        assert!(dir.join("2026-12-30/%2E.%2Fx.alog").exists());
    }

    #[test]
    fn unfinished_write_is_repaired_and_kept() {
        let dir = folder("torn");
        append(&dir, &batch(1..50, "a")[..]).unwrap();
        let path = dir.join("2026-12-30/a.alog");
        let good = fs::metadata(&path).unwrap().len();
        append(&dir, &batch(50..90, "a")[..]).unwrap();
        create(&path).unwrap().set_len(good + 30).unwrap();
        assert_eq!(rows(&dir), (49, 1));
        append(&dir, &batch(50..90, "a")[..]).unwrap();
        assert_eq!(rows(&dir), (89, 0));
        assert_eq!(fs::read_dir(dir.join("2026-12-30")).unwrap().count(), 3); // archive, index and the 30 bytes
    }

    const DAY: i64 = 1_798_588_800; // 2026-12-30 00:00 UTC

    fn log(id: i64, raw: &str) -> String {
        let (ts, clock) = (DAY + id, format!("{:02}:{:02}:{:02}", id / 3600, id / 60 % 60, id % 60));
        let event = serde_json::json!({"id": id, "ts": format!("2026-12-30T{clock}+00:00"), "category": "auth", "raw": raw});
        format!("2026-12-30\t{ts}\t{id}\tweb-1\t{event}\n")
    }

    fn ask(dir: &Path, terms: &[&str], limit: usize, before: (i64, i64)) -> serde_json::Value {
        let q = Query {
            days: vec![("2026-12-30".into(), DAY + 86_399)], from: DAY, before, agents: vec!["web-1".into()],
            category: "auth".into(), terms: terms.iter().map(|t| t.to_string()).collect(), limit, seconds: 60,
        };
        search(dir, &q, &b""[..]).unwrap()
    }

    fn ids(v: &serde_json::Value) -> Vec<i64> {
        v["rows"].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect()
    }

    #[test]
    fn search_finds_words_and_skips_blocks() {
        let dir = folder("search");
        let end = (i64::MAX, 0);
        for (id, raw) in [(1, "Failed password for Root from 10.0.0.1 port 22"), (2, "ok from 10.0.0.15"),
                          (3, "open /etc/passwd by root"), (4, "nothing here")] {
            append(&dir, log(id, raw).as_bytes()).unwrap();
        }
        let v = ask(&dir, &["10.0.0.1"], 10, end);
        assert_eq!((ids(&v), v["skipped"].as_u64()), (vec![1], Some(3)));
        assert_eq!(ids(&ask(&dir, &["10.0.0.1*"], 10, end)), [2, 1]);
        assert_eq!(ids(&ask(&dir, &["ROOT"], 10, end)), [3, 1]);
        assert_eq!(ids(&ask(&dir, &["/etc/passwd"], 10, end)), [3]);
        assert_eq!(ids(&ask(&dir, &["failed password", "pass*", "0.0.1"], 10, end)), [1]);
        assert!(ids(&ask(&dir, &["pass"], 10, end)).is_empty());
        // pages: nothing twice, nothing lost
        let first = ask(&dir, &[], 3, end);
        let next: (i64, i64) = serde_json::from_value(first["next"].clone()).unwrap();
        let second = ask(&dir, &[], 3, next);
        assert_eq!((ids(&first), ids(&second)), (vec![4, 3, 2], vec![1]));
        assert!(second["next"].is_null());
        // without an index, or with a damaged one, the answer is the same
        let idx = dir.join("2026-12-30/web-1.idx");
        let mut data = fs::read(&idx).unwrap();
        data[40] ^= 1;
        fs::write(&idx, data).unwrap();
        assert_eq!(ids(&ask(&dir, &["10.0.0.1"], 10, end)), [1]);
        drop_index(&dir.join("2026-12-30/web-1.alog")).unwrap();
        assert_eq!(ids(&ask(&dir, &["10.0.0.1"], 10, end)), [1]);
        // and the next write makes it again
        append(&dir, log(5, "bye").as_bytes()).unwrap();
        assert_eq!(ask(&dir, &["10.0.0.1"], 10, end)["skipped"].as_u64(), Some(4));
    }

    #[test]
    fn damage_and_removal_are_found() {
        let dir = folder("bad");
        for i in 0..3 {
            append(&dir, &batch(i * 10..i * 10 + 10, "a")[..]).unwrap();
        }
        let path = dir.join("2026-12-30/a.alog");
        let whole = fs::read(&path).unwrap();
        let f = File::open(&path).unwrap();
        let end = whole.len() as u64;
        let first = block_at(&f, 0, end).unwrap();
        let second = block_at(&f, first.next, end).unwrap();
        let mut cut = whole[..first.next as usize].to_vec();
        cut.extend_from_slice(&whole[second.next as usize..]);
        fs::write(&path, cut).unwrap();
        assert_eq!(rows(&dir), (10, 1));
        let mut flipped = whole.clone();
        flipped[second.data_at as usize + 12] ^= 1;
        fs::write(&path, flipped).unwrap();
        assert_eq!(rows(&dir), (10, 1));
        // a broken end is set aside, never overwritten
        let mut broken = whole.clone();
        *broken.last_mut().unwrap() = 0;
        fs::write(&path, &broken).unwrap();
        append(&dir, &batch(30..40, "a")[..]).unwrap();
        assert_eq!(rows(&dir), (30, 1));
    }
}
