//! Append-only log archive: DIR/YYYY-MM-DD/<agent>.alog, one file per UTC day and agent.
//!
//! A file is a sequence of blocks:
//!   "ALG1" | header length u32 LE | header JSON | zstd data | block length u32 LE | "1GLA"
//! The data is JSON lines, one per event. The header carries the SHA-256 of the unpacked data
//! and of the previous header, so an edited or removed block shows up in `verify`.
//! Nothing here deletes: a half-written tail is copied aside before the file is repaired.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"ALG1";
const END: &[u8; 4] = b"1GLA";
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
                return Ok((f, at));
            }
            Err(Fail::Bad(why)) => {
                let aside = path.with_extension(format!("damaged-{}.alog", now()));
                eprintln!("{}: {why}; kept as {}", path.display(), aside.display());
                fs::rename(path, aside)?;
                return Ok((create(path)?, 0));
            }
        }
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

fn run() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["append", dir] => println!("{}", append(Path::new(dir), io::stdin().lock())?),
        ["verify", dir] => println!("{}", verify(Path::new(dir), None)?),
        ["verify", dir, day] => println!("{}", verify(Path::new(dir), Some(day))?),
        ["cat", dir, day] => cat(Path::new(dir), day, None, &mut io::stdout().lock())?,
        ["cat", dir, day, agent] => cat(Path::new(dir), day, Some(agent), &mut io::stdout().lock())?,
        _ => return Err("usage: alderson-logs append DIR | verify DIR [DAY] | cat DIR DAY [AGENT]".into()),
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
        ids.map(|i| format!("2026-12-30\t{}\t{i}\t{agent}\t{{\"id\":{i},\"raw\":\"a \\\\\"b\\\\\" c\"}}\n", 1000 + i))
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
        assert_eq!(fs::read_dir(dir.join("2026-12-30")).unwrap().count(), 2); // the 30 bytes are kept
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
