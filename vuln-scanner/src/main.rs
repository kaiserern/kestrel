//! alderson-vuln: lightweight OS package vulnerability scanner used by the
//! Alderson Fleet agent. Reads the host's package database and a compact
//! per-distro vulnerability feed produced by the feed-builder tool, and emits
//! findings in the same shape the agent reports for trivy scans.
//!
//! Usage:
//!   alderson-vuln scan --root / --feed-dir /var/lib/alderson-fleet/feeds
//!   alderson-vuln info --root / --feed-dir /var/lib/alderson-fleet/feeds

mod os;
mod pkg;
mod ver;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Deserialize, Debug)]
struct Manifest {
    #[allow(dead_code)]
    schema: u32,
    feeds: Vec<FeedMeta>,
}

#[derive(Deserialize, Debug, Clone)]
struct FeedMeta {
    bucket: String,
    #[allow(dead_code)]
    name: String,
    engine: String,
    file: String,
    #[allow(dead_code)]
    sha256: String,
    #[allow(dead_code)]
    size: usize,
}

#[derive(Deserialize, Debug)]
struct Feed {
    #[allow(dead_code)]
    schema: u32,
    bucket: String,
    engine: String,
    #[allow(dead_code)]
    release: Option<String>,
    pkgs: HashMap<String, Vec<Entry>>,
    #[serde(default)]
    vulns: HashMap<String, VulnInfo>,
}

#[derive(Deserialize, Debug, Clone)]
struct Entry {
    i: String,
    #[serde(default)]
    f: String,
    #[serde(default)]
    a: Vec<String>,
    #[serde(default)]
    s: u8,
    #[serde(default)]
    st: u8,
    #[serde(default)]
    av: String,
}

#[derive(Deserialize, Debug)]
struct VulnInfo {
    #[serde(default)]
    s: String,
    #[serde(default)]
    t: String,
    #[serde(default)]
    c: f64,
}

#[derive(Serialize, Debug, Clone)]
struct Finding {
    cve_id: String,
    package: String,
    installed_version: String,
    fixed_version: String,
    severity: String,
    cvss: Option<f64>,
    title: String,
    scanner: String,
}

#[derive(Serialize)]
struct Output {
    schema: u32,
    bucket: String,
    engine: String,
    family: String,
    version: String,
    packages: usize,
    findings: Vec<Finding>,
}

const SEVERITIES: [&str; 5] = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

fn rank_name(rank: u8) -> &'static str {
    SEVERITIES.get(rank as usize).copied().unwrap_or("UNKNOWN")
}

fn severity_of(e: &Entry, vuln: Option<&VulnInfo>) -> String {
    if e.s > 0 {
        return rank_name(e.s).to_string();
    }
    match vuln {
        Some(v) if !v.s.is_empty() => v.s.to_uppercase(),
        _ => "UNKNOWN".to_string(),
    }
}

fn modular_name(name: &str, label: &str) -> String {
    // nodejs:12:8030020201124152102:229f0a1c + npm -> nodejs:12::npm
    if label.is_empty() {
        return name.to_string();
    }
    let mut count = 0;
    for (i, ch) in label.chars().enumerate() {
        if ch == ':' {
            count += 1;
        }
        if count == 2 {
            return format!("{}::{}", &label[..i], name);
        }
    }
    name.to_string()
}

/// Oracle package flavour: FIPS builds (release ends _fips) and ksplice
/// kernels (a dot separated segment starting with "ksplice").
fn oracle_flavor(v: &str) -> u8 {
    let l = v.to_lowercase();
    if l.ends_with("_fips") {
        return 2;
    }
    for seg in l.split('.') {
        if seg.starts_with("ksplice") {
            return 1;
        }
    }
    0
}

fn load_feed(feed_dir: &str, bucket: &str) -> Result<(FeedMeta, Feed), String> {
    let man_path = PathBuf::from(feed_dir).join("manifest.json");
    let raw = std::fs::read_to_string(&man_path).map_err(|e| format!("manifest: {}", e))?;
    let man: Manifest = serde_json::from_str(&raw).map_err(|e| format!("manifest json: {}", e))?;
    let meta = man
        .feeds
        .into_iter()
        .find(|m| m.bucket == bucket)
        .ok_or_else(|| format!("no feed for bucket {:?}", bucket))?;
    let path = PathBuf::from(feed_dir).join(&meta.file);
    let file = File::open(&path).map_err(|e| format!("feed {}: {}", path.display(), e))?;
    let reader = GzDecoder::new(BufReader::new(file));
    let feed: Feed = serde_json::from_reader(reader).map_err(|e| format!("feed json: {}", e))?;
    Ok((meta, feed))
}

fn make_finding(e: &Entry, pkg: &pkg::Package, installed: &str, fixed: &str, feed: &Feed) -> Finding {
    let vuln = feed.vulns.get(&e.i);
    Finding {
        cve_id: e.i.clone(),
        package: pkg.name.clone(),
        installed_version: installed.to_string(),
        fixed_version: fixed.to_string(),
        severity: severity_of(e, vuln),
        cvss: vuln.and_then(|v| if v.c > 0.0 { Some(v.c) } else { None }),
        title: vuln.map(|v| v.t.clone()).unwrap_or_default(),
        scanner: "alderson-vuln".to_string(),
    }
}

fn entries<'a>(feed: &'a Feed, key: &str) -> &'a [Entry] {
    feed.pkgs.get(key).map(|v| v.as_slice()).unwrap_or(&[])
}

fn scan_engine(engine: &str, feed: &Feed, pkgs: &[pkg::Package]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    match engine {
        // Debian family (also Debian, Ubuntu, Echo): lookup by source package,
        // compare the source version, unfixed advisories (empty FixedVersion) count.
        "deb" | "echo" => {
            for p in pkgs {
                for e in entries(feed, &p.src_name) {
                    let hit = if e.f.is_empty() {
                        true
                    } else {
                        ver::deb_cmp(&p.src_version, &e.f) < 0
                    };
                    if hit {
                        out.push(make_finding(e, p, &p.version, &e.f, feed));
                    }
                }
            }
        }
        // Alpine: lookup by origin (source) name, apk version compare, unfixed
        // advisories count, optional AffectedVersion lower bound.
        "apk" => {
            for p in pkgs {
                if !ver::apk_valid(&p.src_version) {
                    continue;
                }
                for e in entries(feed, &p.src_name) {
                    if !e.av.is_empty() && ver::apk_cmp(&e.av, &p.src_version) > 0 {
                        continue;
                    }
                    let hit = if e.f.is_empty() {
                        true
                    } else if !ver::apk_valid(&e.f) {
                        false
                    } else {
                        ver::apk_cmp(&p.src_version, &e.f) < 0
                    };
                    if hit {
                        out.push(make_finding(e, p, &p.version, &e.f, feed));
                    }
                }
            }
        }
        // Wolfi / Chainguard / MinimOS: apk versions, fixed advisories only.
        "apk-fixed" => {
            for p in pkgs {
                if !ver::apk_valid(&p.version) {
                    continue;
                }
                for e in entries(feed, &p.src_name) {
                    if e.f.is_empty() || !ver::apk_valid(&e.f) {
                        continue;
                    }
                    if ver::apk_cmp(&p.version, &e.f) < 0 {
                        out.push(make_finding(e, p, &p.version, &e.f, feed));
                    }
                }
            }
        }
        "rocky" | "alma" | "oracle" | "photon" | "suse" | "bottlerocket" => {
            for p in pkgs {
                let lookup = match engine {
                    "photon" => p.src_name.clone(),
                    "rocky" | "alma" => modular_name(&p.name, &p.modularity),
                    _ => p.name.clone(),
                };
                if engine == "alma"
                    && p.release.contains(".module_el")
                    && p.modularity.is_empty()
                {
                    continue; // Alma modular bug workaround, mirrors trivy
                }
                for e in entries(feed, &lookup) {
                    match engine {
                        "rocky" => {
                            if !e.a.is_empty() && !e.a.iter().any(|a| a == &p.arch) {
                                continue;
                            }
                        }
                        "oracle" => {
                            if !e.a.is_empty() && !e.a.iter().any(|a| a == &p.arch) {
                                continue;
                            }
                            if oracle_flavor(&e.f) != oracle_flavor(&p.release) {
                                continue;
                            }
                        }
                        _ => {}
                    }
                    if ver::rpm_cmp(&p.version, &e.f) < 0 {
                        let fixed = match engine {
                            "rocky" | "alma" => ver::RpmVer::parse(&e.f).normalized(),
                            _ => e.f.clone(),
                        };
                        out.push(make_finding(e, p, &p.version, &fixed, feed));
                    }
                }
            }
        }
        // Amazon Linux compares with Debian version semantics in Trivy.
        "amazon" => {
            for p in pkgs {
                for e in entries(feed, &p.name) {
                    if e.f.is_empty() {
                        continue;
                    }
                    if ver::deb_cmp(&p.version, &e.f) < 0 {
                        out.push(make_finding(e, p, &p.version, &e.f, feed));
                    }
                }
            }
        }
        // Azure Linux / CBL-Mariner: source package lookups, rpm compare,
        // unfixed advisories are reported, patched fixed version is normalised.
        "azure" => {
            for p in pkgs {
                for e in entries(feed, &p.src_name) {
                    if e.f.is_empty() {
                        out.push(make_finding(e, p, &p.version, "", feed));
                        continue;
                    }
                    if ver::rpm_cmp(&p.src_version, &e.f) < 0 {
                        let fixed = ver::RpmVer::parse(&e.f).normalized();
                        out.push(make_finding(e, p, &p.version, &fixed, feed));
                    }
                }
            }
        }
        // Red Hat / CentOS: Red Hat advisory entries, arch filter, one (latest
        // fixed) entry per CVE, unfixed reported.
        "redhat" => {
            for p in pkgs {
                let lookup = modular_name(&p.name, &p.modularity);
                let mut uniq: HashMap<String, Entry> = HashMap::new();
                for e in entries(feed, &lookup) {
                    if !e.a.is_empty() && p.arch != "noarch" && !e.a.iter().any(|a| a == &p.arch) {
                        continue;
                    }
                    match uniq.get(&e.i) {
                        Some(cur) => {
                            if ver::rpm_cmp(&cur.f, &e.f) < 0 {
                                uniq.insert(e.i.clone(), e.clone());
                            }
                        }
                        None => {
                            uniq.insert(e.i.clone(), e.clone());
                        }
                    }
                }
                for e in uniq.values() {
                    if e.f.is_empty() || ver::rpm_cmp(&p.version, &e.f) < 0 {
                        let fixed = ver::RpmVer::parse(&e.f).normalized();
                        out.push(make_finding(e, p, &p.version, &fixed, feed));
                    }
                }
            }
        }
        _ => {}
    }
    out.sort_by(|a, b| {
        (a.cve_id.as_str(), a.package.as_str(), a.installed_version.as_str())
            .cmp(&(b.cve_id.as_str(), b.package.as_str(), b.installed_version.as_str()))
    });
    out
}

fn read_packages(engine: &str, root: &str) -> Option<Vec<pkg::Package>> {
    match engine {
        "deb" | "echo" => pkg::read_dpkg(root),
        "apk" | "apk-fixed" => pkg::read_apk(root),
        "rocky" | "alma" | "oracle" | "photon" | "suse" | "amazon" | "azure" | "redhat" | "bottlerocket" => {
            pkg::read_rpm(root)
        }
        _ => None,
    }
}

fn parse_args() -> (String, String, String) {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).cloned().unwrap_or_else(|| "scan".to_string());
    let mut root = "/".to_string();
    let mut feed_dir = "/var/lib/alderson-fleet/feeds".to_string();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                if i + 1 < args.len() {
                    root = args[i + 1].clone();
                    i += 1;
                }
            }
            "--feed-dir" => {
                if i + 1 < args.len() {
                    feed_dir = args[i + 1].clone();
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    (cmd, root, feed_dir)
}

fn main() -> ExitCode {
    let (cmd, root, feed_dir) = parse_args();
    let info = match os::detect(&root) {
        Some(i) => i,
        None => {
            eprintln!("unsupported OS: no os-release mapping");
            return ExitCode::from(2);
        }
    };
    if cmd == "detect" {
        println!("{}", serde_json::json!({"bucket": info.bucket, "family": info.family, "version": info.version}));
        return ExitCode::SUCCESS;
    }
    if info.family == "coreos" {
        println!("{}", serde_json::json!({"schema": 1, "bucket": info.bucket, "engine": "none", "family": info.family,
            "version": info.version, "packages": 0, "findings": []}));
        return ExitCode::SUCCESS;
    }
    let (meta, feed) = match load_feed(&feed_dir, &info.bucket) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(2);
        }
    };
    let engine = if meta.engine.is_empty() { feed.engine.clone() } else { meta.engine.clone() };
    let pkgs = match read_packages(&engine, &root) {
        Some(p) => p,
        None => {
            eprintln!("no package database found for {} under {}", engine, root);
            return ExitCode::from(3);
        }
    };
    if cmd == "info" {
        println!(
            "{}",
            serde_json::json!({"bucket": info.bucket, "engine": engine, "packages": pkgs.len(), "root": root})
        );
        return ExitCode::SUCCESS;
    }
    let findings = scan_engine(&engine, &feed, &pkgs);
    let out = Output {
        schema: 1,
        bucket: info.bucket,
        engine,
        family: info.family,
        version: info.version,
        packages: pkgs.len(),
        findings,
    };
    println!("{}", serde_json::to_string(&out).unwrap_or_default());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modular_names() {
        assert_eq!(modular_name("npm", "nodejs:12:8030020201124152102:229f0a1c"), "nodejs:12::npm");
        assert_eq!(modular_name("bash", ""), "bash");
        assert_eq!(modular_name("pkg", "no:colons"), "pkg");
    }

    #[test]
    fn oracle_flavors() {
        assert_eq!(oracle_flavor("2.1.3-4.el9_1"), 0);
        assert_eq!(oracle_flavor("1.0-1_fips"), 2);
        assert_eq!(oracle_flavor("4.18.0-1.ksplice1.el9"), 1);
        assert_eq!(oracle_flavor("4.18.0-1.el9.ksplice2"), 1);
    }
}
