//! Installed package readers: dpkg status, apk installed db and rpm (via the
//! rpm CLI on the host, so every rpm backend sqlite/ndb/bdb works).

use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub arch: String,
    /// Human version used for output (trivy's FormatVersion).
    pub version: String,
    /// Source package name.
    pub src_name: String,
    /// Source version used for matching (trivy's FormatSrcVersion).
    pub src_version: String,
    /// rpm binary release (used by the Oracle flavor check).
    pub release: String,
    pub modularity: String,
}

fn read_file(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn os_release_candidates(root: &str) -> Vec<String> {
    let base = root.trim_end_matches('/');
    vec![
        format!("{}/etc/os-release", base),
        format!("{}/usr/lib/os-release", base),
        format!("{}/x86_64-bottlerocket-linux-gnu/sys-root/usr/lib/os-release", base),
        format!("{}/aarch64-bottlerocket-linux-gnu/sys-root/usr/lib/os-release", base),
    ]
}

/// Reads and parses os-release (KEY=VALUE with optional quotes).
pub fn read_os_release(root: &str) -> Option<std::collections::HashMap<String, String>> {
    let text = os_release_candidates(root).into_iter().find_map(|p| read_file(Path::new(&p)))?;
    let mut out = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            out.insert(k.trim().to_string(), v);
        }
    }
    Some(out)
}

pub fn read_system_release(root: &str) -> Option<String> {
    let base = root.trim_end_matches('/');
    for rel in ["etc/system-release", "usr/lib/system-release"] {
        if let Some(text) = read_file(Path::new(&format!("{}/{}", base, rel))) {
            return Some(text);
        }
    }
    None
}

// ---------------------------------------------------------------- dpkg

pub fn read_dpkg(root: &str) -> Option<Vec<Package>> {
    let base = root.trim_end_matches('/');
    let text = read_file(Path::new(&format!("{}/var/lib/dpkg/status", base)))?;
    let mut out = Vec::new();
    let mut cur: Option<Package> = None;
    let mut installed = false;
    let mut flush = |p: Option<Package>, installed: bool, out: &mut Vec<Package>| {
        if installed {
            if let Some(p) = p {
                out.push(p);
            }
        }
    };
    for line in text.lines() {
        if line.is_empty() {
            flush(cur.take(), installed, &mut out);
            installed = false;
            continue;
        }
        if line.starts_with(' ') {
            continue;
        }
        let Some((key, value)) = line.split_once(": ") else { continue };
        match key {
            "Package" => {
                let mut p = cur.take().unwrap_or(Package {
                    name: String::new(),
                    arch: String::new(),
                    version: String::new(),
                    src_name: String::new(),
                    src_version: String::new(),
                    release: String::new(),
                    modularity: String::new(),
                });
                p.name = value.to_string();
                cur = Some(p);
            }
            "Status" => {
                installed = value.ends_with(" installed");
            }
            "Version" => {
                if let Some(p) = cur.as_mut() {
                    p.version = value.to_string();
                }
            }
            "Architecture" => {
                if let Some(p) = cur.as_mut() {
                    p.arch = value.to_string();
                }
            }
            "Source" => {
                if let Some(p) = cur.as_mut() {
                    if let Some(i) = value.find(" (") {
                        p.src_name = value[..i].to_string();
                        p.src_version = value[i + 2..].trim_end_matches(')').to_string();
                    } else {
                        p.src_name = value.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    flush(cur.take(), installed, &mut out);
    for p in out.iter_mut() {
        if p.src_name.is_empty() {
            p.src_name = p.name.clone();
        }
        if p.src_version.is_empty() {
            p.src_version = p.version.clone();
        }
    }
    Some(out)
}

// ---------------------------------------------------------------- apk

pub fn read_apk(root: &str) -> Option<Vec<Package>> {
    let base = root.trim_end_matches('/');
    let text = read_file(Path::new(&format!("{}/lib/apk/db/installed", base)))?;
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut arch = String::new();
    let mut origin = String::new();
    for line in text.lines() {
        if line.is_empty() {
            if !name.is_empty() && !version.is_empty() {
                let src = if origin.is_empty() { name.clone() } else { origin.clone() };
                out.push(Package {
                    name: name.clone(),
                    arch: arch.clone(),
                    src_name: src,
                    src_version: version.clone(),
                    version: version.clone(),
                    release: String::new(),
                    modularity: String::new(),
                });
            }
            name.clear();
            version.clear();
            arch.clear();
            origin.clear();
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' {
            continue;
        }
        match bytes[0] {
            b'P' => name = line[2..].to_string(),
            b'V' => version = line[2..].to_string(),
            b'A' => arch = line[2..].to_string(),
            b'o' => origin = line[2..].to_string(),
            _ => {}
        }
    }
    if !name.is_empty() && !version.is_empty() {
        let src = if origin.is_empty() { name.clone() } else { origin.clone() };
        out.push(Package {
            name,
            arch,
            src_name: src,
            src_version: version.clone(),
            version,
            release: String::new(),
            modularity: String::new(),
        });
    }
    Some(out)
}

// ---------------------------------------------------------------- rpm

/// Candidate rpm database directories, largest database file first. Images can
/// carry an empty stub database next to the real one (see Oracle Linux 9), so
/// the reader tries each candidate until one yields packages.
fn find_rpm_dbpaths(root: &str) -> Vec<String> {
    let base = root.trim_end_matches('/');
    let mut out: Vec<(u64, String)> = Vec::new();
    for rel in ["usr/lib/sysimage/rpm", "var/lib/rpm", "usr/share/rpm"] {
        let p = format!("{}/{}", base, rel);
        let mut size = 0u64;
        for f in ["rpmdb.sqlite", "Packages.db", "Packages"] {
            if let Ok(meta) = std::fs::metadata(format!("{}/{}", p, f)) {
                if meta.is_file() {
                    size = size.max(meta.len());
                }
            }
        }
        if size > 0 {
            out.push((size, p));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().map(|(_, p)| p).collect()
}

fn split_sourcerpm(rpm: &str) -> (String, String, String) {
    let f = rpm.trim_end_matches(".rpm");
    let Some((nvr, _arch)) = f.rsplit_once('.') else { return (rpm.to_string(), String::new(), String::new()) };
    let Some((nv, rel)) = nvr.rsplit_once('-') else { return (rpm.to_string(), String::new(), String::new()) };
    let Some((name, ver)) = nv.rsplit_once('-') else { return (rpm.to_string(), String::new(), String::new()) };
    (name.to_string(), ver.to_string(), rel.to_string())
}

fn format_version(epoch: i64, ver: &str, rel: &str) -> String {
    let mut s = String::new();
    if epoch > 0 {
        s.push_str(&format!("{}:", epoch));
    }
    s.push_str(ver);
    if !rel.is_empty() {
        s.push('-');
        s.push_str(rel);
    }
    s
}

pub fn read_rpm(root: &str) -> Option<Vec<Package>> {
    let dbpaths = find_rpm_dbpaths(root);
    if dbpaths.is_empty() {
        return None;
    }
    let fmts = [
        "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n",
        "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n",
    ];
    let mut stdout = None;
    for dbpath in &dbpaths {
        for fmt in fmts {
            if let Ok(out) = Command::new("rpm").args(["--dbpath", dbpath, "-qa", "--qf", fmt]).output() {
                if out.status.success() && !out.stdout.is_empty() {
                    stdout = Some(String::from_utf8_lossy(&out.stdout).to_string());
                    break;
                }
            }
        }
        if stdout.is_some() {
            break;
        }
    }
    let stdout = stdout?;
    let mut pkgs = Vec::with_capacity(1024);
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 || cols[0].is_empty() {
            continue;
        }
        let epoch: i64 = cols[1].trim().parse().unwrap_or(0);
        let name = cols[0].to_string();
        let ver = cols[2].to_string();
        let rel = cols[3].to_string();
        let mut arch = cols[4].to_string();
        if arch.is_empty() || arch == "(none)" {
            arch = "None".to_string();
        }
        let srpm = cols[5];
        let mut modularity = String::new();
        if cols.len() > 6 {
            let m = cols[6];
            if m != "(none)" {
                modularity = m.to_string();
            }
        }
        let (src_name, src_ver, src_rel) = if srpm.is_empty() || srpm == "(none)" {
            (name.clone(), ver.clone(), rel.clone())
        } else {
            let (n, v, r) = split_sourcerpm(srpm);
            if n.is_empty() {
                (name.clone(), ver.clone(), rel.clone())
            } else {
                (n, v, r)
            }
        };
        pkgs.push(Package {
            name,
            arch,
            version: format_version(epoch, &ver, &rel),
            src_name,
            // trivy uses the binary epoch as source epoch
            src_version: format_version(epoch, &src_ver, &src_rel),
            release: rel,
            modularity,
        });
    }
    Some(pkgs)
}
