//! OS detection mirroring Trivy's release.go + amazonlinux analyzer.

use crate::pkg::{read_os_release, read_system_release};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct OsInfo {
    /// Canonical feed bucket key, e.g. "ubuntu 24.04", "red hat 9".
    pub bucket: String,
    pub family: String,
    pub version: String,
}

fn major(v: &str) -> String {
    v.split('.').next().unwrap_or(v).to_string()
}

fn minor(v: &str) -> String {
    let mut parts = v.split('.');
    let a = parts.next().unwrap_or(v);
    match parts.next() {
        Some(b) => format!("{}.{}", a, b),
        None => v.to_string(),
    }
}

pub fn detect(root: &str) -> Option<OsInfo> {
    // Amazon Linux images ship /etc/system-release or /usr/lib/system-release and their
    // os-release ID is "amzn" which the generic mapping does not know.
    if let Some(text) = read_system_release(root) {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if line.starts_with("Amazon Linux release 2") {
                if fields.len() < 5 {
                    continue;
                }
                let joined = fields[3..].join(" ");
                return Some(amazon_info(&joined));
            } else if line.starts_with("Amazon Linux") {
                if fields.len() < 3 {
                    continue;
                }
                let joined = fields[2..].join(" ");
                return Some(amazon_info(&joined));
            }
        }
    }
    let rel = read_os_release(root)?;
    let id = rel.get("ID").map(|s| s.to_lowercase()).unwrap_or_default();
    let version_id = rel.get("VERSION_ID").cloned().unwrap_or_default();
    let name = rel.get("NAME").cloned().unwrap_or_default();
    if version_id.is_empty() && id != "wolfi" && id != "chainguard" && id != "minimos"
        && id != "echo" && id != "opensuse-tumbleweed" && id != "bottlerocket"
    {
        return None;
    }
    let info = match id.as_str() {
        "rhel" | "centos" | "centos-stream" => OsInfo {
            bucket: format!("red hat {}", major(&version_id)),
            family: "redhat".into(),
            version: version_id.clone(),
        },
        "rocky" => OsInfo { bucket: format!("rocky {}", major(&version_id)), family: "rocky".into(), version: version_id.clone() },
        "almalinux" => OsInfo { bucket: format!("alma {}", major(&version_id)), family: "alma".into(), version: version_id.clone() },
        "ol" => OsInfo { bucket: format!("Oracle Linux {}", major(&version_id)), family: "oracle".into(), version: version_id.clone() },
        "ubuntu" => {
            let rel = ubuntu_release(root, &version_id);
            OsInfo { bucket: format!("ubuntu {}", rel), family: "ubuntu".into(), version: version_id.clone() }
        }
        "debian" => OsInfo { bucket: format!("debian {}", major(&version_id)), family: "debian".into(), version: version_id.clone() },
        "alpine" => OsInfo { bucket: format!("alpine {}", minor(&version_id)), family: "alpine".into(), version: version_id.clone() },
        "wolfi" => OsInfo { bucket: "wolfi".into(), family: "wolfi".into(), version: version_id.clone() },
        "chainguard" => OsInfo { bucket: "chainguard".into(), family: "chainguard".into(), version: version_id.clone() },
        "minimos" => OsInfo { bucket: "minimos".into(), family: "minimos".into(), version: version_id.clone() },
        "echo" => OsInfo { bucket: "echo".into(), family: "echo".into(), version: version_id.clone() },
        "azurelinux" => OsInfo { bucket: format!("Azure Linux {}", minor(&version_id)), family: "azure".into(), version: version_id.clone() },
        "mariner" => OsInfo { bucket: format!("CBL-Mariner {}", minor(&version_id)), family: "cbl-mariner".into(), version: version_id.clone() },
        "photon" => OsInfo { bucket: format!("Photon OS {}", version_id), family: "photon".into(), version: version_id.clone() },
        "sles" => OsInfo { bucket: format!("SUSE Linux Enterprise {}", version_id), family: "sles".into(), version: version_id.clone() },
        "sle-micro" | "sl-micro" | "sle-micro-rancher" => OsInfo {
            bucket: format!("SUSE Linux Enterprise Micro {}", version_id),
            family: "sle-micro".into(),
            version: version_id.clone(),
        },
        "opensuse-leap" | "opensuse" => OsInfo { bucket: format!("openSUSE Leap {}", version_id), family: "opensuse-leap".into(), version: version_id.clone() },
        "opensuse-tumbleweed" => OsInfo { bucket: "openSUSE Tumbleweed".into(), family: "opensuse-tumbleweed".into(), version: version_id.clone() },
        "bottlerocket" => OsInfo { bucket: "bottlerocket".into(), family: "bottlerocket".into(), version: version_id.clone() },
        "coreos" => OsInfo { bucket: "coreos".into(), family: "coreos".into(), version: version_id.clone() },
        _ => {
            // Fall back to NAME for a few rebrands when ID is missing.
            if name.to_lowercase().contains("centos stream") {
                OsInfo { bucket: format!("red hat {}", major(&version_id)), family: "redhat".into(), version: version_id.clone() }
            } else {
                return None;
            }
        }
    };
    Some(info)
}

fn amazon_info(joined: &str) -> OsInfo {
    let first = joined.split_whitespace().next().unwrap_or("");
    let maj = major(first);
    let version = match maj.as_str() {
        "2" | "2022" | "2023" | "2027" => maj,
        _ => "1".to_string(),
    };
    OsInfo { bucket: format!("amazon linux {}", version), family: "amazon".into(), version }
}


// ---- Ubuntu ESM (mirrors trivy ubuntu esm analyzer + versionFromEolDates)

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn now_utc_days() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    (secs / 86400) as i64
}

fn ubuntu_esm_enabled(root: &str) -> bool {
    let base = root.trim_end_matches('/');
    let path = format!("{}/var/lib/ubuntu-advantage/status.json", base);
    let raw = match std::fs::read_to_string(&path) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let parsed: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    parsed
        .get("services")
        .and_then(|s| s.as_array())
        .map(|arr| {
            arr.iter().any(|svc| {
                svc.get("name").and_then(|n| n.as_str()) == Some("esm-infra")
                    && svc.get("status").and_then(|s| s.as_str()) == Some("enabled")
            })
        })
        .unwrap_or(false)
}

pub fn ubuntu_release(root: &str, base: &str) -> String {
    if !ubuntu_esm_enabled(root) {
        return base.to_string();
    }
    let now = now_utc_days();
    if let Some((_, (y, m, d))) = UBUNTU_EOL.iter().find(|(k, _)| *k == base) {
        if now < days_from_civil(*y, *m, *d) {
            return base.to_string();
        }
    }
    format!("{}-ESM", base)
}

// Standard (non-ESM) Ubuntu EOL dates from trivy's ubuntu detector.
static UBUNTU_EOL: &[(&str, (i64, i64, i64))] = &[
    ("4.10", (2006, 4, 30)),
    ("5.04", (2006, 10, 31)),
    ("5.10", (2007, 4, 13)),
    ("6.06", (2011, 6, 1)),
    ("6.10", (2008, 4, 25)),
    ("7.04", (2008, 10, 19)),
    ("7.10", (2009, 4, 18)),
    ("8.04", (2013, 5, 9)),
    ("8.10", (2010, 4, 30)),
    ("9.04", (2010, 10, 23)),
    ("9.10", (2011, 4, 29)),
    ("10.04", (2015, 4, 29)),
    ("10.10", (2012, 4, 10)),
    ("11.04", (2012, 10, 28)),
    ("11.10", (2013, 5, 9)),
    ("12.04", (2019, 4, 26)),
    ("12.10", (2014, 5, 16)),
    ("13.04", (2014, 1, 27)),
    ("13.10", (2014, 7, 17)),
    ("14.04", (2022, 4, 25)),
    ("14.10", (2015, 7, 23)),
    ("15.04", (2016, 1, 23)),
    ("15.10", (2016, 7, 22)),
    ("16.04", (2021, 4, 21)),
    ("16.10", (2017, 7, 20)),
    ("17.04", (2018, 1, 13)),
    ("17.10", (2018, 7, 19)),
    ("18.04", (2023, 5, 31)),
    ("18.10", (2019, 7, 18)),
    ("19.04", (2020, 1, 18)),
    ("19.10", (2020, 7, 17)),
    ("20.04", (2025, 5, 31)),
    ("20.10", (2021, 7, 22)),
    ("21.04", (2022, 1, 20)),
    ("21.10", (2022, 7, 14)),
    ("22.04", (2027, 4, 23)),
    ("22.10", (2023, 7, 20)),
    ("23.04", (2024, 1, 20)),
    ("23.10", (2024, 6, 30)),
    ("24.04", (2034, 3, 31)),
    ("24.10", (2025, 7, 9)),
    ("25.04", (2026, 1, 16)),
    ("25.10", (2026, 7, 1)),
    ("26.04", (2031, 5, 31)),
    ("26.10", (2027, 7, 15)),
];
