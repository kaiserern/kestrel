//! OS detection mirroring Trivy's release.go + amazonlinux analyzer.

use crate::pkg::{read_os_release, read_system_release};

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
        "ubuntu" => OsInfo { bucket: format!("ubuntu {}", version_id), family: "ubuntu".into(), version: version_id.clone() },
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
