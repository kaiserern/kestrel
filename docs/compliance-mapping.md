# Mapping kontrol → requirement (peta kerja internal)

**Status: peta kerja internal, belum bukti audit.** Angka requirement di bawah mengacu ke
nomor pasal dokumen resmi, tetapi pemetaan check SCA ke requirement dan ID check sendiri adalah
buatan internal. Pemilik kontrol harus mereview sebelum dipakai untuk audit.

Sumber acuan:

- **PCI DSS v4.0.1** — `docs-prv.pcisecuritystandards.org/PCI DSS/Standard/PCI-DSS-v4_0_1.pdf`
  (requirement 1, 2, 4, 8, 10, 11; judul di `frameworks.yaml` diterjemahkan dari dokumen ini).
- **ISO/IEC 27001:2022 Annex A** — kontrol A.5 / A.8 sesuai tabel Annex A.
- Policy SCA: `alderson_fleet/compliance/policies/rhel9-cis-l1.yaml`, versi `1.0.0`, sha256
  dicatat di setiap scan (`sca_scans.policy_sha256`) dan di setiap baris hasil
  (`sca_results.policy_version`).

> ID check (`RHEL9-*`) **bukan** nomor resmi CIS Benchmark. Isinya subset hardening RHEL 9
> Level 1 yang disusun internal; jangan disebut "CIS certified" di dokumen audit.

## Cara status dihitung

`alderson_fleet/manager/compliance.py` menggabungkan dua sumber bukti per requirement:

1. **Check SCA** yang mencantumkan requirement di field `compliance` (contoh
   `"pci_dss:10.2.1"`). Diambil dari scan terakhir tiap `(agent, policy)`.
2. **Derived fleet control** dari `frameworks.yaml`:
   - `agent_coverage` — semua agent status `active` dan heartbeat ≤ `agent_stale_sec` (180 s).
   - `sca_fresh` — scan SCA ≤ 26 jam.
   - `vuln_fresh` — scan CVE ≤ 49 jam.
   - `fim_fresh` — baseline FIM ≤ 2 jam.
   - `audit_logging` — ada entri audit manager 24 jam terakhir.
   - `event_retention_12m` — `ALDFLEET_EVENT_RETENTION_DAYS >= 365`.

Aturan agregasi status (satu requirement bisa punya banyak bukti):

- `fail` kalau ada bukti `fail` (prioritas tertinggi).
- `pass` hanya kalau semua bukti `pass` **dan** agent online (baris dari agent offline tetap
  tidak dihitung `pass`).
- `not_verified` kalau tidak ada bukti sama sekali, agent offline, scan basi, atau belum ada
  data. **Agent mati / feed CVE kedaluwarsa tidak pernah tampil hijau.**
- `not_applicable` tidak dipakai otomatis; nanti diisi manual per host bila perlu.

## Derived control → requirement

| Derived | Requirement | Kenapa ada |
|---|---|---|
| `agent_coverage` | ISO A.8.16 | monitoring hanya sah kalau agent di semua host hidup |
| `sca_fresh` | ISO A.8.15 | bukti logging/konfigurasi harus terbaru |
| `vuln_fresh` | PCI 11.3.1, ISO A.8.8 | scan kerentanan berkala |
| `event_retention_12m` | PCI 10.5.1 | retensi log minimal 12 bulan (3 bulan terbaru tersedia) |
| `audit_logging` | ISO A.8.15 | aktivitas operator manager tercatat |
| `fim_fresh` | – (dipakai di host view) | FIM baseline harus segar |

## Peta check SCA (rhel9-cis-l1 v1.0.0)

| Check | Judul | PCI DSS | ISO 27001 |
|---|---|---|---|
| RHEL9-SSH-01 | SSH root login dimatikan | 2.2.7, 8.2.1 | A.8.5 |
| RHEL9-SSH-02 | SSH password auth dimatikan | 8.3.1 | A.8.5 |
| RHEL9-SSH-03 | MaxAuthTries ≤ 4 | 8.3.1 | A.8.5 |
| RHEL9-SSH-04 | X11 forwarding mati | – | A.8.20 |
| RHEL9-SSH-05 | LoginGraceTime ≤ 60 | – | A.8.5 |
| RHEL9-PWD-01 | PASS_MAX_DAYS ≤ 365 | – | A.5.17 |
| RHEL9-PWD-02 | PASS_MIN_LEN ≥ 8 | 8.3.6 | A.5.17 |
| RHEL9-PWD-03 | pwquality minlen ≥ 12 | 8.3.6 | A.5.17 |
| RHEL9-PWD-04 | PASS_MIN_DAYS ≥ 1 | – | A.5.17 |
| RHEL9-ACC-01 | pam_faillock aktif | 8.3.1 | A.8.5 |
| RHEL9-ACC-02 | hanya root UID 0 | 2.2.1 | A.8.2 |
| RHEL9-ACC-03 | tidak ada password kosong di shadow | 8.2.1 | A.5.16 |
| RHEL9-AUD-01 | auditd terinstal | 10.2.1, 10.2.2 | A.8.15 |
| RHEL9-AUD-02 | auditd aktif | 10.2.1 | A.8.15 |
| RHEL9-AUD-03 | audit rules identitas + execve | 10.2.2 | A.8.15 |
| RHEL9-FW-01 | firewalld terinstal | 1.2.1 | A.8.20 |
| RHEL9-FW-02 | firewalld aktif | 1.2.1 | A.8.20 |
| RHEL9-SVC-01 | cups tidak terinstal | 2.2.4 | A.8.9 |
| RHEL9-SVC-02 | avahi tidak terinstal | 2.2.4 | A.8.9 |
| RHEL9-SVC-03 | telnet-server tidak terinstal | 2.2.7, 4.2.1 | A.8.5 |
| RHEL9-KRN-01 | ip_forward = 0 | – | A.8.20 |
| RHEL9-KRN-02 | accept_redirects = 0 | – | A.8.20 |
| RHEL9-KRN-03 | accept_source_route = 0 | – | A.8.20 |
| RHEL9-KRN-04 | log_martians = 1 | – | A.8.16 |
| RHEL9-KRN-05 | randomize_va_space = 2 | – | A.8.9 |
| RHEL9-SEL-01 | SELinux enforcing | 2.2.1 | A.8.9 |
| RHEL9-TIM-01 | chronyd aktif | 10.6.1 | A.8.17 |
| RHEL9-FS-01 | /tmp mount terpisah | – | A.8.9 |
| RHEL9-FS-02 | /var/log mount terpisah | 10.3.2 | A.8.15 |
| RHEL9-PERM-01 | /etc/passwd ≤ 0644 | 2.2.1 | A.8.9 |
| RHEL9-PERM-02 | /etc/shadow ≤ 0000 root | 2.2.1, 8.2.1 | A.5.17 |
| RHEL9-PERM-03 | /etc/group ≤ 0644 | – | A.8.9 |
| RHEL9-PKG-01 | gpgcheck aktif di dnf.conf | 2.2.1 | A.8.9 |
| RHEL9-BAN-01 | banner login tersedia | – | A.8.5 |
| RHEL9-LOG-01 | journald persisten | 10.2.2 | A.8.15 |

Total 35 check. Cek lengkap ada di file policy; tabel ini dibuat manual dari isi file.

## Gap yang diketahui (harus ditulis apa adanya)

1. Retensi event default 3 hari → PCI 10.5.1 otomatis `fail`. Kalau audit minta 12 bulan, naikkan
   `ALDFLEET_EVENT_RETENTION_DAYS` dan siapkan disk (lihat docs/kantor-baseline.md).
2. Belum ada kontrol MFA untuk dashboard manager (PCI 8.3.1 baru terpenuhi sebagian lewat SSH check).
3. Test SCA dijalankan di Ubuntu host lab → banyak check RHEL gagal karena memang tidak berlaku;
   `not_applicable` per host belum diisi otomatis.
4. Mapping ke POJK/BI belum ada (menunggu info Fase 0).
