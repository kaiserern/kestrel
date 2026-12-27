# Alderson Fleet

Manager + agent untuk telemetri keamanan dan bukti compliance host di jaringan kantor.
Menggantikan peran Wazuh (agent, manager, SCA, FIM, vulnerability detection, dashboard
regulasi) dengan pipeline sendiri: agent Python di tiap VM, manager FastAPI + Postgres,
scoring ML dari sidecar Alderson ONNX yang sudah ada.

Data kantor tidak pernah keluar jaringan: semua berhenti di manager dan Postgres lokal.

## Isi repo

```
alderson_fleet/
  agent/        daemon agent: enroll, heartbeat, spool SQLite, reader journald/file/docker,
                FIM (inotify + sha256), SCA runner, inventory + Trivy, active response nftables
  manager/      FastAPI: /v1/* untuk agent, dashboard operator, ingest + scoring + korelasi +
                alert/kasus, RBAC + audit log, compliance posture, retensi, backup/restore
  compliance/   policy SCA (rhel9-cis-l1.yaml) dan peta framework (frameworks.yaml)
  dashboard/    template Jinja + console.css
migrations/     skema Postgres (001_init.sql)
deploy/         systemd unit, install script, contoh env, Ansible
docs/           instalasi, mapping compliance, baseline kantor, screenshot
scripts/        bench_fleet.py (uji kapasitas N agent sintetis)
tests/          pytest (unit + E2E komponen)
```

## Arsitektur

```
 VM kantor (70-150)                               Host manager (jaringan kantor)
┌──────────────────────────┐                    ┌─────────────────────────────────────────┐
│ alderson-fleet agent     │  HTTPS 8443        │ alderson-fleet manager (FastAPI)        │
│  journald / file / docker│  enroll + ingest   │  /v1/enroll token sekali pakai          │
│  FIM inotify + sha256    │ ─────────────────► │  /v1/ingest idempoten per (agent, seq)  │
│  SCA policy YAML         │  gzip batch        │  → sidecar ONNX /v1/score/batch          │
│  inventory + Trivy       │ ◄───────────────── │  → normalisasi, korelasi, dedupe, kasus │
│  spool SQLite (retry)    │  task, config      │  → Postgres (events, alerts, cases, …)  │
│  active response nftables│                    │  → dashboard + ekspor bukti + Telegram  │
└──────────────────────────┘                    └─────────────────────────────────────────┘
```

- **Agent** hanya menyimpan config minimal (`manager_url`, `agent_id`, `secret`). Interval scan,
  path FIM, policy SCA, unit journald diambil dari config grup di manager.
- **Spool** SQLite di agent: event/scan tetap aman saat manager mati, dikirim ulang dengan
  backoff; idempotensi dijaga lewat `(agent_id, seq)` unik di Postgres.
- **Sidecar** ONNX (`alderson-serve` 127.0.0.1:8097) dipanggil batch; kalau sidecar mati, event
  tetap masuk dengan tier `unscored` dan tidak hilang.
- **Status compliance** 4 tingkat: `pass`, `fail`, `not_verified`, `not_applicable`. Agent offline,
  scan basi, atau feed CVE kedaluwarsa membuat requirement tampil `not_verified`, bukan hijau.

## Instalasi cepat

Manager (RHEL 9 / Ubuntu 24.04, Python 3.11+):

```bash
sudo deploy/install-manager.sh \
  --pg-dsn "postgresql://alderson_fleet:PASSWORD@127.0.0.1:5432/alderson_fleet" \
  --sidecar-url "http://127.0.0.1:8097" \
  --admin-password 'PasswordAdmin12+' \
  --site office --tenant fleet
```

Agent (di tiap VM):

```bash
sudo deploy/install-agent.sh \
  --manager-url "https://manager.kantor.local:8443" \
  --enroll-token "<token dari Settings / manager token>" \
  --host "$(hostname -s)" --site office
```

Detail (Postgres, reverse proxy + TLS, offline/air-gap, upgrade, uninstall) ada di
[docs/install.md](docs/install.md).

## Operasi harian

```bash
# CLI manager (jalankan sebagai root / user yang sama dengan service)
alderson-fleet manager token --group default --ttl-hours 24
alderson-fleet manager create-admin --username admin        # password dari $ALDFLEET_ADMIN_PASSWORD
alderson-fleet manager digest                               # ringkasan harian
alderson-fleet manager retention                            # purge sesuai retensi
alderson-fleet manager backup --keep 7
alderson-fleet manager restore-drill                        # backup → DB scratch → bandingkan jumlah baris

# Agent (debugging)
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --dry-run   # baca sumber saja
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --vuln      # kirim SCA/FIM/inventory/Trivy
```

Dashboard: `http://127.0.0.1:8100` (di balik reverse proxy TLS). Halaman: Fleet, host drilldown,
Alerts, Cases, Compliance (per framework + ekspor CSV/JSON), Audit log, Settings.

## Keamanan

- Enrollment token sekali pakai, TTL (default 24 jam), tersimpan sebagai hash.
- Auth per-agent: `X-Agent-Id` + `X-Agent-Secret` (secret hanya ditampilkan sekali saat enroll;
  yang disimpan hash). Revoke dan rotasi lewat dashboard atau CLI.
- Cross-agent ditolak: agent A tidak bisa menulis task/result/response untuk agent B.
- Dashboard: session cookie HttpOnly, CSRF token, RBAC `viewer` / `analyst` / `admin`, password
  policy 12–64 karakter huruf+angka, audit log append-only untuk aksi operator.
- TLS wajib di luar loopback (`tls_verify` default true di agent); letakkan manager di belik
  nginx/Caddy dengan sertifikat internal.
- Agent jalan sebagai root (FIM perlu baca `/etc/shadow`, nftables untuk active response) tapi
  tanpa listener masuk.

## Lisensi

Apache-2.0 (lihat LICENSE). Tidak ada kode GPL Wazuh yang disalin ke repo ini.
