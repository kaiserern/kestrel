# Instalasi Alderson Fleet

Dua komponen: **manager** (satu host, FastAPI + Postgres + sidecar ONNX) dan **agent**
(di setiap VM kantor). Jalankan manager di host yang tidak terekspos internet publik
kecuali lewat reverse proxy TLS.

Prasyarat:

- Manager: RHEL 9 / Ubuntu 24.04, Python 3.11+, PostgreSQL 14+, 4 vCPU / 8 GB RAM minimum,
  sidecar Alderson sudah jalan di `127.0.0.1:8097`.
- Agent: Linux dengan Python 3.8+ (tanpa dependensi pihak ketiga selain PyYAML, sudah termasuk),
  systemd, `journalctl` (opsional), `nft` untuk active response.
- **Belum ada agent Windows** di rilis ini. Jangan dianggap tercakup.

## 1. Postgres

```sql
CREATE USER alderson_fleet WITH PASSWORD 'GantiPasswordPanjang';
CREATE DATABASE alderson_fleet OWNER alderson_fleet;
CREATE DATABASE alderson_fleet_test OWNER alderson_fleet;   -- dipakai pytest
```

Skema dibuat oleh `alderson-fleet manager run` saat pertama start (`migrations/001_init.sql`,
idempoten; tercatat di tabel `schema_migrations`).

## 2. Manager

Script `deploy/install-manager.sh` melakukan:

1. Copy repo ke `/opt/alderson-fleet`, buat venv, `pip install -r requirements.txt`.
2. Tulis `/etc/alderson-fleet/manager.env` (0600) dari `deploy/manager.env.example`.
3. Pasang `alderson-fleet-manager.service` (listen `127.0.0.1:8100`, restart otomatis,
   memory limit, `ProtectSystem=strict` dengan `ReadWritePaths` hanya ke direktori backup/data).
4. Migrasi skema + buat user admin (`$ALDFLEET_ADMIN_PASSWORD`, atau `--admin-password`).
5. `systemctl enable --now alderson-fleet-manager`.

```bash
sudo deploy/install-manager.sh \
  --pg-dsn "postgresql://alderson_fleet:PASSWORD@127.0.0.1:5432/alderson_fleet" \
  --sidecar-url "http://127.0.0.1:8097" \
  --admin-password "$ADMIN_PASS" --site office --tenant fleet --prefix /opt/alderson-fleet
```

Verifikasi:

```bash
systemctl is-active alderson-fleet-manager
curl -s http://127.0.0.1:8100/healthz
curl -s http://127.0.0.1:8100/readyz | jq '{status, db, sidecar}'
```

### Environment manager (`/etc/alderson-fleet/manager.env`)

| Variabel | Default | Keterangan |
|---|---|---|
| `ALDFLEET_PG_DSN` | – | wajib; `postgresql://user:pass@host:port/db` |
| `ALDFLEET_SIDECAR_URL` | `http://127.0.0.1:8097` | sidecar scoring ONNX |
| `ALDFLEET_SITE` / `ALDFLEET_TENANT` | `office` / `fleet` | label di dashboard |
| `ALDFLEET_AGENT_STALE_SEC` | 180 | heartbeat lebih tua dari ini → host `offline` |
| `ALDFLEET_EVENT_RETENTION_DAYS` | 3 | retensi raw event (default sesuai kebijakan kantor) |
| `ALDFLEET_ALERT_RETENTION_DAYS` | 180 | retensi alert |
| `ALDFLEET_BACKUP_DIR` | `/var/backups/alderson-fleet` | tujuan `pg_dump` |
| `ALDFLEET_COOKIE_SECURE` | 0 | set 1 kalau dashboard di belakang HTTPS |
| `ALDFLEET_TELEGRAM_TOKEN_FILE` | – | file `TELEGRAM_BOT_TOKEN=` + `TELEGRAM_CHAT_ID=` untuk notifikasi |

Retensi lain (`fim_change_retention_days=30`, `scan_retention_days=120`,
`audit_retention_days=365`, `cooldown_sec=600`, `max_alerts_per_min=8`) diatur lewat objek
`Settings` di `alderson_fleet/config.py` — ubah dan restart, lalu buktikan dengan menjalankan
`alderson-fleet manager retention` (jumlah baris terhapus per tabel tercetak).

### TLS + reverse proxy

Manager hanya listen loopback. Contoh nginx:

```nginx
server {
  listen 8443 ssl;
  server_name manager.kantor.local;
  ssl_certificate     /etc/pki/tls/certs/manager.crt;
  ssl_certificate_key /etc/pki/tls/private/manager.key;
  location / {
    proxy_pass http://127.0.0.1:8100;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    client_max_body_size 8m;
  }
}
```

Set `ALDFLEET_COOKIE_SECURE=1` lalu restart manager.

## 3. Agent

Token enrollment dibuat di dashboard **Settings → Buat enrollment token** (atau
`alderson-fleet manager token`). Token sekali pakai, berlaku 24 jam.

```bash
sudo deploy/install-agent.sh \
  --manager-url "https://manager.kantor.local:8443" \
  --enroll-token "<TOKEN>" \
  --host "$(hostname -s)" --site office \
  --ca-bundle /etc/pki/ca-trust/source/anchors/kantor.crt   # kalau sertifikat internal
```

Script memasang:

- `/opt/alderson-fleet-agent/` (copy kode + venv)
- `/etc/alderson-fleet/agent.json` (0600): hasil enroll (`agent_id`, `secret`, `group_config`)
- `alderson-fleet-agent.service`: `Restart=always`, `WorkingDirectory=/var/lib/alderson-fleet`
- direktori state `/var/lib/alderson-fleet` (spool SQLite) dan log `/var/log/alderson-fleet`

Agent membaca sumber `journald`, file, docker, FIM, SCA, inventory/vuln **sesuai config grup**
di manager. Config default grup (`default`) ada di `alderson_fleet/manager/agents.py`
(`DEFAULT_GROUP_CONFIG`); setelah enroll, ubah lewat Settings → Konfigurasi grup (JSON).
Setiap simpan menaikkan `config_rev`; agent mengambil config baru di heartbeat berikutnya
(maks 15 detik).

Sumber koleksi (`collect.*`):

- `collect.journald_units`: daftar unit yang di-tail (contoh `["sshd","sudo","auditd"]`).
- `collect.files`: glob file log (contoh `["/var/log/secure","/var/log/audit/*.log"]`).
- `fim.paths`, `fim.exclude`, `fim.max_file_bytes`, `fim.interval_sec`, `fim.realtime`.
- `sca.policy`: nama file di `alderson_fleet/compliance/policies/` (tanpa `.yaml`) atau path absolut.
- `vuln.enabled`: butuh `trivy` di VM agent; `vuln.target` default `/`. `vuln.skip_dirs` (boleh
  di-override per grup) default melewati `/proc,/sys,/dev,/run,/tmp,/boot,/var/lib/docker,
  /var/lib/containerd,/var/cache,/var/log,/root/.cache,/root/.hermes,/home`. Scan mode paket OS
  saja (`--pkg-types os`), `--offline-scan`, dan `--timeout` trivy disamakan dengan
  `vuln.timeout_sec` (default 900 detik). Kalau perlu cache writable, set `vuln.cache_dir` atau
  pakai `ReadWritePaths=/root/.cache/trivy` di unit systemd agent. Scan `/` penuh pada host
  berisi data besar bisa makan beberapa menit; untuk uji cepat arahkan `vuln.target` ke rootfs
  kecil (misal salinan `/etc/os-release` + `/var/lib/dpkg/status`).
- `active_response.enabled` + `max_ttl_sec`: harus di-set `true` secara sadar oleh admin untuk
  mengizinkan task `block_ip`; default `false`.

### Air-gapped / tanpa internet

- Tidak ada panggilan keluar selain ke manager.
- Trivy DB: unduh snapshot (`trivy image --download-db-only` di mesin yang ada internet),
  salin direktori cache `/root/.cache/trivy/db`, lalu jalankan scan; refresh berkala lewat
  jalur SMS/USB sesuai kebijakan. Kalau feed kedaluwarsa, requirement terkait tampil
  `not_verified` — bukan hijau.

## 4. Backup + uji restore

```bash
alderson-fleet manager backup --keep 7     # pg_dump custom format + sha256 + rotasi
alderson-fleet manager restore-drill       # restore ke DB scratch, bandingkan count(*) tiap tabel
```

`restore-drill` membuat DB `<db>_restore_check` (butuh hak CREATEDB atau superuser), restore
dump terbaru, lalu membandingkan jumlah baris semua tabel dengan DB live. Keluaran JSON
`{"match": true, ...}`. DB scratch di-drop setelah selesai. Jadwalkan keduanya lewat cron/systemd
timer harian.

## 5. Uji cepat

```bash
cd /opt/alderson-fleet
.venv/bin/python -m pytest tests -q
```

Test butuh `ALDFLEET_PG_TEST_DSN` (lihat `tests/conftest.py`; bisa juga dari `.env.local`).

Bench kapasitas N agent sintetis (jalankan di host manager):

```bash
ALDFLEET_PG_DSN=... .venv/bin/python scripts/bench_fleet.py --agents 10 --eps 1 --seconds 20
```

## 6. Upgrade / uninstall

- Upgrade: `git pull` di prefix manager/agent → `pip install -r requirements.txt` → restart unit.
  Skema baru otomatis dimigrasi saat start.
- Uninstall agent: `systemctl disable --now alderson-fleet-agent`, hapus
  `/etc/alderson-fleet/agent.json`, `/opt/alderson-fleet-agent`, `/var/lib/alderson-fleet`,
  lalu cabut agent di dashboard (Settings/host page) supaya secret lama tidak bisa dipakai.
- Uninstall manager: stop unit; data ada di Postgres, backup ada di `ALDFLEET_BACKUP_DIR`.
