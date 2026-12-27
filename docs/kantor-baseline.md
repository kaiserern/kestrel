# Baseline kantor — Fase 0 (template, harus diisi dengan angka nyata)

Status: **belum diisi**. Angka di bawah yang bertanda "lab" berasal dari VM pengembangan,
bukan kantor. Jangan pakai sebagai keputusan sizing kantor. Isi dilakukan bersama pemilik
kontrol / atasan; tanpa kredensial apa pun di dokumen ini.

## 1. Yang perlu dikumpulkan

| # | Data | Jawaban | Sumber |
|---|---|---|---|
| 1 | Jumlah VM Linux per distro (RHEL 9, Ubuntu 24, lain) | | inventaris VM |
| 2 | Jumlah endpoint Windows | | inventaris |
| 3 | EPS rata-rata & puncak sekarang (Wazuh/agent lain) | | statistik indexer |
| 4 | Ukuran rata-rata event (byte) | | indexer |
| 5 | Retensi yang dijanjikan ke klien/regulator | | kontrak / kebijakan |
| 6 | Framework yang diaudit (PCI DSS v4? ISO 27001? POJK/BI?) | | pemilik kontrol |
| 7 | Modul Wazuh yang benar-benar dipakai hari ini | | tim SOC |
| 8 | Spesifikasi host manager yang tersedia | | infra |
| 9 | Egress internet dari jaringan kantor | | infra |
| 10 | Siapa pemilik kontrol / yang menyetujui perubahan | | organisasi |

## 2. Angka lab (27 Des 2026, VM pengembangan ini — hanya pembanding)

- Sidecar `alderson-serve` 127.0.0.1:8097: 2 thread, RSS ~510 MB, 8,7 ev/s, p50 67,6 ms,
  p99 433,8 ms; 785.003 event sudah di-score (dari `GET /readyz`).
- Benchmark `alderson-fleet` 10 agent sintetis × 1 EPS selama 20 detik (real manager + real
  sidecar di VM ini): 179 event terkirim, 179 diterima, 0 error, latency HTTP ingest p50
  939 ms, p95 1.681 ms, efektif 8,6 EPS. **Plafon ≈ 8–9 EPS** dengan sidecar 2-thread.
- SCA policy `rhel9-cis-l1` pada host Ubuntu lab: 17 pass / 18 fail (score 49%) — sebagian
  gagal karena Ubuntu memang tidak punya rpm/firewalld/SELinux; angka nyata RHEL baru ada
  setelah agent dijalankan di VM kantor.
- Backup + restore drill `pg_dump` DB lab: semua 10 tabel `match: true` (events, alerts, cases,
  case_alerts, case_notes, sca_scans, sca_results, fim_baseline, fim_changes, inventory, …).

## 3. Konsekuensi sizing dari angka lab

- 8–9 EPS = 1 agent @ 8 EPS, atau ~150 agent hanya kalau rata-rata < 0,06 EPS (tidak realistis
  untuk SSH/auth logs). **Sidecar harus dituning / diganti multi-worker sebelum 70–150 agent.**
  Pilihan: naikkan `--threads`/worker pada sidecar, batch lebih besar, atau jalankan beberapa
  proses sidecar di belakang antrean. Ukur ulang dengan `scripts/bench_fleet.py`.
- Retensi 3 hari untuk event sesuai permintaan awal: cukup untuk investigasi cepat, tapi PCI
  10.5.1 akan `fail` sampai retensi ≥ 365 hari dengan disk yang sesuai.
  Hitungan kasar: 150 agent × 1 EPS × 1 KB × 86400 = 12,9 GB/hari → 365 hari ≈ 4,7 TB sebelum
  kompresi. Kalau kantor hanya minta 30–90 hari, tetapkan angka dan disk-nya sekarang.

## 4. Pertanyaan yang harus dijawab sebelum pilot

1. Apakah 70–150 VM itu termasuk Windows? (agent Windows belum ada di rilis ini.)
2. Apakah jaringan kantor boleh egress internet untuk Trivy DB dan pembaruan OS? Kalau
   air-gapped, siapa yang menjalankan rotasi snapshot DB Trivy dan berapa frekuensinya?
3. Host manager seperti apa: satu VM dedicated atau bare-metal? (4 vCPU / 8 GB / 200–500 GB
   cukup untuk manager + Postgres dengan retensi pendek; 1–2 TB SSD kalau retensi 12 bulan.)
4. Sertifikat TLS internal: CA mana yang dipakai, bagaimana distribusi ke agent?
5. Framework prioritas dan pemilik kontrol yang akan mereview `docs/compliance-mapping.md`.

## 5. Keputusan yang masih menunggu Kai

- Retensi default 3 hari vs 365 hari (PCI 10.5.1).
- Repo ini public atau private di GitHub (kaiserern/alderson-fleet).
- Apakah agent Windows masuk scope segera setelah pilot Linux, atau ditunda.
