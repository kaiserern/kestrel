"""Bilingual UI and alert text (English / Indonesian).

The templates stay in English as the source language. page() renders them and
passes the HTML through localize_html() when Indonesian is selected; alert
content uses the same phrase table for dashboard rows, notifications and
exports. Keeping the source in one language makes the English route cheap and
lets tests assert the default English contract unchanged.
"""
from __future__ import annotations

import html
import re
from contextvars import ContextVar

LANGS = ("en", "id")
DEFAULT_LANG = "en"
current_lang: ContextVar[str] = ContextVar("current_lang", default=DEFAULT_LANG)


def normalize_lang(value, fallback: str = DEFAULT_LANG) -> str:
    text = str(value or "").strip().lower()
    return text if text in LANGS else fallback


# Direct page/alert phrases. Prefer whole text nodes or complete sentences.
UI_ID: dict[str, str] = {
    # shell, navigation, common labels
    "Alderson Fleet": "Alderson Fleet",
    "Security Ops · Read-only": "Operasi Keamanan · Hanya-baca",
    "Overview": "Ringkasan",
    "Operations": "Operasi",
    "Alerts": "Peringatan",
    "All alerts": "Semua peringatan",
    "Cases": "Kasus",
    "Servers": "Server",
    "AI Analyst": "Analis AI",
    "AI Settings": "Pengaturan AI",
    "Role Catalog": "Katalog Peran",
    "Assurance": "Jaminan",
    "Compliance": "Kepatuhan",
    "Audit log": "Log audit",
    "System": "Sistem",
    "Changelog": "Riwayat perubahan",
    "Settings": "Pengaturan",
    "Guide": "Panduan",
    "Command Center": "Pusat Komando",
    "Home": "Beranda",
    "Sign out": "Keluar",
    "Live": "Aktif",
    "off": "mati",
    "on": "aktif",
    "AI off": "AI mati",
    "AI on": "AI aktif",
    "Summary API": "API ringkasan",
    "Agents API": "API agen",
    "runs on your own network": "berjalan di jaringan Anda sendiri",
    "Data stays local · v": "Data tetap lokal · v",
    "Search alerts: IP, host, title...": "Cari peringatan: IP, host, judul...",
    "Main": "Navigasi utama",
    "Current site": "Situs saat ini",
    "Alderson Fleet home": "Beranda Alderson Fleet",

    # login
    "Sign in": "Masuk",
    "Password": "Kata sandi",
    "Username": "Nama pengguna",
    "Sign in · Alderson Fleet": "Masuk · Alderson Fleet",
    "Sign in to see what needs attention on your servers, and to show auditors the work is done.": "Masuk untuk melihat apa yang perlu ditangani di server Anda, dan menunjukkan bukti pekerjaan kepada auditor.",
    "Every sign-in is written to the audit log. Passwords need at least 12 characters with letters and numbers.": "Setiap upaya masuk dicatat di log audit. Kata sandi minimal 12 karakter dengan huruf dan angka.",
    "That username and password do not match. Try again.": "Nama pengguna dan kata sandi tidak cocok. Coba lagi.",
    "Your sign-in page expired. Reload and try again.": "Halaman masuk sudah kedaluwarsa. Muat ulang dan coba lagi.",

    # fleet / command center
    "Command Center · Alderson Fleet": "Pusat Komando · Alderson Fleet",
    "Alerts, server activity and audit readiness across your fleet. One console for what happened, what needs a decision and what to check next.": "Peringatan, aktivitas server, dan kesiapan audit di seluruh fleet. Satu konsol untuk melihat apa yang terjadi, apa yang perlu diputuskan, dan apa yang perlu diperiksa berikutnya.",
    "Deploy a server": "Tambahkan server",
    "Alerts waiting": "Peringatan menunggu",
    "Open cases": "Kasus terbuka",
    "Servers reporting": "Server melapor",
    "Configuration checks": "Pemeriksaan konfigurasi",
    "Open vulnerabilities": "Kerentanan terbuka",
    "Detections and response": "Deteksi dan respons",
    "Alerts raised and cases opened over the last 24 hours": "Peringatan dan kasus 24 jam terakhir",
    "Last 24 hours": "24 jam terakhir",
    "Top alert sources": "Sumber peringatan teratas",
    "Addresses behind sign-in, web, network and known-bad alerts": "Alamat di balik peringatan login, web, jaringan, dan indikator berbahaya",
    "Ranking": "Peringkat",
    "Locations": "Lokasi",
    "Servers with the most alerts": "Server dengan peringatan terbanyak",
    "Servers ranked by alert volume": "Server diurutkan berdasarkan jumlah peringatan",
    "All servers": "Semua server",
    "Review queue": "Antrean tinjauan",
    "Alerts waiting for a decision": "Peringatan yang menunggu keputusan",
    "Open alert": "Buka peringatan",
    "No alerts are waiting for a decision.": "Tidak ada peringatan yang menunggu keputusan.",
    "Fleet readiness": "Kesiapan fleet",
    "No servers enrolled yet.": "Belum ada server terdaftar.",
    "Open compliance": "Buka kepatuhan",
    "Sites, 24-hour pulse and audit posture": "Situs, denyut 24 jam, dan status audit",
    "Sites": "Situs",
    "Sites and assurance": "Situs dan jaminan",
    "Open vulnerabilities": "Kerentanan terbuka",
    "No alerts are waiting for a decision.": "Tidak ada peringatan yang menunggu keputusan.",
    "No servers enrolled yet.": "Belum ada server terdaftar.",
    "No alerts in the last 24 hours.": "Tidak ada peringatan dalam 24 jam terakhir.",
    "No source addresses in the last 24 hours.": "Tidak ada alamat sumber dalam 24 jam terakhir.",
    "No known vulnerable packages on this server.": "Tidak ada paket rentan yang diketahui di server ini.",
    "Open findings": "Temuan terbuka",
    "Last 24 hours": "24 jam terakhir",
    "now": "sekarang",
    "Alerts raised and cases opened over the last 24 hours": "Peringatan dan kasus dalam 24 jam terakhir",
    "Alert and case count by hour over the last 24 hours": "Jumlah peringatan dan kasus per jam dalam 24 jam terakhir",
    "Alert count by hour in the last 24 hours": "Jumlah peringatan per jam dalam 24 jam terakhir",
    "Fleet summary": "Ringkasan fleet",
    "Operational highlights": "Sorotan operasional",
    "Alert sources and targeted servers": "Sumber peringatan dan server target",
    "Sites and assurance": "Situs dan jaminan",
    "Review queue": "Antrean tinjauan",
    "Fleet readiness": "Kesiapan fleet",

    # alerts list + alert detail
    "Alerts · Alderson Fleet": "Peringatan · Alderson Fleet",
    "Alerts list": "Daftar peringatan",
    "Alert filters": "Filter peringatan",
    "Filter alerts": "Filter peringatan",
    "How alerts are raised": "Cara peringatan dibuat",
    "Any status": "Semua status",
    "Any severity": "Semua keparahan",
    "Any category": "Semua kategori",
    "Any server": "Semua server",
    "Status": "Status",
    "Severity": "Keparahan",
    "Category": "Kategori",
    "Server": "Server",
    "Search": "Pencarian",
    "Title, description, IP or raw text": "Judul, deskripsi, IP, atau teks log",
    "Apply": "Terapkan",
    "Details": "Detail",
    "Acknowledge": "Akui",
    "Resolve": "Selesaikan",
    "Not a threat": "Bukan ancaman",
    "Reopen": "Buka ulang",
    "Evidence line": "Baris bukti",
    "Evidence line · from": "Baris bukti · dari",
    "Raised by": "Sumber",
    "Case number": "Nomor kasus",
    "When": "Waktu",
    "Target": "Target",
    "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu diperiksa",
    "Why this fired": "Alasan pemicu",
    "Evidence": "Bukti",
    "Notes": "Catatan",
    "Note": "Catatan",
    "note (optional)": "catatan (opsional)",
    "Save note": "Simpan catatan",
    "No other log lines stored for this target in that window.": "Tidak ada baris log lain yang tersimpan untuk target ini pada rentang waktu tersebut.",
    "Around the same time": "Sekitar waktu yang sama",
    "Related events": "Peristiwa terkait",
    "No AI analyst run yet for this case.": "Belum ada proses analis AI untuk kasus ini.",
    "Alerts in this case": "Peringatan dalam kasus ini",
    "No alerts attached.": "Belum ada peringatan yang terlampir.",
    "Targets involved:": "Target terlibat:",
    "Categories in this case:": "Kategori dalam kasus ini:",
    "Opened / latest": "Dibuka / terbaru",
    "Closed": "Ditutup",
    "Close this case": "Tutup kasus",
    "Reopen case": "Buka ulang kasus",
    "Previous runs": "Proses sebelumnya",
    "Draft report": "Draf laporan",
    "Next checks": "Pemeriksaan berikutnya",
    "What the evidence shows": "Isi bukti",
    "Write down what you checked and what you did next, so the next person does not repeat the same work.": "Tulis apa yang sudah Anda periksa dan lakukan, agar orang berikutnya tidak mengulang pekerjaan yang sama.",
    "No notes yet. Write down what you checked so the next person does not repeat it.": "Belum ada catatan. Tulis apa yang sudah diperiksa agar orang berikutnya tidak mengulanginya.",
    "No alerts attached.": "Belum ada peringatan yang terlampir.",
    "This role did not finish:": "Peran ini tidak selesai:",
    "AI analyst is on, but the model endpoint is not configured in the manager environment.": "Analis AI aktif, tetapi endpoint model belum dikonfigurasi di lingkungan manager.",
    "AI analyst is reading the case evidence. This page updates when it finishes.": "Analis AI sedang membaca bukti kasus. Halaman ini akan diperbarui setelah selesai.",
    "AI analyst reads this case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It never runs commands or changes a server. Everything here is AI-generated guidance — verify the evidence.": "Analis AI membaca peringatan yang sudah ada pada kasus ini lalu menulis ringkasan, penjelasan bukti, pertanyaan pemeriksaan, dan draf laporan. Ia tidak menjalankan perintah atau mengubah server. Semua di sini adalah panduan buatan AI — verifikasi buktinya.",
    "Alert #": "Peringatan #",
    "No other log lines stored for this target in that window.": "Tidak ada baris log lain yang tersimpan untuk target ini pada rentang waktu tersebut.",

    # cases
    "Cases · Alderson Fleet": "Kasus · Alderson Fleet",
    "Cases group alerts from the same server, category and target. Open a case to read the evidence and team notes.": "Kasus mengelompokkan peringatan dari server, kategori, dan target yang sama. Buka kasus untuk membaca bukti dan catatan tim.",
    "Open": "Terbuka",
    "Resolved": "Selesai",
    "All": "Semua",
    "Open case →": "Buka kasus →",
    "Case board": "Papan kasus",
    "Case filter": "Filter kasus",

    # compliance
    "Compliance · Alderson Fleet": "Kepatuhan · Alderson Fleet",
    "Compliance summary": "Ringkasan kepatuhan",
    "Compliance filters": "Filter kepatuhan",
    "Compliance posture report": "Laporan postur kepatuhan",
    "Download compliance report": "Unduh laporan kepatuhan",
    "Framework": "Kerangka kerja",
    "Requirement status": "Status requirement",
    "Search": "Pencarian",
    "Requirement, control, evidence or server": "Requirement, kontrol, bukti, atau server",
    "Filter compliance": "Filter kepatuhan",
    "Filtered view": "Tampilan terfilter",
    "Clear filters": "Hapus filter",
    "Passing": "Lulus",
    "Failing": "Gagal",
    "Waiting for data": "Menunggu data",
    "Not applicable": "Tidak berlaku",
    "Requirements": "Requirement",
    "in this framework": "dalam kerangka kerja ini",
    "in this filtered view": "dalam tampilan terfilter ini",
    "requirements with fresh evidence": "requirement dengan bukti terbaru",
    "requirements with a failing control": "requirement dengan kontrol gagal",
    "offline server or stale scan": "server offline atau pemindaian kedaluwarsa",
    "no control applies": "tidak ada kontrol yang berlaku",
    "Export report": "Ekspor laporan",
    "Export compliance report": "Ekspor laporan kepatuhan",
    "Choose a template and format. The export uses the filters above and includes summary charts.": "Pilih template dan format. Ekspor memakai filter di atas dan menyertakan grafik ringkasan.",
    "Report template": "Template laporan",
    "Report title": "Judul laporan",
    "Subtitle": "Subjudul",
    "Prepared by": "Disusun oleh",
    "Footer note": "Catatan footer",
    "Custom template text (optional)": "Teks template kustom (opsional)",
    "Download PDF": "Unduh PDF",
    "Download Excel": "Unduh Excel",
    "Download Word": "Unduh Word",
    "Download CSV": "Unduh CSV",
    "Audit evidence": "Bukti audit",
    "Executive summary": "Ringkasan eksekutif",
    "Custom report": "Laporan kustom",
    "Custom values are used when “Custom report” is selected. PDF, Excel and Word include a status chart and a server summary chart/table; CSV exports the current filtered rows.": "Nilai kustom dipakai saat “Laporan kustom” dipilih. PDF, Excel, dan Word menyertakan grafik status serta grafik/tabel ringkasan server; CSV mengekspor baris hasil filter saat ini.",
    "Scope": "Cakupan",
    "Control": "Kontrol",
    "Result": "Hasil",
    "Evidence": "Bukti",
    "No requirements match the selected filters.": "Tidak ada requirement yang cocok dengan filter.",
    "to see the full framework.": "untuk melihat seluruh kerangka kerja.",
    "No controls are mapped to this requirement yet.": "Belum ada kontrol yang dipetakan ke requirement ini.",
    "fleet": "fleet",
    "The control-to-requirement mapping is an internal working map. Have the control owner review it before handing it to an auditor.": "Pemetaan kontrol ke requirement adalah peta kerja internal. Mintalah pemilik kontrol meninjaunya sebelum diserahkan ke auditor.",
    "report:": "laporan:",

    # settings / automation / channels / AI
    "Settings · Alderson Fleet": "Pengaturan · Alderson Fleet",
    "Add servers, invite people, tune what each group checks, and decide how long data stays.": "Tambahkan server, undang pengguna, atur apa yang diperiksa setiap grup, dan tentukan berapa lama data disimpan.",
    "Connect a server": "Hubungkan server",
    "Create a one-time token, then run the installer on the VM. The server shows up under “Agents” within a minute. The installer only adds its own service — it does not restart or touch anything else on the machine.": "Buat token sekali pakai, lalu jalankan installer di VM. Server akan muncul di “Server” dalam satu menit. Installer hanya menambahkan layanannya sendiri — tidak me-restart atau mengubah layanan lain di mesin.",
    "Group": "Grup",
    "Valid for (hours)": "Berlaku (jam)",
    "Create token": "Buat token",
    "Token": "Token",
    "Created by": "Dibuat oleh",
    "No tokens issued yet.": "Belum ada token yang diterbitkan.",
    "People": "Pengguna",
    "username": "nama pengguna",
    "password (12+ chars, letters + numbers)": "kata sandi (12+ karakter, huruf + angka)",
    "Role": "Peran",
    "viewer": "pemirsa",
    "analyst": "analis",
    "admin": "admin",
    "Add person": "Tambah pengguna",
    "Last sign-in": "Masuk terakhir",
    "Viewers can read everything. Analysts can also decide on alerts, close cases and run checks. Admins manage people, servers and settings.": "Pemirsa bisa membaca semua data. Analis juga bisa memutuskan peringatan, menutup kasus, dan menjalankan pemeriksaan. Admin mengelola pengguna, server, dan pengaturan.",
    "Groups and checks": "Grup dan pemeriksaan",
    "Each group shares one set of settings: which logs to read, which folders to watch for changes, how often to run checks, and whether temporary IP blocks are allowed.": "Setiap grup memakai satu set pengaturan: log mana yang dibaca, folder mana yang dipantau, seberapa sering pemeriksaan dijalankan, dan apakah pemblokiran IP sementara diizinkan.",
    "Saving raises the revision number. Agents pick up the new settings on their next heartbeat.": "Menyimpan akan menaikkan nomor revisi. Agen mengambil pengaturan baru pada heartbeat berikutnya.",
    "Save": "Simpan",
    "Registered servers": "Server terdaftar",
    "Agent id": "ID agen",
    "Managers": "Manager",
    "Automation and alerts": "Otomasi dan peringatan",
    "One alert goes out to every channel that is configured. The manager checks this schedule every 30 seconds and runs each job once a day, on the server's clock.": "Satu peringatan dikirim ke setiap kanal yang dikonfigurasi. Manager memeriksa jadwal ini setiap 30 detik dan menjalankan setiap tugas sekali sehari sesuai jam server.",
    "Daily digest": "Ringkasan harian",
    "Retention clean-up": "Pembersihan retensi",
    "Save schedule": "Simpan jadwal",
    "Send digest now": "Kirim ringkasan sekarang",
    "Telegram": "Telegram",
    "Telegram bot token": "Token bot Telegram",
    "Telegram chat id": "ID chat Telegram",
    "Microsoft Teams": "Microsoft Teams",
    "TEAMS_WEBHOOK_URL": "TEAMS_WEBHOOK_URL",
    "TEAMS_DEFAULT_CONVERSATION_ID": "TEAMS_DEFAULT_CONVERSATION_ID",
    "Microsoft Teams webhook URL": "URL webhook Microsoft Teams",
    "Dashboard address, used for the link in each message": "Alamat dashboard, dipakai untuk tautan di setiap pesan",
    "Save channels": "Simpan kanal",
    "Save and send a test": "Simpan dan kirim uji",
    "Turn off Telegram": "Matikan Telegram",
    "Turn off Teams": "Matikan Teams",
    "High and critical alerts are sent. The token and webhook are stored in the manager database, so they are also in its backups; this page never shows them again. E-mail is still set in the manager environment:": "Peringatan tinggi dan kritis dikirim. Token dan webhook disimpan di database manager, sehingga ikut tercadang; halaman ini tidak menampilkannya lagi. E-mail masih diatur di environment manager:",
    "Alert design and preview": "Desain peringatan dan pratinjau",
    "Choose which alerts leave this manager and what every message shows. Changes appear in the live preview; saving applies them to new alerts, the test button and the e-mail body. The dashboard address above supplies the link inside each message.": "Pilih peringatan mana yang dikirim manager dan apa yang ditampilkan setiap pesan. Perubahan muncul di pratinjau langsung; menyimpan menerapkannya ke peringatan baru, tombol uji, dan isi e-mail. Alamat dashboard di atas dipakai untuk tautan di setiap pesan.",
    "Delivery rules": "Aturan pengiriman",
    "Minimum severity": "Keparahan minimum",
    "All categories": "Semua kategori",
    "Message fields": "Kolom pesan",
    "Evidence length": "Panjang bukti",
    "Footer note (optional, 240 characters)": "Catatan footer (opsional, 240 karakter)",
    "Save alert settings": "Simpan pengaturan peringatan",
    "Alert language": "Bahasa peringatan",
    "Follow web default": "Ikuti default web",
    "English": "English",
    "Indonesian": "Indonesia",
    "Preview": "Pratinjau",
    "sample alert · not sent": "contoh peringatan · tidak dikirim",
    "Preview channel": "Kanal pratinjau",
    "badge": "lencana",
    "bot message": "pesan bot",
    "incoming webhook card": "kartu webhook masuk",
    "The preview uses a fixed sample alert and is never sent. “Save and send a test” saves these options first and then uses the configured channels above.": "Pratinjau memakai contoh peringatan tetap dan tidak pernah dikirim. “Simpan dan kirim uji” menyimpan opsi ini dulu lalu memakai kanal yang dikonfigurasi di atas.",
    "AI analyst": "Analis AI",
    "Enable AI analyst": "Aktifkan analis AI",
    "Only an administrator can change AI analyst settings.": "Hanya admin yang dapat mengubah pengaturan analis AI.",
    "Profile": "Profil",
    "Model:": "Model:",
    "Save AI settings": "Simpan pengaturan AI",
    "Role catalog": "Katalog peran",
    "Core: Triage, Evidence, Investigation, Reporting. Extended adds Vulnerability, Compliance, Platform and CTI when the case has data.": "Inti: Triage, Bukti, Investigasi, Pelaporan. Extended menambahkan Kerentanan, Kepatuhan, Platform, dan CTI saat kasus punya datanya.",
    "See all 13 roles and what each one does": "Lihat semua 13 peran dan tugasnya",
    "13 roles · only AI roles call a model": "13 peran · hanya peran AI yang memanggil model",
    "What the Alderson model does": "Apa yang dilakukan model Alderson",
    "It is not a chatbot. It is a small classifier that runs on this manager's CPU: it reads each new log line and decides how suspicious it looks. Fixed rules only find what someone wrote a rule for; the model is there for lines no rule covers.": "Ini bukan chatbot. Ini pengklasifikasi kecil yang berjalan di CPU manager: membaca setiap baris log baru dan menilai seberapa mencurigakan. Aturan tetap hanya menemukan yang sudah ditulis aturannya; model membantu untuk baris yang belum tercakup aturan.",
    "1. An agent sends a log line. The model puts it in a tier.": "1. Agen mengirim satu baris log. Model memasukkannya ke sebuah tier.",
    "2. The two highest tiers, on security-related logs, become a High or Critical alert marked “Raised by Alderson model”.": "2. Dua tier tertinggi pada log keamanan menjadi peringatan Tinggi atau Kritis yang ditandai “Sumber: Model Alderson”.",
    "3. It never blocks anything by itself. A person decides.": "3. Model tidak pernah memblokir apa pun sendiri. Manusia yang memutuskan.",
    "Expect false alarms: its authors measured about one in three on server logs, and far fewer on web traffic. If the model stops, rules, known-bad indicators, correlation, file checks and vulnerability scans keep working.": "Perkirakan ada alarm palsu: penulisnya mengukur sekitar satu dari tiga pada log server, dan jauh lebih sedikit pada lalu lintas web. Jika model berhenti, aturan, indikator berbahaya, korelasi, pemeriksaan berkas, dan pemindaian kerentanan tetap bekerja.",
    "Privacy: alert evidence is redacted before it leaves this manager, but it can still contain IP addresses, hostnames, paths and usernames. Prefer a local model endpoint.": "Privasi: bukti peringatan disunting sebelum keluar dari manager, tetapi tetap bisa memuat alamat IP, nama host, path, dan nama pengguna. Utamakan endpoint model lokal.",
    "· API key stays in the manager environment and is never shown here.": "· Kunci API tetap di environment manager dan tidak pernah ditampilkan di sini.",
    "Backups": "Cadangan",
    "Last backup": "Cadangan terakhir",
    "Last restore test": "Uji pemulihan terakhir",
    "Back up now": "Cadangankan sekarang",
    "Test a restore": "Uji pemulihan",
    "database dumps": "dump database",
    "Retention and backups": "Retensi dan cadangan",
    "How long we keep data": "Berapa lama data disimpan",
    "Clean up old data now": "Bersihkan data lama sekarang",
    "Set these in the manager environment (": "Atur ini di environment manager (",
    "and friends). The default of 365 days matches the one-year audit-log requirement in PCI DSS 10.5.1.": "dan sejenisnya). Default 365 hari sesuai kebutuhan log audit satu tahun pada PCI DSS 10.5.1.",
    "Collected events": "Event terkumpul",
    "Compliance and software scans": "Pemeriksaan kepatuhan dan perangkat lunak",
    "File changes": "Perubahan berkas",
    "Alerts": "Peringatan",
    "Audit log": "Log audit",
    "Managers": "Manager",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Setiap manager yang memakai database ini terdaftar di sini. Satu manager memegang lease scheduler (leader) dan menjalankan ringkasan harian serta retensi; yang lain melayani agen dan dashboard, lalu mengambil alih jika leader berhenti melapor selama",
    "Wazuh-compatible API on port": "API kompatibel Wazuh pada port",
    "No manager has registered yet.": "Belum ada manager yang terdaftar.",
    "Your new enrollment token": "Token pendaftaran baru Anda",
    "Copy it now — the page will not show it again.": "Salin sekarang — halaman ini tidak akan menampilkannya lagi.",
    "Paste this token into the install command below. It works once and expires in": "Tempel token ini ke perintah instalasi di bawah. Token berlaku sekali dan kedaluwarsa dalam",
    "Group": "Grup",

    # agents / host
    "Agents · Alderson Fleet": "Server · Alderson Fleet",
    "Agents": "Server",
    "Managed agents": "Server terkelola",
    "No servers yet.": "Belum ada server.",
    "click a server name to open its page": "klik nama server untuk membuka halamannya",
    "Deploy a server": "Tambahkan server",
    "OS": "OS",
    "Agent status": "Status agen",
    "Agents table": "Tabel server",
    "Reporting": "Melapor",
    "Silent": "Senyap",
    "Vulnerabilities": "Kerentanan",
    "Checks passed": "Pemeriksaan lulus",
    "Open vulnerability findings": "Temuan kerentanan terbuka",
    "no heartbeat within the allowed window": "tidak ada heartbeat dalam batas waktu",
    "no scan yet": "belum ada pemindaian",
    "none critical or high": "tidak ada yang kritis atau tinggi",
    "critical or high": "kritis atau tinggi",
    "swipe the table →": "geser tabel →",
    "Host": "Host",
    "Last check": "Pemeriksaan terakhir",
    "Software issues": "Masalah perangkat lunak",
    "Watched files": "Berkas dipantau",
    "Packages": "Paket",
    "Compliance check": "Pemeriksaan kepatuhan",
    "Run now": "Jalankan sekarang",
    "Compliance checks": "Pemeriksaan kepatuhan",
    "Compliance check": "Pemeriksaan kepatuhan",
    "Alerts on this server": "Peringatan di server ini",
    "Nothing has raised an alert on this server.": "Tidak ada yang memicu peringatan di server ini.",
    "File changes": "Perubahan berkas",
    "No watched file has changed since the baseline was recorded.": "Belum ada berkas dipantau yang berubah sejak baseline dicatat.",
    "File re-check": "Periksa ulang berkas",
    "Vulnerable software scan": "Pemindaian perangkat lunak rentan",
    "Package list": "Daftar paket",
    "Vulnerable software scan": "Pemindaian perangkat lunak rentan",
    "No known vulnerable packages on this server.": "Tidak ada paket rentan yang diketahui di server ini.",
    "Recent tasks": "Tugas terbaru",
    "No tasks have been sent to this server.": "Belum ada tugas yang dikirim ke server ini.",
    "Task type": "Jenis tugas",
    "Agent admin": "Admin agen",
    "Temporary block": "Blokir sementara",
    "Block an IP for a while": "Blokir IP untuk sementara",
    "Target IP": "IP target",
    "public IP, e.g. 203.0.113.9": "IP publik, mis. 203.0.113.9",
    "Block for this long": "Blokir selama",
    "Seconds": "Detik",
    "Issue a new secret": "Terbitkan rahasia baru",
    "Remove this agent": "Hapus agen ini",
    "Removing an agent stops accepting its data immediately. Issuing a new secret means the old agent must enroll again.": "Menghapus agen langsung menghentikan penerimaan datanya. Menerbitkan rahasia baru berarti agen lama harus mendaftar ulang.",
    "This server has not been checked yet. Use “Run now” above and pick “Compliance check”.": "Server ini belum diperiksa. Gunakan “Jalankan sekarang” di atas lalu pilih “Pemeriksaan kepatuhan”.",
    "Adds a temporary firewall rule on this server with nftables. The rule removes itself when the time runs out. Needs the admin role.": "Menambahkan aturan firewall sementara di server ini dengan nftables. Aturan terhapus sendiri saat waktu habis. Perlu peran admin.",
    "Installed → fixed": "Terpasang → diperbaiki",
    "Old → new fingerprint": "Sidik lama → baru",
    "Package": "Paket",
    "Change": "Perubahan",
    "Check": "Pemeriksaan",
    "Result": "Hasil",
    "Activity": "Aktivitas",

    # audit / changelog / misc status words
    "Audit log · Alderson Fleet": "Log audit · Alderson Fleet",
    "Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups. Append-only, kept for": "Siapa melakukan apa: login, perubahan konfigurasi, keputusan peringatan dan kasus, pemblokiran sementara, dan cadangan. Hanya ditambah, disimpan selama",
    "Audit entries": "Entri audit",
    "Who": "Siapa",
    "Action": "Aksi",
    "Object": "Objek",
    "Detail": "Detail",
    "From": "Dari",
    "To": "Ke",
    "No audit entries match.": "Tidak ada entri audit yang cocok.",
    "search action, actor or object": "cari aksi, aktor, atau objek",
    "Changelog · Alderson Fleet": "Riwayat perubahan · Alderson Fleet",
    "Release history": "Riwayat rilis",
    "Every release from the first public version to now, newest first. Each entry lists what changed in plain language.": "Setiap rilis dari versi publik pertama sampai sekarang, terbaru lebih dulu. Setiap entri menjelaskan perubahan dengan bahasa sederhana.",
    "Changelog file is empty.": "Berkas riwayat perubahan kosong.",
    "releases": "rilis",
    "first public": "publik pertama",
    "current": "saat ini",
    "latest": "terbaru",
    "Unknown": "Tidak diketahui",
    "Switching language…": "Mengganti bahasa…",
}

# Common status/severity/category words that appear in filters, chips or
# table cells as standalone text nodes.
UI_ID.update({
    "CRITICAL": "KRITIS", "HIGH": "TINGGI", "MEDIUM": "SEDANG", "LOW": "RENDAH",
    "CRITICAL": "KRITIS", "Critical": "Kritis", "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah",
    "critical": "kritis", "high": "tinggi", "medium": "sedang", "low": "rendah",
    "fail": "gagal", "passed": "lulus", "passing": "lulus", "failing": "gagal",
    "waiting": "menunggu", "unknown": "tidak diketahui", "resolved": "selesai",
    "silent": "senyap", "urgent": "mendesak", "open": "terbuka",
    "removed": "dihapus", "total": "total", "servers": "server", "server": "server",
    "watched files": "berkas dipantau", "checks passing": "pemeriksaan lulus",
    "events scored": "event dinilai", "events scored · 24h": "event dinilai · 24 jam",
    "alerts · 24h": "peringatan · 24 jam", "open cases": "kasus terbuka",
    "open findings": "temuan terbuka", "open vulnerabilities": "kerentanan terbuka",
    "configuration checks": "pemeriksaan konfigurasi", "servers active": "server aktif",
    "servers reporting": "server melapor", "alerts waiting": "peringatan menunggu",
    "known vulnerable package findings": "temuan paket rentan diketahui",
    "level": "tingkat", "tier": "tier", "rule": "aturan", "product": "produk",
    "tags": "tag", "target": "target", "case": "kasus", "alerts": "peringatan",
    "alert": "peringatan", "notes": "catatan", "no alerts": "tidak ada peringatan",
    "Under 12 hours": "Kurang dari 12 jam", "Last 24 hours": "24 jam terakhir",
    "Related events": "Peristiwa terkait", "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu diperiksa", "Why this fired": "Alasan pemicu",
    "Systematic": "Sistematis",
    "Built-in rule": "Aturan bawaan", "Wazuh CTI ruleset": "Aturan Wazuh CTI",
    "Alderson model": "Model Alderson", "Correlation rule": "Aturan korelasi",
    "Threat intel IoC match": "Kecocokan IoC intelijen ancaman", "File integrity check": "Pemeriksaan integritas berkas",
    "Vulnerability scan": "Pemindaian kerentanan",

    # category labels
    "Sign-in activity": "Aktivitas login",
    "Web traffic": "Lalu lintas web",
    "File integrity": "Integritas berkas",
    "Vulnerable software": "Perangkat lunak rentan",
    "System audit": "Audit sistem",
    "Firewall": "Firewall",
    "Kernel": "Kernel",
    "Kernel protection": "Perlindungan kernel",
    "Containers": "Kontainer",
    "Network intrusion": "Intrusi jaringan",
    "Running processes": "Proses berjalan",
    "Correlated activity": "Aktivitas berkorelasi",
    "Correlated activity": "Aktivitas berkorelasi",
    "Service": "Layanan",
    "Known-bad indicator": "Indikator berbahaya",
    "Blocked login attempts": "Percobaan login diblokir",
    "Application": "Aplikasi",
    "Automation": "Otomasi",
    "Systemd": "Systemd",
    "System": "Sistem",
    "Cloud": "Cloud",
    "Configuration": "Konfigurasi",
    "Network": "Jaringan",
    "Suricata IDS": "IDS Suricata",
    "Wazuh hygiene": "Kebersihan Wazuh",
    "Wazuh manager": "Manager Wazuh",
    "Event": "Peristiwa",
    "Exploit": "Eksploit",
})

# Placeholder / title / aria-label attributes
ATTR_ID = {
    "Search alerts: IP, host, title...": "Cari peringatan: IP, host, judul...",
    "Title, description, IP or raw text": "Judul, deskripsi, IP, atau teks log",
    "Requirement, control, evidence or server": "Requirement, kontrol, bukti, atau server",
    "Username": "Nama pengguna",
    "Password": "Kata sandi",
    "username": "nama pengguna",
    "password (12+ chars, letters + numbers)": "kata sandi (12+ karakter, huruf + angka)",
    "What did you find? What did you do next?": "Apa yang Anda temukan? Apa yang dilakukan berikutnya?",
    "note (optional)": "catatan (opsional)",
    "public IP, e.g. 203.0.113.9": "IP publik, mis. 203.0.113.9",
    "search action, actor or object": "cari aksi, aktor, atau objek",
    "e.g. Contact the on-call analyst at ext. 120": "mis. Hubungi analis jaga di ekstensi 120",
    "https://10.0.0.5:8443": "https://10.0.0.5:8443",
    "https://...": "https://...",
    "Alert categories": "Kategori peringatan",
    "Alert filters": "Filter peringatan",
    "Alerts list": "Daftar peringatan",
    "Alerts": "Peringatan",
    "All alerts": "Semua peringatan",
    "Alert report": "Laporan peringatan",
    "Filtered alert export": "Ekspor peringatan terfilter",
    "Alert message preview": "Pratinjau pesan peringatan",
    "Alert design and preview": "Desain dan pratinjau peringatan",
    "Alert count by hour in the last 24 hours": "Jumlah peringatan per jam dalam 24 jam terakhir",
    "Alert and case count by hour over the last 24 hours": "Jumlah peringatan dan kasus per jam dalam 24 jam terakhir",
    "Alert sources and targeted servers": "Sumber peringatan dan server target",
    "Agents table": "Tabel server",
    "Agent status": "Status agen",
    "Agent admin": "Admin agen",
    "Alderson model": "Model Alderson",
    "Audit entries": "Entri audit",
    "Automation and alerts": "Otomasi dan peringatan",
    "Case board": "Papan kasus",
    "Case filter": "Filter kasus",
    "Comp": "Kepatuhan",
    "Compliance": "Kepatuhan",
    "Compliance filters": "Filter kepatuhan",
    "Compliance posture report": "Laporan postur kepatuhan",
    "Compliance summary": "Ringkasan kepatuhan",
    "Compliance checks": "Pemeriksaan kepatuhan",
    "Compliance report": "Laporan kepatuhan",
    "Connect a server": "Hubungkan server",
    "Current site": "Situs saat ini",
    "Detections and response": "Deteksi dan respons",
    "Download alert report": "Unduh laporan peringatan",
    "Download compliance report": "Unduh laporan kepatuhan",
    "Export alert report": "Ekspor laporan peringatan",
    "Export compliance report": "Ekspor laporan kepatuhan",
    "File changes": "Perubahan berkas",
    "Fleet summary": "Ringkasan fleet",
    "Fleet readiness": "Kesiapan fleet",
    "Framework": "Kerangka kerja",
    "Group settings": "Pengaturan grup",
    "Groups and checks": "Grup dan pemeriksaan",
    "Internal use only": "Hanya untuk internal",
    "Main": "Navigasi utama",
    "Managers": "Manager",
    "Operational highlights": "Sorotan operasional",
    "Pages": "Halaman",
    "People": "Pengguna",
    "Prepared for audit review": "Disusun untuk tinjauan audit",
    "Preview channel": "Kanal pratinjau",
    "Registered servers": "Server terdaftar",
    "Related events": "Peristiwa terkait",
    "Requirements": "Requirement",
    "Release history": "Riwayat rilis",
    "Review queue": "Antrean tinjauan",
    "Role": "Peran",
    "Search audit log": "Cari log audit",
    "Seconds": "Detik",
    "Security team": "Tim keamanan",
    "Settings": "Pengaturan",
    "Sites and assurance": "Situs dan jaminan",
    "Software issues": "Masalah perangkat lunak",
    "Target IP": "IP target",
    "Task type": "Jenis tugas",
    "Temporary block": "Blokir sementara",
    "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu diperiksa",
    "Why this fired": "Alasan pemicu",
    "Note": "Catatan",
    "Notes": "Catatan",
    "Alerts in this case": "Peringatan dalam kasus ini",
    "File changes": "Perubahan berkas",
    "Host": "Host",
    "Dashboard address": "Alamat dashboard",
}

# Whole sentences with interpolated counts/times. The replacement is applied to
# the stripped text node; surrounding whitespace is preserved by translate_text.
REGEX_ID: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(?:(\d[\d.,]*) )?alerts? in this view, newest first\. Open one to read the evidence and what to check\.$"),
     lambda m: f"{m.group(1) + ' ' if m.group(1) else ''}peringatan di tampilan ini, terbaru lebih dulu. Buka salah satu untuk membaca bukti dan hal yang perlu diperiksa."),
    (re.compile(r"^Page (\d+) of (\d+)$"), lambda m: f"Halaman {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^(\d[\d.,]*) alerts?$"), lambda m: f"{m.group(1)} peringatan"),
    (re.compile(r"^(\d[\d.,]*) alert[s]? · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{m.group(1)} peringatan · {m.group(2)} peringatan cocok di tampilan ini. Pilih template dan format; ekspor menyertakan grafik ringkasan dan mengikuti filter di atas."),
    (re.compile(r"^(\d[\d.,]*) characters$"), lambda m: f"{m.group(1)} karakter"),
    (re.compile(r"^(\d[\d.,]*) days$"), lambda m: f"{m.group(1)} hari"),
    (re.compile(r"^(\d[\d.,]*) tokens issued$"), lambda m: f"{m.group(1)} token diterbitkan"),
    (re.compile(r"^(\d[\d.,]*) accounts?$"), lambda m: f"{m.group(1)} akun"),
    (re.compile(r"^(\d[\d.,]*) agents?$"), lambda m: f"{m.group(1)} agen"),
    (re.compile(r"^(\d[\d.,]*) requirements in view$"), lambda m: f"{m.group(1)} requirement dalam tampilan"),
    (re.compile(r"^(\d+) (?:critical|high|medium|low|fail|pass|silent|urgent|waiting|open|total|removed|watched|packages|servers?|files?|checks?|alerts?|cases?|events?)$", re.I),
     lambda m: f"{m.group(1)} " + _word_translate(m.group(0).split(" ", 1)[1])),
    (re.compile(r"^(\d[\d.,]*) (critical|high|medium|low) · (\d[\d.,]*) (high|medium|low) · (\d[\d.,]*) (medium|low) · (\d[\d.,]*) low$", re.I),
     lambda m: m.group(0)),
    (re.compile(r"^(\d+) pass · (\d+) fail · (\d+) not applicable$"), lambda m: f"{m.group(1)} lulus · {m.group(2)} gagal · {m.group(3)} tidak berlaku"),
    (re.compile(r"^(\d+) pass · (\d+) fail · (\d+) waiting for data · (\d+) not applicable$"), lambda m: f"{m.group(1)} lulus · {m.group(2)} gagal · {m.group(3)} menunggu data · {m.group(4)} tidak berlaku"),
    (re.compile(r"^(\d[\d.,]*) — (\d[\d.,]*) passing, (\d[\d.,]*) failing, (\d[\d.,]*) waiting for data\. Green means fresh evidence; offline servers or old scans stay waiting\.$"),
     lambda m: f"{m.group(1)} — {m.group(2)} lulus, {m.group(3)} gagal, {m.group(4)} menunggu data. Hijau berarti bukti masih baru; server offline atau pemindaian lama tetap menunggu."),
    (re.compile(r"^(\d+) of (\d+) servers reported in\. (\d+) alerts? arrived in the last 24 hours\.$"), lambda m: f"{m.group(1)} dari {m.group(2)} server melapor. {m.group(3)} peringatan masuk dalam 24 jam terakhir."),
    (re.compile(r"^(\d+) alerts? arrived in the last 24 hours\.$"), lambda m: f"{m.group(1)} peringatan masuk dalam 24 jam terakhir."),
    (re.compile(r"^All (\d+) servers? reported in\. No new alerts are waiting for you\.$"), lambda m: f"Semua {m.group(1)} server melapor. Tidak ada peringatan baru yang menunggu."),
    (re.compile(r"^(\d+) alerts? · level (\w+) · tier (\w+)$"), lambda m: f"{m.group(1)} peringatan · level {m.group(2)} · tier {m.group(3)}"),
    (re.compile(r"^level (\S+)$"), lambda m: f"tingkat {m.group(1)}"),
    (re.compile(r"^rule level (\w+) tier (\w+)$"), lambda m: f"level aturan {m.group(1)} tier {m.group(2)}"),
    (re.compile(r"^(\d+) alert[s]? in this case$"), lambda m: f"{m.group(1)} peringatan dalam kasus ini"),
    (re.compile(r"^(\d+) alerts? · opened (.+)$"), lambda m: f"{m.group(1)} peringatan · dibuka {m.group(2)}"),
    (re.compile(r"^(\d+) alert[s]? · opened"), lambda m: f"{m.group(1)} peringatan · dibuka"),
    (re.compile(r"^(\d+) critical · (\d+) high · (\d+) medium · (\d+) low$"), lambda m: f"{m.group(1)} kritis · {m.group(2)} tinggi · {m.group(3)} sedang · {m.group(4)} rendah"),
    (re.compile(r"^(\d+) reporting · (\d+) silent · (\d+) total\. Each row is one Linux server running the Alderson Fleet agent\.$"),
     lambda m: f"{m.group(1)} melapor · {m.group(2)} senyap · {m.group(3)} total. Setiap baris adalah satu server Linux yang menjalankan agen Alderson Fleet."),
    (re.compile(r"^latest alert (.+)$"), lambda m: f"peringatan terbaru {translate_text(m.group(1), 'id')}"),
    (re.compile(r"^Run #(\d+)$"), lambda m: f"Proses #{m.group(1)}"),
    (re.compile(r"^(\d+) alert[s]?$"), lambda m: f"{m.group(1)} peringatan"),
    (re.compile(r"^(\S+) · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} peringatan cocok di tampilan ini. Pilih template dan format; ekspor menyertakan grafik ringkasan dan mengikuti filter di atas."),
    (re.compile(r"^(\d[\d.,]*) matching alert[s]? in this view\."), lambda m: f"{m.group(1)} peringatan cocok di tampilan ini."),
    # alert title patterns
    (re.compile(r"^SSH login attempt for unknown user (.+) from (.+)$"), lambda m: f"Percobaan login SSH untuk pengguna tidak dikenal {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^SSH root login via password authentication [-–] (.+)$"), lambda m: f"Login root SSH dengan kata sandi - {m.group(1)}"),
    (re.compile(r"^Password login accepted for (.+) from (.+)$"), lambda m: f"Login kata sandi diterima untuk {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^Root signed in with a password from (.+)$"), lambda m: f"Root登录 dengan kata sandi dari {m.group(1)}".replace("登录", " login")),
    (re.compile(r"^File integrity(?::|\.)? (modified|created|deleted) (.+)$"),
     lambda m: f"Integritas berkas: {_action_id(m.group(1))} {m.group(2)}"),
    (re.compile(r"^File change: (.+)$"), lambda m: f"Perubahan berkas: {m.group(1)}"),
    (re.compile(r"^File change then process execution on (.+)$"), lambda m: f"Perubahan berkas lalu eksekusi proses di {m.group(1)}"),
    (re.compile(r"^Unit failed to start: (.+)$"), lambda m: f"Unit gagal dijalankan: {m.group(1)}"),
    (re.compile(r"^System audit: (.+)$"), lambda m: f"Audit sistem: {m.group(1)}"),
    (re.compile(r"^Web request for a sensitive path: (.+)$"), lambda m: f"Permintaan web ke jalur sensitif: {m.group(1)}"),
    (re.compile(r"^WordPress endpoint probe: (.+)$"), lambda m: f"Probe endpoint WordPress: {m.group(1)}"),
    (re.compile(r"^Critical/high vulnerabilities: (.+) findings on (.+)$"), lambda m: f"Kerentanan kritis/tinggi: {m.group(1)} temuan di {m.group(2)}"),
    (re.compile(r"^AppArmor denied capable on (.+)$"), lambda m: f"AppArmor menolak kapabilitas {m.group(1)}"),
    (re.compile(r"^Cron job downloads or executes code$"), lambda m: "Tugas cron mengunduh atau menjalankan kode"),
    (re.compile(r"^Source code enumeration detection by keyword - (.+)$"), lambda m: f"Deteksi enumerasi kode sumber berdasarkan kata kunci - {m.group(1)}"),
    # alert descriptions
    (re.compile(r"^Someone tried to log in as a user that does not exist on this server\. \[T1110\.001\]$"),
     lambda m: "Ada yang mencoba login sebagai pengguna yang tidak ada di server ini. [T1110.001]"),
    (re.compile(r"^systemd could not start a unit\.$"), lambda m: "systemd tidak dapat menjalankan sebuah unit."),
    (re.compile(r"^(\d+) file changes were recorded in the 15 minutes before this process ran\. Compare the changed paths with the command that ran\.$"),
     lambda m: f"{m.group(1)} perubahan berkas tercatat dalam 15 menit sebelum proses ini berjalan. Bandingkan jalur yang berubah dengan perintah yang dijalankan."),
    (re.compile(r"^The Alderson model judged this log line suspicious\. It is a classifier, not proof of an attack: check the evidence line\.$"),
     lambda m: "Model Alderson menilai baris log ini mencurigakan. Ini pengklasifikasi, bukan bukti serangan: periksa baris buktinya."),
    (re.compile(r"^The client sent something that is not an SSH banner \(scanner or exploit tool\)\. \[T1595\.001\]$"),
     lambda m: "Klien mengirim sesuatu yang bukan banner SSH (alat pemindai atau eksploit). [T1595.001]"),
    (re.compile(r"^An HTTP client asked for a path that usually only an attacker probes\. \[T1190, T1595\.003\]$"),
     lambda m: "Klien HTTP meminta jalur yang biasanya hanya diuji penyerang. [T1190, T1595.003]"),
    (re.compile(r"^An access was blocked by an AppArmor profile\. \[T1562\.001\]$"),
     lambda m: "Sebuah akses diblokir oleh profil AppArmor. [T1562.001]"),
    (re.compile(r"^A request hit a WordPress login or XML-RPC endpoint\. \[T1595\.003\]$"),
     lambda m: "Permintaan mengenai endpoint login WordPress atau XML-RPC. [T1595.003]"),
    (re.compile(r"^The vulnerability scan found packages with CRITICAL or HIGH CVEs\.$"),
     lambda m: "Pemindaian kerentanan menemukan paket dengan CVE KRITIS atau TINGGI."),
    (re.compile(r"^Critical file change (.+) \((modified|created|deleted)\) reported by the agent\.$"),
     lambda m: f"Perubahan berkas kritis {m.group(1)} ({_action_id(m.group(2))}) dilaporkan oleh agen."),
    (re.compile(r"^A non-root account signed in with a password; key-based auth is the baseline\. \[T1078\]$"),
     lambda m: "Akun non-root login memakai kata sandi; autentikasi kunci seharusnya menjadi standar. [T1078]"),
    (re.compile(r"^A scheduled job for root runs: (.+)$"), lambda m: f"Tugas terjadwal untuk root berjalan: {m.group(1)}"),
    (re.compile(r"^Detects a successful SSH login as root using password authentication\.(.+)$"),
     lambda m: "Mendeteksi login SSH root yang berhasil memakai kata sandi." + m.group(1)),
    (re.compile(r"^The log line matched a rule from the Wazuh ruleset\. The same line always gives the same result\.$"),
     lambda m: "Baris log cocok dengan aturan dari ruleset Wazuh. Baris yang sama selalu memberi hasil yang sama."),
    (re.compile(r"^The log line matched a rule that ships with Alderson Fleet\. The same line always gives the same result\.$"),
     lambda m: "Baris log cocok dengan aturan bawaan Alderson Fleet. Baris yang sama selalu memberi hasil yang sama."),
    (re.compile(r"^(.+) · Alderson Fleet$"), lambda m: f"{translate_text(m.group(1), 'id')} · Alderson Fleet"),
]

PHRASE_ID = {
    "passed": "lulus", "passing": "lulus", "failing": "gagal", "waiting for data": "menunggu data",
    "not verified": "belum terverifikasi", "not applicable": "tidak berlaku",
    "alert": "peringatan", "alerts": "peringatan", "case": "kasus", "cases": "kasus",
    "server": "server", "servers": "server", "file": "berkas", "files": "berkas",
}


def _action_id(value: str) -> str:
    return {"modified": "diubah", "created": "dibuat", "deleted": "dihapus"}.get(value.lower(), value)


def _word_translate(word: str) -> str:
    return UI_ID.get(word, UI_ID.get(word.lower(), word))


PATTERNS_ID = [
    (re.compile(r"\bCRITICAL\b", re.I), lambda m: "KRITIS" if m.group(0).isupper() else "kritis"),
    (re.compile(r"\bHIGH\b", re.I), lambda m: "TINGGI" if m.group(0).isupper() else "tinggi"),
    (re.compile(r"\bMEDIUM\b", re.I), lambda m: "SEDANG" if m.group(0).isupper() else "sedang"),
    (re.compile(r"\bLOW\b", re.I), lambda m: "RENDAH" if m.group(0).isupper() else "rendah"),
    (re.compile(r"\burgent\b", re.I), "mendesak"),
    (re.compile(r"\bWhat happened\b"), "Apa yang terjadi"),
    (re.compile(r"\bWhat to check\b"), "Yang perlu diperiksa"),
    (re.compile(r"\bWhy this fired\b"), "Alasan pemicu"),
    (re.compile(r"\bEvidence line\b"), "Baris bukti"),
    (re.compile(r"\bRaised by\b"), "Sumber"),
    (re.compile(r"\bOpen alert in Alderson Fleet\b"), "Buka peringatan di Alderson Fleet"),
    (re.compile(r"\bWHAT HAPPENED\b"), "APA YANG TERJADI"),
    (re.compile(r"\bWHAT TO CHECK\b"), "YANG PERLU DIPERIKSA"),
    (re.compile(r"\bEVIDENCE\b"), "BUKTI"),
]


def translate_text(text: str, lang: str = "en") -> str:
    """Translate one visible text fragment (preserves surrounding whitespace)."""
    if normalize_lang(lang) != "id" or not text:
        return text
    stripped = text.strip()
    if not stripped:
        return text
    if stripped in UI_ID:
        return text.replace(stripped, UI_ID[stripped], 1)
    for rx, repl in REGEX_ID:
        if rx.match(stripped):
            try:
                out = repl(rx.match(stripped))  # type: ignore[arg-type]
            except Exception:
                out = stripped
            if out != stripped:
                return text.replace(stripped, out, 1)
    # phrase substitutions for mixed fixed/dynamic text
    out = stripped
    for rx, repl in PATTERNS_ID:
        out = rx.sub(repl, out)
    for en, idn in SUB_PHRASES_ID:
        if en.lower() in out.lower() and en not in out:
            out = re.sub(re.escape(en), idn, out, flags=re.I)
        elif en in out:
            out = out.replace(en, idn)
    if out != stripped:
        return text.replace(stripped, out, 1)
    return text


def translate_attr(value: str, lang: str = "en") -> str:
    if normalize_lang(lang) != "id" or not value:
        return value
    if value in ATTR_ID:
        return ATTR_ID[value]
    for key, val in ATTR_ID.items():
        if value == key:
            return val
    return value


_SKIP_TAGS = {"script", "style", "pre", "code", "textarea"}
_TAG_RE = re.compile(r"(<[^>]+>)|([^<]+)")


def localize_html(page_html: str, lang: str = "en") -> str:
    """Translate rendered static HTML into Indonesian, leaving logs/code intact."""
    lang = normalize_lang(lang)
    if lang != "id":
        return page_html
    page_html = re.sub(r'<html([^>]*)\blang="[^"]*"', r'<html\1lang="id"', page_html, count=1)
    out: list[str] = []
    stack: list[str] = []
    for m in _TAG_RE.finditer(page_html):
        tag, text = m.group(1), m.group(2)
        if tag is not None:
            low = tag.lower()
            closing = low.startswith("</")
            name_match = re.match(r"</?\s*([a-zA-Z0-9]+)", low)
            name = name_match.group(1) if name_match else ""
            if tag.startswith("<!--"):
                out.append(tag)
                continue
            if not closing and name in _SKIP_TAGS:
                stack.append(name)
            elif closing and name in _SKIP_TAGS and name in stack:
                while stack and stack[-1] != name:
                    stack.pop()
                if stack:
                    stack.pop()
            if not stack and not closing and name:
                # translate user-visible attributes on normal elements
                def repl_attr(am):
                    attr, value = am.group(1), am.group(2)
                    return f'{attr}="{html.escape(translate_attr(html.unescape(value), lang), quote=True)}"'
                tag = re.sub(r'\b(placeholder|title|aria-label)="([^"]*)"', repl_attr, tag)
            out.append(tag)
        else:
            if stack:
                out.append(text)
            else:
                out.append(translate_text(text, lang))
    return "".join(out)


# Extra alert/status/guide vocabulary added for the bilingual alert layer.
UI_ID.update({
    "new": "baru", "acked": "diakui", "snoozed": "ditunda", "false_positive": "bukan ancaman",
    "resolved": "selesai", "false positive": "bukan ancaman",
    "Process execution": "Eksekusi proses", "Correlated events": "Peristiwa berkorelasi",
    "Other": "Lainnya", "Sign-in activity": "Aktivitas login", "Web traffic": "Lalu lintas web",
    "Vulnerable software": "Perangkat lunak rentan", "Configuration checks": "Pemeriksaan konfigurasi",
    "File changes": "Perubahan berkas", "Containers": "Kontainer", "System audit": "Audit sistem",
    "All categories": "Semua kategori", "All servers": "Semua server", "Any category": "Semua kategori",
    "Any server": "Semua server", "Any severity": "Semua keparahan", "Any status": "Semua status",
    "in this view": "di tampilan ini", "newest first": "terbaru lebih dulu",
    "Open alert in Alderson Fleet": "Buka peringatan di Alderson Fleet",
    "Open Alderson Fleet": "Buka Alderson Fleet",
    "Alderson Fleet digest": "Ringkasan Alderson Fleet",
    "Alert categories": "Kategori peringatan",
    "Alert filters": "Filter peringatan",
    "Alerts list": "Daftar peringatan",
    "Open case": "Buka kasus", "Resolved": "Selesai", "Open": "Terbuka",
    "false alarm": "alarm palsu", "legitimate activity": "aktivitas sah",
    "Administrator": "Administrator", "Analyst": "Analis", "Viewer": "Pemirsa",
    "admin": "admin", "analyst": "analis", "viewer": "pemirsa",
    "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah", "Critical": "Kritis",
    "HIGH": "TINGGI", "MEDIUM": "SEDANG", "LOW": "RENDAH", "CRITICAL": "KRITIS",
    "4 core AI roles (default)": "4 peran AI inti (default)",
    "AI roles only call a model": "Hanya peran AI yang memanggil model",
    "core — 4 AI roles (default)": "inti — 4 peran AI (default)",
    "extended — adds 4 optional roles": "diperluas — tambah 4 peran opsional",
    "No AI analyst run yet for this case.": "Belum ada proses analis AI untuk kasus ini.",
    "Give the model a moment; this card refreshes while it reads.": "Beri model waktu sebentar; kartu ini diperbarui saat ia membaca.",
    "Start an AI analyst run for this case": "Mulai proses analis AI untuk kasus ini",
    "Run analyst": "Jalankan analis",
    "Run AI analyst": "Jalankan analis AI",
    "Run analyst again": "Jalankan analis lagi",
    "AI analyst is disabled in Settings.": "Analis AI dinonaktifkan di Pengaturan.",
    "AI analyst is on, but no model endpoint is configured.": "Analis AI aktif, tetapi endpoint model belum dikonfigurasi.",
    "Retry": "Coba lagi",
    "Role catalog": "Katalog peran",
    "See all 13 roles and what each one does": "Lihat semua 13 peran dan tugasnya",
})

# Alert investigation prompts and explanation texts (source: manager/alerts.py).
UI_ID.update({
    "Do you know the source address and the account?": "Apakah Anda mengenali alamat sumber dan akunnya?",
    "Was there a successful sign-in from the same address? See the related events below.": "Apakah ada login berhasil dari alamat yang sama? Lihat peristiwa terkait di bawah.",
    "If not expected: block the address, change the password and check for new accounts or SSH keys.": "Jika tidak diharapkan: blokir alamat tersebut, ganti kata sandi, dan periksa akun atau kunci SSH baru.",
    "Did the server answer with 200, or with 403/404? A refused request did no harm.": "Apakah server menjawab 200, atau 403/404? Permintaan yang ditolak tidak menimbulkan bahaya.",
    "Is the source one of your own scanners or monitors?": "Apakah sumbernya salah satu pemindai atau monitor Anda sendiri?",
    "If the request succeeded, check the application log and look for new files in the web folder.": "Jika permintaan berhasil, periksa log aplikasi dan cari berkas baru di folder web.",
    "Did someone on the team change this file, or was there a package update at that time?": "Apakah seseorang di tim mengubah berkas ini, atau ada pembaruan paket saat itu?",
    "If not, compare the file with a backup and check who was signed in.": "Jika bukan, bandingkan berkas dengan cadangan dan periksa siapa yang sedang login.",
    "Open the server page and sort the findings by severity.": "Buka halaman server dan urutkan temuan berdasarkan keparahan.",
    "Update the packages that have a fixed version, then run the scan again.": "Perbarui paket yang sudah memiliki versi perbaikan, lalu jalankan pemindaian lagi.",
    "Check whether the server connected out to this indicator, or only received traffic from it.": "Periksa apakah server terhubung keluar ke indikator ini, atau hanya menerima lalu lintas darinya.",
    "Outgoing traffic is the serious case: isolate the server and find the process.": "Lalu lintas keluar adalah kasus serius: isolasi server dan cari prosesnya.",
    "Read the related events in order.": "Baca peristiwa terkait secara berurutan.",
    "If the final step succeeded and nobody recognises it, treat the server as compromised.": "Jika langkah terakhir berhasil dan tidak ada yang mengenalinya, anggap server telah dibobol.",
    "Read the evidence line: is it part of normal work on this server?": "Baca baris bukti: apakah ini bagian dari pekerjaan normal di server ini?",
    "If it is expected, mark it as “Not a threat”. If not, acknowledge it and write down what you find in the case.": "Jika memang diharapkan, tandai “Bukan ancaman”. Jika tidak, akui dan tulis temuan Anda pada kasus.",
    "The Alderson model, a small classifier, judged this log line suspicious. It reads text patterns and cannot confirm an attack. False alarms on server logs are common, so read the evidence first.": "Model Alderson, pengklasifikasi kecil, menilai baris log ini mencurigakan. Ia membaca pola teks dan tidak dapat memastikan serangan. Alarm palsu pada log server umum terjadi, jadi baca buktinya dulu.",
    "The log line matched a rule from the Wazuh ruleset. The same line always gives the same result.": "Baris log cocok dengan aturan dari ruleset Wazuh. Baris yang sama selalu memberi hasil yang sama.",
    "The log line matched a rule that ships with Alderson Fleet. The same line always gives the same result.": "Baris log cocok dengan aturan bawaan Alderson Fleet. Baris yang sama selalu memberi hasil yang sama.",
    "The log line contains an address, domain or hash from the known-bad list.": "Baris log memuat alamat, domain, atau hash dari daftar berbahaya.",
    "Several events that look harmless alone happened close together and form a known attack sequence.": "Beberapa peristiwa yang tampak tidak berbahaya terjadi berdekatan dan membentuk urutan serangan yang dikenal.",
    "The agent compared a watched file with its last known state and found a difference.": "Agen membandingkan berkas yang dipantau dengan kondisi terakhir yang diketahui dan menemukan perbedaan.",
    "The vulnerability scan found installed packages with known HIGH or CRITICAL flaws.": "Pemindaian kerentanan menemukan paket terpasang dengan celah TINGGI atau KRITIS yang diketahui.",
})


REGEX_ID.extend([
    (re.compile(r"^\[(auth|fim|vulnerability|correlation|http|kernel|systemd|audit|runtime|docker|network)\] (.+)$"),
     lambda m: f"[{translate_text({'auth':'Aktivitas login','fim':'Integritas berkas','vulnerability':'Perangkat lunak rentan','correlation':'Aktivitas berkorelasi','http':'Lalu lintas web','kernel':'Kernel','systemd':'Systemd','audit':'Audit sistem','runtime':'Proses berjalan','docker':'Kontainer','network':'Jaringan'}.get(m.group(1), m.group(1)), 'id')}] {m.group(2)}"),
    (re.compile(r"^rule level (\S+) · tags (.+) · product (\S+) · event score (.+) · entity score (.+)$"),
     lambda m: f"level aturan {m.group(1)} · tag {m.group(2)} · produk {m.group(3)} · skor event {m.group(4)} · skor entitas {m.group(5)}"),
    (re.compile(r"^In total, the same alert repeated (\d+) more time[s]? . Repeats within (\d+) minutes are counted here instead of raising a new alert\.$"),
     lambda m: f"Secara total, peringatan yang sama berulang {m.group(1)} kali lagi. Pengulangan dalam {m.group(2)} menit dihitung di sini dan tidak membuat peringatan baru."),
    (re.compile(r"^In total, the same alert repeated (\d+) more time[s]? \. Repeats within (\d+) minutes are counted here instead of raising a new alert\.$"),
     lambda m: f"Secara total, peringatan yang sama berulang {m.group(1)} kali lagi. Pengulangan dalam {m.group(2)} menit dihitung di sini dan tidak membuat peringatan baru."),
    (re.compile(r"^(\.+) · (\d+) alerts?$"), lambda m: f"{m.group(1)} · {m.group(2)} peringatan"),
])


UI_ID.update({
    "Data stays local · v": "Data tetap lokal · v",
    "needs action": "perlu ditindak",
    "grouped by server, category and target": "dikelompokkan berdasarkan server, kategori, dan target",
    "category view": "tampilan kategori",
    "all alerts": "semua peringatan",
    "Fleet-wide derived controls": "Kontrol turunan seluruh fleet",
    "controls and latest evidence": "kontrol dan bukti terbaru",
    "Last changed": "Terakhir diubah",
    "last changed": "terakhir diubah",
    "Microsoft Teams webhook URL from": "URL webhook Microsoft Teams dari",
    "in your Teams/flow environment.": "di environment Teams/flow Anda.",
    "Open the guide": "Buka panduan",
    "Low and above": "Rendah ke atas",
    "Medium and above": "Sedang ke atas",
    "High and above": "Tinggi ke atas",
    "Critical only": "Hanya kritis",
    "reporting": "melapor", "revoked": "dicabut", "online": "online", "offline": "offline",
    "arrived in the last 24 hours": "masuk dalam 24 jam terakhir",
    "critical or high": "kritis atau tinggi", "urgent": "mendesak",
    "known vulnerable package findings": "temuan paket rentan diketahui",
    "grouped by server": "dikelompokkan berdasarkan server",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Setiap manager yang memakai database ini terdaftar di sini. Satu manager memegang lease scheduler (leader) dan menjalankan ringkasan harian serta retensi; yang lain melayani agen dan dashboard, lalu mengambil alih jika leader berhenti melapor selama",
    "Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups. Append-only, kept for": "Siapa melakukan apa: login, perubahan konfigurasi, keputusan peringatan dan kasus, pemblokiran sementara, dan cadangan. Hanya ditambah, disimpan selama",
    "Wazuh-compatible API on port": "API kompatibel Wazuh pada port",
    "Medium and above": "Sedang ke atas", "Critical only": "Hanya kritis",
    "Default": "Default", "Alert": "Peringatan",
    "days.": "hari.",
    "seconds.": "detik.",
    "checks.": "pemeriksaan.",
    "versions.": "versi.",
})

REGEX_ID.extend([
    (re.compile(r"^/ (Alerts|Cases|Compliance|Servers|Audit log|Settings|Guide|Changelog|Overview|Agents)$"),
     lambda m: "/ " + translate_text(m.group(1), "id")),
    (re.compile(r"^Data stays local · v(.+)$"), lambda m: f"Data tetap lokal · v{m.group(1)}"),
    (re.compile(r"^level ([A-Za-z_]+)$"), lambda m: f"tingkat {translate_text(m.group(1), 'id')}"),
    (re.compile(r"^(.+?) — (\d+) passing, (\d+) failing, (\d+) waiting for data\. Green means fresh evidence; offline servers or old scans stay waiting\.$"),
     lambda m: f"{m.group(1)} — {m.group(2)} lulus, {m.group(3)} gagal, {m.group(4)} menunggu data. Hijau berarti bukti masih baru; server offline atau pemindaian lama tetap menunggu."),
    (re.compile(r"^(.+?) · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} peringatan cocok di tampilan ini. Pilih template dan format; ekspor menyertakan grafik ringkasan dan mengikuti filter di atas."),
    (re.compile(r"^(\d[\d.,]*) arrived in the last 24 hours$"), lambda m: f"{m.group(1)} masuk dalam 24 jam terakhir"),
    (re.compile(r"^(\d[\d.,]*) critical or high$"), lambda m: f"{m.group(1)} kritis atau tinggi"),
    (re.compile(r"^(\d[\d.,]*) \((\d[\d.,]*) urgent\)$"), lambda m: f"{m.group(1)} ({m.group(2)} mendesak)"),
    (re.compile(r"^(\d+) critical · (\d+) high · (\d+) medium · (\d+) low$"), lambda m: f"{m.group(1)} kritis · {m.group(2)} tinggi · {m.group(3)} sedang · {m.group(4)} rendah"),
    (re.compile(r"^(\d+) removed · (\d[\d.,]*) events scored$"), lambda m: f"{m.group(1)} dihapus · {m.group(2)} event dinilai"),
    (re.compile(r"^(\d[\d.,]*) removed · (\d[\d.,]*) events scored$"), lambda m: f"{m.group(1)} dihapus · {m.group(2)} event dinilai"),
    (re.compile(r"^(.+?) · (\d+) days$"), lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} hari"),
    (re.compile(r"^(.+?) · (\d+) seconds\.$"), lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} detik."),
    (re.compile(r"^Wazuh-compatible API on port (\d+): (.+)$"), lambda m: f"API kompatibel Wazuh pada port {m.group(1)}: {m.group(2)}"),
    (re.compile(r"^(.+?) · last changed (.+)$"), lambda m: f"{translate_text(m.group(1), 'id')} · terakhir diubah {m.group(2)}"),
])


UI_ID.update({
    "Known vulnerable package findings": "Temuan paket rentan diketahui",
    "Alderson Fleet alerts": "Peringatan Alderson Fleet",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Setiap manager yang memakai database ini terdaftar di sini. Satu manager memegang lease scheduler (leader) dan menjalankan ringkasan harian serta retensi; yang lain melayani agen dan dashboard, lalu mengambil alih jika leader berhenti melapor selama",
    "Use All categories to include every category, including future ones. Uncheck it to choose specific categories; at least one is required.": "Gunakan Semua kategori untuk memasukkan setiap kategori, termasuk kategori baru. Hilangkan centang untuk memilih kategori tertentu; minimal satu harus dipilih.",
    "Hostname or agent id": "Nama host atau ID agen",
    "Sign-in activity, file integrity, ...": "Aktivitas login, integritas berkas, ...",
    "Rule source, MITRE tags and product": "Sumber aturan, tag MITRE, dan produk",
    "Titles, descriptions and check steps in alerts, Telegram/Teams messages and exports use this language. Raw log evidence is never altered.": "Judul, deskripsi, dan langkah pemeriksaan pada peringatan, pesan Telegram/Teams, serta ekspor memakai bahasa ini. Bukti log mentah tidak pernah diubah.",
    "level unknown": "tingkat tidak diketahui",
    "latest scan": "pemindaian terbaru",
    "servers · waiting": "server · menunggu",
    "Sign in to see": "Masuk untuk melihat",
})

SUB_PHRASES_ID = [
    ("known vulnerable package findings", "temuan paket rentan diketahui"),
    ("runs on your own network", "berjalan di jaringan Anda sendiri"),
    ("level unknown", "tingkat tidak diketahui"),
    ("latest scan", "pemindaian terbaru"),
]

OLD_DESC_PAT = re.compile(r"^Detects a successful SSH login as root using password authentication\.$")
# full sample description (two sentences) replaces the prefix-only rule
REGEX_ID = [(rx, repl) for rx, repl in REGEX_ID if not (getattr(rx, "pattern", "") or "").startswith("^Detects a successful SSH login")]
REGEX_ID.extend([
    (re.compile(r"^Detects a successful SSH login as root using password authentication\. Direct root SSH access via password bypasses key-based authentication best practice and is a common indicator of credential compromise\.$"),
     lambda m: "Mendeteksi login SSH root yang berhasil memakai kata sandi. Akses SSH root langsung dengan kata sandi melewati praktik autentikasi berbasis kunci dan sering menjadi indikator kompromi kredensial."),
    (re.compile(r"^(\d+) kritis · (\d+) tinggi · (\d+) medium · (\d+) low$"), lambda m: f"{m.group(1)} kritis · {m.group(2)} tinggi · {m.group(3)} sedang · {m.group(4)} rendah"),
    (re.compile(r"^(\d+) kritis · (\d+) tinggi · (\d+) sedang · (\d+) rendah$"), lambda m: m.group(0)),
    (re.compile(r"^(\d+) critical in 24h · high and medium are in the queue above$"), lambda m: f"{m.group(1)} kritis dalam 24 jam · tinggi dan sedang ada di antrean di atas"),
    (re.compile(r"^(\d+) alerts · peak (\d+)$"), lambda m: f"{m.group(1)} peringatan · puncak {m.group(2)}"),
    (re.compile(r"^(\d+),?(\d*) \((\d[\d.,]*) urgent\)$"), lambda m: f"{m.group(0).replace(' urgent', ' mendesak')}"),
    (re.compile(r"^Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups\. Append-only, kept for (\d+) days\.$"),
     lambda m: f"Siapa melakukan apa: login, perubahan konfigurasi, keputusan peringatan dan kasus, pemblokiran sementara, dan cadangan. Hanya ditambah, disimpan selama {m.group(1)} hari."),
    (re.compile(r"^Every manager that points at this database registers here\. One manager holds the scheduler lease \(leader\) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for (\d+) seconds\.$"),
     lambda m: f"Setiap manager yang memakai database ini terdaftar di sini. Satu manager memegang lease scheduler (leader) dan menjalankan ringkasan harian serta retensi; yang lain melayani agen dan dashboard, lalu mengambil alih jika leader berhenti melapor selama {m.group(1)} detik."),
    (re.compile(r"^Wazuh-compatible API on port (\d+): authenticate, agents, agent groups and cluster nodes\. Endpoint list in docs/wazuh-api-compatibility\.md\.$"),
     lambda m: f"API kompatibel Wazuh pada port {m.group(1)}: autentikasi, agen, grup agen, dan node klaster. Daftar endpoint ada di docs/wazuh-api-compatibility.md."),
])


UI_ID.update({
    "Self-signed certificate: copy /etc/pki/tls/certs/fleet.crt from this host to the VM and add --ca-bundle fleet.crt to the command above.": "Sertifikat self-signed: salin /etc/pki/tls/certs/fleet.crt dari host ini ke VM lalu tambahkan --ca-bundle fleet.crt ke perintah di atas.",
    "used by": "dipakai oleh", "expires": "kedaluwarsa", "issued": "diterbitkan",
    "Status": "Status", "Token": "Token", "Group": "Grup", "Created by": "Dibuat oleh",
    "available": "tersedia", "used": "terpakai", "revoked": "dicabut",
})
REGEX_ID.extend([
    (re.compile(r"^used by (.+)$"), lambda m: f"dipakai oleh {m.group(1)}"),
    (re.compile(r"^(\d+) ([smhd]) ago$"), lambda m: _ago_id(m.group(1), m.group(2))),
    (re.compile(r"^expires (.+)$"), lambda m: f"kedaluwarsa {m.group(1)}"),
    (re.compile(r"^(.+) · last changed (.+)$"), lambda m: f"{translate_text(m.group(1), 'id')} · terakhir diubah {m.group(2)}"),
])


def _ago_id(number: str, unit: str) -> str:
    return {"s": f"{number} detik lalu", "m": f"{number} menit lalu", "h": f"{number} jam lalu", "d": f"{number} hari lalu"}.get(unit, f"{number}{unit} lalu")


UI_ID.update({
    "configured": "terkonfigurasi", "not configured": "belum dikonfigurasi",
    "saved, leave empty to keep it": "tersimpan, biarkan kosong untuk mempertahankannya",
    "last digest": "ringkasan terakhir", "last run": "proses terakhir", "at": "pukul",
    "Optional; sent as": "Opsional; dikirim sebagai",
    "in the Teams webhook payload for gateways that route by conversation.": "di payload webhook Teams untuk gateway yang merutekan berdasarkan percakapan.",
    "E-mail": "Email", "Optional": "Opsional",
    "19:...@thread.tacv2 (optional)": "19:...@thread.tacv2 (opsional)",
    "saved, leave empty to keep it": "tersimpan, biarkan kosong untuk mempertahankannya",
    "https://...": "https://...",
    "last digest": "ringkasan terakhir",
    "last run": "proses terakhir",
    "last backup": "cadangan terakhir",
    "last restore test": "uji pemulihan terakhir",
    "last sign-in": "masuk terakhir",
    "Last sign-in": "Masuk terakhir",
    "No manager has registered yet.": "Belum ada manager yang terdaftar.",
    "last changed": "terakhir diubah",
})
ATTR_ID.update({
    "saved, leave empty to keep it": "tersimpan, biarkan kosong untuk mempertahankannya",
    "19:...@thread.tacv2 (optional)": "19:...@thread.tacv2 (opsional)",
    "https://...": "https://...",
})
REGEX_ID.extend([
    (re.compile(r"^last digest (.+)$"), lambda m: f"ringkasan terakhir {m.group(1)}"),
    (re.compile(r"^last run (.+)$"), lambda m: f"proses terakhir {m.group(1)}"),
    (re.compile(r"^(.+) alerts? · peak (.+)$"), lambda m: f"{m.group(1)} peringatan · puncak {m.group(2)}"),
])


UI_ID.update({
    "When the alert fired": "Saat peringatan dipicu",
    "Grouping in the console": "Pengelompokan di konsol",
    "Alert link": "Tautan peringatan",
    "Deep link to the alert page": "Tautan langsung ke halaman peringatan",
    "IP, file path or entity": "IP, jalur berkas, atau entitas",
    "Plain-language cause": "Penyebab dalam bahasa sederhana",
    "Raw log excerpt": "Cuplikan log mentah",
    "First three investigation prompts": "Tiga pertanyaan pemeriksaan pertama",
    "optional · read-only": "opsional · hanya-baca",
    "AI analyst reads a case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It is off by default, uses only the configured model endpoint, and never runs commands or changes a server.": "Analis AI membaca peringatan yang sudah ada pada kasus lalu menulis ringkasan, penjelasan bukti, pertanyaan pemeriksaan, dan draf laporan. Fitur ini mati secara default, hanya memakai endpoint model yang dikonfigurasi, dan tidak pernah menjalankan perintah atau mengubah server.",
    "Tier 2 Evidence": "Tier 2 Bukti",
    "AI extended — runs when the case has data": "AI diperluas — berjalan saat kasus punya data",
    "core — 4 AI roles (default)": "inti — 4 peran AI (default)",
    "extended — adds 4 optional roles": "diperluas — tambah 4 peran opsional",
    "Account database or sudoers modified from a command line": "Database akun atau sudoers diubah dari baris perintah",
    "authenticate, agents, agent groups and cluster nodes. Endpoint list in docs/wazuh-api-compatibility.md.": "autentikasi, agen, grup agen, dan node klaster. Daftar endpoint ada di docs/wazuh-api-compatibility.md.",
})
SUB_PHRASES_ID.extend([
    ("authenticate, agents, agent groups and cluster nodes. Endpoint list in docs/wazuh-api-compatibility.md.", "autentikasi, agen, grup agen, dan node klaster. Daftar endpoint ada di docs/wazuh-api-compatibility.md."),
    ("Account database or sudoers modified from a command line", "Database akun atau sudoers diubah dari baris perintah"),
])
REGEX_ID.extend([
    (re.compile(r"^(\d+) online · this node (.+)$"), lambda m: f"{m.group(1)} online · node ini {m.group(2)}"),
    (re.compile(r"^(.+?) · this node$"), lambda m: f"{translate_text(m.group(1), 'id')} · node ini"),
    (re.compile(r"^off · (.+) profile · endpoint (.+)$"), lambda m: f"nonaktif · profil {m.group(1)} · endpoint {m.group(2)}"),
])
