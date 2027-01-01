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
    "HostKestrel": "HostKestrel",
    "Security Ops · Read-only": "Security Ops · Read-only",
    "Overview": "Ringkasan",
    "Operations": "Operasi",
    "Alerts": "Alert",
    "All alerts": "Semua alert",
    "Cases": "Kasus",
    "Servers": "Server",
    "AI Analyst": "Analis AI",
    "AI Settings": "Pengaturan AI",
    "Role Catalog": "Katalog Peran",
    "Assurance": "Kesiapan audit",
    "Compliance": "Compliance",
    "Audit log": "Log audit",
    "System": "Sistem",
    "Changelog": "Riwayat perubahan",
    "Settings": "Pengaturan",
    "Guide": "Panduan",
    "Command Center": "Command Center",
    "Home": "Beranda",
    "Sign out": "Keluar",
    "Live": "Aktif",
    "off": "mati",
    "on": "aktif",
    "AI off": "AI mati",
    "AI on": "AI aktif",
    "Summary API": "API ringkasan",
    "Agents API": "API agen",
    "runs on your own network": "jalan di jaringan kamu sendiri",
    "Data stays local · v": "Data tetap di server kamu · v",
    "Search alerts: IP, host, title...": "Cari alert: IP, host, judul...",
    "Main": "Navigasi utama",
    "Current site": "Site sekarang",
    "HostKestrel home": "Beranda HostKestrel",

    # login
    "Sign in": "Masuk",
    "Password": "Password",
    "Username": "Username",
    "Sign in · HostKestrel": "Masuk · HostKestrel",
    "Sign in to see what needs attention on your servers, and to show auditors the work is done.": "Masuk buat lihat apa yang perlu diurus di server kamu, sekalian jadi bukti buat auditor.",
    "Every sign-in is written to the audit log. Passwords need at least 12 characters with letters and numbers.": "Semua login dicatat di log audit. Password minimal 12 karakter, campur huruf dan angka.",
    "That username and password do not match. Try again.": "Username atau password-nya salah. Coba lagi.",
    "Your sign-in page expired. Reload and try again.": "Halaman login-nya sudah expired. Refresh lalu coba lagi.",

    # fleet / command center
    "Command Center · HostKestrel": "Command Center · HostKestrel",
    "Alerts, server activity and audit readiness across your fleet. One console for what happened, what needs a decision and what to check next.": "Alert, aktivitas server, dan kesiapan audit di satu tempat. Kelihatan apa yang terjadi, apa yang perlu diputuskan, dan apa yang dicek berikutnya.",
    "Deploy a server": "Tambah server",
    "Alerts waiting": "Alert belum dicek",
    "Open cases": "Kasus terbuka",
    "Servers reporting": "Server aktif",
    "Configuration checks": "Pengecekan konfigurasi",
    "Open vulnerabilities": "Celah keamanan terbuka",
    "Detections and response": "Deteksi dan respons",
    "Alerts raised and cases opened over the last 24 hours": "Alert dan kasus 24 jam terakhir",
    "Last 24 hours": "24 jam terakhir",
    "Top alert sources": "Sumber alert teratas",
    "Addresses behind sign-in, web, network and known-bad alerts": "Alamat IP di balik alert login, web, jaringan, dan daftar berbahaya",
    "Ranking": "Peringkat",
    "Locations": "Lokasi",
    "Servers with the most alerts": "Server dengan alert terbanyak",
    "Servers ranked by alert volume": "Server diurutkan dari alert terbanyak",
    "All servers": "Semua server",
    "Review queue": "Perlu dicek",
    "Alerts waiting for a decision": "Alert yang nunggu keputusan",
    "Open alert": "Buka alert",
    "No alerts are waiting for a decision.": "Aman, nggak ada alert yang nunggu keputusan.",
    "Fleet readiness": "Kesiapan fleet",
    "No servers enrolled yet.": "Belum ada server terdaftar.",
    "Open compliance": "Buka compliance",
    "Sites, 24-hour pulse and audit posture": "Site, aktivitas 24 jam, dan status audit",
    "Sites": "Site",
    "Sites and assurance": "Site dan kesiapan audit",
    "Open vulnerabilities": "Celah keamanan terbuka",
    "No alerts are waiting for a decision.": "Aman, nggak ada alert yang nunggu keputusan.",
    "No servers enrolled yet.": "Belum ada server terdaftar.",
    "No alerts in the last 24 hours.": "Nggak ada alert dalam 24 jam terakhir.",
    "No source addresses in the last 24 hours.": "Nggak ada alamat sumber dalam 24 jam terakhir.",
    "No known vulnerable packages on this server.": "Nggak ada paket rentan di server ini.",
    "Open findings": "Temuan terbuka",
    "Last 24 hours": "24 jam terakhir",
    "now": "sekarang",
    "Alerts raised and cases opened over the last 24 hours": "Alert dan kasus dalam 24 jam terakhir",
    "Alert and case count by hour over the last 24 hours": "Jumlah alert dan kasus per jam dalam 24 jam terakhir",
    "Alert count by hour in the last 24 hours": "Jumlah alert per jam dalam 24 jam terakhir",
    "Fleet summary": "Ringkasan fleet",
    "Operational highlights": "Info penting",
    "Alert sources and targeted servers": "Sumber alert dan server yang kena",
    "Sites and assurance": "Site dan kesiapan audit",
    "Review queue": "Perlu dicek",
    "Fleet readiness": "Kesiapan fleet",

    # alerts list + alert detail
    "Alerts · HostKestrel": "Alert · HostKestrel",
    "Alerts list": "Daftar alert",
    "Alert filters": "Filter alert",
    "Filter alerts": "Filter alert",
    "How alerts are raised": "Gimana alert muncul",
    "Any status": "Semua status",
    "Any severity": "Semua tingkat",
    "Any category": "Semua kategori",
    "Any server": "Semua server",
    "Status": "Status",
    "Severity": "Tingkat",
    "Category": "Kategori",
    "Server": "Server",
    "Search": "Cari",
    "Title, description, IP or raw text": "Judul, deskripsi, IP, atau teks log",
    "Apply": "Terapkan",
    "Details": "Detail",
    "Acknowledge": "Tandai ditangani",
    "Resolve": "Selesaikan",
    "Not a threat": "Bukan ancaman",
    "Reopen": "Buka lagi",
    "Evidence line": "Baris bukti",
    "Evidence line · from": "Baris bukti · dari",
    "Raised by": "Sumber",
    "Case number": "Nomor kasus",
    "When": "Waktu",
    "Target": "Target",
    "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu dicek",
    "Why this fired": "Kenapa alert ini muncul",
    "Evidence": "Bukti",
    "Notes": "Catatan",
    "Note": "Catatan",
    "note (optional)": "catatan (opsional)",
    "Save note": "Simpan catatan",
    "No other log lines stored for this target in that window.": "Nggak ada log lain buat target ini di rentang waktu itu.",
    "Around the same time": "Di sekitar waktu yang sama",
    "Related events": "Event terkait",
    "No AI analyst run yet for this case.": "Kasus ini belum pernah dicek analis AI.",
    "Alerts in this case": "Alert di kasus ini",
    "No alerts attached.": "Belum ada alert di kasus ini.",
    "Targets involved:": "Target yang terlibat:",
    "Categories in this case:": "Kategori di kasus ini:",
    "Opened / latest": "Dibuka / terbaru",
    "Closed": "Ditutup",
    "Close this case": "Tutup kasus",
    "Reopen case": "Buka lagi kasusnya",
    "Previous runs": "Proses sebelumnya",
    "Draft report": "Draf laporan",
    "Next checks": "Yang dicek berikutnya",
    "What the evidence shows": "Apa yang kelihatan dari buktinya",
    "Write down what you checked and what you did next, so the next person does not repeat the same work.": "Tulis apa yang sudah kamu cek dan lakukan, biar yang lain nggak ngulang dari awal.",
    "No notes yet. Write down what you checked so the next person does not repeat it.": "Belum ada catatan. Tulis apa yang sudah dicek biar yang lain nggak ngulang dari awal.",
    "No alerts attached.": "Belum ada alert di kasus ini.",
    "This role did not finish:": "Peran ini nggak sampai selesai:",
    "AI analyst is on, but the model endpoint is not configured in the manager environment.": "Analis AI sudah nyala, tapi endpoint modelnya belum diatur di environment manager.",
    "AI analyst is reading the case evidence. This page updates when it finishes.": "Analis AI lagi baca bukti kasusnya. Halaman ini update sendiri kalau sudah selesai.",
    "AI analyst reads this case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It never runs commands or changes a server. Everything here is AI-generated guidance — verify the evidence.": "Analis AI baca alert di kasus ini, lalu bikin ringkasan, penjelasan bukti, daftar yang perlu dicek, dan draf laporan. Dia nggak pernah menjalankan perintah atau mengubah server. Semua ini tulisan AI, jadi tetap cocokkan sama buktinya.",
    "Alert #": "Alert #",
    "No other log lines stored for this target in that window.": "Nggak ada log lain buat target ini di rentang waktu itu.",

    # cases
    "Cases · HostKestrel": "Kasus · HostKestrel",
    "Cases group alerts from the same server, category and target. Open a case to read the evidence and team notes.": "Alert dengan server, kategori, dan target yang sama dijadiin satu kasus. Buka kasusnya buat lihat bukti dan catatan tim.",
    "Open": "Terbuka",
    "Resolved": "Selesai",
    "All": "Semua",
    "Open case →": "Buka kasus →",
    "Case board": "Daftar kasus",
    "Case filter": "Filter kasus",

    # compliance
    "Compliance · HostKestrel": "Compliance · HostKestrel",
    "Compliance summary": "Ringkasan compliance",
    "Compliance filters": "Filter compliance",
    "Compliance posture report": "Laporan kondisi compliance",
    "Download compliance report": "Download laporan compliance",
    "Framework": "Framework",
    "Requirement status": "Status requirement",
    "Search": "Cari",
    "Requirement, control, evidence or server": "Requirement, kontrol, bukti, atau server",
    "Filter compliance": "Filter compliance",
    "Filtered view": "Hasil filter",
    "Clear filters": "Hapus filter",
    "Passing": "Lulus",
    "Failing": "Gagal",
    "Waiting for data": "Menunggu data",
    "Not applicable": "Nggak berlaku",
    "Requirements": "Requirement",
    "in this framework": "di framework ini",
    "in this filtered view": "di hasil filter ini",
    "requirements with fresh evidence": "requirement yang buktinya masih baru",
    "requirements with a failing control": "requirement yang kontrolnya gagal",
    "offline server or stale scan": "server offline atau scan-nya sudah lama",
    "no control applies": "nggak ada kontrol yang cocok",
    "Export report": "Export laporan",
    "Export compliance report": "Export laporan compliance",
    "Choose a template and format. The export uses the filters above and includes summary charts.": "Pilih template dan format. Isinya ikut filter di atas, sudah termasuk grafik ringkasan.",
    "Report template": "Template laporan",
    "Report title": "Judul laporan",
    "Subtitle": "Subjudul",
    "Prepared by": "Dibuat oleh",
    "Footer note": "Catatan footer",
    "Custom template text (optional)": "Teks template custom (opsional)",
    "Download PDF": "Download PDF",
    "Download Excel": "Download Excel",
    "Download Word": "Download Word",
    "Download CSV": "Download CSV",
    "Audit evidence": "Bukti audit",
    "Executive summary": "Ringkasan buat atasan",
    "Custom report": "Laporan custom",
    "Custom values are used when “Custom report” is selected. PDF, Excel and Word include a status chart and a server summary chart/table; CSV exports the current filtered rows.": "Teks custom cuma kepakai kalau kamu pilih “Laporan custom”. PDF, Excel, dan Word ada grafik status dan ringkasan per server; CSV isinya baris yang lagi difilter.",
    "Scope": "Cakupan",
    "Control": "Kontrol",
    "Result": "Hasil",
    "Evidence": "Bukti",
    "No requirements match the selected filters.": "Nggak ada requirement yang cocok sama filternya.",
    "to see the full framework.": "buat lihat semua isi framework.",
    "No controls are mapped to this requirement yet.": "Belum ada kontrol yang dipasangkan ke requirement ini.",
    "fleet": "fleet",
    "The control-to-requirement mapping is an internal working map. Have the control owner review it before handing it to an auditor.": "Pemetaan kontrol ke requirement ini catatan kerja internal. Minta pemilik kontrolnya cek dulu sebelum dikasih ke auditor.",
    "report:": "laporan:",

    # settings / automation / channels / AI
    "Settings · HostKestrel": "Pengaturan · HostKestrel",
    "Add servers, invite people, tune what each group checks, and decide how long data stays.": "Tambah server, tambah user, atur apa yang dicek tiap grup, dan tentukan data disimpan berapa lama.",
    "Connect a server": "Hubungkan server",
    "Create a one-time token, then run the installer on the VM. The server shows up under “Agents” within a minute. The installer only adds its own service — it does not restart or touch anything else on the machine.": "Buat token sekali pakai, lalu jalankan installer di VM. Server-nya muncul di menu “Server” dalam satu menit. Installer cuma nambah service-nya sendiri, nggak restart atau ngubah yang lain.",
    "Group": "Grup",
    "Valid for (hours)": "Berlaku (jam)",
    "Create token": "Buat token",
    "Token": "Token",
    "Created by": "Dibuat oleh",
    "No tokens issued yet.": "Belum ada token yang dibuat.",
    "People": "User",
    "username": "username",
    "password (12+ chars, letters + numbers)": "password (12+ karakter, huruf + angka)",
    "Role": "Peran",
    "viewer": "viewer",
    "analyst": "analis",
    "admin": "admin",
    "Add person": "Tambah user",
    "Last sign-in": "Login terakhir",
    "Viewers can read everything. Analysts can also decide on alerts, close cases and run checks. Admins manage people, servers and settings.": "Viewer bisa lihat semuanya. Analis bisa juga memutuskan alert, menutup kasus, dan menjalankan pengecekan. Admin ngatur user, server, dan pengaturan.",
    "Groups and checks": "Grup dan pengecekan",
    "Each group shares one set of settings: which logs to read, which folders to watch for changes, how often to run checks, and whether temporary IP blocks are allowed.": "Server dalam satu grup pakai pengaturan yang sama: log mana yang dibaca, folder mana yang dipantau, seberapa sering dicek, dan boleh blokir IP sementara atau nggak.",
    "Saving raises the revision number. Agents pick up the new settings on their next heartbeat.": "Tiap disimpan, nomor revisinya naik. Agen ambil pengaturan barunya di heartbeat berikutnya.",
    "Save": "Simpan",
    "Registered servers": "Server terdaftar",
    "Agent id": "ID agen",
    "Managers": "Manager",
    "Automation and alerts": "Otomasi dan alert",
    "One alert goes out to every channel that is configured. The manager checks this schedule every 30 seconds and runs each job once a day. The hours you fill in follow the server's clock; the WIB and UTC time is shown next to each one.": "Alert dikirim ke semua channel yang sudah diatur. Jadwal dicek tiap 30 detik, dan tiap tugas jalan sekali sehari. Jam yang kamu isi ikut jam server; jam WIB dan UTC-nya ada di sebelahnya.",
    "Daily digest": "Ringkasan harian",
    "Retention clean-up": "Bersihkan data lama",
    "Save schedule": "Simpan jadwal",
    "Send digest now": "Kirim ringkasan sekarang",
    "Telegram": "Telegram",
    "Telegram bot token": "Token bot Telegram",
    "Telegram chat id": "ID chat Telegram",
    "Microsoft Teams": "Microsoft Teams",
    "TEAMS_WEBHOOK_URL": "TEAMS_WEBHOOK_URL",
    "TEAMS_DEFAULT_CONVERSATION_ID": "TEAMS_DEFAULT_CONVERSATION_ID",
    "Microsoft Teams webhook URL": "URL webhook Microsoft Teams",
    "Dashboard address, used for the link in each message": "Alamat dashboard, dipakai untuk link di setiap pesan",
    "Save channels": "Simpan channel",
    "Save and send a test": "Simpan dan kirim tes",
    "Turn off Telegram": "Matikan Telegram",
    "Turn off Teams": "Matikan Teams",
    "High and critical alerts are sent. The token and webhook are stored in the manager database, so they are also in its backups; this page never shows them again. E-mail is still set in the manager environment:": "Yang dikirim alert tinggi dan kritis. Token dan webhook disimpan di database manager, jadi ikut ke backup juga; di halaman ini nggak akan ditampilkan lagi. E-mail masih diatur lewat environment manager:",
    "Alert design and preview": "Desain alert dan preview",
    "Choose which alerts leave this manager and what every message shows. Changes appear in the live preview; saving applies them to new alerts, the test button and the e-mail body. The dashboard address above supplies the link inside each message.": "Pilih alert mana yang dikirim dan apa aja isi pesannya. Perubahannya langsung kelihatan di preview; kalau disimpan, berlaku buat alert baru, tombol tes, dan isi e-mail. Link di tiap pesan diambil dari alamat dashboard di atas.",
    "Delivery rules": "Alert yang dikirim",
    "Minimum severity": "Tingkat minimum",
    "All categories": "Semua kategori",
    "Message fields": "Isi pesan",
    "Evidence length": "Panjang bukti",
    "Footer note (optional, 240 characters)": "Catatan footer (opsional, 240 karakter)",
    "Save alert settings": "Simpan pengaturan alert",
    "Alert language": "Bahasa alert",
    "Follow web default": "Ikut bahasa default web",
    "English": "English",
    "Indonesian": "Indonesia",
    "Preview": "Preview",
    "sample alert · not sent": "contoh alert · nggak dikirim",
    "Preview channel": "Channel preview",
    "badge": "label",
    "bot message": "pesan bot",
    "incoming webhook card": "kartu dari webhook",
    "The preview uses a fixed sample alert and is never sent. “Save and send a test” saves these options first and then uses the configured channels above.": "Preview ini cuma contoh dan nggak pernah dikirim. “Simpan dan kirim tes” bakal nyimpan pilihan ini dulu, baru kirim ke channel di atas.",
    "AI analyst": "Analis AI",
    "Enable AI analyst": "Aktifkan analis AI",
    "Only an administrator can change AI analyst settings.": "Cuma admin yang bisa ngubah pengaturan analis AI.",
    "Profile": "Profil",
    "Model:": "Model:",
    "Save AI settings": "Simpan pengaturan AI",
    "Role catalog": "Katalog peran",
    "Core: Triage, Evidence, Investigation, Reporting. Extended adds Vulnerability, Compliance, Platform and CTI when the case has data.": "Inti: Triage, Bukti, Investigasi, Laporan. Extended nambah Celah keamanan, Compliance, Platform, dan CTI kalau kasusnya punya datanya.",
    "See all 13 roles and what each one does": "Lihat semua 13 peran dan tugasnya",
    "13 roles · only AI roles call a model": "13 peran · cuma peran AI yang manggil model",
    "What the Alderson model does": "Model Alderson itu ngapain",
    "It is not a chatbot. It is a small classifier that runs on this manager's CPU: it reads each new log line and decides how suspicious it looks. Fixed rules only find what someone wrote a rule for; the model is there for lines no rule covers.": "Ini bukan chatbot. Ini model kecil yang jalan di CPU manager: baca tiap baris log baru, lalu nilai seberapa mencurigakan. Aturan biasa cuma nemu yang sudah ada aturannya; model ini buat log yang belum kena aturan mana pun.",
    "1. An agent sends a log line. The model puts it in a tier.": "1. Agen kirim satu baris log. Model kasih nilai, masuk tier mana.",
    "2. The two highest tiers, on security-related logs, become a High or Critical alert marked “Raised by Alderson model”.": "2. Dua tier teratas dari log keamanan jadi alert Tinggi atau Kritis dengan tanda “Sumber: Model Alderson”.",
    "3. It never blocks anything by itself. A person decides.": "3. Model nggak pernah blokir apa pun sendiri. Yang mutusin tetap orang.",
    "Expect false alarms: its authors measured about one in three on server logs, and far fewer on web traffic. If the model stops, rules, known-bad indicators, correlation, file checks and vulnerability scans keep working.": "Alarm palsu pasti ada: menurut pembuatnya sekitar satu dari tiga di log server, dan jauh lebih sedikit di traffic web. Kalau modelnya mati, aturan, daftar berbahaya, korelasi, pengecekan file, dan scan celah keamanan tetap jalan.",
    "Privacy: alert evidence is redacted before it leaves this manager, but it can still contain IP addresses, hostnames, paths and usernames. Prefer a local model endpoint.": "Privasi: bukti alert disensor dulu sebelum keluar dari manager, tapi masih bisa ada alamat IP, nama host, path, dan username. Lebih aman pakai model lokal.",
    "· API key stays in the manager environment and is never shown here.": "· API key tetap di environment manager dan nggak pernah ditampilkan di sini.",
    "Backups": "Backup",
    "Last backup": "Backup terakhir",
    "Last restore test": "Tes restore terakhir",
    "Back up now": "Backup sekarang",
    "Test a restore": "Tes restore",
    "database dumps": "dump database",
    "Retention and backups": "Penyimpanan data dan backup",
    "How long we keep data": "Berapa lama data disimpan",
    "Clean up old data now": "Bersihkan data lama sekarang",
    "Set these in the manager environment (": "Ini diatur di environment manager (",
    "and friends). The default of 365 days matches the one-year audit-log requirement in PCI DSS 10.5.1.": "dan teman-temannya). Default 365 hari, pas sama syarat PCI DSS 10.5.1 yang minta log audit disimpan setahun.",
    "Collected events": "Event yang masuk",
    "Compliance and software scans": "Pengecekan compliance dan software",
    "File changes": "Perubahan file",
    "Alerts": "Alert",
    "Audit log": "Log audit",
    "Managers": "Manager",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Semua manager yang pakai database ini muncul di sini. Satu jadi leader dan menjalankan ringkasan harian serta bersih-bersih data; sisanya melayani agen dan dashboard, lalu gantiin kalau leader nggak ada kabar selama",
    "Wazuh-compatible API on port": "API kompatibel Wazuh pada port",
    "No manager has registered yet.": "Belum ada manager yang terdaftar.",
    "Your new enrollment token": "Token baru kamu",
    "Copy it now — the page will not show it again.": "Salin sekarang, soalnya nggak akan ditampilkan lagi.",
    "Paste this token into the install command below. It works once and expires in": "Tempel token ini ke perintah install di bawah. Cuma bisa dipakai sekali dan expired dalam",
    "Group": "Grup",

    # agents / host
    "Agents · HostKestrel": "Server · HostKestrel",
    "Agents": "Server",
    "Managed agents": "Server yang dipantau",
    "No servers yet.": "Belum ada server.",
    "click a server name to open its page": "klik nama server buat buka halamannya",
    "Deploy a server": "Tambah server",
    "OS": "OS",
    "Agent status": "Status agen",
    "Agents table": "Tabel server",
    "Reporting": "Aktif",
    "Silent": "Nggak ada kabar",
    "Vulnerabilities": "Celah keamanan",
    "Checks passed": "Pengecekan lulus",
    "Open vulnerability findings": "Temuan celah keamanan terbuka",
    "no heartbeat within the allowed window": "nggak ada kabar melewati batas waktu",
    "no scan yet": "belum ada scan",
    "none critical or high": "nggak ada yang kritis atau tinggi",
    "critical or high": "kritis atau tinggi",
    "swipe the table →": "geser tabel →",
    "Host": "Host",
    "Last check": "Pengecekan terakhir",
    "Software issues": "Masalah software",
    "Watched files": "File yang dipantau",
    "Packages": "Paket",
    "Compliance check": "Pengecekan compliance",
    "Run now": "Jalankan sekarang",
    "Compliance checks": "Pengecekan compliance",
    "Compliance check": "Pengecekan compliance",
    "Alerts on this server": "Alert di server ini",
    "Nothing has raised an alert on this server.": "Aman, belum ada alert di server ini.",
    "File changes": "Perubahan file",
    "No watched file has changed since the baseline was recorded.": "Belum ada file yang berubah sejak pertama kali dicatat.",
    "File re-check": "Cek ulang file",
    "Vulnerable software scan": "Scan software rentan",
    "Package list": "Daftar paket",
    "Vulnerable software scan": "Scan software rentan",
    "No known vulnerable packages on this server.": "Nggak ada paket rentan di server ini.",
    "Recent tasks": "Tugas terbaru",
    "No tasks have been sent to this server.": "Belum ada tugas yang dikirim ke server ini.",
    "Task type": "Jenis tugas",
    "Agent admin": "Admin agen",
    "Temporary block": "Blokir sementara",
    "Block an IP for a while": "Blokir IP sementara",
    "Target IP": "IP target",
    "public IP, e.g. 203.0.113.9": "IP publik, mis. 203.0.113.9",
    "Block for this long": "Blokir selama",
    "Seconds": "Detik",
    "Issue a new secret": "Buat secret baru",
    "Remove this agent": "Hapus agen ini",
    "Removing an agent stops accepting its data immediately. Issuing a new secret means the old agent must enroll again.": "Kalau agen dihapus, datanya langsung nggak diterima lagi. Kalau buat secret baru, agen lama harus daftar ulang.",
    "This server has not been checked yet. Use “Run now” above and pick “Compliance check”.": "Server ini belum pernah dicek. Klik “Jalankan sekarang” di atas, lalu pilih “Pengecekan compliance”.",
    "Adds a temporary firewall rule on this server with nftables. The rule removes itself when the time runs out. Needs the admin role.": "Nambah aturan firewall sementara di server ini pakai nftables. Hilang sendiri kalau waktunya habis. Butuh peran admin.",
    "Installed → fixed": "Terpasang → versi aman",
    "Old → new fingerprint": "Hash lama → baru",
    "Package": "Paket",
    "Change": "Perubahan",
    "Check": "Pengecekan",
    "Result": "Hasil",
    "Activity": "Aktivitas",

    # audit / changelog / misc status words
    "Audit log · HostKestrel": "Log audit · HostKestrel",
    "Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups. Append-only, kept for": "Siapa ngapain aja: login, ubah konfigurasi, keputusan alert dan kasus, blokir sementara, dan backup. Catatannya nggak bisa diedit, disimpan selama",
    "Audit entries": "Catatan audit",
    "Who": "Siapa",
    "Action": "Aksi",
    "Object": "Objek",
    "Detail": "Detail",
    "From": "Dari",
    "To": "Ke",
    "No audit entries match.": "Nggak ada catatan audit yang cocok.",
    "search action, actor or object": "cari aksi, user, atau objek",
    "Changelog · HostKestrel": "Riwayat perubahan · HostKestrel",
    "Release history": "Riwayat rilis",
    "Every release from the first public version to now, newest first. Each entry lists what changed in plain language.": "Semua rilis dari versi pertama sampai sekarang, yang terbaru di atas. Isinya apa aja yang berubah, pakai bahasa biasa.",
    "Changelog file is empty.": "File riwayat perubahan kosong.",
    "releases": "rilis",
    "first public": "publik pertama",
    "current": "saat ini",
    "latest": "terbaru",
    "Unknown": "Nggak diketahui",
    "Switching language…": "Ganti bahasa…",
}

# Common status/severity/category words that appear in filters, chips or
# table cells as standalone text nodes.
UI_ID.update({
    "CRITICAL": "KRITIS", "HIGH": "TINGGI", "MEDIUM": "SEDANG", "LOW": "RENDAH",
    "CRITICAL": "KRITIS", "Critical": "Kritis", "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah",
    "critical": "kritis", "high": "tinggi", "medium": "sedang", "low": "rendah",
    "fail": "gagal", "passed": "lulus", "passing": "lulus", "failing": "gagal",
    "waiting": "menunggu", "unknown": "nggak diketahui", "resolved": "selesai",
    "silent": "nggak ada kabar", "urgent": "mendesak", "open": "terbuka",
    "removed": "dihapus", "total": "total", "servers": "server", "server": "server",
    "watched files": "file dipantau", "checks passing": "pengecekan lulus",
    "events scored": "event dinilai", "events scored · 24h": "event dinilai · 24 jam",
    "alerts · 24h": "alert · 24 jam", "open cases": "kasus terbuka",
    "open findings": "temuan terbuka", "open vulnerabilities": "celah keamanan terbuka",
    "configuration checks": "pengecekan konfigurasi", "servers active": "server aktif",
    "servers reporting": "server aktif", "alerts waiting": "alert belum dicek",
    "known vulnerable package findings": "temuan paket rentan",
    "level": "tingkat", "tier": "tier", "rule": "aturan", "product": "produk",
    "tags": "tag", "target": "target", "case": "kasus", "alerts": "alert",
    "alert": "alert", "notes": "catatan", "no alerts": "nggak ada alert",
    "Under 12 hours": "Kurang dari 12 jam", "Last 24 hours": "24 jam terakhir",
    "Related events": "Event terkait", "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu dicek", "Why this fired": "Kenapa alert ini muncul",
    "Systematic": "Sistematis",
    "Built-in rule": "Aturan bawaan", "Wazuh CTI ruleset": "Aturan Wazuh CTI",
    "Alderson model": "Model Alderson", "Correlation rule": "Aturan korelasi",
    "Threat intel IoC match": "Cocok sama daftar IoC", "File integrity check": "Pengecekan file integrity",
    "Vulnerability scan": "Scan celah keamanan",

    # category labels
    "Sign-in activity": "Aktivitas login",
    "Web traffic": "Traffic web",
    "File integrity": "File integrity",
    "Vulnerable software": "Software rentan",
    "System audit": "Audit sistem",
    "Firewall": "Firewall",
    "Kernel": "Kernel",
    "Kernel protection": "Perlindungan kernel",
    "Containers": "Container",
    "Network intrusion": "Serangan jaringan",
    "Running processes": "Proses yang jalan",
    "Correlated activity": "Aktivitas yang nyambung",
    "Correlated activity": "Aktivitas yang nyambung",
    "Service": "Layanan",
    "Known-bad indicator": "Daftar berbahaya",
    "Blocked login attempts": "Percobaan login diblokir",
    "Application": "Aplikasi",
    "Automation": "Otomasi",
    "Systemd": "Systemd",
    "System": "Sistem",
    "Cloud": "Cloud",
    "Configuration": "Konfigurasi",
    "Network": "Jaringan",
    "Suricata IDS": "IDS Suricata",
    "Wazuh hygiene": "Wazuh hygiene",
    "Wazuh manager": "Manager Wazuh",
    "Event": "Event",
    "Exploit": "Eksploit",
})

# Placeholder / title / aria-label attributes
ATTR_ID = {
    "Search alerts: IP, host, title...": "Cari alert: IP, host, judul...",
    "Title, description, IP or raw text": "Judul, deskripsi, IP, atau teks log",
    "Requirement, control, evidence or server": "Requirement, kontrol, bukti, atau server",
    "Username": "Username",
    "Password": "Password",
    "username": "username",
    "password (12+ chars, letters + numbers)": "password (12+ karakter, huruf + angka)",
    "What did you find? What did you do next?": "Nemu apa? Terus ngapain?",
    "note (optional)": "catatan (opsional)",
    "public IP, e.g. 203.0.113.9": "IP publik, mis. 203.0.113.9",
    "search action, actor or object": "cari aksi, user, atau objek",
    "e.g. Contact the on-call analyst at ext. 120": "mis. Hubungi yang jaga di ekstensi 120",
    "https://10.0.0.5:8443": "https://10.0.0.5:8443",
    "https://...": "https://...",
    "Alert categories": "Kategori alert",
    "Alert filters": "Filter alert",
    "Alerts list": "Daftar alert",
    "Alerts": "Alert",
    "All alerts": "Semua alert",
    "Alert report": "Laporan alert",
    "Filtered alert export": "Export alert yang difilter",
    "Alert message preview": "Preview pesan alert",
    "Alert design and preview": "Desain dan preview alert",
    "Alert count by hour in the last 24 hours": "Jumlah alert per jam dalam 24 jam terakhir",
    "Alert and case count by hour over the last 24 hours": "Jumlah alert dan kasus per jam dalam 24 jam terakhir",
    "Alert sources and targeted servers": "Sumber alert dan server yang kena",
    "Agents table": "Tabel server",
    "Agent status": "Status agen",
    "Agent admin": "Admin agen",
    "Alderson model": "Model Alderson",
    "Audit entries": "Catatan audit",
    "Automation and alerts": "Otomasi dan alert",
    "Case board": "Daftar kasus",
    "Case filter": "Filter kasus",
    "Comp": "Compliance",
    "Compliance": "Compliance",
    "Compliance filters": "Filter compliance",
    "Compliance posture report": "Laporan kondisi compliance",
    "Compliance summary": "Ringkasan compliance",
    "Compliance checks": "Pengecekan compliance",
    "Compliance report": "Laporan compliance",
    "Connect a server": "Hubungkan server",
    "Current site": "Site sekarang",
    "Detections and response": "Deteksi dan respons",
    "Download alert report": "Download laporan alert",
    "Download compliance report": "Download laporan compliance",
    "Export alert report": "Export laporan alert",
    "Export compliance report": "Export laporan compliance",
    "File changes": "Perubahan file",
    "Fleet summary": "Ringkasan fleet",
    "Fleet readiness": "Kesiapan fleet",
    "Framework": "Framework",
    "Group settings": "Pengaturan grup",
    "Groups and checks": "Grup dan pengecekan",
    "Internal use only": "Khusus internal",
    "Main": "Navigasi utama",
    "Managers": "Manager",
    "Operational highlights": "Info penting",
    "Pages": "Halaman",
    "People": "User",
    "Prepared for audit review": "Dibuat buat keperluan audit",
    "Preview channel": "Channel preview",
    "Registered servers": "Server terdaftar",
    "Related events": "Event terkait",
    "Requirements": "Requirement",
    "Release history": "Riwayat rilis",
    "Review queue": "Perlu dicek",
    "Role": "Peran",
    "Search audit log": "Cari log audit",
    "Seconds": "Detik",
    "Security team": "Tim keamanan",
    "Settings": "Pengaturan",
    "Sites and assurance": "Site dan kesiapan audit",
    "Software issues": "Masalah software",
    "Target IP": "IP target",
    "Task type": "Jenis tugas",
    "Temporary block": "Blokir sementara",
    "What happened": "Apa yang terjadi",
    "What to check": "Yang perlu dicek",
    "Why this fired": "Kenapa alert ini muncul",
    "Note": "Catatan",
    "Notes": "Catatan",
    "Alerts in this case": "Alert di kasus ini",
    "File changes": "Perubahan file",
    "Host": "Host",
    "Dashboard address": "Alamat dashboard",
}

# Whole sentences with interpolated counts/times. The replacement is applied to
# the stripped text node; surrounding whitespace is preserved by translate_text.
REGEX_ID: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(?:(\d[\d.,]*) )?alerts? in this view, newest first\. Open one to read the evidence and what to check\.$"),
     lambda m: f"{m.group(1) + ' ' if m.group(1) else ''}alert di tampilan ini, yang terbaru di atas. Buka salah satu buat lihat bukti dan apa yang perlu dicek."),
    (re.compile(r"^Page (\d+) of (\d+)$"), lambda m: f"Halaman {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^(\d[\d.,]*) alerts?$"), lambda m: f"{m.group(1)} alert"),
    (re.compile(r"^(\d[\d.,]*) alert[s]? · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{m.group(1)} alert · {m.group(2)} alert cocok sama filter ini. Pilih template dan format; isinya ikut filter di atas, sudah termasuk grafik ringkasan."),
    (re.compile(r"^(\d[\d.,]*) characters$"), lambda m: f"{m.group(1)} karakter"),
    (re.compile(r"^(\d[\d.,]*) days$"), lambda m: f"{m.group(1)} hari"),
    (re.compile(r"^(\d[\d.,]*) tokens issued$"), lambda m: f"{m.group(1)} token dibuat"),
    (re.compile(r"^(\d[\d.,]*) accounts?$"), lambda m: f"{m.group(1)} akun"),
    (re.compile(r"^(\d[\d.,]*) agents?$"), lambda m: f"{m.group(1)} agen"),
    (re.compile(r"^(\d[\d.,]*) requirements in view$"), lambda m: f"{m.group(1)} requirement di tampilan ini"),
    (re.compile(r"^(\d+) (?:critical|high|medium|low|fail|pass|silent|urgent|waiting|open|total|removed|watched|packages|servers?|files?|checks?|alerts?|cases?|events?)$", re.I),
     lambda m: f"{m.group(1)} " + _word_translate(m.group(0).split(" ", 1)[1])),
    (re.compile(r"^(\d[\d.,]*) (critical|high|medium|low) · (\d[\d.,]*) (high|medium|low) · (\d[\d.,]*) (medium|low) · (\d[\d.,]*) low$", re.I),
     lambda m: m.group(0)),
    (re.compile(r"^(\d+) pass · (\d+) fail · (\d+) not applicable$"), lambda m: f"{m.group(1)} lulus · {m.group(2)} gagal · {m.group(3)} nggak berlaku"),
    (re.compile(r"^(\d+) pass · (\d+) fail · (\d+) waiting for data · (\d+) not applicable$"), lambda m: f"{m.group(1)} lulus · {m.group(2)} gagal · {m.group(3)} menunggu data · {m.group(4)} nggak berlaku"),
    (re.compile(r"^(\d[\d.,]*) — (\d[\d.,]*) passing, (\d[\d.,]*) failing, (\d[\d.,]*) waiting for data\. Green means fresh evidence; offline servers or old scans stay waiting\.$"),
     lambda m: f"{m.group(1)} — {m.group(2)} lulus, {m.group(3)} gagal, {m.group(4)} menunggu data. Hijau artinya buktinya masih baru; server offline atau scan lama statusnya tetap menunggu."),
    (re.compile(r"^(\d+) of (\d+) servers reported in\. (\d+) alerts? arrived in the last 24 hours\.$"), lambda m: f"{m.group(1)} dari {m.group(2)} server aktif. {m.group(3)} alert masuk dalam 24 jam terakhir."),
    (re.compile(r"^(\d+) alerts? arrived in the last 24 hours\.$"), lambda m: f"{m.group(1)} alert masuk dalam 24 jam terakhir."),
    (re.compile(r"^All (\d+) servers? reported in\. No new alerts are waiting for you\.$"), lambda m: f"Semua {m.group(1)} server aktif. Nggak ada alert baru yang perlu dicek."),
    (re.compile(r"^(\d+) alerts? · level (\w+) · tier (\w+)$"), lambda m: f"{m.group(1)} alert · level {m.group(2)} · tier {m.group(3)}"),
    (re.compile(r"^level (\S+)$"), lambda m: f"tingkat {m.group(1)}"),
    (re.compile(r"^rule level (\w+) tier (\w+)$"), lambda m: f"level aturan {m.group(1)} tier {m.group(2)}"),
    (re.compile(r"^(\d+) alert[s]? in this case$"), lambda m: f"{m.group(1)} alert di kasus ini"),
    (re.compile(r"^(\d+) alerts? · opened (.+)$"), lambda m: f"{m.group(1)} alert · dibuka {m.group(2)}"),
    (re.compile(r"^(\d+) alert[s]? · opened"), lambda m: f"{m.group(1)} alert · dibuka"),
    (re.compile(r"^(\d+) critical · (\d+) high · (\d+) medium · (\d+) low$"), lambda m: f"{m.group(1)} kritis · {m.group(2)} tinggi · {m.group(3)} sedang · {m.group(4)} rendah"),
    (re.compile(r"^(\d+) reporting · (\d+) silent · (\d+) total\. Each row is one Linux server running the Kestrel agent\.$"),
     lambda m: f"{m.group(1)} aktif · {m.group(2)} nggak ada kabar · {m.group(3)} total. Satu baris = satu server Linux yang dipasang agen Kestrel."),
    (re.compile(r"^latest alert (.+)$"), lambda m: f"alert terbaru {translate_text(m.group(1), 'id')}"),
    (re.compile(r"^Run #(\d+)$"), lambda m: f"Proses #{m.group(1)}"),
    (re.compile(r"^(\d+) alert[s]?$"), lambda m: f"{m.group(1)} alert"),
    (re.compile(r"^(\S+) · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} alert cocok sama filter ini. Pilih template dan format; isinya ikut filter di atas, sudah termasuk grafik ringkasan."),
    (re.compile(r"^(\d[\d.,]*) matching alert[s]? in this view\."), lambda m: f"{m.group(1)} alert cocok sama filter ini."),
    # alert title patterns
    (re.compile(r"^SSH login attempt for unknown user (.+) from (.+)$"), lambda m: f"Ada yang coba login SSH pakai user nggak dikenal {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^SSH root login via password authentication [-–] (.+)$"), lambda m: f"Login SSH root pakai password - {m.group(1)}"),
    (re.compile(r"^Password login accepted for (.+) from (.+)$"), lambda m: f"Login pakai password berhasil untuk {m.group(1)} dari {m.group(2)}"),
    (re.compile(r"^Root signed in with a password from (.+)$"), lambda m: f"Login root pakai password dari {m.group(1)}"),
    (re.compile(r"^File integrity(?::|\.)? (modified|created|deleted|permission) (.+)$"),
     lambda m: f"File integrity: {_action_id(m.group(1))} {m.group(2)}"),
    (re.compile(r"^File change: (.+)$"), lambda m: f"Perubahan file: {m.group(1)}"),
    (re.compile(r"^File change then process execution on (.+)$"), lambda m: f"File berubah, lalu ada proses jalan di {m.group(1)}"),
    (re.compile(r"^Unit failed to start: (.+)$"), lambda m: f"Service gagal jalan: {m.group(1)}"),
    (re.compile(r"^Service failed: (.+)$"), lambda m: f"Service crash atau gagal: {m.group(1)}"),
    (re.compile(r"^Service is no longer running: (.+)$"), lambda m: f"Service sudah nggak jalan: {m.group(1)}"),
    (re.compile(r"^Security or access service stopped: (.+)$"), lambda m: f"Service keamanan atau akses dimatikan: {m.group(1)}"),
    (re.compile(r"^Process crashed: (.+)$"), lambda m: f"Proses crash: {m.group(1)}"),
    (re.compile(r"^Container (.+) stopped with exit code (\d+)$"), lambda m: f"Container {m.group(1)} mati dengan exit code {m.group(2)}"),
    (re.compile(r"^Container (.+) ran out of memory$"), lambda m: f"Container {m.group(1)} kehabisan memori"),
    (re.compile(r"^Disk or filesystem error on (.*)$"), lambda m: f"Disk atau filesystem error: {m.group(1)}"),
    (re.compile(r"^Disk full: no space left on device$"), lambda m: "Disk penuh"),
    (re.compile(r"^Database login failed for (.*)$"), lambda m: f"Login database gagal untuk {m.group(1)}"),
    (re.compile(r"^(Mail|VPN) login failed from (.*)$"), lambda m: f"Login {m.group(1)} gagal dari {m.group(2)}"),
    (re.compile(r"^(FTP|Samba) login failed for (.*) from (.*)$"), lambda m: f"Login {m.group(1)} gagal untuk {m.group(2)} dari {m.group(3)}"),
    (re.compile(r"^Login failed on service (.+)$"), lambda m: f"Login gagal di service {m.group(1)}"),
    (re.compile(r"^Command run: (.+)$"), lambda m: f"Perintah dijalankan: {m.group(1)}"),
    (re.compile(r"^System audit: (.+)$"), lambda m: f"Audit sistem: {m.group(1)}"),
    (re.compile(r"^Web request for a sensitive path: (.+)$"), lambda m: f"Request web ke path sensitif: {m.group(1)}"),
    (re.compile(r"^WordPress endpoint probe: (.+)$"), lambda m: f"Ada yang ngetes endpoint WordPress: {m.group(1)}"),
    (re.compile(r"^Critical/high vulnerabilities: (.+) findings on (.+)$"), lambda m: f"Celah keamanan kritis/tinggi: {m.group(1)} temuan di {m.group(2)}"),
    (re.compile(r"^AppArmor denied capable on (.+)$"), lambda m: f"AppArmor nolak akses capability {m.group(1)}"),
    (re.compile(r"^Cron job downloads or executes code$"), lambda m: "Cron job download atau menjalankan kode"),
    (re.compile(r"^Source code enumeration detection by keyword - (.+)$"), lambda m: f"Ada yang nyari-nyari source code - {m.group(1)}"),
    # alert descriptions
    (re.compile(r"^Someone tried to log in as a user that does not exist on this server\. \[T1110\.001\]$"),
     lambda m: "Ada yang coba login pakai user yang nggak ada di server ini. [T1110.001]"),
    (re.compile(r"^systemd could not start a unit\.$"), lambda m: "systemd gagal menjalankan service ini."),
    (re.compile(r"^(\d+) file changes were recorded in the 15 minutes before this process ran\. Compare the changed paths with the command that ran\.$"),
     lambda m: f"{m.group(1)} file berubah dalam 15 menit sebelum proses ini jalan. Cocokkan file yang berubah sama perintah yang dijalankan."),
    (re.compile(r"^The Alderson model judged this log line suspicious\. It is a classifier, not proof of an attack: check the evidence line\.$"),
     lambda m: "Model Alderson menilai baris log ini mencurigakan. Ini baru dugaan, belum tentu serangan: cek baris buktinya."),
    (re.compile(r"^The client sent something that is not an SSH banner \(scanner or exploit tool\)\. \[T1595\.001\]$"),
     lambda m: "Yang nyambung ngirim data yang bukan SSH (biasanya scanner atau tool exploit). [T1595.001]"),
    (re.compile(r"^An HTTP client asked for a path that usually only an attacker probes\. \[T1190, T1595\.003\]$"),
     lambda m: "Ada request ke path yang biasanya cuma dicari penyerang. [T1190, T1595.003]"),
    (re.compile(r"^An access was blocked by an AppArmor profile\. \[T1562\.001\]$"),
     lambda m: "Ada akses yang diblokir AppArmor. [T1562.001]"),
    (re.compile(r"^A request hit a WordPress login or XML-RPC endpoint\. \[T1595\.003\]$"),
     lambda m: "Ada request ke login WordPress atau XML-RPC. [T1595.003]"),
    (re.compile(r"^The vulnerability scan found packages with CRITICAL or HIGH CVEs\.$"),
     lambda m: "Scan nemu paket dengan CVE KRITIS atau TINGGI."),
    (re.compile(r"^Critical file change (.+) \((modified|created|deleted|permission)\) reported by the agent\.$"),
     lambda m: f"Agen lapor file penting {m.group(1)} {_action_id(m.group(2))}."),
    (re.compile(r"^A non-root account signed in with a password; key-based auth is the baseline\. \[T1078\]$"),
     lambda m: "Akun biasa login pakai password, padahal harusnya pakai SSH key. [T1078]"),
    (re.compile(r"^A scheduled job for root runs: (.+)$"), lambda m: f"Cron job root jalan: {m.group(1)}"),
    (re.compile(r"^Detects a successful SSH login as root using password authentication\.(.+)$"),
     lambda m: "Mendeteksi login SSH root yang berhasil pakai password." + m.group(1)),
    (re.compile(r"^The log line matched a rule from the Wazuh ruleset\. The same line always gives the same result\.$"),
     lambda m: "Baris log ini cocok sama aturan dari Wazuh. Baris yang sama hasilnya pasti sama."),
    (re.compile(r"^The log line matched a rule that ships with HostKestrel\. The same line always gives the same result\.$"),
     lambda m: "Baris log ini cocok sama aturan bawaan HostKestrel. Baris yang sama hasilnya pasti sama."),
    (re.compile(r"^(.+) · HostKestrel$"), lambda m: f"{translate_text(m.group(1), 'id')} · HostKestrel"),
]

PHRASE_ID = {
    "passed": "lulus", "passing": "lulus", "failing": "gagal", "waiting for data": "menunggu data",
    "not verified": "belum terverifikasi", "not applicable": "nggak berlaku",
    "alert": "alert", "alerts": "alert", "case": "kasus", "cases": "kasus",
    "server": "server", "servers": "server", "file": "file", "files": "file",
}


def _action_id(value: str) -> str:
    return {"modified": "diubah", "created": "dibuat", "deleted": "dihapus", "permission": "izinnya diubah"}.get(value.lower(), value)


def _word_translate(word: str) -> str:
    return UI_ID.get(word, UI_ID.get(word.lower(), word))


PATTERNS_ID = [
    (re.compile(r"\bCRITICAL\b", re.I), lambda m: "KRITIS" if m.group(0).isupper() else "kritis"),
    (re.compile(r"\bHIGH\b", re.I), lambda m: "TINGGI" if m.group(0).isupper() else "tinggi"),
    (re.compile(r"\bMEDIUM\b", re.I), lambda m: "SEDANG" if m.group(0).isupper() else "sedang"),
    (re.compile(r"\bLOW\b", re.I), lambda m: "RENDAH" if m.group(0).isupper() else "rendah"),
    (re.compile(r"\burgent\b", re.I), "mendesak"),
    (re.compile(r"\bWhat happened\b"), "Apa yang terjadi"),
    (re.compile(r"\bWhat to check\b"), "Yang perlu dicek"),
    (re.compile(r"\bWhy this fired\b"), "Kenapa alert ini muncul"),
    (re.compile(r"\bEvidence line\b"), "Baris bukti"),
    (re.compile(r"\bRaised by\b"), "Sumber"),
    (re.compile(r"\bOpen alert in HostKestrel\b"), "Buka alert di HostKestrel"),
    (re.compile(r"\bWHAT HAPPENED\b"), "APA YANG TERJADI"),
    (re.compile(r"\bWHAT TO CHECK\b"), "YANG PERLU DICEK"),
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
    "new": "baru", "acked": "lagi ditangani", "snoozed": "ditunda", "false_positive": "bukan ancaman",
    "resolved": "selesai", "false positive": "bukan ancaman",
    "Process execution": "Proses dijalankan", "Correlated events": "Event yang nyambung",
    "Other": "Lainnya", "Sign-in activity": "Aktivitas login", "Web traffic": "Traffic web",
    "Vulnerable software": "Software rentan", "Configuration checks": "Pengecekan konfigurasi",
    "File changes": "Perubahan file", "Containers": "Container", "System audit": "Audit sistem",
    "All categories": "Semua kategori", "All servers": "Semua server", "Any category": "Semua kategori",
    "Any server": "Semua server", "Any severity": "Semua tingkat", "Any status": "Semua status",
    "in this view": "di tampilan ini", "newest first": "terbaru di atas",
    "Open alert in HostKestrel": "Buka alert di HostKestrel",
    "Open HostKestrel": "Buka HostKestrel",
    "HostKestrel digest": "Ringkasan HostKestrel",
    "Alert categories": "Kategori alert",
    "Alert filters": "Filter alert",
    "Alerts list": "Daftar alert",
    "Open case": "Buka kasus", "Resolved": "Selesai", "Open": "Terbuka",
    "false alarm": "alarm palsu", "legitimate activity": "aktivitas wajar",
    "Administrator": "Administrator", "Analyst": "Analis", "Viewer": "Viewer",
    "admin": "admin", "analyst": "analis", "viewer": "viewer",
    "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah", "Critical": "Kritis",
    "HIGH": "TINGGI", "MEDIUM": "SEDANG", "LOW": "RENDAH", "CRITICAL": "KRITIS",
    "4 core AI roles (default)": "4 peran AI inti (default)",
    "AI roles only call a model": "Cuma peran AI yang manggil model",
    "core — 4 AI roles (default)": "inti — 4 peran AI (default)",
    "extended — adds 4 optional roles": "extended — tambah 4 peran opsional",
    "No AI analyst run yet for this case.": "Kasus ini belum pernah dicek analis AI.",
    "Give the model a moment; this card refreshes while it reads.": "Tunggu sebentar, kartu ini update sendiri selama model baca datanya.",
    "Start an AI analyst run for this case": "Jalankan analis AI buat kasus ini",
    "Run analyst": "Jalankan analis",
    "Run AI analyst": "Jalankan analis AI",
    "Run analyst again": "Jalankan analis lagi",
    "AI analyst is disabled in Settings.": "Analis AI lagi dimatikan di Pengaturan.",
    "AI analyst is on, but no model endpoint is configured.": "Analis AI sudah nyala, tapi endpoint modelnya belum diatur.",
    "Retry": "Coba lagi",
    "Role catalog": "Katalog peran",
    "See all 13 roles and what each one does": "Lihat semua 13 peran dan tugasnya",
})

# Alert investigation prompts and explanation texts (source: manager/alerts.py).
UI_ID.update({
    "Do you know the source address and the account?": "Kenal nggak sama alamat asal dan akunnya?",
    "Was there a successful sign-in from the same address? See the related events below.": "Ada login yang berhasil dari alamat yang sama? Cek event terkait.",
    "If not expected: block the address, change the password and check for new accounts or SSH keys.": "Kalau nggak kenal: blokir alamatnya, ganti password, dan cek ada akun atau SSH key baru nggak.",
    "Did the server answer with 200, or with 403/404? A refused request did no harm.": "Server jawab 200, atau 403/404? Kalau ditolak, berarti aman.",
    "Is the source one of your own scanners or monitors?": "Asalnya dari scanner atau monitoring kita sendiri?",
    "If the request succeeded, check the application log and look for new files in the web folder.": "Kalau request-nya berhasil, cek log aplikasi dan cari file baru di folder web.",
    "Did someone on the team change this file, or was there a package update at that time?": "Ada orang tim yang ubah file ini, atau pas ada update paket?",
    "If not, compare the file with a backup and check who was signed in.": "Kalau bukan, bandingkan file-nya sama backup dan cek siapa yang lagi login.",
    "Open the server page and sort the findings by severity.": "Buka halaman server-nya, urutkan temuan dari yang paling parah.",
    "Update the packages that have a fixed version, then run the scan again.": "Update paket yang sudah ada versi amannya, lalu scan lagi.",
    "Check whether the server connected out to this indicator, or only received traffic from it.": "Cek apakah server kita yang nyambung ke alamat ini, atau cuma nerima traffic dari sana.",
    "Outgoing traffic is the serious case: isolate the server and find the process.": "Kalau server kita yang nyambung keluar, itu serius: isolasi server-nya dan cari prosesnya.",
    "Read the related events in order.": "Baca event terkaitnya dari awal, urut waktunya.",
    "If the final step succeeded and nobody recognises it, treat the server as compromised.": "Kalau langkah terakhirnya berhasil dan nggak ada yang ngaku, anggap server-nya sudah kebobolan.",
    "Read the evidence line: is it part of normal work on this server?": "Baca baris buktinya: ini aktivitas biasa di server ini bukan?",
    "If it is expected, mark it as “Not a threat”. If not, acknowledge it and write down what you find in the case.": "Kalau memang wajar, pilih “Bukan ancaman”. Kalau nggak, pilih “Tandai ditangani” dan tulis temuannya di kasus.",
    "The Alderson model, a small classifier, judged this log line suspicious. It reads text patterns and cannot confirm an attack. False alarms on server logs are common, so read the evidence first.": "Model Alderson menilai baris log ini mencurigakan. Dia cuma baca pola teks, jadi belum tentu serangan. Alarm palsu di log server lumayan sering, jadi baca buktinya dulu.",
    "The log line matched a rule from the Wazuh ruleset. The same line always gives the same result.": "Baris log ini cocok sama aturan dari Wazuh. Baris yang sama hasilnya pasti sama.",
    "The log line matched a rule that ships with HostKestrel. The same line always gives the same result.": "Baris log ini cocok sama aturan bawaan HostKestrel. Baris yang sama hasilnya pasti sama.",
    "The log line contains an address, domain or hash from the known-bad list.": "Di baris log ini ada alamat, domain, atau hash yang masuk daftar berbahaya.",
    "Several events that look harmless alone happened close together and form a known attack sequence.": "Ada beberapa event yang kalau sendirian kelihatan biasa, tapi terjadi berdekatan dan polanya mirip serangan.",
    "The agent compared a watched file with its last known state and found a difference.": "Agen bandingin file ini sama kondisi terakhirnya, dan ternyata beda.",
    "The vulnerability scan found installed packages with known HIGH or CRITICAL flaws.": "Scan nemu paket terpasang yang punya celah TINGGI atau KRITIS.",
})


REGEX_ID.extend([
    (re.compile(r"^\[(auth|fim|vulnerability|correlation|http|kernel|systemd|audit|runtime|docker|network)\] (.+)$"),
     lambda m: f"[{translate_text({'auth':'Aktivitas login','fim':'File integrity','vulnerability':'Software rentan','correlation':'Aktivitas yang nyambung','http':'Traffic web','kernel':'Kernel','systemd':'Systemd','audit':'Audit sistem','runtime':'Proses berjalan','docker':'Container','network':'Jaringan'}.get(m.group(1), m.group(1)), 'id')}] {m.group(2)}"),
    (re.compile(r"^rule level (\S+) · tags (.+) · product (\S+) · event score (.+) · entity score (.+)$"),
     lambda m: f"level aturan {m.group(1)} · tag {m.group(2)} · produk {m.group(3)} · skor event {m.group(4)} · skor entitas {m.group(5)}"),
    (re.compile(r"^In total, the same alert repeated (\d+) more time[s]? . Repeats within (\d+) minutes are counted here instead of raising a new alert\.$"),
     lambda m: f"Alert yang sama muncul {m.group(1)} kali lagi. Kalau terulang dalam {m.group(2)} menit, cuma dihitung di sini, nggak bikin alert baru."),
    (re.compile(r"^In total, the same alert repeated (\d+) more time[s]? \. Repeats within (\d+) minutes are counted here instead of raising a new alert\.$"),
     lambda m: f"Alert yang sama muncul {m.group(1)} kali lagi. Kalau terulang dalam {m.group(2)} menit, cuma dihitung di sini, nggak bikin alert baru."),
    (re.compile(r"^(\.+) · (\d+) alerts?$"), lambda m: f"{m.group(1)} · {m.group(2)} alert"),
])


UI_ID.update({
    "Data stays local · v": "Data tetap di server kamu · v",
    "needs action": "perlu ditangani",
    "grouped by server, category and target": "dikelompokkan per server, kategori, dan target",
    "category view": "per kategori",
    "all alerts": "semua alert",
    "Fleet-wide derived controls": "Kontrol gabungan semua server",
    "controls and latest evidence": "kontrol dan bukti terbaru",
    "Last changed": "Terakhir diubah",
    "last changed": "terakhir diubah",
    "Microsoft Teams webhook URL from": "URL webhook Microsoft Teams dari",
    "in your Teams/flow environment.": "di environment Teams/flow kamu.",
    "Open the guide": "Buka panduan",
    "Low and above": "Rendah ke atas",
    "Medium and above": "Sedang ke atas",
    "High and above": "Tinggi ke atas",
    "Critical only": "Kritis aja",
    "reporting": "aktif", "revoked": "dicabut", "online": "online", "offline": "offline",
    "arrived in the last 24 hours": "masuk dalam 24 jam terakhir",
    "critical or high": "kritis atau tinggi", "urgent": "mendesak",
    "known vulnerable package findings": "temuan paket rentan",
    "grouped by server": "dikelompokkan per server",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Semua manager yang pakai database ini muncul di sini. Satu jadi leader dan menjalankan ringkasan harian serta bersih-bersih data; sisanya melayani agen dan dashboard, lalu gantiin kalau leader nggak ada kabar selama",
    "Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups. Append-only, kept for": "Siapa ngapain aja: login, ubah konfigurasi, keputusan alert dan kasus, blokir sementara, dan backup. Catatannya nggak bisa diedit, disimpan selama",
    "Wazuh-compatible API on port": "API kompatibel Wazuh pada port",
    "Medium and above": "Sedang ke atas", "Critical only": "Kritis aja",
    "Default": "Default", "Alert": "Alert",
    "days.": "hari.",
    "seconds.": "detik.",
    "checks.": "pengecekan.",
    "versions.": "versi.",
})

REGEX_ID.extend([
    (re.compile(r"^/ (Alerts|Cases|Compliance|Servers|Audit log|Settings|Guide|Changelog|Overview|Agents)$"),
     lambda m: "/ " + translate_text(m.group(1), "id")),
    (re.compile(r"^Data stays local · v(.+)$"), lambda m: f"Data tetap di server kamu · v{m.group(1)}"),
    (re.compile(r"^level ([A-Za-z_]+)$"), lambda m: f"tingkat {translate_text(m.group(1), 'id')}"),
    (re.compile(r"^(.+?) — (\d+) passing, (\d+) failing, (\d+) waiting for data\. Green means fresh evidence; offline servers or old scans stay waiting\.$"),
     lambda m: f"{m.group(1)} — {m.group(2)} lulus, {m.group(3)} gagal, {m.group(4)} menunggu data. Hijau artinya buktinya masih baru; server offline atau scan lama statusnya tetap menunggu."),
    (re.compile(r"^(.+?) · (\d[\d.,]*) matching alert[s]? in this view\. Choose a template and format; exports include summary charts and follow the filters above\.$"),
     lambda m: f"{translate_text(m.group(1), 'id')} · {m.group(2)} alert cocok sama filter ini. Pilih template dan format; isinya ikut filter di atas, sudah termasuk grafik ringkasan."),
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
    "Known vulnerable package findings": "Temuan paket rentan",
    "HostKestrel alerts": "Alert HostKestrel",
    "Every manager that points at this database registers here. One manager holds the scheduler lease (leader) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for": "Semua manager yang pakai database ini muncul di sini. Satu jadi leader dan menjalankan ringkasan harian serta bersih-bersih data; sisanya melayani agen dan dashboard, lalu gantiin kalau leader nggak ada kabar selama",
    "Use All categories to include every category, including future ones. Uncheck it to choose specific categories; at least one is required.": "Centang Semua kategori kalau mau semuanya, termasuk kategori baru nanti. Hapus centangnya kalau mau pilih sendiri, minimal satu.",
    "Hostname or agent id": "Nama host atau ID agen",
    "Sign-in activity, file integrity, ...": "Aktivitas login, file integrity, ...",
    "Rule source, MITRE tags and product": "Sumber aturan, tag MITRE, dan produk",
    "Titles, descriptions and check steps in alerts, Telegram/Teams messages and exports use this language. Raw log evidence is never altered.": "Judul, penjelasan, dan langkah pengecekan di alert, pesan Telegram/Teams, dan export pakai bahasa ini. Log mentahnya nggak diubah sama sekali.",
    "level unknown": "tingkat nggak diketahui",
    "latest scan": "scan terbaru",
    "servers · waiting": "server · menunggu",
    "Sign in to see": "Masuk buat lihat",
})

SUB_PHRASES_ID = [
    ("known vulnerable package findings", "temuan paket rentan"),
    ("runs on your own network", "jalan di jaringan kamu sendiri"),
    ("level unknown", "tingkat nggak diketahui"),
    ("latest scan", "scan terbaru"),
]

OLD_DESC_PAT = re.compile(r"^Detects a successful SSH login as root using password authentication\.$")
# full sample description (two sentences) replaces the prefix-only rule
REGEX_ID = [(rx, repl) for rx, repl in REGEX_ID if not (getattr(rx, "pattern", "") or "").startswith("^Detects a successful SSH login")]
REGEX_ID.extend([
    (re.compile(r"^Detects a successful SSH login as root using password authentication\. Direct root SSH access via password bypasses key-based authentication best practice and is a common indicator of credential compromise\.$"),
     lambda m: "Ada yang berhasil login SSH langsung sebagai root pakai password. Harusnya pakai SSH key. Login kayak gini sering jadi tanda password-nya bocor."),
    (re.compile(r"^(\d+) kritis · (\d+) tinggi · (\d+) medium · (\d+) low$"), lambda m: f"{m.group(1)} kritis · {m.group(2)} tinggi · {m.group(3)} sedang · {m.group(4)} rendah"),
    (re.compile(r"^(\d+) kritis · (\d+) tinggi · (\d+) sedang · (\d+) rendah$"), lambda m: m.group(0)),
    (re.compile(r"^(\d+) critical in 24h · high and medium are in the queue above$"), lambda m: f"{m.group(1)} kritis dalam 24 jam · yang tinggi dan sedang ada di daftar atas"),
    (re.compile(r"^(\d+) alerts · peak (\d+)$"), lambda m: f"{m.group(1)} alert · puncak {m.group(2)}"),
    (re.compile(r"^(\d+),?(\d*) \((\d[\d.,]*) urgent\)$"), lambda m: f"{m.group(0).replace(' urgent', ' mendesak')}"),
    (re.compile(r"^Who did what: sign-ins, configuration changes, alert and case decisions, temporary blocks and backups\. Append-only, kept for (\d+) days\.$"),
     lambda m: f"Siapa ngapain aja: login, ubah konfigurasi, keputusan alert dan kasus, blokir sementara, dan backup. Catatannya nggak bisa diedit, disimpan selama {m.group(1)} hari."),
    (re.compile(r"^Every manager that points at this database registers here\. One manager holds the scheduler lease \(leader\) and runs the daily digest and retention jobs; the others serve agents and the dashboard, and take over when the leader stops reporting for (\d+) seconds\.$"),
     lambda m: f"Semua manager yang pakai database ini muncul di sini. Satu jadi leader dan menjalankan ringkasan harian serta bersih-bersih data; sisanya melayani agen dan dashboard, lalu gantiin kalau leader nggak ada kabar selama {m.group(1)} detik."),
    (re.compile(r"^Wazuh-compatible API on port (\d+): authenticate, agents, agent groups and cluster nodes\. Endpoint list in docs/wazuh-api-compatibility\.md\.$"),
     lambda m: f"API kompatibel Wazuh pada port {m.group(1)}: autentikasi, agen, grup agen, dan node cluster. Daftar endpoint ada di docs/wazuh-api-compatibility.md."),
])


UI_ID.update({
    "Self-signed certificate: copy /etc/pki/tls/certs/fleet.crt from this host to the VM and add --ca-bundle fleet.crt to the command above.": "Sertifikat self-signed: salin /etc/pki/tls/certs/fleet.crt dari host ini ke VM lalu tambahkan --ca-bundle fleet.crt ke perintah di atas.",
    "used by": "dipakai oleh", "expires": "expired", "issued": "dibuat",
    "Status": "Status", "Token": "Token", "Group": "Grup", "Created by": "Dibuat oleh",
    "available": "tersedia", "used": "terpakai", "revoked": "dicabut",
})
REGEX_ID.extend([
    (re.compile(r"^used by (.+)$"), lambda m: f"dipakai oleh {m.group(1)}"),
    (re.compile(r"^(\d+) ([smhd]) ago$"), lambda m: _ago_id(m.group(1), m.group(2))),
    (re.compile(r"^expires (.+)$"), lambda m: f"expired {m.group(1)}"),
    (re.compile(r"^(.+) · last changed (.+)$"), lambda m: f"{translate_text(m.group(1), 'id')} · terakhir diubah {m.group(2)}"),
])


def _ago_id(number: str, unit: str) -> str:
    return {"s": f"{number} detik lalu", "m": f"{number} menit lalu", "h": f"{number} jam lalu", "d": f"{number} hari lalu"}.get(unit, f"{number}{unit} lalu")


UI_ID.update({
    "configured": "sudah diatur", "not configured": "belum diatur",
    "saved, leave empty to keep it": "sudah tersimpan, kosongkan kalau nggak mau diganti",
    "last digest": "ringkasan terakhir", "last run": "proses terakhir", "at": "pukul",
    "Optional; sent as": "Opsional; dikirim sebagai",
    "in the Teams webhook payload for gateways that route by conversation.": "di payload webhook Teams, buat gateway yang milih tujuan dari conversation ID.",
    "E-mail": "Email", "Optional": "Opsional",
    "19:...@thread.tacv2 (optional)": "19:...@thread.tacv2 (opsional)",
    "saved, leave empty to keep it": "sudah tersimpan, kosongkan kalau nggak mau diganti",
    "https://...": "https://...",
    "last digest": "ringkasan terakhir",
    "last run": "proses terakhir",
    "last backup": "backup terakhir",
    "last restore test": "tes restore terakhir",
    "last sign-in": "login terakhir",
    "Last sign-in": "Login terakhir",
    "No manager has registered yet.": "Belum ada manager yang terdaftar.",
    "last changed": "terakhir diubah",
})
ATTR_ID.update({
    "saved, leave empty to keep it": "sudah tersimpan, kosongkan kalau nggak mau diganti",
    "19:...@thread.tacv2 (optional)": "19:...@thread.tacv2 (opsional)",
    "https://...": "https://...",
})
REGEX_ID.extend([
    (re.compile(r"^last digest (.+)$"), lambda m: f"ringkasan terakhir {m.group(1)}"),
    (re.compile(r"^last run (.+)$"), lambda m: f"proses terakhir {m.group(1)}"),
    (re.compile(r"^(.+) alerts? · peak (.+)$"), lambda m: f"{m.group(1)} alert · puncak {m.group(2)}"),
])


UI_ID.update({
    "When the alert fired": "Kapan alert-nya muncul",
    "Grouping in the console": "Nomor kasus di dashboard",
    "Alert link": "Link alert",
    "Deep link to the alert page": "Link langsung ke halaman alert",
    "IP, file path or entity": "IP, path file, atau entitas",
    "Plain-language cause": "Penjelasan singkat, bahasa biasa",
    "Raw log excerpt": "Potongan log mentah",
    "First three investigation prompts": "Tiga hal pertama yang perlu dicek",
    "optional · read-only": "opsional · read-only",
    "AI analyst reads a case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It is off by default, uses only the configured model endpoint, and never runs commands or changes a server.": "Analis AI baca alert di satu kasus, lalu bikin ringkasan, penjelasan bukti, daftar yang perlu dicek, dan draf laporan. Defaultnya mati, cuma pakai endpoint model yang kamu atur, dan nggak pernah menjalankan perintah atau mengubah server.",
    "Tier 2 Evidence": "Tier 2 Bukti",
    "AI extended — runs when the case has data": "AI extended — jalan kalau kasusnya punya data",
    "core — 4 AI roles (default)": "inti — 4 peran AI (default)",
    "extended — adds 4 optional roles": "extended — tambah 4 peran opsional",
    "Account database or sudoers modified from a command line": "Database akun atau sudoers diubah dari baris perintah",
    "authenticate, agents, agent groups and cluster nodes. Endpoint list in docs/wazuh-api-compatibility.md.": "autentikasi, agen, grup agen, dan node cluster. Daftar endpoint ada di docs/wazuh-api-compatibility.md.",
})
SUB_PHRASES_ID.extend([
    ("authenticate, agents, agent groups and cluster nodes. Endpoint list in docs/wazuh-api-compatibility.md.", "autentikasi, agen, grup agen, dan node cluster. Daftar endpoint ada di docs/wazuh-api-compatibility.md."),
    ("Account database or sudoers modified from a command line", "Database akun atau sudoers diubah dari baris perintah"),
])
REGEX_ID.extend([
    (re.compile(r"^(\d+) online · this node (.+)$"), lambda m: f"{m.group(1)} online · node ini {m.group(2)}"),
    (re.compile(r"^(.+?) · this node$"), lambda m: f"{translate_text(m.group(1), 'id')} · node ini"),
    (re.compile(r"^off · (.+) profile · endpoint (.+)$"), lambda m: f"nonaktif · profil {m.group(1)} · endpoint {m.group(2)}"),
])


# file alerts: one reason and three checks per kind of file (source: manager/alerts.py)
UI_ID.update({
    "Time": "Waktu",
    "same target, 10 minutes either side": "target yang sama, 10 menit sebelum dan sesudahnya",
    "same server, 1 minute either side": "server yang sama, 1 menit sebelum dan sesudahnya",
    "file created": "file dibuat", "file modified": "file diubah", "file deleted": "file dihapus",
    "file permission changed": "izin file diubah",
    "Did someone on the team do this, or was there a package update at that time?": "Ada orang tim yang ngerjain ini, atau pas ada update paket?",
    "A file in this folder can give a user root access through sudo. Judging by the name, Teleport probably manages it when a user signs in. It still needs a check.": "File di folder ini bisa memberi user akses root lewat sudo. Dari namanya, kemungkinan diatur Teleport saat user login. Tetap perlu dicek.",
    "Match it with the Teleport sessions at the same time.": "Cocokkan dengan sesi Teleport di jam yang sama.",
    "Read the file and make sure the sudo rights are reasonable.": "Lihat isi file-nya, pastikan hak sudo-nya wajar.",
    "If nobody recognises it, revoke the access and escalate.": "Kalau nggak ada yang kenal, cabut aksesnya dan eskalasi.",
    "This file decides who can become root through sudo.": "File ini yang nentuin siapa aja yang bisa jadi root lewat sudo.",
    "SSH files decide who can sign in to this server and how. A new key here can be a way back in for an attacker.": "File SSH nentuin siapa yang bisa login ke server ini dan caranya. Key baru di sini bisa jadi pintu masuk lagi buat penyerang.",
    "Look for SSH keys or settings that nobody recognises.": "Cari SSH key atau setting yang nggak ada yang kenal.",
    "If something is wrong, remove the key and check who signed in.": "Kalau ada yang aneh, hapus key-nya dan cek siapa yang login.",
    "Cron runs commands on a schedule, often as root. Attackers use it to keep their program running.": "Cron menjalankan perintah terjadwal, sering sebagai root. Penyerang suka pakai ini biar programnya jalan terus.",
    "Read the command in the file and which account runs it.": "Lihat perintah di dalamnya dan akun mana yang menjalankan.",
    "If nobody recognises it, disable the job and look for its process.": "Kalau nggak ada yang kenal, matikan job-nya dan cari prosesnya.",
    "This file holds the accounts, passwords or groups on this server. It changes when an account is added or edited.": "Isi file ini akun, password, atau grup di server. Berubahnya kalau ada akun yang ditambah atau diedit.",
    "Look for new accounts, or accounts that now have uid 0.": "Cari akun baru, atau akun yang uid-nya jadi 0.",
    "If nobody recognises it, lock the account and check who signed in.": "Kalau nggak ada yang kenal, kunci akunnya dan cek siapa yang login.",
    "Programs in this folder are used by the whole system. Outside a package update they should not change.": "Program di folder ini dipakai seluruh sistem. Kalau nggak ada update paket, harusnya nggak berubah.",
    "Compare the file with the one from the package (rpm -Vf or dpkg -V).": "Bandingkan sama versi aslinya dari paket (rpm -Vf atau dpkg -V).",
    "If it does not match, isolate the server and escalate.": "Kalau beda, isolasi server-nya dan eskalasi.",
    "This is a system setting. A wrong or unknown change can affect the whole server.": "Ini setting sistem. Kalau salah ubah atau nggak jelas siapa yang ubah, bisa kena ke seluruh server.",
})
_FILE_KIND_ID = {"Sudoers": "sudoers", "SSH": "SSH", "Cron": "cron", "Account": "akun", "Program": "program", "System": "sistem"}
REGEX_ID.extend([
    (re.compile(r"^(Sudoers|SSH|Cron|Account|Program|System) file (created|modified|deleted|permission) ?(?:changed)?$"),
     lambda m: f"File {_FILE_KIND_ID[m.group(1)]} " + ("baru dibuat" if m.group(2) == "created" else _action_id(m.group(2)))),
    (re.compile(r"^by (\S+)$"), lambda m: f"oleh {m.group(1)}"),
    (re.compile(r"^case #(\d+)$"), lambda m: f"kasus #{m.group(1)}"),
])

# IP forensics and one message per incident
UI_ID.update({
    "IP Forensics": "Forensik IP", "IP Forensics · HostKestrel": "Forensik IP · HostKestrel",
    "Type an IP address to see which servers it reached, when, and what it did there, from the logs of every agent.": "Ketik IP-nya buat lihat dia udah ke server mana aja, kapan, dan ngapain di sana, dari log semua agent.",
    "All stored logs": "Semua log yang tersimpan", "Last 24 hours": "24 jam terakhir", "Last 7 days": "7 hari terakhir",
    "Last 30 days": "30 hari terakhir", "Last 90 days": "90 hari terakhir",
    "Type one valid IPv4 address, for example 10.20.3.15.": "Ketik satu alamat IPv4 yang benar, misalnya 10.20.3.15.",
    "Older logs are still being added in the background, so counts can still go up.": "Log lama masih dimasukin di belakang layar, jadi angkanya masih bisa naik.",
    "This address does not appear in the stored logs for this period.": "IP ini nggak ada di log yang tersimpan buat periode ini.",
    "Servers reached": "Server yang didatangi", "in the order they were reached": "urut dari yang pertama didatangi",
    "Log lines": "Baris log", "First seen": "Pertama terlihat", "Last seen": "Terakhir terlihat", "Active days": "Hari aktif",
    "Through": "Lewat", "Known-bad list": "Daftar IP bahaya", "Listed": "Ada", "Not listed": "Nggak ada",
    "Export PDF": "Export PDF", "Export Excel": "Export Excel",
    "Timeline": "Urutan waktu", "per day, newest first": "per hari, yang terbaru di atas", "From": "Dari", "Until": "Sampai",
    "Log type": "Jenis log", "Showing the newest 200 rows. The export has more.": "Yang tampil 200 baris terbaru. Di export lebih lengkap.",
    "Related alerts": "Alert terkait", "newest 100": "100 terbaru",
    "No alerts for this address in this period.": "Nggak ada alert dari IP ini di periode ini.",
    "Block history": "Riwayat blokir", "Sign-ins and original logs": "Login dan log asli",
    "This reads the original log lines and can take a few seconds.": "Ini baca log aslinya, jadi bisa makan waktu beberapa detik.",
    "Show sign-ins and logs": "Lihat login dan log",
    "Only part of the logs is shown. Choose a shorter period to see the rest.": "Yang tampil baru sebagian log. Pilih periode yang lebih pendek buat lihat sisanya.",
    "User tried": "User yang dicoba", "Failed": "Gagal", "Successful": "Berhasil",
    "No sign-in attempts found.": "Nggak ada percobaan login.",
    "Only activity that was logged shows up here. Behind a proxy, NAT or VPN one address can be many people, and with DHCP the same address can move to another device.": "Yang muncul cuma aktivitas yang kecatat di log. Di belakang proxy, NAT, atau VPN, satu IP bisa dipakai banyak orang. Kalau pakai DHCP, IP yang sama bisa pindah ke perangkat lain.",
    "Choose one message per incident or one per alert": "Pilih satu pesan per insiden atau satu per alert",
    "Waiting time must be a number between 1 and 60": "Waktu tunggu harus angka 1 sampai 60",
    "Messages": "Pesan", "One per incident": "Satu per insiden", "One per alert": "Satu per alert",
    "Waiting time (minutes)": "Waktu tunggu (menit)", "Never group on these addresses": "Jangan digabung berdasarkan IP ini",
    "One per incident: alerts from the same IP are collected, also across servers, and sent as one message after the waiting time. Critical goes out at once. The dashboard still keeps every alert. List your proxy, load balancer and scanner addresses here, so unrelated alerts are not mixed.": "Satu per insiden: alert dari IP yang sama dikumpulin dulu, termasuk dari server lain, terus dikirim jadi satu pesan setelah waktu tunggu habis. Yang Kritis langsung dikirim. Di dashboard semua alert tetap ada. Isi IP proxy, load balancer, dan scanner di sini, biar alert yang nggak nyambung nggak kecampur.",
})

# AI settings in the dashboard and lookups
UI_ID.update({
    "AI analyst reads a case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It can look things up in the stored logs, but never runs commands or changes a server. It is off until you turn it on here.": "Analis AI baca alert di satu kasus, lalu bikin ringkasan, penjelasan bukti, daftar yang perlu dicek, dan draf laporan. Dia bisa cari data di log yang tersimpan, tapi nggak pernah menjalankan perintah atau mengubah server. Mati sampai kamu nyalain di sini.",
    "AI analyst reads this case's existing alerts and writes a summary, evidence explanation, questions to check and a draft report. It can look things up in the stored logs, but never runs commands or changes a server. Everything here is AI-generated guidance — verify the evidence.": "Analis AI baca alert di kasus ini, lalu bikin ringkasan, penjelasan bukti, daftar yang perlu dicek, dan draf laporan. Dia bisa cari data di log yang tersimpan, tapi nggak pernah menjalankan perintah atau mengubah server. Semua ini tulisan AI, jadi tetap cocokkan sama buktinya.",
    "AI analyst is on, but the model endpoint is not configured. An administrator can fill it in under Settings.": "Analis AI sudah nyala, tapi endpoint modelnya belum diatur. Admin bisa isi di Pengaturan.",
    "extended — up to 7 more roles": "extended — sampai 7 peran tambahan",
    "Core: Triage, Evidence, Investigation, Reporting. Extended adds hunting, a response plan and a rule draft, plus Vulnerability, Compliance, Platform and CTI when the case has data. More roles mean more model calls.": "Inti: Triage, Bukti, Investigasi, Laporan. Extended nambah hunting, rencana penanganan, dan draf aturan, plus Celah keamanan, Compliance, Platform, dan CTI kalau kasusnya punya datanya. Makin banyak peran, makin sering modelnya dipanggil.",
    "Model address": "Alamat model", "Model name": "Nama model", "API key": "API key",
    "Any OpenAI-compatible address; it usually ends in /v1.": "Alamat apa pun yang kompatibel sama OpenAI; biasanya ujungnya /v1.",
    "Stored in the manager database, so it is also in its backups; this page never shows it again. If you change the address, type the key again.": "Disimpan di database manager, jadi ikut masuk backup juga; halaman ini nggak akan nampilin lagi. Kalau alamatnya diganti, ketik lagi key-nya.",
    "Waiting time per answer (seconds)": "Waktu tunggu tiap jawaban (detik)",
    "Save and test the connection": "Simpan dan tes koneksi", "Remove API key": "Hapus API key",
    "API key removed": "API key sudah dihapus", "AI model answered": "Model AI-nya sudah jawab, koneksi aman",
    "AI model endpoint is not configured: fill in the address and the model name": "Endpoint model AI belum diatur: isi alamat dan nama modelnya",
    "Model address must be a full http(s) address, without a key or password in it": "Alamat model harus lengkap pakai http(s), tanpa key atau password di dalamnya",
    "Model name must be one word, exactly as the provider writes it": "Nama model harus satu kata, persis seperti yang ditulis penyedianya",
    "API key must be one value without spaces": "API key harus satu nilai tanpa spasi",
    "Waiting time for the model must be a number between 5 and 120": "Waktu tunggu model harus angka 5 sampai 120",
    "Draft rule": "Draf aturan", "(not active, test it first)": "(belum aktif, tes dulu)",
    "What it looked up": "Data yang dia cari",
    "Threat Hunter": "Threat Hunter", "IR Lead": "IR Lead", "Detection Engineer": "Detection Engineer",
    "Looks for the same activity on other servers and earlier days.": "Cari aktivitas yang sama di server lain dan hari-hari sebelumnya.",
    "Writes a response plan for a person to carry out; it starts nothing itself.": "Nulis rencana penanganan buat dikerjakan orang; dia sendiri nggak menjalankan apa pun.",
    "Drafts a rule or a tuning for this case; it is never switched on automatically.": "Bikin draf aturan atau penyesuaian buat kasus ini; nggak pernah aktif otomatis.",
    "Deterministic engine": "Mesin deterministik",
})
ATTR_ID.update({
    "saved · leave empty to keep it": "tersimpan · kosongkan kalau nggak diganti",
    "empty if the model needs no key": "kosongkan kalau modelnya nggak butuh key",
})

UI_ID.update({
    "Log archive": "Arsip log", "compressed · nothing is deleted from it": "terkompresi · nggak ada yang dihapus",
    "Last written": "Terakhir ditulis", "Events archived": "Event di arsip", "Size on disk": "Ukuran di disk",
    "Last check": "Cek terakhir", "Folder": "Folder",
    "The last run failed; it is tried again every 5 minutes.": "Proses terakhir gagal; dicoba lagi tiap 5 menit.",
    "Not installed on this manager: logs are kept in PostgreSQL only.": "Belum terpasang di manager ini: log cuma disimpan di PostgreSQL.",
})

UI_ID.update({
    "Log search": "Cari log", "Log search · HostKestrel": "Cari log · HostKestrel",
    "Search the original log lines of every server, including archived ones.": "Cari baris log asli dari semua server, termasuk yang sudah di arsip.",
    "All log types": "Semua jenis log", "Older logs": "Log yang lebih lama", "newest first": "yang terbaru di atas",
    "Every word must be in the line. Use quotes for an exact phrase and * for the rest of a word, like pass*. Days are in WIB.": "Semua kata harus ada di barisnya. Pakai tanda kutip buat frasa persis, dan * buat sambungan kata, misalnya pass*. Tanggalnya pakai WIB.",
    "Not everything in this period could be read. Choose one server or a shorter period, or continue with older logs.": "Belum semua log di periode ini kebaca. Pilih satu server atau periode yang lebih pendek, atau lanjut ke log yang lebih lama.",
    "Nothing found so far. Older logs are not searched yet.": "Sejauh ini belum ketemu. Log yang lebih lama belum dicari.",
    "No log lines match in this period.": "Nggak ada baris log yang cocok di periode ini.",
    "These are the oldest matches in this period.": "Ini hasil paling lama di periode ini.",
    "Choose a valid period: the first day must not be after the last day.": "Pilih periode yang benar: hari pertama nggak boleh setelah hari terakhir.",
    "Log search needs alderson-logs, which is not installed on this manager.": "Pencarian log butuh alderson-logs, dan itu belum terpasang di manager ini.",
    "Two searches are already running. Try again in a moment.": "Lagi ada dua pencarian yang jalan. Coba lagi sebentar.",
    "The search took too long. Choose one server or a shorter period.": "Pencariannya kelamaan. Pilih satu server atau periode yang lebih pendek.",
    "The search failed. Details are in the manager log.": "Pencariannya gagal. Detailnya ada di log manager.",
})
ATTR_ID.update({
    "Words to find": "Kata yang dicari", "Log type": "Jenis log", "Log lines": "Baris log",
    "First day (WIB)": "Hari pertama (WIB)", "Last day (WIB)": "Hari terakhir (WIB)",
})

UI_ID.update({
    "Actions": "Tindakan", "Block IP": "Blokir IP", "Propose a block": "Usulkan blokir", "Proposed by": "Diusulkan",
    "decided by": "diputuskan", "Approve and block": "Setujui dan blokir", "Turn down": "Tolak",
    "Undo the block": "Batalkan blokir",
    "Block a public address on this server for a short time. Analysts and the AI can only propose; an administrator approves. The block ends by itself.": "Blokir IP publik di server ini buat sementara. Analis AI dan analis cuma bisa ngusulin, yang nyetujuin admin. Blokirnya lepas sendiri kalau waktunya habis.",
    "Blocking is turned off for this server's group. An administrator can turn it on in the group settings (active_response).": "Blokir lagi dimatikan buat grup server ini. Admin bisa nyalain di pengaturan grup (active_response).",
    "waiting for approval": "nunggu persetujuan", "turned down": "ditolak", "expired, nobody decided": "kedaluwarsa, belum ada yang mutusin",
    "sent to the server": "sudah dikirim ke server", "blocked, not checked": "diblokir, belum dicek",
    "blocked, checked on the server": "diblokir, sudah dicek di server", "did not work": "gagal",
    "unclear, check the server": "belum jelas, cek servernya", "being undone": "lagi dibatalkan", "undone": "dibatalkan",
    "block is over": "blokir sudah selesai",
    "The server did not pick it up in time": "Servernya nggak ngambil tugas ini tepat waktu",
    "The server did not answer": "Servernya nggak ngasih jawaban",
    "Block proposed": "Blokir sudah diusulkan", "Block sent to the server": "Blokir sudah dikirim ke server",
    "Proposal turned down": "Usulan ditolak", "Undo sent to the server": "Pembatalan sudah dikirim ke server",
    "This server is not enrolled": "Server ini belum terdaftar",
    "Blocking is turned off for this server's group": "Blokir lagi dimatikan buat grup server ini",
    "Not a valid IP address": "Alamat IP-nya nggak valid", "Only public IPv4 addresses can be blocked": "Cuma IPv4 publik yang bisa diblokir",
    "This address is on the never-block list": "IP ini ada di daftar yang nggak boleh diblokir",
    "This is your own address": "Ini IP kamu sendiri", "This case is not open": "Kasus ini sudah nggak terbuka",
    "The limit of 20 blocks per hour is reached": "Batas 20 blokir per jam sudah tercapai",
    "This address is not in the alerts of this case": "IP ini nggak ada di alert kasus ini",
    "This address is already proposed or blocked": "IP ini sudah diusulkan atau lagi diblokir",
    "Too late: this action was already decided, has expired or is over": "Telat: tindakan ini sudah diputuskan, kedaluwarsa, atau sudah selesai",
    "Checks on the server that an approved block works, and undoes it on request; no model call.": "Ngecek di server kalau blokir yang disetujui beneran jalan, dan batalin kalau diminta; tanpa panggil model.",
    "Read new cases by itself (cases per hour)": "Baca kasus baru otomatis (kasus per jam)",
    "0 is off. Otherwise the AI analyst reads new cases with a High or Critical alert, Critical first, at most this many per hour. Each case costs several model calls.": "0 artinya mati. Selain itu, Analis AI baca sendiri kasus baru yang punya alert Tinggi atau Kritis, yang Kritis duluan, maksimal segini per jam. Tiap kasus butuh beberapa kali panggil model.",
    "Cases per hour must be a number between 0 and 60": "Kasus per jam harus angka 0 sampai 60",
    "Never block these addresses": "Jangan pernah blokir IP ini",
    "Your own public addresses, partners and customers. This counts for every block, also one a person starts.": "IP publik kantor, partner, dan pelanggan. Berlaku buat semua blokir, termasuk yang dimulai orang.",
})
ATTR_ID.update({"Actions": "Tindakan", "Address to block": "IP yang mau diblokir"})

UI_ID.update({
    "Stop process": "Stop proses", "Quarantine file": "Karantina file", "Disable user": "Matikan user",
    "Isolate server": "Isolasi server", "Propose": "Usulkan", "Undo": "Batalkan", "Approve and run": "Setujui dan jalankan",
    "done, not checked": "beres, belum dicek", "done, checked on the server": "beres, sudah dicek di server",
    "stopped": "sudah distop", "time is up": "waktunya sudah habis", "This cannot be undone.": "Ini nggak bisa dibatalin.",
    "Everyone loses the connection to this server, except the manager and the addresses in isolate_allow.": "Semua orang putus dari server ini, kecuali manager dan IP di isolate_allow.",
    "Block an address, stop a process, quarantine a file, disable a user or isolate this server. Analysts and the AI can only propose; an administrator approves. Blocks and isolation end by themselves.": "Blokir IP, stop proses, karantina file, matikan user, atau isolasi server ini. Analis dan AI cuma bisa ngusulin, yang nyetujuin admin. Blokir dan isolasi lepas sendiri kalau waktunya habis.",
    "Actions are turned off for this server's group. An administrator can turn it on in the group settings (active_response).": "Tindakan lagi dimatikan buat grup server ini. Admin bisa nyalain di pengaturan grup (active_response).",
    "This action is turned off for this server's group": "Tindakan ini lagi dimatikan buat grup server ini",
    "Files in this place are never moved": "File di lokasi ini nggak boleh dipindah", "This user is never disabled": "User ini nggak boleh dimatikan",
    "This target is not in the alerts of this case": "Target ini nggak ada di alert kasus ini",
    "This was already proposed or done": "Ini sudah diusulkan atau sudah dijalankan",
    "Action proposed": "Tindakan sudah diusulkan", "Action sent to the server": "Tindakan sudah dikirim ke server",
    "Checks on the server that an approved action worked, and undoes it on request; no model call.": "Ngecek di server kalau tindakan yang disetujui beneran jalan, dan batalin kalau diminta; tanpa panggil model.",
})
UI_ID.update({f"The limit of {n} per hour for this action is reached": f"Batas {n} kali per jam buat tindakan ini sudah tercapai"
              for n in (3, 5, 10, 20)})
ATTR_ID.update({"Action and target": "Tindakan dan target"})

# 0.26: hunts, own rules, period report
UI_ID.update({
    "Hunts and rules": "Hunting & rule", "Hunts and rules · HostKestrel": "Hunting & rule · HostKestrel",
    "What the AI analyst looked for by itself, your own detection rules, what the AI costs, and a report for a period.": "Hasil AI nyari sendiri, rule deteksi buatan lu, biaya AI, dan laporan per periode.",
    "AI runs, 30 days": "AI jalan, 30 hari", "Tokens sent": "Token dikirim", "Tokens received": "Token diterima", "Estimated cost": "Perkiraan biaya",
    "Fill in the price per million tokens in the AI settings to see the cost.": "Isi harga per sejuta token di Pengaturan AI biar biayanya kelihatan.",
    "Period report": "Laporan periode", "Alerts, cases, actions, hunts and AI use in one document.": "Alert, kasus, tindakan, hunting, dan pemakaian AI dalam satu dokumen.",
    "Last 7 days": "7 hari terakhir", "Last 30 days": "30 hari terakhir", "Last 90 days": "90 hari terakhir",
    "Your own rules": "Rule sendiri", "Your own rule": "Rule sendiri",
    "A rule raises an alert when a log line contains all of its texts. The AI analyst and analysts can propose one; only an administrator turns it on.": "Rule bikin alert kalau satu baris log berisi semua teksnya. AI dan analis bisa ngusulin, yang nyalain cuma admin.",
    "Proposed": "Diusulkan", "On": "Nyala", "Off": "Mati", "Contains all of:": "Berisi semua:", "but none of:": "tapi tanpa:",
    "Log type:": "Jenis log:", "Log type": "Jenis log", "All log types": "Semua jenis log", "proposed by": "diusulkan", "Open the case": "Buka kasusnya",
    "Test on old logs:": "Tes ke log lama:", "matching lines in": "baris cocok dalam", "hours": "jam",
    "The test on old logs took too long. Choose a log type or a longer text.": "Tes ke log lama kelamaan. Pilih jenis log atau pakai teks yang lebih panjang.",
    "Alerts in 7 days:": "Alert 7 hari:", "Turn off": "Matikan", "Turn on": "Nyalakan", "Test again": "Tes lagi", "Turn down": "Tolak",
    "No rules yet.": "Belum ada rule.", "Add a rule": "Tambah rule", "Name": "Nama",
    "The line must contain all of these": "Barisnya harus berisi semua ini",
    "One text per line, exactly as it is in the log. Capitals do not matter.": "Satu teks per baris, persis kayak di log. Huruf besar kecil nggak ngaruh.",
    "Skip the line if it contains one of these": "Lewati kalau barisnya berisi salah satu ini", "Test and propose": "Tes dan usulkan",
    "Hunts": "Hunting", "every day after 02:00 WIB": "tiap hari setelah 02:00 WIB", "daily hunt is off": "hunting harian mati",
    "The AI analyst searches the logs for signs that no alert caught. AI-generated guidance: verify the evidence.": "AI nyari tanda-tanda di log yang belum ketangkep alert. Ini panduan dari AI, cek lagi buktinya.",
    "Hunt now": "Hunting sekarang", "The AI analyst is off. An administrator can turn it on in Settings.": "AI analyst lagi mati. Admin bisa nyalain di Pengaturan.",
    "Waiting": "Menunggu", "Running": "Lagi jalan", "Finished": "Selesai", "Failed": "Gagal", "No hunts yet.": "Belum ada hunting.",
    "Next checks": "Yang perlu dicek", "What it looked up": "Yang dicari AI",
    "Daily hunt": "Hunting harian",
    "Once a day after 02:00 WIB the AI analyst searches the logs of all servers for signs that no alert caught. Findings go to your alert channels.": "Sekali sehari setelah 02:00 WIB, AI nyari di log semua server tanda-tanda yang belum ketangkep alert. Kalau ada temuan, dikirim ke channel alert.",
    "Price per million tokens sent": "Harga per sejuta token dikirim", "Price per million tokens received": "Harga per sejuta token diterima",
    "Optional, in any currency. Only used to estimate the cost.": "Opsional, mata uang bebas. Cuma buat perkiraan biaya.",
    "(off until an administrator turns it on under Hunts and rules)": "(mati sampai admin nyalain di Hunting & rule)",
    "Proposes a rule for this case; only an administrator can switch it on.": "Ngusulin rule buat kasus ini; yang bisa nyalain cuma admin.",
    "Hunt started, refresh this page in a few minutes": "Hunting jalan, refresh halaman ini beberapa menit lagi",
    "Rule proposed": "Rule sudah diusulkan", "Rule turned on": "Rule nyala", "Rule turned off": "Rule mati", "Rule turned down": "Rule ditolak",
    "Rule tested on old logs": "Rule sudah dites ke log lama",
    "The price must be a plain number, like 0.15 or 2500": "Harganya harus angka biasa, misalnya 0.15 atau 2500",
    "Turn on the AI analyst in Settings first": "Nyalain dulu AI analyst di Pengaturan", "A hunt is already running": "Hunting lagi jalan",
    "The rule needs a name": "Rule-nya harus dikasih nama", "Unknown log type": "Jenis log nggak dikenal",
    "At least one piece of text must be 5 characters or longer": "Minimal satu teks harus 5 huruf atau lebih",
    "This rule already exists or was turned down before": "Rule ini sudah ada atau pernah ditolak",
    "Too many proposed rules are waiting; decide on those first": "Usulan rule kebanyakan, putusin dulu yang ada",
    "This rule no longer exists": "Rule ini sudah nggak ada", "Too many rules are on; turn one off first": "Rule yang nyala kebanyakan, matikan satu dulu",
    "Someone else already changed this rule": "Rule ini sudah diubah orang lain",
})
UI_ID.update({f"Use at most {n} pieces of text, each 3 to 200 characters on its own line": f"Maksimal {n} teks, masing-masing 3 sampai 200 huruf, satu per baris"
              for n in (6, 10)})
ATTR_ID.update({"Period": "Periode", "Period report": "Laporan periode", "Your own rules": "Rule sendiri", "Hunts": "Hunting"})

# Incident page and the grouped alert list.
UI_ID.update({
    "Related alerts are one row. Open it to see how far it got and what to do.": "Alert yang nyambung dijadiin satu baris. Buka buat lihat udah sejauh mana dan harus ngapain.",
    "Time": "Waktu", "Any time": "Kapan aja", "Last hour": "1 jam terakhir", "Last 24 hours": "24 jam terakhir", "Last 7 days": "7 hari terakhir",
    "Needs a look": "Perlu dicek", "Being handled": "Lagi ditangani", "Everything": "Semua", "handled by": "dipegang", "closed by": "ditutup",
    "Nothing matches this filter.": "Nggak ada yang cocok sama filter ini.", "Clear the filters": "Hapus filter", "to see every alert.": "buat lihat semua alert.",
    "I'll take it": "Gw yang pegang", "Log and details": "Log dan detail", "Open the incident": "Buka insiden",
    "Open the incident to see every alert": "Buka insiden buat lihat semua alert", "Nobody is on this yet": "Belum ada yang pegang",
    "Reading the logs took too long, so this picture may be incomplete.": "Baca log-nya kelamaan, jadi gambaran ini mungkin belum lengkap.",
    "What was done:": "Yang udah dilakuin:", "See the IP trail": "Lihat jejak IP", "How far it got": "Udah sejauh mana",
    "“Not seen” means the logs show no evidence. It does not prove that it did not happen.": "“Belum terlihat” artinya belum ada buktinya di log, bukan berarti pasti nggak kejadian.",
    "Do this now": "Kerjain sekarang", "Why this matters": "Kenapa ini serius", "Timeline": "Urutan kejadian",
    "Click a point to read its log line.": "Klik titiknya buat baca log-nya.", "Alerts in this incident": "Alert di insiden ini",
})
ATTR_ID.update({"Alert status": "Status alert", "What was done": "Yang udah dilakuin", "What was done (optional)": "Yang udah dilakuin (opsional)"})
REGEX_ID.extend([
    (re.compile(r"^(/ )?Incident #(\d+)(.*)$"), lambda m: f"{m[1] or ''}Insiden #{m[2]}{m[3]}"),
    (re.compile(r"^Block IP on (\d+) servers?$"), lambda m: f"Blokir IP di {m[1]} server"),
    (re.compile(r"^Block sent to (\d+) servers$"), lambda m: f"Perintah blokir dikirim ke {m[1]} server"),
    (re.compile(r"^Not blocked on (.+)$", re.S), lambda m: f"Nggak keblokir di {m[1]}"),
    (re.compile(r"^([\d.,]+) alerts?$"), lambda m: f"{m[1]} alert"),
    (re.compile(r"^(\d+) critical$"), lambda m: f"{m[1]} kritis"),
    (re.compile(r"^(\d+) high$"), lambda m: f"{m[1]} tinggi"),
])
