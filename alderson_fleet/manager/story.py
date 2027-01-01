"""What an attack from one IP got done, read from the logs with plain rules.

load() collects the facts, describe() turns them into a title, five stages, reasons, steps and
a timeline. The incident page and the chat messages both use describe(), so they always agree.
Nothing here says "safe": a stage without evidence is "not seen".
"""
from __future__ import annotations

import re
from datetime import timedelta

import psycopg

from ..common import redact
from ..config import Settings
from ..store import Store, ts_to_dt, utcnow

QUERY_MS = 3000  # per query; the page then says that it is incomplete
MIN_FAILS = 3    # fewer failed logins is a typo, not an attack
SUDO_RE = re.compile(r"sudo(?:\[\d+\])?:\s+([^:]+?)\s*:.*?COMMAND=(.+)", re.I)
OK_RE = re.compile(r"accepted\s+\S+\s+for\s+(\S+)\s+from\s", re.I)
NEW_USER_RE = re.compile(r"new user:\s+name=([^,\s]+)", re.I)

L = {
    "en": {
        "one": "one server", "likely": "{host} was most likely broken into through the account {user}",
        "maybe": "Possible break-in on {host}: {n} failed logins, then {user} got in",
        "brute": "{ip} is guessing passwords on {m}, not in so far", "servers": "{n} servers",
        "s_fail": "{ip} failed to sign in {n} times on {m}.", "s_none": "No sign-in from this address worked.",
        "s_login": "{ip} signed in to {host} as {user}.", "s_root": "That account then used sudo to run commands as root.",
        "s_user": "The new account {name} was made after that.", "s_user?": "The new account {name} was made after that, probably from the same session.",
        "s_key": "An SSH key file was changed too.", "s_out": "The server then made a suspicious outgoing connection.",
        "stages": ("Tried to get in", "Signed in", "Became root", "Made new access", "Data going out"),
        "times": "{n} failed", "none": "not seen", "key": "SSH key", "conn": "suspicious connection", "q": "{x}, probably",
        "e_fail": "{n} failed logins", "e_login": "Sign-in as {user} worked", "e_root": "{user} used sudo: {cmd}",
        "e_user": "New account {name}", "e_key": "{user} changed an SSH key file",
        "r_new": "This address did not sign in to {host} in the 30 days before.", "r_ioc": "The address is on the known-bad list.",
        "r_user": "A new account gives the attacker a way back in.", "r_others": "The same address also failed on {m} more.",
        "r_fail": "{n} failed logins came before the one that worked.",
        "r_seen": "This address signed in to {host} before, so it can be a colleague who mistyped a password.",
        "do_block": "Block {ip} on every server it reached.", "do_user": "End the sessions of {user} on {host}, then change its password and SSH keys.",
        "do_new": "Lock the account {name} if nobody recognises it.", "do_key": "Remove SSH keys on {host} that nobody recognises.",
        "do_ask": "Ask the owner of {user} whether this was them.", "do_iso": "If nobody recognises this, disconnect {host} from the network and keep its logs.",
        "do_pw": "Turn off password login for SSH, or allow SSH only from the office network.",
    },
    "id": {
        "one": "satu server", "likely": "{host} kemungkinan besar udah jebol lewat akun {user}",
        "maybe": "{host} mungkin jebol: {n} kali gagal login, terus {user} berhasil masuk",
        "brute": "{ip} lagi nebak password di {m}, sejauh ini belum masuk", "servers": "{n} server",
        "s_fail": "{ip} gagal login {n} kali di {m}.", "s_none": "Belum ada login dari IP ini yang berhasil.",
        "s_login": "{ip} berhasil masuk ke {host} pakai akun {user}.", "s_root": "Habis itu akunnya pakai sudo buat jalanin perintah sebagai root.",
        "s_user": "Terus dibikin akun baru {name}.", "s_user?": "Terus muncul akun baru {name}, kemungkinan dari sesi yang sama.",
        "s_key": "File SSH key juga diubah.", "s_out": "Habis itu servernya bikin koneksi keluar yang mencurigakan.",
        "stages": ("Coba masuk", "Berhasil masuk", "Jadi root", "Bikin akses", "Data keluar"),
        "times": "{n} kali gagal", "none": "belum terlihat", "key": "SSH key", "conn": "koneksi mencurigakan", "q": "kemungkinan {x}",
        "e_fail": "{n} kali gagal login", "e_login": "Login akun {user} berhasil", "e_root": "{user} pakai sudo: {cmd}",
        "e_user": "Akun baru {name}", "e_key": "{user} ngubah file SSH key",
        "r_new": "IP ini nggak pernah login ke {host} dalam 30 hari sebelumnya.", "r_ioc": "IP ini ada di daftar IP berbahaya.",
        "r_user": "Akun baru bisa jadi jalan buat masuk lagi.", "r_others": "IP yang sama juga gagal login di {m} lain.",
        "r_fail": "Ada {n} kali gagal login sebelum akhirnya berhasil.",
        "r_seen": "IP ini pernah login ke {host} sebelumnya, jadi bisa aja rekan kerja yang salah ketik password.",
        "do_block": "Blokir {ip} di semua server yang kena.", "do_user": "Putusin sesi {user} di {host}, terus ganti password dan SSH key-nya.",
        "do_new": "Kunci akun {name} kalau nggak ada yang kenal.", "do_key": "Hapus SSH key di {host} yang nggak dikenal.",
        "do_ask": "Tanya pemilik akun {user}, ini beneran dia atau bukan.", "do_iso": "Kalau nggak ada yang kenal, putusin {host} dari jaringan dan simpan log-nya.",
        "do_pw": "Matiin login SSH pakai password, atau buka SSH cuma dari jaringan kantor.",
    },
}


def _rows(store: Store, sql: str, params: tuple) -> list[dict]:
    with store.conn() as c:
        c.execute("SELECT set_config('statement_timeout', %s, true)", (str(QUERY_MS),))
        rows = c.execute(sql, params).fetchall()
        c.commit()
    return rows


def _line(row: dict, **extra) -> dict:
    return {"agent": row["agent_id"], "ts": row["ts"].isoformat(), "raw": redact(row["raw"] or "", maxlen=500), **extra}


def load(store: Store, settings: Settings, key: str, rows: list[dict]) -> dict:
    """Facts for an incident with these alerts (oldest first). {} when it has no source IP."""
    if not key.startswith("ip:") or not rows:
        return {}
    from .correlation import AUTH_FAILS  # imported late: correlation -> alerts -> incidents -> here
    from .detection import load_content
    ip = key[3:]
    start = ts_to_dt(rows[0]["ts"]) - timedelta(hours=1)
    end = min(utcnow(), ts_to_dt(rows[-1]["ts"]) + timedelta(hours=1))
    f: dict = {"ip": ip, "hosts": {}, "fails": [], "logins": [], "root": [], "access": [], "out": [], "seen": [], "checked": False,
               "ioc": ip in load_content(settings)["iocs"]["ips"], "partial": False}
    try:
        seen = _rows(store, "SELECT agent_id, min(first_ts) AS first FROM ip_activity WHERE ip = %s AND first_ts <= %s "
                     "GROUP BY agent_id HAVING max(last_ts) >= %s LIMIT 200", (ip, end, start))
        agents = sorted({r["agent_id"] for r in rows} | {r["agent_id"] for r in seen})
        f["hosts"] = {r["agent_id"]: r["host"] for r in _rows(
            store, "SELECT agent_id, coalesce(host, agent_id) AS host FROM agents WHERE agent_id = ANY(%s)", (agents,))}
        f["fails"] = [_line(r, n=r["n"]) for r in _rows(
            store, "SELECT agent_id, count(*) AS n, min(ts) AS ts, min(raw) AS raw FROM events WHERE agent_id = ANY(%s) "
            f"AND entity_id = %s AND ts BETWEEN %s AND %s AND {AUTH_FAILS} GROUP BY agent_id ORDER BY min(ts)",
            (agents, ip, start, end))]
        # a few typos before a normal sign-in are not an attack
        if sum(x["n"] for x in f["fails"]) < MIN_FAILS and not f["ioc"]:
            return f
        since = ts_to_dt(f["fails"][0]["ts"]) if f["fails"] else start
        done = set()
        for r in _rows(store, "SELECT agent_id, ts, raw FROM events WHERE agent_id = ANY(%s) AND category = 'auth' "
                       "AND entity_id = %s AND ts BETWEEN %s AND %s AND raw ~* 'accepted [^ ]+ for ' ORDER BY ts LIMIT 200",
                       (agents, ip, since, end)):
            m = OK_RE.search(r["raw"])
            if m and (r["agent_id"], m.group(1)) not in done and len(done) < 5:
                done.add((r["agent_id"], m.group(1)))
                f["logins"].append(_line(r, user=m.group(1)))
        for login in f["logins"]:
            _after(store, f, login, end)
        # an address that only failed before is no colleague: look for an earlier sign-in
        earlier = sorted({r["agent_id"] for r in seen if r["first"] < start} & {x["agent"] for x in f["logins"]})
        f["seen"] = [r["agent_id"] for r in _rows(
            store, "SELECT DISTINCT agent_id FROM events WHERE agent_id = ANY(%s) AND category = 'auth' AND entity_id = %s "
            "AND ts BETWEEN %s AND %s AND raw ~* 'accepted [^ ]+ for '",
            (earlier, ip, start - timedelta(days=30), start))] if earlier else []
        f["checked"] = True
    except psycopg.errors.QueryCanceled:
        f["partial"] = True
    return f


def _after(store: Store, f: dict, login: dict, end) -> None:
    """What the account did on that server after it signed in. These lines carry no IP.

    ponytail: linked by server, account and time. auditd session ids would make it exact.
    """
    agent, user, ts = login["agent"], login["user"], ts_to_dt(login["ts"])
    lines = _rows(store, "SELECT agent_id, ts, raw FROM events WHERE agent_id = %s AND ts BETWEEN %s AND %s "
                  "AND raw ~* 'sudo.*COMMAND=|new user: +name=' ORDER BY ts LIMIT 300", (agent, ts, end))
    sudo = [(r, m.group(2).strip()) for r in lines if (m := SUDO_RE.search(r["raw"])) and m.group(1).strip() == user]
    f["root"] += [_line(r, user=user, cmd=redact(cmd, maxlen=120)) for r, cmd in sudo[:5]]
    f["access"] += [_line(r, user=user, name="", sure=True) for r, cmd in sudo if "authorized_keys" in cmd][:3]
    known = {(x["agent"], x["name"]) for x in f["access"]}
    for r in lines:
        m = NEW_USER_RE.search(r["raw"])
        if m and (agent, m.group(1)) not in known:
            known.add((agent, m.group(1)))
            f["access"].append(_line(r, user=user, name=m.group(1), sure=any(
                re.search("useradd|adduser", cmd) and m.group(1) in cmd.split() for _r, cmd in sudo)))
    f["out"] += [_line(r, title=r["title"]) for r in _rows(
        store, "SELECT agent_id, ts, raw, title FROM alerts WHERE agent_id = %s AND ts BETWEEN %s AND %s "
        "AND template_key IN ('ioc:network', 'rule:network_egress') ORDER BY ts LIMIT 3", (agent, ts, end))]


def _reached(f: dict) -> list[bool]:
    fails = sum(x["n"] for x in f.get("fails") or [])
    logins = f.get("logins") or []
    return [fails >= MIN_FAILS, bool(logins), bool(f.get("root")) or any(x["user"] == "root" for x in logins),
            bool(f.get("access")), bool(f.get("out"))]


def stage(f: dict) -> int:
    """The furthest stage with evidence, 0 to 5."""
    return max((i for i, on in enumerate(_reached(f), 1) if on), default=0)


def likely(f: dict) -> bool:
    """A break-in is more likely than a colleague with a typo."""
    if not f or not f.get("logins"):
        return False
    # unchecked means that earlier sign-ins could not be read: do not claim a break-in then
    known = not f["checked"] or f["logins"][0]["agent"] in f["seen"]
    return bool(f["ioc"]) or (not known and (bool(f["access"]) or sum(x["n"] for x in f["fails"]) >= 10))


def events(f: dict, lang: str) -> list[dict]:
    """Everything found, oldest first: {ts, agent, host, kind, text, raw}."""
    t, out = L[lang], []
    def add(kind: str, x: dict, text: str) -> None:
        out.append({"ts": ts_to_dt(x["ts"]), "agent": x["agent"], "host": f["hosts"].get(x["agent"], x["agent"]),
                    "kind": kind, "text": text, "raw": x["raw"]})
    for x in f.get("fails") or []:
        add("fail", x, t["e_fail"].format(n=x["n"]))
    for x in f.get("logins") or []:
        add("login", x, t["e_login"].format(**x))
    for x in f.get("root") or []:
        add("root", x, t["e_root"].format(**x))
    for x in f.get("access") or []:
        text = (t["e_user"] if x["name"] else t["e_key"]).format(**x)
        add("access", x, text if x["sure"] else t["q"].format(x=text))
    for x in f.get("out") or []:
        add("out", x, x["title"])
    return sorted(out, key=lambda e: e["ts"])


def describe(f: dict, lang: str, show_server: bool = True) -> dict | None:
    """The attack in words, or None when the logs show no login attack."""
    on = _reached(f)
    if not (on[0] or on[1]):
        return None
    t, ip = L[lang], f["ip"]
    fails = sum(x["n"] for x in f["fails"])
    def name(agent: str) -> str:
        return f["hosts"].get(agent, agent) if show_server else t["one"]
    def count(n: int) -> str:
        return t["one"] if n == 1 else t["servers"].format(n=n)
    failed_on = count(len(f["fails"]))
    text = [t["s_fail"].format(ip=ip, n=fails, m=failed_on)] if fails else []
    new = [x for x in f["access"] if x["name"]]
    steps, reasons = [t["do_block"].format(ip=ip)], []
    if not on[1]:
        title = t["brute"].format(ip=ip, m=failed_on)
        text.append(t["s_none"])
        steps.append(t["do_pw"])
    else:
        login = f["logins"][0]
        v = {"host": name(login["agent"]), "user": login["user"], "ip": ip, "n": fails}
        known = login["agent"] in f["seen"]
        title = t["likely" if likely(f) else "maybe"].format(**v)
        text.append(t["s_login"].format(**v))
        if f["root"]:
            text.append(t["s_root"])
        if new:
            text.append(t["s_user" if new[0]["sure"] else "s_user?"].format(name=new[0]["name"]))
        if len(new) < len(f["access"]):
            text.append(t["s_key"])
            steps.append(t["do_key"].format(**v))
        if f["out"]:
            text.append(t["s_out"])
        if fails:
            reasons.append(t["r_fail"].format(**v))
        if f["checked"]:
            reasons.append(t["r_seen" if known else "r_new"].format(**v))
        steps.insert(1, t["do_user"].format(**v))
        steps += [t["do_new"].format(name=x["name"]) for x in new[:2]]
        steps += [t["do_ask"].format(**v), t["do_iso"].format(**v)]
    if f["ioc"]:
        reasons.append(t["r_ioc"])
    if new:
        reasons.append(t["r_user"])
    others = {x["agent"] for x in f["fails"]} - {x["agent"] for x in f["logins"]}
    if on[1] and others:
        reasons.append(t["r_others"].format(m=count(len(others))))
    access = f["access"][0] if f["access"] else None
    found = [
        t["times"].format(n=fails), f["logins"][0]["user"] if on[1] else "", "sudo" if f["root"] else "root",
        (t["q"].format(x=access["name"]) if not access["sure"] else access["name"] or t["key"]) if access else "", t["conn"]]
    return {"title": title, "text": " ".join(text), "reasons": reasons, "steps": steps, "partial": f["partial"],
            "stages": [(label, value if lit else t["none"], lit) for label, value, lit in zip(t["stages"], found, on)]}
