"""
iso_db_mapping.py
-----------------
ISO/IEC 27001:2022 mapping for EVERY rule in intel.db (~117,700: Suricata /
Emerging Threats, Snort / Talos and Snort's built-in rules), made by
pattern - each rule's category, classtype, message words and severity -
with patterns written by Claude Opus 5.5. Same scores as iso_rule_controls.json:
1 followed, 0.5 partially followed, 0 not followed, "NA" not applicable.

Saved to iso_rule_controls.db (table rule_controls), rebuilt automatically
when intel.db is newer. The 121 hand-mapped rules in iso_rule_controls.json
still win over this; the classtype fallback catches anything not in intel.db.

Foundation-Sec-8B-Instruct's per-rule mapping (run on Kaggle, kaggle_iso/) is
loaded from kaggle_iso/results/mapped_{top,extra,chunkNN}.json into table
model_controls (every control ID and score checked) and wins over the
pattern rows; the db is rebuilt when a results file is added or changed.
Lookup order: hand-mapped > Foundation-Sec > pattern > class.

    python iso_db_mapping.py build     # (re)build now and print the counts
    python iso_db_mapping.py stats     # counts of the existing build
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
import threading
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent
INTEL_DB = ROOT / "intel.db"
ISO_DB = ROOT / "iso_rule_controls.db"
NA = "NA"
MAPPED_BY = "Claude Opus 5.5 (patterns)"
RESULTS_DIR = ROOT / "kaggle_iso" / "results"
MODEL_NAME = "Foundation-Sec-8B-Instruct"
_RESULT_FILE = re.compile(r"^mapped_(top|extra|chunk\d+)\.json$")

Ctrl = Tuple[Optional[str], Any, str]  # (control, score, reason)


def _na(reason: str) -> List[Ctrl]:
    return [(None, NA, reason)]


# --------------------------------------------------------------- classtype
# Same meaning as "by_class" in iso_rule_controls.json, used here when no
# pattern below is more specific.
def _class_controls(classtype: str) -> List[Ctrl]:
    by_class = json.loads((ROOT / "iso_rule_controls.json").read_text(encoding="utf-8"))["by_class"]
    rows = by_class.get(classtype or "none") or by_class["none"]
    return [(r["control"], r["score"], r["reason"]) for r in rows]


_CLASS_CACHE: Dict[str, List[Ctrl]] = {}


def by_class(classtype: Optional[str]) -> List[Ctrl]:
    key = classtype or "none"
    if key not in _CLASS_CACHE:
        _CLASS_CACHE[key] = _class_controls(key)
    return _CLASS_CACHE[key]


# --------------------------------------------------------------- keywords
# Checked first for every engine (except malware categories): they say more
# than the category does.
_I = re.IGNORECASE
KEYWORDS: List[Tuple[re.Pattern, List[Ctrl]]] = [
    (re.compile(r"\b(SSLv2|SSLv3|TLSv?1\.0|TLS 1\.0|TLSv1\.1|null cipher|export cipher|weak (cipher|crypto\w*|encryption|key|DH|Diffie)|RC4\b|deprecated (TLS|SSL)|self[- ]signed)", _I),
     [("A.8.24", 0.5, "Weak or outdated encryption in use")]),
    (re.compile(r"(clear ?text|plain ?text|unencrypted).{0,40}(password|passwd|login|credential|auth)|HTTP Basic Auth|Basic Authentication", _I),
     [("A.8.5", 0.5, "Credentials sent without encryption")]),
    (re.compile(r"default (password|credential|login|user ?name|account)|default creds", _I),
     [("A.8.5", 0.5, "Default credentials tried"), ("A.5.17", 0.5, "Default credentials may still exist")]),
    (re.compile(r"brute[- ]?force|password guess|excessive (login|auth|failed)|multiple (failed )?(login|auth)", _I),
     [("A.8.5", 0.5, "Repeated login attempts")]),
    (re.compile(r"DNS over (HTTPS|TLS)|\bDoH\b|\bDoT\b", _I),
     [("A.8.23", 0.5, "Encrypted DNS can bypass DNS filtering")]),
    (re.compile(r"\bTor\b|\.onion|Tor2Web", _I),
     [("A.8.23", 0.5, "Tor use can bypass filtering"), ("A.5.10", 0.5, "Anonymising network against policy")]),
]

# --------------------------------------------------------------- helpers
_ATTEMPT = re.compile(r"\b(attempt|exploit|overflow|injection|traversal|inject|upload|execution|RCE|bypass|CVE-\d)", _I)
_DOWNLOAD = re.compile(r"\b(download|inbound|dropper|delivery|attachment|file magic)\b", _I)
# stricter than _ATTEMPT: for policy/protocol rules, where "attempt" alone
# often just means "this kind of packet was seen"
_EXPLOIT = re.compile(r"\b(exploit|overflow|injection|traversal|inject|upload|code execution|command execution|RCE|bypass|CVE-\d|shellcode|memory corruption|use after free)", _I)
_SENSITIVE_FILE = re.compile(r"/etc/(passwd|shadow)|\.ht(access|passwd)|\bbackup\b|\.bak\b|/\.\.\.\.|\bwp-config|\.env\b|\.git/", _I)
_SERVER_INFO = re.compile(r"directory listing|server-status|server-info|phpinfo|\bTRACE\b|\.DS_Store", _I)
_PROBE = re.compile(r"\b(access|probe|scan|detected|request|enumeration)\b", _I)
_CLEAR_PROTO = re.compile(r"\b(TELNET|FTP|TFTP|POP3?|IMAP|RSH|RLOGIN|REXEC|FINGER|NNTP|X11|SNMP)\b", _I)


def _attack_or(msg: str, attack: List[Ctrl], other: List[Ctrl]) -> List[Ctrl]:
    return attack if _EXPLOIT.search(msg) else other


def _web(msg: str, attack_default: bool) -> List[Ctrl]:
    """Web server rules: sensitive-file / info pages first, then attack vs probe."""
    if _SENSITIVE_FILE.search(msg):
        return [("A.8.3", 0.5, "Request for sensitive file reached server")]
    if _SERVER_INFO.search(msg):
        return [("A.8.9", 0.5, "Server exposes info page or method")]
    return WEB_ATTACK if attack_default or _ATTEMPT.search(msg) else WEB_PROBE


EXPLOIT_REACHED = [("A.8.8", 0.5, "Exploit traffic reached the service")]
CLIENT_EXPLOIT = [("A.8.8", 0.5, "Client exploit reached the endpoint")]
WEB_ATTACK = [("A.8.26", 0.5, "Web attack reached the app; result unknown")]
WEB_PROBE = [("A.8.8", 1, "Probe for vulnerable web app; attempt only")]
MALWARE_ACTIVE = [("A.8.7", 0, "Malware active on host")]
MALWARE_DELIVERY = [("A.8.7", 0.5, "Malware delivery seen; install not proven")]
SCAN_ONLY = [("A.8.20", 1, "Scan attempt only")]
LEGACY_SERVICE = [("A.8.21", 0.5, "Insecure legacy service in use")]


# --------------------------------------------------------------- Suricata
def map_suricata(msg: str, category: str, classtype: Optional[str], severity: Optional[str]) -> List[Ctrl]:
    cat = (category or "").upper()
    word = cat.split(" ", 1)[1] if " " in cat else cat  # "ET MALWARE" -> "MALWARE"

    malware_cats = {"MALWARE", "MOBILE_MALWARE", "WORM", "CNC", "COMPROMISED", "COINMINER"}
    if word in malware_cats:
        if word == "COINMINER":
            out = [("A.8.7", 0, "Crypto miner running on host"), ("A.5.10", 0, "Mining against acceptable use")]
        elif classtype in ("trojan-activity", "command-and-control", "domain-c2", "targeted-activity") and not _DOWNLOAD.search(msg):
            out = MALWARE_ACTIVE
        else:
            out = MALWARE_DELIVERY
        return _soften(out, severity)

    for rx, ctrls in KEYWORDS:
        if rx.search(msg):
            return ctrls

    if cat == "SURICATA" or cat.startswith("FILE"):
        return _na("Engine decoder/stream/file event; no security meaning")
    if word in ("EXPLOIT_KIT",):
        return [("A.8.7", 0.5, "Exploit kit traffic reached host"), ("A.8.23", 0.5, "Malicious site not filtered")]
    if word == "PHISHING":
        if classtype == "credential-theft":
            return _soften([("A.8.5", 0, "Credentials submitted to phishing page")], severity)
        return [("A.6.3", 0.5, "Phishing reached users"), ("A.8.23", 0.5, "Phishing site not filtered")]
    if word == "DYN_DNS":
        return [("A.8.23", 0.5, "Dynamic DNS domain contacted")]
    if word == "ADWARE_PUP":
        return [("A.8.19", 0.5, "Unwanted software installed")]
    if word == "TOR":
        return [("A.8.23", 0.5, "Tor use can bypass filtering"), ("A.5.10", 0.5, "Anonymising network against policy")]
    if word in ("CINS", "DROP", "THREATVIEW.IO"):
        return [("A.8.20", 0.5, "Traffic with known-bad IP allowed")]
    if word == "TA_ABUSED_SERVICES":
        return [("A.8.23", 0.5, "Service abused by attackers contacted")]
    if word == "JA3":
        return _soften([("A.8.7", 0.5, "TLS fingerprint of known malware tool")], severity)
    if word == "SCAN" or classtype in ("network-scan", "attempted-recon") and not _EXPLOIT.search(msg):
        return SCAN_ONLY
    if word == "ICMP":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.20", 1, "ICMP only; nothing got through")])
    if word in ("WEB_SPECIFIC_APPS", "WEB_SERVER"):
        if classtype == "web-application-activity":
            return _web(msg, False) if _SENSITIVE_FILE.search(msg) or _SERVER_INFO.search(msg) else WEB_PROBE
        return _web(msg, classtype == "web-application-attack")
    if word in ("WEB_CLIENT", "ACTIVEX"):
        return CLIENT_EXPLOIT
    if word in ("EXPLOIT", "SQL", "RPC", "NETBIOS", "SMTP", "IMAP", "POP3", "MISC", "SNMP", "DNS", "VOIP", "SCADA"):
        if word in ("RPC",) and classtype in ("rpc-portmap-decode", "attempted-recon"):
            return [("A.8.20", 1, "RPC query only")]
        if word == "SCADA":
            return [("A.8.22", 0.5, "Industrial (OT) traffic reachable"), *(_attack_or(msg, EXPLOIT_REACHED, []))]
        if word in ("DNS",) and not _ATTEMPT.search(msg):
            return [("A.8.21", 0.5, "Suspicious DNS behaviour")]
        if word in ("SNMP",) and not _ATTEMPT.search(msg):
            return [("A.8.9", 0.5, "SNMP exposed; check community strings")]
        return EXPLOIT_REACHED if _ATTEMPT.search(msg) or classtype in ("attempted-admin", "attempted-user") else by_class(classtype)
    if word in ("FTP", "TFTP", "TELNET"):
        return _attack_or(msg, EXPLOIT_REACHED, LEGACY_SERVICE)
    if word == "SHELLCODE":
        return [("A.8.7", 0.5, "Shellcode in traffic; execution not confirmed")]
    if word == "DOS":
        return by_class(classtype) if classtype in ("denial-of-service", "successful-dos") else [("A.8.6", 1, "DoS attempt only")]
    if word in ("P2P", "FILE_SHARING", "GAMES", "CHAT"):
        return [("A.5.10", 0.5, "App use against acceptable-use policy")]
    if word == "INAPPROPRIATE":
        return [("A.8.23", 0.5, "Inappropriate content not filtered")]
    if word == "REMOTE_ACCESS":
        return [("A.6.7", 0.5, "Remote access tool in use")]
    if word == "USER_AGENTS":
        return _soften([("A.8.7", 0.5, "Suspicious user agent; infection unconfirmed")], severity)
    if word == "ATTACK_RESPONSE":
        if classtype == "web-application-attack":
            return [("A.8.26", 0.5, "App response leaks errors; possible injection point")]
        return _soften(by_class(classtype) if classtype not in (None, "misc-activity", "bad-unknown") else [("A.8.7", 0.5, "Possible attack response seen")], severity)
    if word == "INFO":
        if classtype == "policy-violation":
            return [("A.5.10", 0.5, "Activity against acceptable-use policy")]
        if classtype == "external-ip-check":
            return [("A.8.7", 0.5, "External IP lookup; common malware step")]
        if classtype == "bad-unknown":
            return [("A.8.20", 0.5, "Suspicious traffic allowed")]
        return _na("Informational event")
    # HUNTING, CURRENT_EVENTS, RETIRED, LOCAL and anything else: by classtype
    return _soften(by_class(classtype), severity)


def _soften(ctrls: List[Ctrl], severity: Optional[str]) -> List[Ctrl]:
    """Low-confidence (Informational) rules never prove a failure: 0 -> 0.5."""
    if (severity or "").lower() != "informational":
        return ctrls
    return [(c, 0.5 if s == 0 else s, r + " (low-confidence rule)" if s == 0 else r) for c, s, r in ctrls]


# --------------------------------------------------------------- Snort / Talos
def map_talos(msg: str) -> List[Ctrl]:
    prefix = (msg or "").split(" ", 1)[0].upper()

    if prefix in ("MALWARE-CNC", "MALWARE-BACKDOOR"):
        return MALWARE_DELIVERY if _DOWNLOAD.search(msg) else MALWARE_ACTIVE
    if prefix in ("MALWARE-OTHER", "MALWARE-TOOLS"):
        return MALWARE_DELIVERY if _DOWNLOAD.search(msg) or "attempt" in msg.lower() else MALWARE_ACTIVE

    for rx, ctrls in KEYWORDS:
        if rx.search(msg):
            return ctrls

    if prefix == "INDICATOR-COMPROMISE":
        if re.search(r"\b(403|forbidden|denied)\b", msg, _I):
            return [("A.8.3", 1, "Server refused the request")]
        if re.search(r"shell|backdoor|beacon|implant|webshell|reverse|outbound|infect|rootkit|keylog|exfil|c2\b|cnc", msg, _I):
            return [("A.8.7", 0, "Indicator of compromise on host")]
        return [("A.8.7", 0.5, "Possible compromise indicator")]
    if prefix in ("INDICATOR-SHELLCODE", "INDICATOR-OBFUSCATION"):
        return [("A.8.7", 0.5, "Shellcode/obfuscated code; execution not confirmed")]
    if prefix == "INDICATOR-SCAN":
        return SCAN_ONLY
    if prefix == "EXPLOIT-KIT":
        return [("A.8.7", 0.5, "Exploit kit traffic reached host"), ("A.8.23", 0.5, "Malicious site not filtered")]
    if prefix in ("SERVER-WEBAPP", "SERVER-APACHE", "SERVER-IIS"):
        return _web(msg, False)
    if prefix in ("SERVER-OTHER", "SERVER-ORACLE", "SERVER-MYSQL", "SERVER-MSSQL", "SERVER-SAMBA", "SERVER-MAIL", "SQL", "NETBIOS"):
        return EXPLOIT_REACHED if _EXPLOIT.search(msg) or "attempt" in msg.lower() else [("A.8.8", 1, "Service probe only")]
    if prefix.startswith("BROWSER-") or prefix in ("OS-WINDOWS", "OS-LINUX", "OS-OTHER", "OS-SOLARIS"):
        return CLIENT_EXPLOIT if prefix.startswith("BROWSER-") else EXPLOIT_REACHED
    if prefix == "FILE-IDENTIFY":
        return _na("File type identified; informational")
    if prefix.startswith("FILE-"):
        return [("A.8.8", 0.5, "Malicious file exploit reached endpoint")]
    if prefix == "OS-MOBILE":
        return [("A.8.1", 1, "Mobile device seen; no threat")] if not _EXPLOIT.search(msg) else CLIENT_EXPLOIT
    if prefix.startswith("PUA-"):
        if prefix == "PUA-P2P":
            return [("A.5.10", 0.5, "P2P use against acceptable-use policy")]
        return [("A.8.19", 0.5, "Unwanted software installed")]
    if prefix == "POLICY-SPAM":
        return [("A.5.14", 0.5, "Spam traffic seen")]
    if prefix.startswith("POLICY-"):
        return EXPLOIT_REACHED if _EXPLOIT.search(msg) else [("A.5.10", 0.5, "Activity against acceptable-use policy")]
    if prefix == "APP-DETECT":
        return [("A.5.10", 0.5, "Application use may breach policy")]
    if prefix in ("PROTOCOL-SCADA", "SCADA"):
        return [("A.8.22", 0.5, "Industrial (OT) traffic reachable"), *(_attack_or(msg, EXPLOIT_REACHED, []))]
    if prefix == "PROTOCOL-ICMP":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.20", 1, "ICMP only; nothing got through")])
    if prefix == "PROTOCOL-DNS":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.21", 0.5, "Suspicious DNS behaviour")])
    if prefix == "PROTOCOL-RPC":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.20", 1, "RPC query only")])
    if prefix == "PROTOCOL-SNMP":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.9", 0.5, "SNMP exposed; check community strings")])
    if prefix == "PROTOCOL-VOIP":
        return _attack_or(msg, EXPLOIT_REACHED, [("A.8.21", 0.5, "VoIP service exposed")])
    if prefix in ("PROTOCOL-FTP", "PROTOCOL-TELNET", "PROTOCOL-TFTP", "PROTOCOL-POP", "PROTOCOL-IMAP",
                  "PROTOCOL-FINGER", "PROTOCOL-NNTP", "PROTOCOL-SERVICES", "X11"):
        return _attack_or(msg, EXPLOIT_REACHED, LEGACY_SERVICE)
    if prefix == "PROTOCOL-OTHER":
        return _attack_or(msg, EXPLOIT_REACHED, _na("Protocol event; informational"))
    if prefix == "CONTENT-REPLACE":
        return _na("Content rewrite rule; informational")
    return _attack_or(msg, EXPLOIT_REACHED, _na("No matching ISO control"))


# --------------------------------------------------------------- Snort built-ins
_OT_MODULES = {"iec104", "modbus", "dnp3", "s7commplus", "cip", "opcua"}


def map_builtin(msg: str, module: str) -> List[Ctrl]:
    module = (module or "").lower()
    if module == "port_scan":
        return SCAN_ONLY
    if module == "back_orifice":
        return MALWARE_ACTIVE
    if module == "reputation":
        return [("A.8.20", 0.5, "Traffic with blocklisted IP allowed")]
    if module == "arp_spoof":
        return [("A.8.20", 0.5, "Possible ARP spoofing on the LAN")]
    for rx, ctrls in KEYWORDS:
        if rx.search(msg):
            return ctrls
    if re.search(r"overflow|exploit|attack|evasion|traversal|shellcode|injection", msg, _I):
        return EXPLOIT_REACHED
    if module in _OT_MODULES:
        return _na("Industrial protocol decoder event")
    return _na("Packet/protocol decoder event; no security meaning")


# --------------------------------------------------------------- build / lookup
def _result_files() -> List[Path]:
    if not RESULTS_DIR.is_dir():
        return []
    return sorted(f for f in RESULTS_DIR.iterdir() if _RESULT_FILE.match(f.name))


def _results_sig() -> str:
    return json.dumps([(f.name, f.stat().st_mtime, f.stat().st_size) for f in _result_files()])


def _model_rows() -> Tuple[List[Tuple[str, Optional[str], str, str]], Dict[str, int]]:
    """Foundation-Sec's answers from the results files, each control ID and score checked."""
    controls = json.loads((ROOT / "iso_rule_controls.json").read_text(encoding="utf-8"))["controls"]
    rows: List[Tuple[str, Optional[str], str, str]] = []
    report = {"files": 0, "rules": 0, "skipped_rules": 0}
    seen = set()
    for f in _result_files():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        report["files"] += 1
        for key, ctrls in data.items():
            if key in seen or not re.fullmatch(r"(snort|suricata):\d+:\d+", key) or not isinstance(ctrls, list):
                continue
            good = []
            for c in ctrls:
                ctrl, s = (c or {}).get("control"), (c or {}).get("score")
                if s == NA and ctrl is None:
                    good.append((None, NA))
                elif ctrl in controls and s in (0, 0.5, 1):
                    good.append((ctrl, _fmt(float(s))))
                else:
                    good = []
                    break
            if not good:
                report["skipped_rules"] += 1
                continue
            seen.add(key)
            report["rules"] += 1
            reasons = [str((c or {}).get("reason", ""))[:160] for c in ctrls]
            rows += [(key, ctrl, s, r) for (ctrl, s), r in zip(good, reasons)]
    return rows, report


def build(intel_db: Path = INTEL_DB, out_db: Path = ISO_DB) -> Dict[str, Any]:
    tmp = out_db.with_suffix(".db.tmp")
    tmp.unlink(missing_ok=True)
    rows: List[Tuple[str, Optional[str], Any, str]] = []
    with closing(sqlite3.connect(f"file:{intel_db}?mode=ro", uri=True)) as src:
        for gid, sid, msg, cat, ct, sev in src.execute(
                "SELECT gid, sid, msg, category, classtype, signature_severity FROM suricata_rule_docs"):
            for c, s, r in map_suricata(msg or "", cat or "", ct, sev):
                rows.append((f"suricata:{gid}:{sid}", c, s, r))
        for gid, sid, msg in src.execute("SELECT gid, sid, msg FROM talos_rule_docs"):
            for c, s, r in map_talos(msg or ""):
                rows.append((f"snort:{gid}:{sid}", c, s, r))
        for gid, sid, msg, module in src.execute("SELECT gid, sid, msg, module FROM snort_builtin_rules"):
            for c, s, r in map_builtin(msg or "", module or ""):
                rows.append((f"snort:{gid}:{sid}", c, s, r))

    model, report = _model_rows()
    with closing(sqlite3.connect(tmp)) as db:
        db.execute("CREATE TABLE rule_controls (rule_key TEXT NOT NULL, control TEXT, score TEXT NOT NULL, reason TEXT NOT NULL)")
        db.execute("CREATE TABLE model_controls (rule_key TEXT NOT NULL, control TEXT, score TEXT NOT NULL, reason TEXT NOT NULL)")
        db.executemany("INSERT INTO model_controls VALUES (?, ?, ?, ?)", model)
        db.execute("CREATE INDEX idx_model_rule ON model_controls(rule_key)")
        db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        db.executemany("INSERT INTO rule_controls VALUES (?, ?, ?, ?)", [(k, c, str(s), r) for k, c, s, r in rows])
        db.execute("CREATE INDEX idx_rule ON rule_controls(rule_key)")
        db.executemany("INSERT INTO meta VALUES (?, ?)", [
            ("mapped_by", MAPPED_BY), ("intel_db_mtime", str(intel_db.stat().st_mtime)),
            ("source", "ISO/IEC 27001:2022 Annex A"),
            ("results_sig", _results_sig()), ("model_report", json.dumps(report)),
        ])
        db.commit()
    tmp.replace(out_db)
    return stats(out_db)


def stats(out_db: Path = ISO_DB) -> Dict[str, Any]:
    with closing(sqlite3.connect(f"file:{out_db}?mode=ro", uri=True)) as db:
        per_rule: Dict[str, List[str]] = {}
        for k, s in db.execute("SELECT rule_key, score FROM rule_controls"):
            per_rule.setdefault(k, []).append(s)
    worst = Counter()
    for scores in per_rule.values():
        nums = [float(s) for s in scores if s != NA]
        worst[NA if not nums else _fmt(min(nums))] += 1
    model: Counter = Counter()
    report: Dict[str, Any] = {}
    with closing(sqlite3.connect(f"file:{out_db}?mode=ro", uri=True)) as db:
        try:
            for (k,) in db.execute("SELECT rule_key FROM model_controls"):
                model[k] += 1
            report = json.loads(db.execute("SELECT value FROM meta WHERE key='model_report'").fetchone()[0])
        except Exception:
            pass
    return {"rules": len(per_rule), "control_rows": sum(len(v) for v in per_rule.values()), "by_rule_score": dict(worst),
            "foundation_sec_rules": len(model), "foundation_sec_load": report}


def _fmt(x: float) -> str:
    return "1" if x == 1 else "0.5" if x == 0.5 else "0"


_lock = threading.Lock()


def _ensure_built() -> bool:
    """Build iso_rule_controls.db if missing or older than intel.db. False if there's no intel.db."""
    if not INTEL_DB.exists():
        return ISO_DB.exists()
    with _lock:
        if not ISO_DB.exists():
            build()
        else:
            try:
                with closing(sqlite3.connect(f"file:{ISO_DB}?mode=ro", uri=True)) as db:
                    built_for = float(db.execute("SELECT value FROM meta WHERE key='intel_db_mtime'").fetchone()[0])
                    sig = db.execute("SELECT value FROM meta WHERE key='results_sig'").fetchone()
            except Exception:
                built_for, sig = -1, None
            if built_for != INTEL_DB.stat().st_mtime or sig is None or sig[0] != _results_sig():
                build()
    return True


def model_keys(keys: List[str]) -> set:
    """Which of these rules Foundation-Sec has mapped."""
    if not keys or not _ensure_built():
        return set()
    out = set()
    with closing(sqlite3.connect(f"file:{ISO_DB}?mode=ro", uri=True)) as db:
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            out |= {k for (k,) in db.execute(
                f"SELECT DISTINCT rule_key FROM model_controls WHERE rule_key IN ({','.join('?' * len(chunk))})", chunk)}
    return out


def lookup_many(keys: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """rule_key -> its controls, for the keys found in iso_rule_controls.db: Foundation-Sec's
    mapping when it has the rule, else the pattern one. Each control carries "src" ("model"/"pattern")."""
    if not keys or not _ensure_built():
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    with closing(sqlite3.connect(f"file:{ISO_DB}?mode=ro", uri=True)) as db:
        for table, src in (("model_controls", "model"), ("rule_controls", "pattern")):
            todo = [k for k in keys if k not in out]
            found: Dict[str, List[Dict[str, Any]]] = {}
            for i in range(0, len(todo), 500):
                chunk = todo[i:i + 500]
                q = f"SELECT rule_key, control, score, reason FROM {table} WHERE rule_key IN ({','.join('?' * len(chunk))})"
                for k, c, s, r in db.execute(q, chunk):
                    found.setdefault(k, []).append({"control": c, "score": s if s == NA else float(s) if s == "0.5" else int(float(s)),
                                                    "reason": r, "src": src})
            out.update(found)
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["build"]:
        print(build())
    elif sys.argv[1:] == ["stats"]:
        print(stats())
    else:
        print(__doc__)
