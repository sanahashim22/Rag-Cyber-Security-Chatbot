"""
iso_service.py
--------------
"Compliance" tab: for each alert, the ISO/IEC 27001:2022 Annex A controls and the
NIST CSF 2.0 Subcategories its rule relates to, with the scores Foundation-Sec-8B-Instruct
gave them (kaggle_iso/results, kaggle_nist/results). Pure lookup + math, no LLM at run time.

Per control: how many alerts scored it 1 / 0.5 / 0; its final score is the
score most of those alerts gave (a tie goes to the lower score). The device
score = average of the controls' final scores x 100. N/A and not-mapped
alerts are left out (not counted as 0).
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from contextlib import ExitStack, closing
from functools import lru_cache
from typing import Any, Dict, List, Tuple

import intel_lookup
import iso_db_mapping
import iso_mapping
import nist_db_mapping

from .classification_service import _resolve


def _describe(details: Dict[str, Any] | None) -> str:
    """One readable paragraph from the rule's own documentation (Talos, Suricata or Snort built-in)."""
    if not details:
        return ""
    if "talos_documentation" in details:
        t = details["talos_documentation"]
        parts = [t.get("description", "")]
        if t.get("impact"):
            parts.append(f"Impact: {t['impact']}")
        vuln = (t.get("vulnerability") or {}).get("description")
        if vuln and vuln not in parts[0]:
            parts.append(f"Vulnerability: {vuln}")
        if t.get("cves"):
            parts.append("CVE: " + ", ".join(t["cves"]))
        return " ".join(p.strip() for p in parts if p and p.strip())
    if "snort_documentation" in details:
        d = details["snort_documentation"]
        return d.get("description") or d.get("raised_by") or ""
    if "suricata_rule" in details:
        r = details["suricata_rule"]
        cls = r.get("class") or {}
        parts = []
        if cls.get("description"):
            parts.append(f"{cls['description']} ({r.get('category') or 'Suricata'} rule).")
        for key, label in (("malware_family", "Malware family"), ("attack_target", "Target"),
                           ("affected_product", "Affects")):
            if r.get(key) and r[key] != "Any":
                parts.append(f"{label}: {r[key]}.")
        if r.get("cves"):
            parts.append("CVE: " + ", ".join(r["cves"]) + ".")
        if r.get("attack_tactics") or r.get("attack_techniques"):
            parts.append("MITRE ATT&CK: " + ", ".join((r.get("attack_tactics") or []) + (r.get("attack_techniques") or [])) + ".")
        return " ".join(parts)
    return ""


# Emerging Threats / GPL categories in plain words (Snort's come from Talos's own category texts)
_ET_CATEGORY = {
    "MALWARE": "Malware activity: traffic from or to malicious software, often command-and-control or downloads.",
    "MOBILE_MALWARE": "Malware on mobile devices (Android / iOS) talking to its servers.",
    "TROJAN": "Trojan activity: malicious software hidden in a normal-looking program.",
    "PHISHING": "Phishing: fake login or payment pages that steal credentials.",
    "EXPLOIT": "Exploit: traffic trying to abuse a software vulnerability.",
    "EXPLOIT_KIT": "Exploit kit: web pages that probe the browser and push exploits and malware.",
    "WEB_SPECIFIC_APPS": "Attack on a specific web application (injection, file inclusion, etc.).",
    "WEB_SERVER": "Attack or suspicious request against a web server.",
    "WEB_CLIENT": "Attack against a web browser or other web client.",
    "ATTACK_RESPONSE": "A response that suggests an attack worked (e.g. command output sent back).",
    "CURRENT_EVENTS": "Recent active campaign tracked by Emerging Threats.",
    "INFO": "Informational: noteworthy but not necessarily malicious traffic.",
    "HUNTING": "Threat-hunting rule: unusual traffic worth a closer look; not proof of an attack.",
    "POLICY": "Policy: traffic that may break an organisation's usage policy.",
    "ADWARE_PUP": "Adware or potentially unwanted program.",
    "USER_AGENTS": "Unusual or known-bad HTTP user-agent string.",
    "SCAN": "Scanning or reconnaissance: probing hosts and services.",
    "DOS": "Denial-of-service attack traffic.",
    "DNS": "Suspicious DNS traffic.",
    "DYN_DNS": "Lookup of a dynamic-DNS domain, often used by malware.",
    "TOR": "Traffic to or from the Tor anonymity network.",
    "CINS": "Traffic with an IP on the CINS poor-reputation list.",
    "DROP": "Traffic with an IP on the Spamhaus DROP list (hijacked / criminal networks).",
    "COMPROMISED": "Traffic with a host known to be compromised.",
    "SHELLCODE": "Shellcode: machine code typical of an exploit payload.",
    "FILE_SHARING": "File-sharing service or peer-to-peer traffic.",
    "P2P": "Peer-to-peer traffic.",
    "CHAT": "Chat / instant messaging traffic.",
    "GAMES": "Online gaming traffic.",
    "REMOTE_ACCESS": "Remote access / remote administration tool traffic.",
    "TA_ABUSED_SERVICES": "Legitimate service often abused by attackers.",
    "JA3": "TLS client fingerprint (JA3) linked to known software or malware.",
    "SCADA": "Industrial control system (SCADA) traffic or attack.",
    "ACTIVEX": "Attack on a browser ActiveX control.",
    "NETBIOS": "Windows NetBIOS / SMB traffic or attack.",
    "SQL": "Database (SQL) attack or traffic.",
    "RPC": "Remote procedure call (RPC) attack or traffic.",
    "ICMP": "ICMP (ping and network control) traffic.",
    "FTP": "FTP file-transfer traffic or attack.",
    "MISC": "Miscellaneous suspicious traffic.",
    "RETIRED": "Older rule kept for reference.",
    "STREAM": "TCP stream anomaly found by Suricata.",
    "HTTP": "HTTP protocol anomaly found by Suricata.",
    "FILEEXT": "File-extension helper rule: notes a file type in traffic.",
    "FILESTORE": "File-store helper rule: saves a file type seen in traffic.",
}


@lru_cache(maxsize=1)
def _lookups() -> Tuple[Dict[str, str], Dict[str, str]]:
    """Talos's category texts by prefix, and class-type descriptions, from intel.db."""
    cats: Dict[str, str] = {}
    classes: Dict[str, str] = {}
    db = iso_db_mapping.INTEL_DB
    if db.exists():
        with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
            for (cat,) in conn.execute("SELECT DISTINCT category FROM talos_rule_docs WHERE category LIKE '% -- %'"):
                prefix, _, text = str(cat).partition(" -- ")
                cats.setdefault(prefix.strip(), " ".join(text.split()))
            for ct, desc in conn.execute(
                    "SELECT DISTINCT classtype, class_description FROM suricata_rule_docs WHERE classtype IS NOT NULL"):
                if ct and desc:
                    classes.setdefault(ct, desc)
    return cats, classes


def _list_json(text: Any) -> List[str]:
    try:
        v = json.loads(text) if text else []
        return [str(x) for x in v] if isinstance(v, list) else []
    except ValueError:
        return []


def _fallback(key: str, ids: Any, msg_hint: str) -> str:
    """For a rule with no written documentation: a description built from the rule itself
    (its message, category, class type, direction, CVEs) - marked as such."""
    engine, gid, sid = key.split(":")
    row = None
    if ids is not None:
        row = ids.execute("SELECT msg, classtype, protocol, service, src_addr, dst_addr, references_json, "
                          "cve_ids_json, mitre_ids_json, metadata_json FROM rules WHERE engine=? AND gid=? AND sid=?",
                          (engine, int(gid), int(sid))).fetchone()
    msg = (row[0] if row and row[0] else msg_hint or "").strip()
    if not msg:
        return ""
    cats, classes = _lookups()
    words = msg.split()
    if words[0] in ("ET", "GPL", "SURICATA") and len(words) > 1:
        cat = _ET_CATEGORY.get(words[1], "")
    else:
        cat = cats.get(words[0], "") or _ET_CATEGORY.get(words[0], "")
    parts = [msg.rstrip(".") + "."]
    if cat:
        parts.append(cat if cat.endswith(".") else cat + ".")
    if row:
        if row[1] and classes.get(row[1]):
            parts.append(f"Class: {classes[row[1]]}.")
        src, dst = str(row[4] or ""), str(row[5] or "")
        proto = str(row[3] or row[2] or "").upper()
        if "EXTERNAL" in src and "HOME" in dst:
            parts.append(f"Direction: inbound, from outside to your network{f' ({proto})' if proto else ''}.")
        elif "HOME" in src and "EXTERNAL" in dst:
            parts.append(f"Direction: outbound, from your network to outside{f' ({proto})' if proto else ''}.")
        cves = {c.upper() if c.upper().startswith("CVE") else f"CVE-{c}" for c in _list_json(row[7])}
        cves |= {f"CVE-{r.split(',', 1)[1].strip()}" for r in _list_json(row[6]) if r.lower().startswith("cve,")}
        if cves:
            parts.append("CVE: " + ", ".join(sorted(cves)) + ".")
        meta = " ".join(_list_json(row[9]))
        fam = re.findall(r"malware_family ([^,\]]+)", meta)
        if fam:
            parts.append("Malware family: " + ", ".join(sorted({f.replace("_", " ").strip() for f in fam})) + ".")
        mitre = _list_json(row[8])
        if mitre:
            parts.append("MITRE ATT&CK: " + ", ".join(mitre) + ".")
    parts.append("(Built from the rule itself - no written description exists.)")
    return " ".join(parts)


def rule_descriptions(keys: List[str], messages: Dict[str, str] | None = None) -> Dict[str, str]:
    """What each rule detects: its documentation in intel.db, else a description built from the
    rule itself (kaggle_iso/ids_rules.db, else the alert message). Both databases opened read-only."""
    out: Dict[str, str] = {}
    messages = messages or {}
    db = iso_db_mapping.INTEL_DB
    ids_path = iso_db_mapping.ROOT / "kaggle_iso" / "ids_rules.db"
    with ExitStack() as stack:
        conn = None
        if db.exists():
            conn = stack.enter_context(closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)))
            conn.row_factory = sqlite3.Row
        ids = stack.enter_context(closing(sqlite3.connect(f"file:{ids_path}?mode=ro", uri=True))) if ids_path.exists() else None
        for key in keys:
            text = ""
            try:
                engine, gid, sid = key.split(":")
                if conn is not None:
                    text = _describe(intel_lookup.rule_details(conn, f"{engine}_signature:{gid}:{sid}:0"))
                if not text:
                    text = _fallback(key, ids, messages.get(key, ""))
            except Exception:
                text = text or ""
            if text:
                out[key] = text
    return out


def _alert(entry: Any) -> Dict[str, Any]:
    a = entry.get("alert", entry) if isinstance(entry, dict) else {}
    return a if isinstance(a, dict) else {}


def _framework(entries: List[Any], keys: set, db_rows: Dict[str, List[Dict[str, Any]]],
               names: Dict[str, str]) -> Dict[str, Any]:
    """One framework's assessment (ISO controls or NIST subcategories - same maths for both)."""
    rows: List[Dict[str, Any]] = []
    failed: Counter = Counter()
    sources: Counter = Counter()
    partial: Counter = Counter()

    for i, entry in enumerate(entries, start=1):
        alert = entry.get("alert", entry) if isinstance(entry, dict) else {}
        if not isinstance(alert, dict):
            continue
        cls = _resolve(alert.get("classification"), alert.get("priority"))
        mapped, source = iso_mapping.lookup(alert.get("engine"), alert.get("gid"), alert.get("sid"), db_rows)
        sources[source] += 1

        controls = [
            {"control": c["control"], "name": names.get(c["control"]) if c["control"] else None,
             "score": c["score"], "reason": c.get("reason", "")}
            for c in mapped
        ]
        scored = [c["score"] for c in controls if c["score"] != iso_mapping.NA]
        if source == "none":
            status, following = "not_mapped", None
        elif not scored:
            status, following = "na", None
        else:
            status, following = "scored", round(100.0 * sum(scored) / len(scored), 1)

        not_followed = [c["control"] for c in controls if c["score"] == 0]
        partly = [c["control"] for c in controls if c["score"] == 0.5]
        failed.update(not_followed)
        partial.update(partly)

        rows.append({
            "index": i,
            "alert_id": entry.get("alert_id") if isinstance(entry, dict) else None,
            "message": alert.get("alert_message") or f"{alert.get('gid')}:{alert.get('sid')}",
            "rule": iso_mapping.rule_key(alert.get("engine"), alert.get("gid"), alert.get("sid")),
            "classification": cls["short"],
            "source": source,
            "controls": controls,
            "not_followed": not_followed,
            "partially_followed": partly,
            "status": status,
            "following": following,
            "not_following": None if following is None else round(100.0 - following, 1),
        })

    scored_rows = [r for r in rows if r["status"] == "scored"]
    alert_score = round(sum(r["following"] for r in scored_rows) / len(scored_rows), 1) if scored_rows else None

    # per control: how many alerts gave it 1 / 0.5 / 0, and a final score by majority
    # (the score most alerts gave; a tie goes to the lower score - the cautious choice)
    per_control: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        for c in r["controls"]:
            if not c["control"] or c["score"] == iso_mapping.NA:
                continue
            pc = per_control.setdefault(c["control"], {
                "control": c["control"], "name": names.get(c["control"], ""),
                "followed": 0, "partial": 0, "not_followed": 0, "_alerts": {}})
            pc[{1: "followed", 0.5: "partial", 0: "not_followed"}[c["score"]]] += 1
            # same rule + score + reason seen again -> one entry with a count (keeps the response small)
            a = pc["_alerts"].setdefault((r["rule"], c["score"], c["reason"]), {
                "message": r["message"], "rule": r["rule"], "score": c["score"], "reason": c["reason"], "count": 0})
            a["count"] += 1
    by_control = []
    for pc in per_control.values():
        counts = [(pc["not_followed"], 0), (pc["partial"], 0.5), (pc["followed"], 1)]
        top = max(n for n, _ in counts)
        pc["final"] = next(s for n, s in counts if n == top)   # lowest score among the most common
        pc["total"] = pc["followed"] + pc["partial"] + pc["not_followed"]
        pc["alerts"] = sorted(pc.pop("_alerts").values(), key=lambda a: (-a["count"], a["rule"]))
        by_control.append(pc)
    by_control.sort(key=lambda pc: (pc["final"], -pc["total"], pc["control"]))
    # device score = average of the controls' final scores
    score = round(100.0 * sum(pc["final"] for pc in by_control) / len(by_control), 1) if by_control else None

    def _list(counter: Counter) -> List[Dict[str, Any]]:
        return [{"control": c, "name": names.get(c, ""), "alerts": n}
                for c, n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))]

    return {
        "total": len(rows),
        "scored": len(scored_rows),
        "na": sum(r["status"] == "na" for r in rows),
        "not_mapped": sum(r["status"] == "not_mapped" for r in rows),
        "score": score,
        "not_following": None if score is None else round(100.0 - score, 1),
        "alert_score": alert_score,
        "by_control": by_control,
        "failed_controls": _list(failed),
        "partial_controls": _list(partial),
        "rows": rows,
        "sources": dict(sources),
        # distinct rules in these alerts, and how many of them Foundation-Sec has mapped
        "rules_total": len(keys),
        "rules_model": sum(1 for k in keys if k in db_rows),
        "mapped_by": iso_db_mapping.MODEL_NAME,
    }


def assess(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """ISO/IEC 27001:2022 Annex A controls and NIST CSF 2.0 Subcategories for the same alerts.
    Only Foundation-Sec-8B-Instruct's per-rule mappings are used (kaggle_iso/results and
    kaggle_nist/results); a rule it hasn't mapped yet is "not_mapped" and left out of the score.
    The ISO result is the top level (as before); the NIST one is under "nist"."""
    m = iso_mapping.mapping()
    keys = {iso_mapping.rule_key(a.get("engine"), a.get("gid"), a.get("sid")) for a in map(_alert, entries)}
    ordered = sorted(keys)

    iso = _framework(entries, keys, iso_db_mapping.lookup_many(ordered), m["controls"])
    nist = _framework(entries, keys, nist_db_mapping.lookup_many(ordered), nist_db_mapping.subcategories())
    # per-alert rows are only needed for the N/A list - keep the NIST part small
    nist["rows"] = [r for r in nist["rows"] if r["status"] == "na"]

    return {
        **iso,
        "framework": "ISO/IEC 27001:2022 Annex A",
        "unit": "control",
        "source": m.get("source", ""),
        "nist": {**nist, "framework": "NIST CSF 2.0", "unit": "subcategory", "source": "NIST Cybersecurity Framework (CSF) 2.0"},
        # what each rule detects (the rule's own documentation), keyed by rule - shared by both frameworks
        "descriptions": rule_descriptions([k for k in ordered if k], {r["rule"]: r["message"] for r in iso["rows"]}),
    }
