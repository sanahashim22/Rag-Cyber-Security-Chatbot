"""
iso_service.py
--------------
"ISO Compliance" tab: for each alert, the ISO/IEC 27001:2022 controls its
rule relates to and their stored scores (iso_rule_controls.json, see
iso_mapping.py), the alert's Following %, and the average over all alerts.
Pure lookup + math, no LLM.

Per control: how many alerts scored it 1 / 0.5 / 0; its final score is the
score most of those alerts gave (a tie goes to the lower score). The device
score = average of the controls' final scores x 100. N/A and not-mapped
alerts are left out (not counted as 0).
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from contextlib import closing
from typing import Any, Dict, List

import intel_lookup
import iso_db_mapping
import iso_mapping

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
        for key, label in (("signature_severity", "Severity"), ("confidence", "Confidence"),
                           ("malware_family", "Malware family"), ("attack_target", "Target"),
                           ("affected_product", "Affects")):
            if r.get(key) and r[key] != "Any":
                parts.append(f"{label}: {r[key]}.")
        if r.get("cves"):
            parts.append("CVE: " + ", ".join(r["cves"]) + ".")
        if r.get("attack_tactics") or r.get("attack_techniques"):
            parts.append("MITRE ATT&CK: " + ", ".join((r.get("attack_tactics") or []) + (r.get("attack_techniques") or [])) + ".")
        return " ".join(parts)
    return ""


def rule_descriptions(keys: List[str]) -> Dict[str, str]:
    """What each rule detects, from intel.db (opened read-only)."""
    out: Dict[str, str] = {}
    db = iso_db_mapping.INTEL_DB
    if not db.exists():
        return out
    with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        for key in keys:
            try:
                engine, gid, sid = key.split(":")
                text = _describe(intel_lookup.rule_details(conn, f"{engine}_signature:{gid}:{sid}:0"))
            except Exception:
                text = ""
            if text:
                out[key] = text
    return out


def assess(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Only Foundation-Sec-8B-Instruct's per-rule mapping (kaggle_iso/results) is used;
    a rule it hasn't mapped yet is "not_mapped" and left out of the score."""
    m = iso_mapping.mapping()
    names = m["controls"]
    rows: List[Dict[str, Any]] = []
    failed: Counter = Counter()
    sources: Counter = Counter()
    partial: Counter = Counter()

    def _alert(entry: Any) -> Dict[str, Any]:
        a = entry.get("alert", entry) if isinstance(entry, dict) else {}
        return a if isinstance(a, dict) else {}

    # one batched query for every rule that isn't hand-mapped
    keys = {iso_mapping.rule_key(a.get("engine"), a.get("gid"), a.get("sid")) for a in map(_alert, entries)}
    db_rows = iso_db_mapping.lookup_many(sorted(keys))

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
        # what each rule detects (the rule's own documentation), keyed by rule
        "descriptions": rule_descriptions(sorted(k for k in keys if k)),
        "rules_model": sum(1 for k in keys if k in db_rows),
        "mapped_by": iso_db_mapping.MODEL_NAME,
        "source": m.get("source", ""),
    }
