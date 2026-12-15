"""
classification_service.py
-------------------------
"Events by Classification": counts alerts per IDS classtype.

Every alert entry already carries its class as the IDS reported it - Snort's
`class` / Suricata's `category`, both the long description text ("Misc
Attack"), copied into entry["alert"]["classification"] by
snort_ranking.extract_combined_detection_entries. This only:
  1. looks the description up in classifications.json (the official Snort 3
     + Suricata lists, merged) to get the short classtype name + priority;
  2. keeps anything else exactly as the IDS reported it - e.g. Snort's
     built-in rules (gid 112/116/122...: no rule text, so no classtype)
     come through as class "none" and are shown as "none";
  3. counts alerts per class, split by engine.
No LLM involved, and no class is ever made up here.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

CLASSIFICATIONS_PATH = Path(__file__).resolve().parent.parent / "classifications.json"

_NO_CLASS_VALUES = {"", "none", "null"}

# IDS-Dashboard writes a rule's priority as a word; these are Snort's own
# priority numbers for them (1 = most severe). Used only for class "none",
# which has no official default priority to look up.
_PRIORITY_WORDS = {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 4}


@lru_cache(maxsize=1)
def _load_table() -> Dict[str, Any]:
    data = json.loads(CLASSIFICATIONS_PATH.read_text(encoding="utf-8"))
    return {
        "by_description": {c["description"].strip().lower(): c for c in data["classes"]},
        "by_short": {c["short"]: c for c in data["classes"]},
        "sources": data.get("_sources", {}),
    }


def _priority_from_alert(raw: Any) -> int | None:
    """The alert's own priority - a number, a word ("Low"), or this
    project's "Low - 4" label (word first)."""
    if isinstance(raw, int):
        return raw
    word = str(raw or "").split("-")[0].strip().lower()
    return _PRIORITY_WORDS.get(word)


def _resolve(raw_class: Any, alert_priority: Any) -> Dict[str, Any]:
    """The class row for one alert, named exactly as the IDS reported it."""
    table = _load_table()
    text = str(raw_class or "").strip()
    low = text.lower()

    if low in _NO_CLASS_VALUES:
        return {"short": "none", "description": "none (the rule has no classtype)",
                "priority": _priority_from_alert(alert_priority), "official": False}

    c = table["by_description"].get(low) or table["by_short"].get(low)
    if c:
        return {"short": c["short"], "description": c["description"], "priority": c["priority"], "official": True}
    # Not in the official lists (custom classification.config entry) - keep it as reported.
    return {"short": text, "description": text, "priority": _priority_from_alert(alert_priority), "official": False}


def classify_entries(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    rows: Dict[str, Dict[str, Any]] = {}
    total = 0

    for entry in entries:
        alert = entry.get("alert", entry) if isinstance(entry, dict) else {}
        if not isinstance(alert, dict):
            continue
        total += 1
        engine = str(alert.get("engine") or "snort").lower()
        engine = engine if engine in ("snort", "suricata") else "snort"
        gid, sid = alert.get("gid"), alert.get("sid")
        info = _resolve(alert.get("classification"), alert.get("priority"))

        row = rows.get(info["short"])
        if row is None:
            row = rows[info["short"]] = {**info, "snort": 0, "suricata": 0, "total": 0, "rules": {}}
        row[engine] += 1
        row["total"] += 1

        rule_key = f"{engine}:{gid}:{sid}"
        rule = row["rules"].get(rule_key)
        if rule is None:
            rule = row["rules"][rule_key] = {
                "engine": engine, "gid": gid, "sid": sid,
                "message": alert.get("alert_message") or "", "count": 0,
            }
        rule["count"] += 1

    classes = []
    for row in rows.values():
        row["percent"] = round(100.0 * row["total"] / total, 2) if total else 0.0
        row["rules"] = sorted(row["rules"].values(), key=lambda r: -r["count"])
        classes.append(row)
    classes.sort(key=lambda r: (-r["total"], r["short"]))

    return {"total": total, "classes": classes, "sources": _load_table()["sources"]}
