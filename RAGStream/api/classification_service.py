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
  2. gives Snort's built-in rules (class "none", no rule text) the class
     listed in classifications.json's builtin_gid_classes, flagged as
     assigned by us rather than by the IDS;
  3. counts alerts per class, split by engine.
No LLM involved.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

CLASSIFICATIONS_PATH = Path(__file__).resolve().parent.parent / "classifications.json"

# Where a row's class came from - shown in the UI.
SOURCE_IDS = "ids"            # the IDS reported it
SOURCE_ASSIGNED = "assigned"  # Snort built-in rule, class assigned by us
SOURCE_NONE = "none"          # no class at all
SOURCE_UNKNOWN = "unknown"    # a description not in the official lists
# A row is "mixed" when some of its alerts came with the class from the IDS
# and others got the same class assigned by us (row["assigned"] counts those).

_NO_CLASS_VALUES = {"", "none", "null", "unknown"}


@lru_cache(maxsize=1)
def _load_table() -> Dict[str, Any]:
    data = json.loads(CLASSIFICATIONS_PATH.read_text(encoding="utf-8"))
    by_description = {c["description"].strip().lower(): c for c in data["classes"]}
    by_short = {c["short"]: c for c in data["classes"]}
    return {
        "by_description": by_description,
        "by_short": by_short,
        "builtin": data.get("builtin_gid_classes", {}),
        "sources": data.get("_sources", {}),
    }


def _resolve(raw_class: Any, gid: Any) -> Dict[str, Any]:
    """The class row key + its display info for one alert."""
    table = _load_table()
    text = str(raw_class or "").strip()
    low = text.lower()

    if low in _NO_CLASS_VALUES:
        builtin = table["builtin"].get(str(gid))
        if builtin and builtin["short"] in table["by_short"]:
            c = table["by_short"][builtin["short"]]
            return {"key": c["short"], "short": c["short"], "description": c["description"],
                    "priority": c["priority"], "source": SOURCE_ASSIGNED, "why": builtin.get("why", "")}
        return {"key": "none", "short": "unclassified", "description": "No classification in the rule",
                "priority": None, "source": SOURCE_NONE, "why": ""}

    c = table["by_description"].get(low) or table["by_short"].get(low)
    if c:
        return {"key": c["short"], "short": c["short"], "description": c["description"],
                "priority": c["priority"], "source": SOURCE_IDS, "why": ""}
    return {"key": f"raw::{low}", "short": text, "description": text,
            "priority": None, "source": SOURCE_UNKNOWN, "why": ""}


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
        info = _resolve(alert.get("classification"), gid)

        assigned = info["source"] == SOURCE_ASSIGNED
        row = rows.get(info["key"])
        if row is None:
            row = rows[info["key"]] = {
                "short": info["short"], "description": info["description"], "priority": info["priority"],
                "source": info["source"], "snort": 0, "suricata": 0, "assigned": 0, "total": 0, "rules": {},
            }
        elif row["source"] != info["source"]:
            row["source"] = "mixed"  # some alerts from the IDS, some assigned by us
        row[engine] += 1
        row["total"] += 1
        row["assigned"] += int(assigned)

        rule_key = f"{engine}:{gid}:{sid}"
        rule = row["rules"].get(rule_key)
        if rule is None:
            rule = row["rules"][rule_key] = {
                "engine": engine, "gid": gid, "sid": sid,
                "message": alert.get("alert_message") or "", "count": 0,
                "assigned": assigned, "why": info["why"],
            }
        rule["count"] += 1

    classes = []
    for row in rows.values():
        row["percent"] = round(100.0 * row["total"] / total, 2) if total else 0.0
        row["rules"] = sorted(row["rules"].values(), key=lambda r: -r["count"])
        classes.append(row)
    classes.sort(key=lambda r: (-r["total"], r["short"]))

    return {"total": total, "classes": classes, "sources": _load_table()["sources"]}
