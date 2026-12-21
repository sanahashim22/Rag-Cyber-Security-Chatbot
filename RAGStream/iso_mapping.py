"""
iso_mapping.py
--------------
IDS rule -> ISO/IEC 27001:2022 Annex A controls, with a score per control,
read from iso_rule_controls.json (a one-time mapping made by Claude Opus 5.5).

Score = how well the control still holds when the rule fires:
  1    followed           - only an attempt / normal traffic; nothing got through
  0.5  partially followed - a weakness or bad practice is visible, no damage seen
  0    not followed       - the attack worked or the device is infected
  "NA" not applicable     - the rule relates to no ISO control

Lookup order: by_sid ("engine:gid:sid", hand-mapped) -> every intel.db rule
(iso_rule_controls.db, see iso_db_mapping.py) -> by_class (classtype) -> not mapped.

New rules later - list the ones in alert_inputs/ and device_alerts/ that have
no rule-level mapping yet (they still get the class fallback meanwhile):

    python iso_mapping.py unmapped

then add them to "by_sid" in iso_rule_controls.json by hand.
"""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent
MAPPING_PATH = ROOT / "iso_rule_controls.json"
NA = "NA"


@lru_cache(maxsize=1)
def _load(mtime: float) -> Dict[str, Any]:
    return json.loads(MAPPING_PATH.read_text(encoding="utf-8"))


def mapping() -> Dict[str, Any]:
    """The mapping file, re-read whenever it's edited on disk."""
    return _load(MAPPING_PATH.stat().st_mtime)


def rule_key(engine: Any, gid: Any, sid: Any) -> str:
    engine = str(engine or "snort").lower()
    engine = engine if engine in ("snort", "suricata") else "snort"
    return f"{engine}:{gid}:{sid}"


def lookup(engine: Any, gid: Any, sid: Any, class_short: str,
           db_rows: Dict[str, List[Dict[str, Any]]] | None = None, prefer: str = "model") -> Tuple[List[Dict[str, Any]], str]:
    """(controls, source) - source is "rule" (hand-mapped, iso_rule_controls.json),
    "model" (Foundation-Sec-8B-Instruct, kaggle_iso/results), "pattern" (every
    intel.db rule, iso_db_mapping.py), "class" or "none".
    db_rows: iso_db_mapping.lookup_many() for the keys being assessed.
    prefer="model": Foundation-Sec's mapping wins over the hand-mapped one where it has the rule."""
    m = mapping()
    key = rule_key(engine, gid, sid)
    if prefer == "model":
        rows = (db_rows or {}).get(key)
        if rows and rows[0].get("src") == "model":
            return rows, "model"
    rows = m["by_sid"].get(key)
    if rows:
        return rows, "rule"
    rows = (db_rows or {}).get(key)
    if rows:
        return rows, rows[0].get("src", "pattern")
    rows = m["by_class"].get(class_short)
    if rows:
        return rows, "class"
    return [], "none"


def _unmapped() -> None:
    seen: Dict[str, str] = {}
    for folder in ("alert_inputs", "device_alerts"):
        for f in sorted((ROOT / folder).glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rules = data.get("rules") if isinstance(data, dict) else None
            if isinstance(rules, dict):
                for k, v in rules.items():
                    parts = k.replace("_signature", "").split(":")
                    if len(parts) >= 3:
                        out = (v or {}).get("ids_output") or {}
                        msg = out.get("msg") or (out.get("alert") or {}).get("signature") or ""
                        seen.setdefault(":".join(parts[:3]), msg)
            for a in (data.get("alerts") or []) if isinstance(data, dict) else []:
                x = a.get("alert", a) if isinstance(a, dict) else {}
                if isinstance(x, dict) and x.get("sid") is not None:
                    seen.setdefault(rule_key(x.get("engine"), x.get("gid"), x.get("sid")), x.get("alert_message") or "")
    missing = {k: v for k, v in seen.items() if k not in mapping()["by_sid"]}
    print(f"{len(seen)} rules in the alert files, {len(missing)} without a rule-level ISO mapping")
    for k, v in sorted(missing.items()):
        print(f"  {k}  {v}")


if __name__ == "__main__":
    if sys.argv[1:] == ["unmapped"]:
        _unmapped()
    else:
        print(__doc__)
