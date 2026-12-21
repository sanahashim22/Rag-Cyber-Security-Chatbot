"""
export_rules.py
---------------
Makes the ONE file the Kaggle notebook (iso_foundation_sec.ipynb) reads:
the 93 ISO/IEC 27001:2022 Annex A controls + the IDS rules to map, taken
from the local intel.db (read-only). Kaggle can't see this PC, so intel.db
never goes there - only this small JSON file is uploaded as a Kaggle dataset.

    python kaggle_iso/export_rules.py --keys suricata:1:2068278 snort:1:56730 ...   -> iso_rules_input.json
    python kaggle_iso/export_rules.py --all                                         -> every rule (~117,700)
    python kaggle_iso/export_rules.py --all --limit 1000 --offset 0                 -> a slice

Output: kaggle_iso/iso_rules_input.json  {"controls": {...93...}, "rules": [...]}
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
INTEL_DB = ROOT / "intel.db"


def _all_rules(db: sqlite3.Connection):
    for g, s, m, cat, ct, sev in db.execute(
            "SELECT gid, sid, msg, category, classtype, signature_severity FROM suricata_rule_docs ORDER BY sid"):
        yield {"key": f"suricata:{g}:{s}", "msg": m, "category": cat, "classtype": ct, "severity": sev}
    for g, s, m, e in db.execute("SELECT gid, sid, msg, substr(explanation, 1, 300) FROM talos_rule_docs ORDER BY gid, sid"):
        yield {"key": f"snort:{g}:{s}", "msg": m, "explanation": (e or "").strip()}
    for g, s, m, mo in db.execute("SELECT gid, sid, msg, module FROM snort_builtin_rules ORDER BY gid, sid"):
        yield {"key": f"snort:{g}:{s}", "msg": m, "builtin_module": mo}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", nargs="*", help="engine:gid:sid keys to export")
    ap.add_argument("--all", action="store_true", help="every rule in intel.db")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--out", default=str(HERE / "iso_rules_input.json"))
    a = ap.parse_args()

    with closing(sqlite3.connect(f"file:{INTEL_DB}?mode=ro", uri=True)) as db:
        rules = list(_all_rules(db))
    if a.keys:
        want = set(a.keys)
        rules = [r for r in rules if r["key"] in want]
        missing = want - {r["key"] for r in rules}
        if missing:
            print("not in intel.db:", sorted(missing))
    elif not a.all:
        ap.error("give --keys or --all")
    rules = rules[a.offset:a.offset + a.limit if a.limit else None]

    controls = json.loads((ROOT / "iso_rule_controls.json").read_text(encoding="utf-8"))["controls"]
    Path(a.out).write_text(json.dumps({"controls": controls, "rules": rules}, ensure_ascii=False, indent=0), encoding="utf-8")
    print(f"{len(rules)} rules + {len(controls)} controls -> {a.out}")


if __name__ == "__main__":
    main()
