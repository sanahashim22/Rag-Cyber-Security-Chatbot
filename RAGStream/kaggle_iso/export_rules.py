"""
export_rules.py
---------------
Makes the input files the Kaggle notebook (iso_foundation_sec.ipynb) reads:
the 93 ISO/IEC 27001:2022 Annex A controls + the IDS rules to map, taken
from the local intel.db (read-only). Kaggle can't see this PC, so intel.db
never goes there - only these small JSON files are uploaded as ONE Kaggle dataset.

    # 1) the most-alerting rules first (CSV from the IDS PC, ranked)
    python kaggle_iso/export_rules.py --csv kaggle_iso/top_rules.csv
        -> kaggle_iso/upload/iso_rules_top.json

    # 2) every other intel.db rule, in parts of 6000 (one Kaggle session each)
    python kaggle_iso/export_rules.py --chunks --skip-csv kaggle_iso/top_rules.csv
        -> kaggle_iso/upload/iso_rules_chunk01.json ... chunk20.json

    # small test with chosen rules
    python kaggle_iso/export_rules.py --keys suricata:1:2068278 snort:1:56730 --name test

Each file: {"part": "<name>", "controls": {...93...}, "rules": [...]}
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
INTEL_DB = ROOT / "intel.db"
UPLOAD = HERE / "upload"
EXPLANATION_CHARS = 500


def _all_rules(db: sqlite3.Connection):
    for g, s, m, cat, ct, sev in db.execute(
            "SELECT gid, sid, msg, category, classtype, signature_severity FROM suricata_rule_docs ORDER BY sid"):
        yield {"key": f"suricata:{g}:{s}", "msg": m, "category": cat, "classtype": ct, "severity": sev}
    for g, s, m, e in db.execute(
            f"SELECT gid, sid, msg, substr(explanation, 1, {EXPLANATION_CHARS}) FROM talos_rule_docs ORDER BY gid, sid"):
        yield {"key": f"snort:{g}:{s}", "msg": m, "explanation": (e or "").strip()}
    for g, s, m, mo in db.execute("SELECT gid, sid, msg, module FROM snort_builtin_rules ORDER BY gid, sid"):
        yield {"key": f"snort:{g}:{s}", "msg": m, "builtin_module": mo}


def _csv_rules(path: Path) -> list[dict]:
    """Ranked rules from the IDS PC's CSV -> [{"key", "msg"}] in CSV order.
    Accepts an engine column (snort/suricata) + a rule column "gid:sid" (or gid/sid
    columns) + a message column; engine is guessed from the message if missing."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"{path} is empty")

    def pick(low, *names):
        for n in names:
            if low.get(n):
                return low[n]
        return ""

    out, seen = [], set()
    for row in rows:
        low = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        msg = pick(low, "message", "msg", "signature", "rule message", "alert_message", "description")
        eng = pick(low, "engine", "ids", "sensor", "source", "tool").lower()
        rule = pick(low, "rule", "rule_id", "rule id", "gid:sid", "key", "signature_id", "id")
        parts = rule.replace(" ", "").split(":") if rule else []
        if parts and parts[0].lower() in ("snort", "suricata"):
            eng, parts = parts[0].lower(), parts[1:]
        if len(parts) >= 2:
            gid, sid = parts[0], parts[1]
        else:
            gid, sid = pick(low, "gid") or "1", pick(low, "sid") or (parts[0] if parts else "")
        if not sid.isdigit() or not gid.isdigit():
            raise SystemExit(f"Can't read the rule id in this CSV row: {row}\nColumns: {list(rows[0])}")
        if "suricata" in eng:
            eng = "suricata"
        elif "snort" in eng:
            eng = "snort"
        else:  # no engine column: Suricata/ET/GPL messages vs Snort
            eng = "suricata" if msg.startswith(("ET ", "SURICATA", "GPL ")) else "snort"
        key = f"{eng}:{int(gid)}:{int(sid)}"
        if key not in seen:
            seen.add(key)
            out.append({"key": key, "msg": msg})
    return out


def _write(name: str, controls: dict, rules: list[dict]) -> None:
    UPLOAD.mkdir(exist_ok=True)
    path = UPLOAD / f"iso_rules_{name}.json"
    path.write_text(json.dumps({"part": name, "controls": controls, "rules": rules}, ensure_ascii=False, indent=0),
                    encoding="utf-8")
    print(f"{len(rules):>6} rules -> {path}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", nargs="*", help="engine:gid:sid keys to export")
    ap.add_argument("--csv", help="ranked CSV of the most-alerting rules (from the IDS PC)")
    ap.add_argument("--chunks", action="store_true", help="every other intel.db rule, split into parts")
    ap.add_argument("--size", type=int, default=6000, help="rules per part (default 6000)")
    ap.add_argument("--skip-csv", help="leave out the rules in this CSV (already done as 'top')")
    ap.add_argument("--name", help="part name (default: top / test)")
    a = ap.parse_args()

    with closing(sqlite3.connect(f"file:{INTEL_DB}?mode=ro", uri=True)) as db:
        rules = list(_all_rules(db))
    by_key = {r["key"]: r for r in rules}
    controls = json.loads((ROOT / "iso_rule_controls.json").read_text(encoding="utf-8"))["controls"]

    if a.csv:
        top = _csv_rules(Path(a.csv))
        out, missing = [], []
        for r in top:
            if r["key"] in by_key:
                out.append(by_key[r["key"]])
            else:  # not in intel.db (e.g. a newer Talos rule): use the CSV's message
                missing.append(r["key"])
                out.append(r)
        if missing:
            print(f"{len(missing)} not in intel.db, sent with the CSV message only: {missing}")
        _write(a.name or "top", controls, out)
    elif a.keys:
        want = set(a.keys)
        out = [r for r in rules if r["key"] in want]
        missing = want - {r["key"] for r in out}
        if missing:
            print("not in intel.db:", sorted(missing))
        _write(a.name or "test", controls, out)
    elif a.chunks:
        skip = {r["key"] for r in _csv_rules(Path(a.skip_csv))} if a.skip_csv else set()
        rest = [r for r in rules if r["key"] not in skip]
        n = 0
        for n, i in enumerate(range(0, len(rest), a.size), 1):
            _write(f"chunk{n:02d}", controls, rest[i:i + a.size])
        print(f"{len(rest)} rules in {n} parts (left out {len(rules) - len(rest)} from {a.skip_csv})")
    else:
        ap.error("give --csv, --keys or --chunks")


if __name__ == "__main__":
    main()
