"""
nist_db_mapping.py
------------------
NIST CSF 2.0 Subcategories for every IDS rule, from Foundation-Sec-8B-Instruct's per-rule
mapping (kaggle_nist/results/nist_mapped_<part>.json, made by kaggle_nist/nist_foundation_sec.ipynb
and cleaned by kaggle_nist/post_fix.py).

The result files are loaded into nist_rule_controls.db (local, rebuilt automatically when a
result file is added or changed) so a lookup for thousands of alerts is one quick query.

    python nist_db_mapping.py build     # rebuild now and print counts
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
import threading
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent
NIST_DB = ROOT / "nist_rule_controls.db"
RESULTS_DIR = ROOT / "kaggle_nist" / "results"
SUBCATS_FILE = ROOT / "nist_csf_subcategories.json"
MODEL_NAME = "Foundation-Sec-8B-Instruct"
NA = "NA"
_RESULT_FILE = re.compile(r"^nist_mapped_(top|extra|chunk\d+)\.json$")


def subcategories() -> Dict[str, str]:
    return json.loads(SUBCATS_FILE.read_text(encoding="utf-8"))["subcategories"]


def _result_files() -> List[Path]:
    if not RESULTS_DIR.is_dir():
        return []
    return sorted(f for f in RESULTS_DIR.iterdir() if _RESULT_FILE.match(f.name))


def _results_sig() -> str:
    return json.dumps([(f.name, f.stat().st_mtime, f.stat().st_size) for f in _result_files()])


def _fmt(x: float) -> str:
    return "1" if x == 1 else "0.5" if x == 0.5 else "0"


def _rows() -> Tuple[List[Tuple[str, Optional[str], str, str]], Dict[str, int]]:
    """Every answer in the result files, each subcategory ID and score checked."""
    subs = subcategories()
    rows: List[Tuple[str, Optional[str], str, str]] = []
    report = {"files": 0, "rules": 0, "skipped_rules": 0}
    seen = set()
    for f in _result_files():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        report["files"] += 1
        for key, items in data.items():
            if key in seen or not re.fullmatch(r"(snort|suricata):\d+:\d+", key) or not isinstance(items, list):
                continue
            good = []
            for c in items:
                sub, s = (c or {}).get("subcategory"), (c or {}).get("score")
                if s == NA and sub is None:
                    good.append((None, NA, (c or {}).get("reason", "")))
                elif sub in subs and s in (0, 0.5, 1):
                    good.append((sub, _fmt(float(s)), (c or {}).get("reason", "")))
                else:
                    good = []
                    break
            if not good:
                report["skipped_rules"] += 1
                continue
            seen.add(key)
            report["rules"] += 1
            rows += [(key, sub, s, str(r)[:160]) for sub, s, r in good]
    return rows, report


def build(out_db: Path = NIST_DB) -> Dict[str, Any]:
    tmp = out_db.with_suffix(".db.tmp")
    tmp.unlink(missing_ok=True)
    rows, report = _rows()
    with closing(sqlite3.connect(tmp)) as db:
        db.execute("CREATE TABLE model_subcategories (rule_key TEXT NOT NULL, subcategory TEXT, score TEXT NOT NULL, reason TEXT NOT NULL)")
        db.executemany("INSERT INTO model_subcategories VALUES (?, ?, ?, ?)", rows)
        db.execute("CREATE INDEX idx_rule ON model_subcategories(rule_key)")
        db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        db.executemany("INSERT INTO meta VALUES (?, ?)", [
            ("source", "NIST Cybersecurity Framework (CSF) 2.0"), ("mapped_by", MODEL_NAME),
            ("results_sig", _results_sig()), ("model_report", json.dumps(report))])
        db.commit()
    tmp.replace(out_db)
    return report


_lock = threading.Lock()


def _ensure_built() -> bool:
    """(Re)build nist_rule_controls.db when it is missing or a result file changed."""
    if not _result_files():
        return NIST_DB.exists()
    with _lock:
        sig = None
        if NIST_DB.exists():
            try:
                with closing(sqlite3.connect(f"file:{NIST_DB}?mode=ro", uri=True)) as db:
                    sig = db.execute("SELECT value FROM meta WHERE key='results_sig'").fetchone()
            except Exception:
                sig = None
        if sig is None or sig[0] != _results_sig():
            build()
    return True


def lookup_many(keys: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """rule_key -> Foundation-Sec's NIST subcategories for it, for the keys it has mapped.
    Same shape as iso_db_mapping.lookup_many ("control" holds the subcategory ID)."""
    if not keys or not _ensure_built():
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    with closing(sqlite3.connect(f"file:{NIST_DB}?mode=ro", uri=True)) as db:
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            q = (f"SELECT rule_key, subcategory, score, reason FROM model_subcategories "
                 f"WHERE rule_key IN ({','.join('?' * len(chunk))})")
            for k, c, s, r in db.execute(q, chunk):
                out.setdefault(k, []).append({"control": c, "score": s if s == NA else float(s) if s == "0.5" else int(float(s)),
                                              "reason": r})
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["build"]:
        print(build())
    else:
        print(__doc__)
