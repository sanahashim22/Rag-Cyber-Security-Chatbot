"""Applies the NIST safety-net rules (nist_rules.py) to result files already downloaded from Kaggle.

    python kaggle_nist/post_fix.py extra chunk01        # parts to fix
    python kaggle_nist/post_fix.py --all                # every nist_mapped_*.json except 'top' (hand-curated)

Adds what the notebook cannot see: helper rules (flowbits "noalert") from the IDS rule list
kaggle_iso/ids_rules.db (read-only) - the intel.db chunk files carry no rule text.
Backs the original up to results_backup_<date>/ (local only) and logs every change to
results/auto_fixes_<date>.json. Running it twice changes nothing the second time.
Hand fixes in results/manual_fixes_*.json that name this part ("part" on the fix, else the file's "part")
are put back last, so restoring a backup and re-running never loses them.
"""
import argparse, datetime, json, shutil, sqlite3, sys
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from nist_rules import guard  # noqa: E402

RESULTS = HERE / "results"
UPLOAD = HERE.parent / "kaggle_iso" / "upload"
IDS_INDEX = HERE.parent / "kaggle_iso" / "ids_rules.db"


def helper_keys():
    if not IDS_INDEX.exists():
        print(f"warning: {IDS_INDEX} not found - helper rules not checked")
        return set()
    with closing(sqlite3.connect(f"file:{IDS_INDEX.as_posix()}?mode=ro", uri=True)) as db:
        return {f"{e}:{g or 1}:{s}" for e, g, s in db.execute(
            "SELECT engine, gid, sid FROM rules WHERE rule_text LIKE '%noalert%'")}


def manual_fixes(part):
    out = {}
    for f in sorted(RESULTS.glob("manual_fixes_*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        out.update({k: v["after"] for k, v in d.get("fixes", {}).items() if v.get("part", d.get("part")) == part})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("parts", nargs="*")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()
    parts = a.parts or ([p.stem.replace("nist_mapped_", "") for p in sorted(RESULTS.glob("nist_mapped_*.json"))
                         if p.stem != "nist_mapped_top"] if a.all else [])
    if not parts:
        ap.error("give parts or --all")
    today = datetime.date.today().strftime("%Y%m%d")
    backup = HERE / f"results_backup_{today}"
    log_path = RESULTS / f"auto_fixes_{today}.json"
    log = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else {}
    helpers = helper_keys()

    for part in parts:
        path = RESULTS / f"nist_mapped_{part}.json"
        mapped = json.loads(path.read_text(encoding="utf-8"))
        rules = {r["key"]: r for r in json.loads((UPLOAD / f"iso_rules_{part}.json").read_text(encoding="utf-8"))["rules"]}
        part_log, counts = log.get(part, {}), {}
        for key, res in mapped.items():
            rule = dict(rules.get(key, {"key": key}))
            if key in helpers:
                rule["rule_text"] = (rule.get("rule_text") or "") + " noalert"
            before = json.loads(json.dumps(res))
            new, changed = guard(rule, res)
            if changed:
                mapped[key] = new
                part_log[key] = {"msg": rule.get("msg"), "changes": changed, "before": before, "after": new}
                for c in changed:
                    k = c.split(" ", 1)[1] if c.startswith(("PR.", "ID.")) else c
                    counts[k] = counts.get(k, 0) + 1
        for key, after in manual_fixes(part).items():
            if mapped.get(key) != after:
                mapped[key] = after
                counts["hand fix"] = counts.get("hand fix", 0) + 1
        if counts:
            backup.mkdir(exist_ok=True)
            if not (backup / path.name).exists():
                shutil.copy2(path, backup / path.name)
            path.write_text(json.dumps(mapped, ensure_ascii=False), encoding="utf-8")
            log[part] = part_log
        print(f"{part}: {sum(1 for _ in part_log)} rules changed in total  {counts or 'nothing new'}")
    log_path.write_text(json.dumps(log, ensure_ascii=False, indent=1), encoding="utf-8")
    print("log:", log_path)


if __name__ == "__main__":
    main()
