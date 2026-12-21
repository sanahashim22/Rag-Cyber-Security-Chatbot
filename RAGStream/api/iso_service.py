"""
iso_service.py
--------------
"ISO Compliance" tab: for each alert, the ISO/IEC 27001:2022 controls its
rule relates to and their stored scores (iso_rule_controls.json, see
iso_mapping.py), the alert's Following %, and the average over all alerts.
Pure lookup + math, no LLM.

Following % of an alert = mean of its controls' scores x 100, N/A excluded.
Alerts whose controls are all N/A, or that have no mapping, are left out of
the total (not counted as 0).
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

import iso_db_mapping
import iso_mapping

from .classification_service import _resolve


def assess(entries: List[Dict[str, Any]], prefer: str = "model") -> Dict[str, Any]:
    prefer = "hand" if prefer == "hand" else "model"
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
    db_rows = iso_db_mapping.lookup_many(sorted(keys if prefer == "model" else (k for k in keys if k not in m["by_sid"])))

    for i, entry in enumerate(entries, start=1):
        alert = entry.get("alert", entry) if isinstance(entry, dict) else {}
        if not isinstance(alert, dict):
            continue
        cls = _resolve(alert.get("classification"), alert.get("priority"))
        mapped, source = iso_mapping.lookup(alert.get("engine"), alert.get("gid"), alert.get("sid"), cls["short"], db_rows, prefer)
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
    score = round(sum(r["following"] for r in scored_rows) / len(scored_rows), 1) if scored_rows else None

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
        "failed_controls": _list(failed),
        "partial_controls": _list(partial),
        "rows": rows,
        "sources": dict(sources),
        "prefer": prefer,
        # distinct rules in these alerts, and how many of them Foundation-Sec has mapped
        "rules_total": len(keys),
        "rules_model": sum(1 for k in keys if (db_rows.get(k) or [{}])[0].get("src") == "model")
        if prefer == "model" else len(iso_db_mapping.model_keys(sorted(keys))),
        "mapped_by": m.get("mapped_by", ""),
        "source": m.get("source", ""),
    }
