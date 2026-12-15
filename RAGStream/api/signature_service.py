"""
signature_service.py
--------------------
"Top Signatures": counts alerts per IDS signature (one rule of one engine),
like Alert Logic's monthly Event Analysis report.

A signature is engine + gid:sid - Snort's 1:1384 and Suricata's 1:2101384
both detect UPnP but are separate rules in separate engines, so they're
separate signatures. Pure counting, no LLM.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from .classification_service import _resolve

# Up to this many signatures are shown (all of them when there are fewer).
TOP_N = 20
# How many entries the per-signature breakdowns (sources, destinations...) keep.
BREAKDOWN_N = 5


def _top(counter: Counter) -> List[Dict[str, Any]]:
    return [{"value": v, "count": n} for v, n in counter.most_common(BREAKDOWN_N)]


def top_signatures(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    sigs: Dict[str, Dict[str, Any]] = {}
    total = 0

    for entry in entries:
        alert = entry.get("alert", entry) if isinstance(entry, dict) else {}
        if not isinstance(alert, dict):
            continue
        total += 1
        engine = str(alert.get("engine") or "snort").lower()
        engine = engine if engine in ("snort", "suricata") else "snort"
        gid, sid, rev = alert.get("gid"), alert.get("sid"), alert.get("rev")
        key = f"{engine}:{gid}:{sid}"

        sig = sigs.get(key)
        if sig is None:
            cls = _resolve(alert.get("classification"), alert.get("priority"))
            sig = sigs[key] = {
                "key": key, "engine": engine, "gid": gid, "sid": sid, "rev": rev,
                "message": alert.get("alert_message") or f"{gid}:{sid}",
                "classification": cls["short"], "classification_description": cls["description"],
                "priority": cls["priority"],
                "count": 0, "first_seen": None, "last_seen": None,
                "_src": Counter(), "_dst": Counter(), "_dport": Counter(), "_proto": Counter(), "_pair": Counter(),
            }
        sig["count"] += 1

        ts = alert.get("timestamp")
        if ts:
            ts = str(ts)
            if sig["first_seen"] is None or ts < sig["first_seen"]:
                sig["first_seen"] = ts
            if sig["last_seen"] is None or ts > sig["last_seen"]:
                sig["last_seen"] = ts

        src, dst = alert.get("source_ip"), alert.get("destination_ip")
        if src:
            sig["_src"][str(src)] += 1
        if dst:
            sig["_dst"][str(dst)] += 1
        if src or dst:
            sig["_pair"][f"{src or '?'} → {dst or '?'}"] += 1
        if alert.get("destination_port") is not None:
            sig["_dport"][str(alert["destination_port"])] += 1
        if alert.get("protocol"):
            sig["_proto"][str(alert["protocol"])] += 1

    ranked = sorted(sigs.values(), key=lambda s: (-s["count"], s["message"]))
    out = []
    for s in ranked:
        out.append({
            **{k: v for k, v in s.items() if not k.startswith("_")},
            "percent": round(100.0 * s["count"] / total, 2) if total else 0.0,
            "unique_sources": len(s["_src"]),
            "unique_destinations": len(s["_dst"]),
            "top_sources": _top(s["_src"]),
            "top_destinations": _top(s["_dst"]),
            "top_pairs": _top(s["_pair"]),
            "top_destination_ports": _top(s["_dport"]),
            "protocols": _top(s["_proto"]),
        })

    shown = out[:TOP_N]
    return {
        "total": total,
        "unique_signatures": len(out),
        "top_n": TOP_N,
        "signatures": shown,
        # events of the signatures past the top N, so the shares still add up
        "other_count": sum(s["count"] for s in out[TOP_N:]),
    }
