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


def _all(counter: Counter, missing: int = 0, missing_protocols: Counter | None = None,
         what: str = "") -> List[Dict[str, Any]]:
    """Every value with its event count, most common first. Events that have
    no value at all (e.g. IGMP has no ports, ARP has no IP addresses) are
    counted in a last "none" row, with the protocols that explain why."""
    out: List[Dict[str, Any]] = [{"value": v, "count": n} for v, n in counter.most_common()]
    if missing:
        protos = ", ".join(p for p, _ in (missing_protocols or Counter()).most_common())
        reason = f"{protos} has no {what}" if protos else f"no {what} in the alert"
        out.append({"value": None, "count": missing, "reason": reason})
    return out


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
                "_mac_pair": Counter(),
                # protocols of the events that have no IP / no destination port / no protocol
                "_noip": Counter(), "_noport": Counter(), "_noproto": 0,
            }
        sig["count"] += 1

        ts = alert.get("timestamp")
        if ts:
            ts = str(ts)
            if sig["first_seen"] is None or ts < sig["first_seen"]:
                sig["first_seen"] = ts
            if sig["last_seen"] is None or ts > sig["last_seen"]:
                sig["last_seen"] = ts

        proto = str(alert.get("protocol") or "")
        if proto:
            sig["_proto"][proto] += 1
        else:
            sig["_noproto"] += 1
        src, dst = alert.get("source_ip"), alert.get("destination_ip")
        if src:
            sig["_src"][str(src)] += 1
        if dst:
            sig["_dst"][str(dst)] += 1
        if src or dst:
            sig["_pair"][f"{src or '?'} → {dst or '?'}"] += 1
        else:
            sig["_noip"][proto or "?"] += 1
            mac = entry.get("mac") if isinstance(entry, dict) else None
            if isinstance(mac, dict) and (mac.get("src") or mac.get("dst")):
                sig["_mac_pair"][f"{mac.get('src') or '?'} → {mac.get('dst') or '?'}"] += 1
        if alert.get("destination_port") is not None:
            sig["_dport"][str(alert["destination_port"])] += 1
        else:
            sig["_noport"][proto or "?"] += 1

    ranked = sorted(sigs.values(), key=lambda s: (-s["count"], s["message"]))
    out = []
    for s in ranked:
        out.append({
            **{k: v for k, v in s.items() if not k.startswith("_")},
            "percent": round(100.0 * s["count"] / total, 2) if total else 0.0,
            "unique_sources": len(s["_src"]),
            "unique_destinations": len(s["_dst"]),
            "top_sources": _all(s["_src"], s["count"] - sum(s["_src"].values()), s["_noip"], "IP addresses"),
            "top_destinations": _all(s["_dst"], s["count"] - sum(s["_dst"].values()), s["_noip"], "IP addresses"),
            "top_pairs": _all(s["_pair"], s["count"] - sum(s["_pair"].values()), s["_noip"], "IP addresses"),
            "top_destination_ports": _all(s["_dport"], s["count"] - sum(s["_dport"].values()), s["_noport"], "ports"),
            "protocols": _all(s["_proto"], s["_noproto"], None, "protocol"),
            # only for events without IPs (e.g. ARP): their Ethernet addresses
            "mac_pairs": _all(s["_mac_pair"]),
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
