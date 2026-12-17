"""
device_service.py
------------------
Per-device alert files: list IDS-Dashboard's lab devices, pull one
device's alerts into device_alerts/, and list / read the files there
(pulled here, or sent from IDS-Dashboard's Devices page and saved by
alert_receiver.py).

IDS-Dashboard endpoints used (both behind its bearer token):
  GET /device?length=<window>   -> {"devices": [{address, alerts, name?}], ...}
  GET /export/selection/file?address=&since_ms=&until_ms=
                                -> the combined JSON of the device's alerts,
                                   from it and to it, in that time
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import requests

import device_files
import snort_ranking

DEVICE_ALERTS_DIR = device_files.DEVICE_ALERTS_DIR

_UNIT_MS = {"minute": 60_000, "hour": 3_600_000, "day": 86_400_000}


def _window_ms(length: str) -> int:
    """'5 minutes' / '1 hour' / '7 days' -> milliseconds."""
    m = re.fullmatch(r"\s*(\d+)\s*(minute|hour|day)s?\s*", length or "")
    if not m:
        raise ValueError(f"unknown window length: {length!r}")
    return int(m[1]) * _UNIT_MS[m[2]]


def _headers(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"} if token else {}


def _error_text(resp: requests.Response) -> str:
    try:
        return resp.json().get("error", resp.text[:300])
    except Exception:
        return resp.text[:300]


def _device_name(raw: Any) -> str | None:
    # IDS-Dashboard gives {"name": ..., "kind": "given"}; older builds a string.
    if isinstance(raw, dict):
        raw = raw.get("name")
    return (str(raw).strip() or None) if raw else None


def list_remote_devices(base_url: str, token: str, length: str) -> Dict[str, Any]:
    """The lab devices IDS-Dashboard knows now, with their alerts in the
    window - read live each time, so added/removed devices show up."""
    url = base_url.rstrip("/") + "/device"
    try:
        resp = requests.get(url, params={"length": length}, headers=_headers(token), timeout=30)
    except requests.RequestException as e:
        return {"ok": False, "error": f"Could not reach {base_url}: {e}"}
    if resp.status_code != 200:
        return {"ok": False, "error": f"IDS-Dashboard returned {resp.status_code}: {_error_text(resp)}"}
    devices = [
        {"address": d.get("address", ""), "name": _device_name(d.get("name")), "alerts": int(d.get("alerts") or 0)}
        for d in resp.json().get("devices", [])
        if d.get("address")
    ]
    return {"ok": True, "length": length, "devices": devices}


def pull_device(base_url: str, token: str, address: str, name: str | None, length: str) -> Dict[str, Any]:
    """Saves the device's alerts in the last `length` into device_alerts/."""
    try:
        window = _window_ms(length)
    except ValueError as e:
        return {"ok": False, "message": str(e)}
    until_ms = int(time.time() * 1000)
    params = {"address": address, "since_ms": until_ms - window, "until_ms": until_ms}
    url = base_url.rstrip("/") + "/export/selection/file"
    who = f"{name} ({address})" if name else address
    try:
        resp = requests.get(url, params=params, headers=_headers(token), timeout=300)
    except requests.RequestException as e:
        return {"ok": False, "message": f"Could not reach {base_url}: {e}"}
    if resp.status_code == 404:
        return {"ok": False, "message": f"{who} has no alerts in the last {length}."}
    if resp.status_code != 200:
        return {"ok": False, "message": f"IDS-Dashboard returned {resp.status_code}: {_error_text(resp)}"}

    def header_int(h: str) -> int:
        try:
            return int(resp.headers.get(h, "0"))
        except ValueError:
            return 0

    n_snort, n_suricata = header_int("X-Alerts-Snort"), header_int("X-Alerts-Suricata")
    filename = device_files.device_file_name(
        address, name, n_snort + n_suricata, length, datetime.now().strftime("%Y%m%d_%H%M"),
    )
    dest = device_files.unique_device_path(filename)
    dest.write_bytes(resp.content)
    return {
        "ok": True,
        "saved_as": dest.name,
        "message": f"Saved {dest.name} - {n_snort} Snort + {n_suricata} Suricata alert(s) "
                   f"for {who} in the last {length}.",
    }


# Parsed files keyed by (name, size, mtime): the list is polled every few
# seconds and a big device file shouldn't be re-read each time.
_parsed: Dict[tuple, tuple[List[Dict], str | None]] = {}


def _entries(path) -> tuple[List[Dict], str | None]:
    stat = path.stat()
    key = (path.name, stat.st_size, stat.st_mtime_ns)
    if key not in _parsed:
        try:
            data = json.loads(path.read_bytes().decode("utf-8", errors="ignore"))
            if not snort_ranking.is_snort_alerts_payload(data):
                _parsed[key] = ([], "not an alerts file")
            else:
                _parsed[key] = (snort_ranking.extract_alert_entries(data), None)
        except Exception as e:
            _parsed[key] = ([], f"could not read: {e}")
        for old in [k for k in _parsed if k[0] == path.name and k != key]:
            del _parsed[old]
    return _parsed[key]


def list_device_files() -> Dict[str, Any]:
    """Every file in device_alerts/, newest first."""
    files = []
    for path in DEVICE_ALERTS_DIR.glob("*.json"):
        entries, problem = _entries(path)
        stat = path.stat()
        files.append({
            "name": path.name,
            "count": len(entries),
            "bytes": stat.st_size,
            "modified_ms": int(stat.st_mtime * 1000),
            "problem": problem,
        })
    files.sort(key=lambda f: f["modified_ms"], reverse=True)
    return {"files": files, "folder": str(DEVICE_ALERTS_DIR)}


ALL_DEVICE_FILES = "All device files (combined)"


def get_device_entries(file_name: str) -> Dict[str, Any]:
    """One device file's alerts, or every device file's alerts together
    when file_name is ALL_DEVICE_FILES (like "All files (combined)" in the
    Alerts view)."""
    if file_name == ALL_DEVICE_FILES:
        entries: List[Dict] = []
        for p in sorted(DEVICE_ALERTS_DIR.glob("*.json")):
            entries.extend(_entries(p)[0])
        return {"entries": entries, "error": None}
    path = DEVICE_ALERTS_DIR / Path(file_name).name
    if not path.is_file():
        return {"entries": [], "error": f"no such device file: {file_name}"}
    entries, problem = _entries(path)
    return {"entries": entries, "error": problem}
