"""
device_files.py
----------------
Where one device's alert files live (device_alerts/) and how they're named.
Shared by the dashboard backend (Pull device alerts) and alert_receiver.py
(IDS-Dashboard's Send from its Devices page), so both name files alike.

IDS-Dashboard names a device's file like
    snort_suricata_combined_20261216_1555_60min_192.168.10.21.json
(its alerts from the device and to it - the address at the end). Saved
here as
    device_<name>_<address>_<N>alerts_<window>_<YYYYmmdd_HHMM>.json
e.g. device_Samsung-phone_192.168.50.165_3472alerts_1hour_20261216_1655.json
(<name> only when the device has one on IDS-Dashboard).
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

DEVICE_ALERTS_DIR = Path(__file__).resolve().parent / "device_alerts"
DEVICE_ALERTS_DIR.mkdir(exist_ok=True)

# IDS-Dashboard's device file: ..._combined_<date>_<time>_<window>_<address>.json
# (IPv6 written with "-" for ":").
_IDS_DEVICE_FILE = re.compile(
    r"_combined_(?P<date>\d{8})_(?P<time>\d{4})_(?P<window>[0-9a-z]+)_"
    r"(?P<address>(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]*-[0-9A-Fa-f-]*)\.json$"
)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.]+", "-", text).strip("-")


def is_ids_device_file(filename: str | None) -> bool:
    """True for the file IDS-Dashboard sends from its Devices page."""
    return bool(filename and _IDS_DEVICE_FILE.search(Path(filename).name))


def device_file_name(address: str, name: str | None, alerts: int | None, window: str, stamp: str) -> str:
    parts = ["device"]
    if name:
        parts.append(_slug(name))
    parts.append(address.replace(":", "-"))
    if alerts is not None:
        parts.append(f"{alerts}alerts")
    parts += [_slug(window).replace("-", ""), stamp]
    return "_".join(p for p in parts if p) + ".json"


def received_device_file_name(ids_filename: str, alerts: int | None) -> str:
    """Our name for a device file IDS-Dashboard sent (no device name: the
    file doesn't carry it)."""
    m = _IDS_DEVICE_FILE.search(Path(ids_filename).name)
    if not m:
        return Path(ids_filename).name
    return device_file_name(m["address"], None, alerts, m["window"], f"{m['date']}_{m['time']}")


def unique_device_path(name: str) -> Path:
    """Never overwrite: a second file of the same name gets the time added."""
    candidate = DEVICE_ALERTS_DIR / name
    if not candidate.exists():
        return candidate
    stem, ext = name.rsplit(".", 1)
    return DEVICE_ALERTS_DIR / f"{stem}_{datetime.now():%Y%m%d_%H%M%S}.{ext}"
