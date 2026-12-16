from fastapi import APIRouter

from . import device_service as svc
from .schemas import DeviceListRequest, DevicePullRequest

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.post("/remote")
def remote_devices(req: DeviceListRequest):
    """IDS-Dashboard's lab devices right now, with their alerts in the window."""
    return svc.list_remote_devices(req.base_url, req.token, req.length)


@router.post("/pull")
def pull(req: DevicePullRequest):
    """One device's alerts in the window, saved into device_alerts/."""
    return svc.pull_device(req.base_url, req.token, req.address, req.name, req.length)


@router.get("/files")
def files():
    """Files in device_alerts/ (pulled here or sent from IDS-Dashboard), newest first."""
    return svc.list_device_files()


@router.get("/entries")
def entries(file: str):
    """The alerts in one device file."""
    return svc.get_device_entries(file)
