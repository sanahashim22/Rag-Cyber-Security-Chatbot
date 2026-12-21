"""Pydantic request models. Responses are returned as plain dicts (FastAPI
JSON-encodes them automatically) rather than hand-written response models -
the ranking result shapes come straight from snort_ranking.py's own
JSON-safe dicts, so a parallel Pydantic schema would just be a second,
harder-to-keep-in-sync copy of the same contract."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class RunRankingRequest(BaseModel):
    entries: List[Dict[str, Any]]
    model: str
    run_judge: bool = True
    run_mismatch: bool = True
    run_correlation: bool = True
    repeats: int = 1


class ClassificationRequest(BaseModel):
    entries: List[Dict[str, Any]]


class IsoRequest(BaseModel):
    entries: List[Dict[str, Any]]
    # which per-rule mapping to use first: "model" (Foundation-Sec-8B-Instruct's,
    # from kaggle_iso/results - the default) or "hand" (Claude's hand-mapped rules)
    prefer: str = "model"


class RunComparisonRequest(BaseModel):
    entries: List[Dict[str, Any]]
    run_judge: bool = True
    run_mismatch: bool = True
    run_correlation: bool = True
    repeats: int = 1


class TableHeaderGroup(BaseModel):
    label: str
    span: int


class TableExcelRequest(BaseModel):
    """A plain table to turn into a formatted .xlsx (used by the Analysis
    tab's download). header_groups is an optional top header row whose
    cells each span `span` columns of `headers`."""
    title: str = ""
    sheet_name: str = "Analysis"
    header_groups: List[TableHeaderGroup] = []
    headers: List[str]
    rows: List[List[Any]]


class PullAlertsRequest(BaseModel):
    base_url: str
    token: str = ""
    length: Optional[str] = None
    last_n: Optional[int] = None


class IntelRemoteRequest(BaseModel):
    base_url: str
    token: str = ""


class DeviceListRequest(BaseModel):
    base_url: str
    token: str = ""
    length: str = "1 hour"


class DevicePullRequest(BaseModel):
    base_url: str
    token: str = ""
    address: str
    name: Optional[str] = None
    length: str = "1 hour"


class ChatMessageRequest(BaseModel):
    question: str
    model: str
