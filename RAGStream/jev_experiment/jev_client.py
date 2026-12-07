"""
jev_client.py
-------------
Thin HTTP client for a real JevK5 4B decision server exposing a
TypeSafe-style /v1/systemone endpoint (https://github.com/allebee/jevk5),
running on a remote GPU (e.g. a Colab T4) and reached through an ngrok
tunnel. Works against either:
  - jevk5-serve directly (the PyTorch/CUDA path) - only fits a T4 if its
    CUDA-graph-capture memory overhead fits too (it didn't, on a free T4:
    ~9.4GB weights + ~4.4GB capture pool > the T4's ~14.56GB usable).
  - The GGUF wrapper server (gguf_wrapper_server.py, below) - same real
    calibrated decision output (JevK5GGUF.decide()), via llama.cpp
    instead of PyTorch, so no CUDA-graph overhead. This is what's
    actually running once you switch to the GGUF path.

Standalone experiment only. Does not import or modify anything under
api/ or snort_ranking.py's own ranking path - rank_with_jev.py reuses
those modules read-only to build the SAME evidence (rule doc + RAG
context) the live pipeline already uses, then hands it to JevK5 instead
of a chat LLM.

The exact JSON shape /v1/systemone returns over HTTP isn't fully
documented - parse_decision() below handles a couple of plausible
shapes and always keeps the raw response too, so a real run tells us
definitively what it looks like.
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict

import requests

# Point this at your Colab ngrok tunnel, e.g.:
#   PowerShell:  $env:JEV_HOST = "https://xxxx.ngrok-free.app"
# Defaults to localhost:8090, matching the server's own default port
# (only useful if you ever run it locally too).
JEV_HOST = os.environ.get("JEV_HOST", "http://localhost:8090")

# The GGUF wrapper server (unlike jevk5-serve itself) requires a bearer
# token, since it's reachable over the public internet via ngrok with no
# other auth. Must match JEVK5_TOKEN set on the Colab side.
#   PowerShell:  $env:JEV_TOKEN = "<same token you set in Colab>"
JEV_TOKEN = os.environ.get("JEV_TOKEN")


def parse_decision(question_id: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """jevk5-serve's /v1/systemone is described as 'TypeSafe-style'. The
    TypeSafe examples shown to us wrap answers as {"answers": {"<qid>":
    {...}}}; the Python decide() examples instead return the per-question
    dict directly, unwrapped. Try both shapes, and fall back to handing
    back the raw body untouched (with an "unrecognized_shape" flag) rather
    than silently guessing wrong."""
    if isinstance(raw, dict) and "answers" in raw and isinstance(raw["answers"], dict):
        if question_id in raw["answers"]:
            return raw["answers"][question_id]
    if isinstance(raw, dict) and question_id in raw:
        return raw[question_id]
    if isinstance(raw, dict) and "choice" in raw:
        # Single-question request, server returned the decide()-style dict directly.
        return raw
    return {"unrecognized_shape": True, "raw": raw}


def ask_severity(state: str, severity_meanings: Dict[str, str], timeout: float = 60.0) -> Dict[str, Any]:
    """POST one 'choice' question (severity rank) to jevk5-serve. Returns
    the parsed decision dict on success (e.g. {"choice": "2", "confidence":
    0.87, "probabilities": {...}}), or {"error": "..."} on any failure -
    callers should treat that the same as "no decision", same spirit as
    snort_ranking.py's own fail-safe default-rank-3 behavior."""
    payload = {
        "state": state,
        "questions": {
            "severity_rank": {
                "type": "choice",
                "instructions": "How severe is this alert?",
                "criteria": severity_meanings,
            }
        },
    }
    headers = {"Authorization": f"Bearer {JEV_TOKEN}"} if JEV_TOKEN else {}
    try:
        # HTTP round trip only (request out -> full response back): Kaggle
        # time + network/tunnel transit. Callers subtract the Kaggle part
        # to get network time; the rest of their call time is local.
        t_http = time.perf_counter()
        resp = requests.post(
            f"{JEV_HOST.rstrip('/')}/v1/systemone", json=payload, headers=headers, timeout=timeout,
        )
        http_sec = time.perf_counter() - t_http
        resp.raise_for_status()
        body = resp.json()
    except Exception as e:
        return {"error": str(e)}

    decision = dict(parse_decision("severity_rank", body))
    decision["_raw_response"] = body
    decision["_http_sec"] = http_sec
    # Kaggle-side time (model compute + lock wait), reported by
    # gguf_wrapper_server.py. Missing on an older server build - callers
    # then just can't split the call into Kaggle vs local/network time.
    server_timing = body.get("server_timing") if isinstance(body, dict) else None
    if isinstance(server_timing, dict):
        decision["_kaggle_compute_sec"] = server_timing.get("compute_sec")
        decision["_kaggle_queue_sec"] = server_timing.get("queue_wait_sec")
    return decision
