"""
gguf_wrapper_server.py
-----------------------
Runs ON COLAB, not here. Exposes JevK5's real calibrated decision
readout (JevK5GGUF.decide()) as a TypeSafe-style /v1/systemone HTTP
endpoint, since jevk5-serve (the ready-made server) only supports the
PyTorch/CUDA path - which needs ~4.4GB of extra CUDA-graph-capture
memory on top of the ~9.4GB model itself, more than a free Colab T4's
~14.56GB usable VRAM has (confirmed via a real OOM crash). JevK5GGUF
reads logprobs from a plain llama-server instance instead, with no
CUDA-graph overhead, so the same real decision behavior (a label +
confidence + probabilities, never free text) fits comfortably.

Prerequisite: llama-server must already be running (see the Colab cells
in the conversation) on its default port 8080, serving
alibiserikbay/JevK5-GGUF's jevk5-4b-v0.3-Q8_0.gguf file.

Requires a bearer token (JEVK5_TOKEN env var) since this gets tunneled
out via ngrok to the public internet with no other auth in front of it -
unlike jevk5-serve itself, which has none built in.

Run with (on Colab, in the background):
    JEVK5_TOKEN=<pick-a-random-string> python gguf_wrapper_server.py
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from jevk5.gguf import JevK5GGUF

TOKEN = os.environ.get("JEVK5_TOKEN")
if not TOKEN:
    raise SystemExit("Set JEVK5_TOKEN before running this (e.g. JEVK5_TOKEN=some-random-string python gguf_wrapper_server.py)")

# temperature/knockout_temperature here are the published calibration
# values for the v0.3 4B Q8_0 GGUF file specifically (see the model's
# README file table) - different GGUF files use different values.
model = JevK5GGUF(url="http://127.0.0.1:8080", temperature=1.22, knockout_temperature=0.93)
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/") == "/health":
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.rstrip("/") != "/v1/systemone":
            return self._send(404, {"error": "not found"})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._send(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length))
            answers = {}
            # Time spent on Kaggle itself: waiting for the model lock (other
            # requests in flight) + the actual JevK5 decide() compute. The
            # client subtracts this from its own round-trip time to get the
            # local-system + network share of each ranking call.
            t_arrived = time.perf_counter()
            with lock:
                t_start = time.perf_counter()
                for qid, question in body["questions"].items():
                    answers[qid] = model.decide(body["state"], question)
                t_end = time.perf_counter()
        except (ValueError, KeyError, TypeError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": str(e)})
        self._send(200, {
            "answers": answers,
            "server_timing": {
                "compute_sec": round(t_end - t_start, 4),
                "queue_wait_sec": round(t_start - t_arrived, 4),
            },
        })

    def log_message(self, fmt, *args):
        print(f"[gguf_wrapper_server] {self.address_string()} - {fmt % args}")


if __name__ == "__main__":
    print("Serving /v1/systemone on 0.0.0.0:8090 (bearer token required)...")
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
