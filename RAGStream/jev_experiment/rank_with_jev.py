"""
rank_with_jev.py
-----------------
Standalone experiment: ranks a batch of alerts using the REAL JevK5 4B
decision-readout (jevk5-serve running on a Colab T4, reached through an
ngrok tunnel) instead of asking a chat LLM for a rank + justification.

Does NOT touch api/ or the live dashboard pipeline - this is a parallel,
additive path so the working app is never at risk. Reuses (read-only,
unmodified):
  - alert_inputs_service.get_alert_entries()         (same alert loader)
  - snort_ranking.build_retrieval_query() /
    resolve_ground_truth_sid() / get_rule_doc_block_for_alert()
                                                      (same rule-doc + RAG
                                                       query logic the
                                                       live pipeline uses)
  - api.state.build_rag_system()                     (same NIST/ISO index)

RAG retrieval's embedding calls stay on your LOCAL Ollama (RAG_OLLAMA_HOST
is not touched here) - only the final severity-rank decision goes out to
the Colab GPU. Run this from RAGStream/:

    (PowerShell) $env:JEV_HOST = "https://<your-colab-ngrok-url>"
    python -m jev_experiment.rank_with_jev alert_inputs/<some_file>.json --limit 5

Results print to the console and are saved to jev_experiment_results.json
in the current directory.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import snort_ranking
from api import alert_inputs_service as alerts_svc
from api import state as api_state
from jev_experiment.jev_client import JEV_HOST, ask_severity

SEVERITY_MEANINGS = {
    "1": "Critical / clearly dangerous - must be reviewed immediately",
    "2": "Likely a real attack or vulnerability - worth review",
    "3": "Uncertain / moderate - could go either way",
    "4": "Low severity - probably not worth analyst time",
    "5": "Clearly informational / noise - not a real threat",
}


def build_state_text(alert_entry: dict) -> str:
    """Same evidence (alert data + exact-sid rule doc + retrieved RAG
    context) the live ranking prompt sends to a chat LLM - handed to Jev
    as `state` instead of folded into a chat message."""
    query = snort_ranking.build_retrieval_query(alert_entry)
    context, relevance_score = api_state.rag_system.search(query, top_k=4)
    ground_truth_sid = snort_ranking.resolve_ground_truth_sid(alert_entry)
    rule_doc_block, rule_doc_source = snort_ranking.get_rule_doc_block_for_alert(alert_entry)

    rule_doc_section = (
        f"RULE DOCUMENTATION (sid {ground_truth_sid}, exact lookup from {rule_doc_source}):\n{rule_doc_block}\n\n"
        if rule_doc_block else ""
    )
    payload_record = {"alert_id": alert_entry.get("alert_id"), "alert": alert_entry.get("alert")}
    return (
        f"ALERT DATA:\n{json.dumps(payload_record, indent=2)}\n\n"
        f"{rule_doc_section}"
        f"RETRIEVED DOCUMENT CONTEXT (relevance {relevance_score:.3f}):\n{context[:4000]}\n"
    )


def main():
    parser = argparse.ArgumentParser(description="Rank alerts with real JevK5 4B (via jevk5-serve on Colab).")
    parser.add_argument("alert_file", help="Filename under alert_inputs/, e.g. snort_alerts.json")
    parser.add_argument("--limit", type=int, default=5, help="Max alerts to rank (keep small for a first test)")
    args = parser.parse_args()

    print(f"JEV_HOST = {JEV_HOST}")
    print("Building RAG system (NIST/ISO docs) - uses your LOCAL Ollama for embeddings...")
    api_state.build_rag_system()

    result = alerts_svc.get_alert_entries(args.alert_file)
    entries = result["entries"][: args.limit]
    print(f"Loaded {len(entries)} alert(s) from {args.alert_file} (of {len(result['entries'])} total).\n")

    results = []
    for entry in entries:
        alert_id = entry.get("alert_id", "?")
        msg = (entry.get("alert") or {}).get("alert_message", "(no message)")
        state_text = build_state_text(entry)
        decision = ask_severity(state_text, SEVERITY_MEANINGS)
        print(f"Alert {alert_id} - {msg}")
        print(json.dumps(decision, indent=2))
        print("-" * 70)
        results.append({"alert_id": alert_id, "alert_message": msg, "decision": decision})

    out_path = Path("jev_experiment_results.json")
    out_path.write_text(json.dumps(results, indent=2))
    print(f"\nSaved {len(results)} result(s) to {out_path.resolve()}")


if __name__ == "__main__":
    main()
