"""
ranking_service.py
-------------------
Orchestration + report-building logic ported from dashboard_app.py, with
every Streamlit call (st.progress/st.empty/st.spinner/pandas DataFrame
styling) replaced by either a jobs.update_progress() call or a plain
list-of-dicts return (JSON-friendly instead of a DataFrame/Styler).

snort_ranking.py itself is reused completely unchanged - this file only
reshapes its output for JSON responses and reports job progress instead of
drawing a Streamlit progress bar.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from io import BytesIO
from typing import Any, Dict, List, Optional

import io
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

import rag_core
import snort_ranking

RANKING_MODELS = ["llama3.2", "qwen2.5:1.5b", "phi4-mini", "gemma4:e2b"]

# Selectable only in the Single-Model dropdown, not in the fixed 4-Model
# Comparison sweep (which always runs exactly RANKING_MODELS) - gpt-oss:20b
# is heavier/slower, so it's opt-in per alert batch rather than run on every
# comparison automatically. jevk5-gguf is a different kind of model entirely
# (a calibrated decision-readout, not a chat LLM - see snort_ranking.py's
# JEVK5_MODEL_NAME branch in rank_one_alert) and needs JEV_HOST/JEV_TOKEN
# pointed at a running Colab tunnel, so it's opt-in too.
SINGLE_MODEL_EXTRA_MODELS = ["gpt-oss:20b", snort_ranking.JEVK5_MODEL_NAME]
SINGLE_MODEL_MODELS = RANKING_MODELS + SINGLE_MODEL_EXTRA_MODELS

# Alerts beyond this count require the frontend to ask "how many do you want
# to run" instead of silently ranking everything - same threshold as
# dashboard_app.py's AUTO_RUN_LIMIT.
AUTO_RUN_LIMIT = 10


def mode_rank(ranks: List[int]) -> int:
    """Majority vote across the repeated runs; ties broken toward the first run's value."""
    counts = Counter(ranks)
    best = max(counts.values())
    for r in ranks:
        if counts[r] == best:
            return r
    return ranks[0]


def aggregate_stats(processed: List[Dict]) -> Dict:
    total_alerts = len(processed)
    all_runs = [r for item in processed for r in item["runs"]]
    rank_counts = Counter(r["model_severity_rank"] for r in all_runs)
    judge_scores = [r["judge_score"] for r in all_runs if r.get("judge_score") is not None]
    consistent_count = sum(1 for p in processed if p["consistent"])
    return {
        "total_alerts": total_alerts,
        "n_judgments": len(all_runs),
        "consistent_count": consistent_count,
        "rank_counts": [rank_counts.get(i, 0) for i in range(1, 6)],
        "avg_judge": (sum(judge_scores) / len(judge_scores)) if judge_scores else None,
    }


def build_alert_table(processed: List[Dict]) -> List[Dict]:
    rows = []
    for item in processed:
        alert = item["alert_entry"].get("alert", {}) or {}
        judge_scores = [r.get("judge_score") for r in item["runs"] if r.get("judge_score") is not None]
        avg_judge = (sum(judge_scores) / len(judge_scores)) if judge_scores else None
        majority_rank = mode_rank(item["ranks"])
        # Only jevk5-gguf's runs ever have model_confidence set (its
        # calibrated decision-readout, see snort_ranking.py's
        # JEVK5_MODEL_NAME branch) - every other model leaves this None, so
        # the frontend table only shows the column when it's actually there.
        # This is the confidence FOR the majority/final rank specifically
        # (not averaged across runs) - with repeats > 1, JevK5 is fully
        # deterministic so every run already agrees anyway, but picking the
        # majority-rank run's own confidence (rather than averaging across
        # runs) is the semantically correct value either way.
        confidence = next(
            (r.get("model_confidence") for r in item["runs"]
             if r.get("model_severity_rank") == majority_rank and r.get("model_confidence") is not None),
            None,
        )
        rows.append(
            {
                "alert_id": item["alert_entry"].get("alert_id", "?"),
                "source": alert.get("engine", "snort").capitalize(),
                "alert_message": alert.get("alert_message", "(no message)"),
                "actual_ranking": alert.get("priority", "?"),
                "sid": alert.get("sid", "?"),
                "majority_rank": majority_rank,
                "ranks": item["ranks"],
                "consistent": item["consistent"],
                "avg_judge_score": round(avg_judge, 2) if avg_judge is not None else None,
                "confidence": round(confidence, 3) if confidence is not None else None,
            }
        )
    return rows


def build_correlation_table(groups: List[Dict]) -> List[Dict]:
    rows = []
    for g in groups:
        rank = g.get("combined_severity_rank")
        rows.append(
            {
                "kind": g.get("kind", "ai_suggested"),
                "alert_ids": [str(a) for a in g.get("alert_ids", [])],
                "combined_rank": rank,
                "event_description": g.get("event_description", ""),
            }
        )
    return rows


def run_ranking(job_id: str, entries: List[Dict], model: str, rag_system,
                 label_prefix: str = "", run_judge: bool = True,
                 run_mismatch: bool = True, repeats: int = 3) -> List[Dict]:
    """Runs rank_alert_three_times over every alert with `model`, reporting
    progress into the job instead of a Streamlit progress bar. `repeats` is
    user-configurable from the frontend (default 1 there) - snort_ranking.py
    itself already supported this per-call, dashboard_app.py just never
    exposed it."""
    from . import jobs

    processed = []
    total = len(entries)
    for i, alert_entry in enumerate(entries, 1):
        msg = alert_entry.get("alert", {}).get("alert_message", "")

        def _progress(run_idx, run_total, _i=i, _msg=msg):
            jobs.update_progress(
                job_id,
                f"{label_prefix}Ranking alert {_i}/{total} (run {run_idx}/{run_total}): {_msg}",
                current=_i, total=total,
            )

        result = snort_ranking.rank_alert_three_times(
            rag_core.ollama_client, model, alert_entry, rag_system, repeats=repeats,
            progress_cb=_progress, run_judge=run_judge, run_mismatch=run_mismatch,
        )
        processed.append(result)
        jobs.update_progress(job_id, f"{label_prefix}Ranked {i}/{total} alert(s)", current=i, total=total)

    return processed


def run_correlation_analysis(entries: List[Dict], processed: List[Dict], model: str,
                              run_correlation: bool, job_id: Optional[str] = None,
                              label_prefix: str = "") -> Optional[Dict]:
    """Same 'only makes sense for more than one alert' guard as
    dashboard_app.py's run_correlation_analysis(). None means 'don't run /
    don't show this section' - as opposed to an empty groups list, which
    means 'it ran and found nothing'.

    Reports progress into the job (same role dashboard_app.py's
    `st.spinner(f"Checking for combined/correlated alert groups with
    {model}...")` played) so the frontend's progress bar/message doesn't
    sit frozen on the last "Ranked N/N alert(s)" text while this - often
    multi-LLM-call - step runs."""
    if not run_correlation or len(entries) <= 1:
        return None
    if job_id is not None:
        from . import jobs

        total = len(entries)
        jobs.update_progress(
            job_id, f"{label_prefix}Checking for combined/correlated alert groups with {model}...",
            current=total, total=total,
        )
    return snort_ranking.analyze_correlated_alerts(rag_core.ollama_client, model, processed)


# ── Timing report helpers (ported from dashboard_app.py, pure text/number
#    builders - no Streamlit involved there to begin with) ─────────────────

STAGE_LABELS = {
    "rag_retrieval": "RAG retrieval (NIST/ISO chunks)",
    "rule_doc_lookup": "Rule doc lookup (sid exact match)",
    "ranking_llm_call": "Ranking LLM call",
    "mismatch_llm_call": "Mismatch justification LLM call",
    "judge_llm_call": "Judge LLM call",
    "correlation_llm_call": "Combined/correlated alert check",
    "correlation_verify_llm_call": "Combined-event self-check (per group)",
}
STAGE_ORDER = [
    "rag_retrieval", "rule_doc_lookup", "ranking_llm_call", "mismatch_llm_call",
    "judge_llm_call", "correlation_llm_call", "correlation_verify_llm_call",
]


def format_duration(seconds: Any) -> str:
    if seconds is None:
        return "-"
    try:
        total = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if total < 60:
        return f"{total:.1f} sec"
    minutes = int(total // 60)
    secs = total - minutes * 60
    return f"{minutes} min {secs:.0f} sec"


def format_duration_precise(seconds: Any) -> str:
    """Two-decimal version for the Kaggle / network / local split, whose
    parts are often hundredths of a second and should visibly add up."""
    if seconds is None:
        return "-"
    try:
        total = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if total < 60:
        return f"{total:.2f} sec"
    minutes = int(total // 60)
    return f"{minutes} min {total - minutes * 60:.2f} sec"


def timing_stage_totals(processed: List[Dict]) -> Dict[str, float]:
    totals: Dict[str, float] = {}
    for item in processed:
        timings = item.get("timings") or {}
        retrieval = timings.get("retrieval")
        if retrieval:
            totals["rag_retrieval"] = totals.get("rag_retrieval", 0.0) + retrieval["duration_sec"]
        for stage_list in timings.get("runs", []):
            for stage in stage_list:
                totals[stage["stage"]] = totals.get(stage["stage"], 0.0) + stage["duration_sec"]
    return totals


def kaggle_split_totals(processed: List[Dict]) -> Optional[Dict[str, float]]:
    """Sums the JevK5 Kaggle-vs-local split of ranking calls (only stages
    that carry kaggle_sec - i.e. jevk5-gguf runs against a server that
    reports its own timing). None when no stage has it."""
    kaggle = local = network = 0.0
    found = False
    has_network = False
    for item in processed:
        for stage_list in (item.get("timings") or {}).get("runs", []):
            for s in stage_list:
                if s.get("kaggle_sec") is not None:
                    found = True
                    kaggle += s["kaggle_sec"]
                    local += s.get("local_sec") or 0.0
                    if s.get("network_sec") is not None:
                        has_network = True
                        network += s["network_sec"]
    if not found:
        return None
    # network_sec None = an older run where local_sec still includes network.
    return {"kaggle_sec": kaggle, "local_sec": local, "network_sec": network if has_network else None}


def _split_lines(kaggle, local, network, indent: str) -> List[str]:
    lines = [f"{indent}- Kaggle GPU (JevK5):          {format_duration_precise(kaggle)}"]
    if network is not None:
        lines.append(f"{indent}- Network (internet + tunnel): {format_duration_precise(network)}")
        lines.append(f"{indent}- Local system:               {format_duration_precise(local)}")
    else:
        lines.append(f"{indent}- Local system + network:     {format_duration_precise(local)}")
    return lines


def correlation_timing_total(correlation: Optional[Dict]) -> float:
    if not correlation:
        return 0.0
    return sum(t.get("duration_sec", 0.0) for t in (correlation.get("timings") or []))


def _attempt_breakdown_text(a: Dict) -> Optional[str]:
    """Ollama's own load/prefill/decode split for one LLM call attempt (see
    _ollama_breakdown in snort_ranking.py) - already captured on every
    attempt, just never rendered into the text report before. Returns None
    for an attempt that errored before getting any response back (so there's
    nothing to report)."""
    parts = []
    if a.get("model_load_sec"):
        parts.append(f"model load {format_duration(a['model_load_sec'])}")
    if a.get("prompt_eval_sec") is not None:
        tok = f"{a['prompt_tokens']} tok, " if a.get("prompt_tokens") is not None else ""
        parts.append(f"prompt (prefill) {tok}{format_duration(a['prompt_eval_sec'])}")
    if a.get("response_eval_sec") is not None:
        tok = f"{a['response_tokens']} tok, " if a.get("response_tokens") is not None else ""
        parts.append(f"response (decode) {tok}{format_duration(a['response_eval_sec'])}")
    return " | ".join(parts) if parts else None


def _iter_attempts(processed: List[Dict], correlation: Optional[Dict] = None):
    for item in processed:
        for stage_list in (item.get("timings") or {}).get("runs", []):
            for s in stage_list:
                yield from (s.get("attempts") or [])
    for t in (correlation or {}).get("timings") or []:
        yield from (t.get("attempts") or [])


def ollama_breakdown_totals(processed: List[Dict], correlation: Optional[Dict] = None) -> Dict[str, float]:
    """Sums model-load/prefill/decode time (+ token counts) across every LLM
    call attempt in a batch - the headline numbers for comparing a cold vs.
    warm model, or a CPU vs. GPU run, that the per-attempt detail lines alone
    don't surface without manually adding them up."""
    totals = {"model_load_sec": 0.0, "prompt_eval_sec": 0.0, "response_eval_sec": 0.0,
              "prompt_tokens": 0, "response_tokens": 0, "available": False}
    for a in _iter_attempts(processed, correlation):
        # Only Ollama calls report these; JevK5 (decision readout) has none.
        if (a.get("model_load_sec") or a.get("prompt_tokens") is not None
                or a.get("prompt_eval_sec") is not None or a.get("response_eval_sec") is not None):
            totals["available"] = True
        totals["model_load_sec"] += a.get("model_load_sec") or 0.0
        totals["prompt_eval_sec"] += a.get("prompt_eval_sec") or 0.0
        totals["response_eval_sec"] += a.get("response_eval_sec") or 0.0
        totals["prompt_tokens"] += a.get("prompt_tokens") or 0
        totals["response_tokens"] += a.get("response_tokens") or 0
    return totals


def merge_correlation_into_totals(totals: Dict[str, float], correlation: Optional[Dict]) -> Dict[str, float]:
    for t in (correlation or {}).get("timings") or []:
        totals[t["stage"]] = totals.get(t["stage"], 0.0) + t["duration_sec"]
    return totals


def _append_alert_timing_text(lines: List[str], item: Dict) -> None:
    timings = item.get("timings") or {}
    alert = item["alert_entry"].get("alert", {}) or {}
    alert_id = item["alert_entry"].get("alert_id", "?")
    msg = alert.get("alert_message", "(no message)")
    lines.append(f"Alert {alert_id} - {msg}")
    lines.append(
        f"  Alert span: {timings.get('alert_start_ts', '?')} -> "
        f"{timings.get('alert_end_ts', '?')}  (total {format_duration(timings.get('alert_duration_sec'))})"
    )
    retrieval = timings.get("retrieval")
    n_runs = len(timings.get("runs", []))
    if retrieval:
        lines.append(
            f"  RAG retrieval: {retrieval['start_ts']} -> {retrieval['end_ts']} "
            f"({format_duration(retrieval['duration_sec'])}) - shared by all {n_runs} run(s) below"
        )
    for run_idx, stage_list in enumerate(timings.get("runs", []), 1):
        if not stage_list:
            continue
        lines.append(f"  Run {run_idx}:")
        for s in stage_list:
            label = STAGE_LABELS.get(s["stage"], s["stage"])
            lines.append(
                f"    {label:<32} {s['start_ts']} -> {s['end_ts']}  ({format_duration(s['duration_sec'])})"
            )
            if s.get("kaggle_sec") is not None:
                lines.extend(_split_lines(s["kaggle_sec"], s.get("local_sec"), s.get("network_sec"), "      "))
            attempts = s.get("attempts")
            if attempts:
                lines.append(f"      {len(attempts)} attempt(s):")
                for a in attempts:
                    round_part = f"round {a['round']}, " if a.get("round") else ""
                    lines.append(
                        f"        {round_part}attempt {a['attempt']}: {a['start_ts']} -> {a['end_ts']} "
                        f"({format_duration(a['duration_sec'])}) - {a['outcome']}"
                    )
                    breakdown = _attempt_breakdown_text(a)
                    if breakdown:
                        lines.append(f"          {breakdown}")
    lines.append("")


def _append_correlation_timing_text(lines: List[str], correlation: Optional[Dict]) -> None:
    timings = (correlation or {}).get("timings") or []
    if not timings:
        return
    lines.append("COMBINED/CORRELATED ALERT CHECK")
    for s in timings:
        label = STAGE_LABELS.get(s["stage"], s["stage"])
        lines.append(f"  {label:<32} {s['start_ts']} -> {s['end_ts']}  ({format_duration(s['duration_sec'])})")
        attempts = s.get("attempts")
        if attempts:
            lines.append(f"    {len(attempts)} attempt(s):")
            for a in attempts:
                round_part = f"round {a['round']}, " if a.get("round") else ""
                lines.append(
                    f"      {round_part}attempt {a['attempt']}: {a['start_ts']} -> {a['end_ts']} "
                    f"({format_duration(a['duration_sec'])}) - {a['outcome']}"
                )
                breakdown = _attempt_breakdown_text(a)
                if breakdown:
                    lines.append(f"        {breakdown}")
    lines.append("")


def build_timing_report_text(processed: List[Dict], label: str, correlation: Optional[Dict] = None) -> str:
    alert_durations = [item.get("timings", {}).get("alert_duration_sec", 0.0) for item in processed]
    corr_total = correlation_timing_total(correlation)
    total_duration = sum(alert_durations) + corr_total
    avg_duration = (sum(alert_durations) / len(processed)) if processed else 0.0
    totals = merge_correlation_into_totals(timing_stage_totals(processed), correlation)
    load_totals = ollama_breakdown_totals(processed, correlation)

    lines = [
        f"Timing Report - {label}",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %I:%M:%S %p')}",
        "",
        "SUMMARY",
        f"  Total batch time: {format_duration(total_duration)}",
        f"  Avg time / alert: {format_duration(avg_duration)}",
        f"  Alerts timed: {len(processed)}",
        f"  Combined/correlated check: {format_duration(corr_total)}",
        "",
        "TIME SPENT PER STAGE (summed across all alerts & runs)",
    ]
    kaggle_totals = kaggle_split_totals(processed)
    for s in STAGE_ORDER:
        if s in totals:
            lines.append(f"  {STAGE_LABELS[s]:<32} {format_duration(totals[s])}")
            if s == "ranking_llm_call" and kaggle_totals:
                lines.extend(_split_lines(kaggle_totals["kaggle_sec"], kaggle_totals["local_sec"],
                                          kaggle_totals["network_sec"], "    "))
    lines.append("")
    if load_totals["available"]:
        lines.append("MODEL LOAD / PREFILL / DECODE (summed across every LLM call attempt)")
        lines.append(f"  Model load time:     {format_duration(load_totals['model_load_sec'])}")
        lines.append(
            f"  Prompt processing:   {format_duration(load_totals['prompt_eval_sec'])} "
            f"({load_totals['prompt_tokens']} tokens)"
        )
        lines.append(
            f"  Answer generation:   {format_duration(load_totals['response_eval_sec'])} "
            f"({load_totals['response_tokens']} tokens)"
        )
        lines.append("")
    _append_correlation_timing_text(lines, correlation)
    lines.append("PER-ALERT TIMING DETAIL")
    lines.append("=" * 70)
    for item in processed:
        _append_alert_timing_text(lines, item)
        lines.append("-" * 70)
    return "\n".join(lines)


def build_comparison_timing_report_text(entries: List[Dict], results: Dict[str, List[Dict]],
                                         correlations: Optional[Dict[str, Optional[Dict]]] = None) -> str:
    correlations = correlations or {}
    lines = [
        "Timing Report - 4-Model Comparison",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %I:%M:%S %p')}",
        "",
        "SUMMARY (all 4 models)",
    ]
    for model in RANKING_MODELS:
        processed = results[model]
        correlation = correlations.get(model)
        corr_total = correlation_timing_total(correlation)
        totals = merge_correlation_into_totals(timing_stage_totals(processed), correlation)
        total_duration = sum(item.get("timings", {}).get("alert_duration_sec", 0.0) for item in processed) + corr_total
        avg_duration = (total_duration / len(processed)) if processed else 0.0
        load_totals = ollama_breakdown_totals(processed, correlation)
        lines.append(f"  {model}:")
        lines.append(f"    Total time: {format_duration(total_duration)}")
        lines.append(f"    Avg time/alert: {format_duration(avg_duration)}")
        lines.append(f"    RAG retrieval: {format_duration(totals.get('rag_retrieval', 0.0))}")
        lines.append(f"    Ranking LLM: {format_duration(totals.get('ranking_llm_call', 0.0))}")
        lines.append(f"    Mismatch LLM: {format_duration(totals.get('mismatch_llm_call', 0.0))}")
        lines.append(f"    Judge LLM: {format_duration(totals.get('judge_llm_call', 0.0))}")
        lines.append(f"    Combined/correlated check: {format_duration(corr_total)}")
        if load_totals["available"]:
            lines.append(f"    Model load time: {format_duration(load_totals['model_load_sec'])}")
            lines.append(
                f"    Prompt processing: {format_duration(load_totals['prompt_eval_sec'])} "
                f"({load_totals['prompt_tokens']} tokens)"
            )
            lines.append(
                f"    Answer generation: {format_duration(load_totals['response_eval_sec'])} "
                f"({load_totals['response_tokens']} tokens)"
            )
    lines.append("")
    lines.append("PER-ALERT TIMING DETAIL (all 4 models)")
    lines.append("=" * 70)
    for idx in range(len(entries)):
        base_item = results[RANKING_MODELS[0]][idx]
        alert = base_item["alert_entry"].get("alert", {}) or {}
        alert_id = base_item["alert_entry"].get("alert_id", "?")
        msg = alert.get("alert_message", "(no message)")
        lines.append(f"Alert {alert_id} - {msg}")
        lines.append("")
        for model in RANKING_MODELS:
            lines.append(f"  [{model}]")
            sub_lines: List[str] = []
            _append_alert_timing_text(sub_lines, results[model][idx])
            for sl in sub_lines:
                lines.append(f"  {sl}" if sl else "")
        lines.append("-" * 70)
    lines.append("")
    lines.append("COMBINED/CORRELATED ALERT CHECK (per model)")
    lines.append("=" * 70)
    for model in RANKING_MODELS:
        sub_lines: List[str] = []
        _append_correlation_timing_text(sub_lines, correlations.get(model))
        if sub_lines:
            lines.append(f"  [{model}]")
            for sl in sub_lines:
                lines.append(f"  {sl}" if sl else "")
    return "\n".join(lines)


def build_table_excel(title: str, sheet_name: str, header_groups: List[Dict],
                      headers: List[str], rows: List[List[Any]]) -> bytes:
    """Formatted .xlsx for a plain table: optional title row, an optional
    merged group-header row (each group spanning `span` columns), the
    column headers, then one data row per entry. "Same"/"Different" cells
    get a green/red fill so the match column reads at a glance."""
    wb = Workbook()
    ws = wb.active
    ws.title = (sheet_name or "Sheet1")[:31]
    thin = Side(style="thin", color="FFBFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    center = Alignment(horizontal="center", vertical="center", wrap_text=True)
    n_cols = max(len(headers), 1)

    r = 1
    if title:
        ws.cell(row=r, column=1, value=title).font = Font(bold=True, size=13)
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=n_cols)
        r += 2

    if header_groups:
        col = 1
        for g in header_groups:
            span = max(int(g.get("span", 1)), 1)
            cell = ws.cell(row=r, column=col, value=g.get("label", ""))
            cell.font = Font(bold=True, color="FFFFFFFF")
            cell.fill = PatternFill("solid", fgColor="FF1F4E78")
            cell.alignment = center
            for c in range(col, col + span):
                ws.cell(row=r, column=c).border = border
                ws.cell(row=r, column=c).fill = PatternFill("solid", fgColor="FF1F4E78")
            if span > 1:
                ws.merge_cells(start_row=r, start_column=col, end_row=r, end_column=col + span - 1)
            col += span
        r += 1

    header_row = r
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=r, column=c, value=h)
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="FFD9E1F2")
        cell.alignment = center
        cell.border = border
    r += 1

    for row in rows:
        for c, v in enumerate(row, 1):
            cell = ws.cell(row=r, column=c, value=v)
            cell.border = border
            if isinstance(v, (int, float)):
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.alignment = Alignment(vertical="center", wrap_text=True)
            if v == "Same":
                cell.fill = PatternFill("solid", fgColor="FFC6EFCE")
                cell.font = Font(bold=True, color="FF006100")
                cell.alignment = center
            elif v == "Different":
                cell.fill = PatternFill("solid", fgColor="FFFFC7CE")
                cell.font = Font(bold=True, color="FF9C0006")
                cell.alignment = center
        lines = max([str(v).count("\n") + 1 for v in row] or [1])
        if lines > 1:
            ws.row_dimensions[r].height = 15 * lines + 3
        r += 1

    for c, h in enumerate(headers, 1):
        cells = [str(h)] + [str(row[c - 1]) for row in rows if len(row) >= c]
        longest = max(len(line) for v in cells for line in v.split("\n"))
        ws.column_dimensions[get_column_letter(c)].width = min(max(longest + 2, 8), 60 if c == 1 else 22)
    ws.freeze_panes = ws.cell(row=header_row + 1, column=2)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def build_comparison_excel(entries: List[Dict], results: Dict[str, List[Dict]]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "4-Model Comparison"

    repeats = len(results[RANKING_MODELS[0]][0]["runs"]) if entries else 1

    fixed_headers = ["Alert #", "Alert ID", "Source", "Alert Name", "Actual Ranking"]
    total_cols = len(fixed_headers) + len(RANKING_MODELS) * 2
    last_col = get_column_letter(total_cols)

    thin = Side(style="thin", color="FFB7B7B7")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    ws.merge_cells(f"A1:{last_col}1")
    cell = ws["A1"]
    cell.value = "Alert Severity Ranking: 4-Model Comparison"
    cell.font = Font(name="Arial", size=14, bold=True, color="FFFFFFFF")
    cell.fill = PatternFill("solid", fgColor="FF1F4E78")
    cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 26

    ws.merge_cells(f"A2:{last_col}2")
    cell = ws["A2"]
    cell.value = (
        f"Each alert is ranked 1-5 (1 = critical ... 5 = informational/noise) by each model, {repeats} "
        "time(s) (repeats), using the same retrieved NIST/ISO context and exact sid-matched Snort rule "
        "documentation. Judge score (0.0-1.0, independent gemma2:2b model) measures how well the "
        "model's justification is actually supported by the evidence it was given."
    )
    cell.font = Font(name="Arial", size=9, italic=True, color="FF7F6000")
    cell.fill = PatternFill("solid", fgColor="FFFFF2CC")
    cell.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)
    ws.row_dimensions[2].height = 60

    for i, h in enumerate(fixed_headers, start=1):
        cell = ws.cell(row=3, column=i, value=h)
        cell.font = Font(name="Arial", bold=True, color="FFFFFFFF")
        cell.fill = PatternFill("solid", fgColor="FF404040")
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border

    col = len(fixed_headers) + 1
    for model in RANKING_MODELS:
        ws.merge_cells(start_row=3, start_column=col, end_row=3, end_column=col + 1)
        cell = ws.cell(row=3, column=col, value=model)
        cell.font = Font(name="Arial", size=11, bold=True, color="FFFFFFFF")
        cell.fill = PatternFill("solid", fgColor="FF2E75B6")
        cell.alignment = Alignment(horizontal="center", vertical="center")
        for cc in (col, col + 1):
            ws.cell(row=3, column=cc).border = border
        col += 2
    ws.row_dimensions[3].height = 30

    for i in range(1, len(fixed_headers) + 1):
        ws.cell(row=4, column=i).fill = PatternFill("solid", fgColor="FFD9D9D9")
        ws.cell(row=4, column=i).border = border
    col = len(fixed_headers) + 1
    for _ in RANKING_MODELS:
        for label in [f"Ranks ({repeats} run(s))", "Judge Score (avg)"]:
            cell = ws.cell(row=4, column=col, value=label)
            cell.font = Font(name="Arial", size=10, bold=True)
            cell.fill = PatternFill("solid", fgColor="FFD9D9D9")
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border
            col += 1
    ws.row_dimensions[4].height = 26

    row = 5
    for idx in range(len(entries)):
        base_item = results[RANKING_MODELS[0]][idx]
        alert = base_item["alert_entry"].get("alert", {}) or {}

        ws.cell(row=row, column=1, value=idx + 1)
        ws.cell(row=row, column=2, value=base_item["alert_entry"].get("alert_id", "?"))
        ws.cell(row=row, column=3, value=alert.get("engine", "snort").capitalize())
        ws.cell(row=row, column=4, value=alert.get("alert_message", "(no message)"))
        ws.cell(row=row, column=5, value=alert.get("priority", "?"))
        for c in range(1, 6):
            cell = ws.cell(row=row, column=c)
            cell.font = Font(name="Arial", size=10)
            cell.alignment = Alignment(
                horizontal="left" if c == 4 else "center", vertical="top", wrap_text=(c == 4)
            )
            cell.border = border

        col = 6
        for model in RANKING_MODELS:
            item = results[model][idx]
            judge_scores = [r.get("judge_score") for r in item["runs"] if r.get("judge_score") is not None]
            avg_judge = (sum(judge_scores) / len(judge_scores)) if judge_scores else None
            ws.cell(row=row, column=col, value=", ".join(str(r) for r in item["ranks"]))
            ws.cell(row=row, column=col + 1, value=round(avg_judge, 3) if avg_judge is not None else "-")
            for cc in (col, col + 1):
                cell = ws.cell(row=row, column=cc)
                cell.font = Font(name="Arial", size=10)
                cell.alignment = Alignment(horizontal="center", vertical="top")
                cell.border = border
            col += 2
        row += 1

    ws.column_dimensions["A"].width = 8
    ws.column_dimensions["B"].width = 10
    ws.column_dimensions["C"].width = 10
    ws.column_dimensions["D"].width = 45
    ws.column_dimensions["E"].width = 14
    for i in range(6, total_cols + 1):
        ws.column_dimensions[get_column_letter(i)].width = 16

    summary_title_row = row + 1
    ws.merge_cells(start_row=summary_title_row, start_column=1, end_row=summary_title_row, end_column=6)
    cell = ws.cell(
        row=summary_title_row, column=1,
        value="MODEL SUMMARY (consistency, judge score)",
    )
    cell.font = Font(name="Arial", size=11, bold=True, color="FFFFFFFF")
    cell.fill = PatternFill("solid", fgColor="FF1F4E78")
    cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[summary_title_row].height = 22

    header_row = summary_title_row + 1
    headers2 = [
        "Model", f"Consistent (across {repeats} run(s))", "Consistency %", "Avg Judge Score",
        "Rank 1-5 distribution", "",
    ]
    for i, h in enumerate(headers2, start=1):
        cell = ws.cell(row=header_row, column=i, value=h)
        cell.font = Font(name="Arial", size=10, bold=True)
        cell.fill = PatternFill("solid", fgColor="FFD9D9D9")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border
    ws.row_dimensions[header_row].height = 24

    best_judge = -1.0
    best_row = None
    data_start = header_row + 1
    for mi, model in enumerate(RANKING_MODELS):
        stats = aggregate_stats(results[model])
        r = data_start + mi
        # With 1 run there's nothing to be consistent across - it's
        # trivially always every alert, so that's not meaningful to report.
        if repeats > 1:
            consistency_pct = 100.0 * stats["consistent_count"] / stats["total_alerts"] if stats["total_alerts"] else 0.0
            consistent_str = f'{stats["consistent_count"]}/{stats["total_alerts"]}'
            consistency_pct_str = f"{consistency_pct:.1f}%"
        else:
            consistent_str = "N/A (1 run)"
            consistency_pct_str = "N/A"
        values = [
            model,
            consistent_str,
            consistency_pct_str,
            f'{stats["avg_judge"]:.3f}' if stats["avg_judge"] is not None else "-",
            "/".join(str(x) for x in stats["rank_counts"]),
            "",
        ]
        for ci, v in enumerate(values, start=1):
            cell = ws.cell(row=r, column=ci, value=v)
            cell.font = Font(name="Arial", size=10)
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = border
        if stats["avg_judge"] is not None and stats["avg_judge"] > best_judge:
            best_judge = stats["avg_judge"]
            best_row = r

    if best_row is not None:
        ws.cell(row=best_row, column=6, value="<-- Highest judge score")
        for ci in range(1, 7):
            cell = ws.cell(row=best_row, column=ci)
            cell.fill = PatternFill("solid", fgColor="FFC6E0B4")
            cell.font = Font(name="Arial", size=10, bold=True)

    ws.freeze_panes = "E5"
    ws.sheet_view.showGridLines = False

    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()
