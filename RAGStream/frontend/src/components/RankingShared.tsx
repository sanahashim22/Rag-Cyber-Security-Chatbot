import React from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Bar, BarChart, CartesianGrid, LabelList, Legend, Tooltip, XAxis, YAxis } from 'recharts'
import type {
  AggregateStats,
  AlertTableRow,
  CorrelationResult,
  ProcessedAlert,
  RunDetail,
  TimingAttempt,
  TimingStage,
} from '../api/types'
import { SEVERITY_COLORS, SEVERITY_ICONS } from '../constants'
import { downloadBlob } from '../api/client'
import { Callout, Expander, MetricCard, MetricGrid, SectionLabel, RuleCard, formatDuration, formatDurationPrecise, severityRankColor } from './Common'

const STAGE_LABELS: Record<string, string> = {
  rag_retrieval: 'RAG retrieval (NIST/ISO chunks)',
  rule_doc_lookup: 'Rule doc lookup (sid exact match)',
  ranking_llm_call: 'Ranking LLM call',
  mismatch_llm_call: 'Mismatch justification LLM call',
  judge_llm_call: 'Judge LLM call',
  correlation_llm_call: 'Combined/correlated alert check',
  correlation_verify_llm_call: 'Combined-event self-check (per group)',
}
const STAGE_ORDER = Object.keys(STAGE_LABELS)

// Kaggle-side share of a jevk5-gguf ranking call, drawn in its own color
// inside the Ranking LLM call bar/row.
const KAGGLE_COLOR = '#20beff'
const NETWORK_COLOR = '#a371f7'
const LOCAL_COLOR = SEVERITY_COLORS[1]
// Compact hover box shared by the charts.
const TOOLTIP_STYLE = {
  contentStyle: { background: '#111826', border: '1px solid #27354a', borderRadius: 8, padding: '8px 12px', fontSize: 14 },
  labelStyle: { fontSize: 14, fontWeight: 650, marginBottom: 4 },
  itemStyle: { fontSize: 14, padding: 0, lineHeight: 1.6 },
}
// Plain bar for stages that have no Kaggle split (RAG retrieval etc.).
const OTHER_STAGE_COLOR = '#768390'

/** network is null for older runs, whose local_sec still includes network. */
function kaggleSplitTotals(processed: ProcessedAlert[]): { kaggle: number; local: number; network: number | null } | null {
  let kaggle = 0
  let local = 0
  let network = 0
  let found = false
  let hasNetwork = false
  for (const item of processed) {
    for (const stageList of item.timings.runs) {
      for (const s of stageList) {
        if (s.kaggle_sec != null) {
          found = true
          kaggle += s.kaggle_sec
          local += s.local_sec ?? 0
          if (s.network_sec != null) {
            hasNetwork = true
            network += s.network_sec
          }
        }
      }
    }
  }
  return found ? { kaggle, local, network: hasNetwork ? network : null } : null
}

export function modeRank(ranks: number[]): number {
  const counts: Record<number, number> = {}
  ranks.forEach((r) => (counts[r] = (counts[r] ?? 0) + 1))
  const best = Math.max(...Object.values(counts))
  for (const r of ranks) if (counts[r] === best) return r
  return ranks[0]
}

// showJudge=false (JevK5 results): no judge ever runs for that model, so its
// Avg Judge Score column is left out instead of showing '-' everywhere.
export function AlertTable({ rows, showJudge = true }: { rows: AlertTableRow[]; showJudge?: boolean }) {
  const nRuns = rows[0]?.ranks.length ?? 1
  // With only 1 run, "majority rank"/"consistent" are meaningless (nothing
  // to take a majority of, and it's trivially always "consistent") - just
  // show the single rank instead of those columns.
  const multiRun = nRuns > 1
  // Only jevk5-gguf's runs ever populate confidence (its calibrated
  // decision-readout - see snort_ranking.py's JEVK5_MODEL_NAME branch) -
  // every other model leaves it null, so this column only appears when
  // that model was actually used for this batch. This is the confidence
  // FOR the majority/final rank, not an average across runs.
  const hasConfidence = rows.some((r) => r.confidence != null)
  return (
    <>
    <div className="table-scroll tall">
      <table className="data-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Alert ID</th>
            <th>Source</th>
            <th>Alert Message</th>
            <th>Actual Ranking</th>
            <th>SID</th>
            {multiRun ? (
              <>
                <th>Majority Rank</th>
                <th>Ranks ({nRuns} runs)</th>
                <th>Consistent</th>
              </>
            ) : (
              <th>Rank</th>
            )}
            {showJudge && <th>Avg Judge Score</th>}
            {hasConfidence && <th>Confidence</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td className="row-num">{i + 1}</td>
              <td>{r.alert_id}</td>
              <td>{r.source}</td>
              <td style={{ minWidth: 240 }}>{r.alert_message}</td>
              <td>{r.actual_ranking}</td>
              <td>{r.sid}</td>
              {multiRun ? (
                <>
                  <td style={{ background: severityRankColor(r.majority_rank) + '26', fontWeight: 700 }}>
                    {r.majority_rank}
                  </td>
                  <td>{r.ranks.join(', ')}</td>
                  <td>{r.consistent ? '✅ Yes' : '❌ No'}</td>
                </>
              ) : (
                <td style={{ background: severityRankColor(r.majority_rank) + '26', fontWeight: 700 }}>
                  {r.majority_rank}
                </td>
              )}
              {showJudge && <td>{r.avg_judge_score ?? '-'}</td>}
              {hasConfidence && <td>{r.confidence != null ? `${(r.confidence * 100).toFixed(1)}%` : '-'}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    <p className="small-muted table-count">
      {rows.length} alerts - scroll inside the table to see them all. Alert IDs restart from 1 for each source
      (Snort / Suricata), so # is the running count.
    </p>
    </>
  )
}

export function CorrelationSection({
  correlation,
  showHeading = true,
}: {
  correlation: CorrelationResult | null
  showHeading?: boolean
}) {
  if (correlation === null) return null
  const groups = correlation.groups ?? []
  return (
    <>
      {showHeading && (
        <>
          <SectionLabel>Combined / correlated alert groups</SectionLabel>
          <p className="small-muted">
            Looks at ALL of this batch's alerts together (not one at a time) and lets the model suggest groups of
            alert_ids that collectively tell a more dangerous story than any one alert alone. This is entirely a 🔗
            AI-suggested judgment call based on the alerts' own content, not a code-guaranteed match.
          </p>
        </>
      )}
      <div style={{ marginTop: 14 }}>
        {groups.length === 0 ? (
          <Callout kind="info">No correlated alert groups found in this batch.</Callout>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Alert IDs</th>
                  <th>Combined Rank</th>
                  <th style={{ width: '45%' }}>Combined Event</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g, i) => (
                  <tr key={i}>
                    <td>🔗 AI-suggested</td>
                    <td>{g.alert_ids.join(', ')}</td>
                    <td style={{ background: severityRankColor(g.combined_severity_rank ?? undefined) + '26', fontWeight: 700 }}>
                      {g.combined_severity_rank ?? '-'}
                    </td>
                    <td>{g.event_description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}

export function RankingOverview({
  stats,
  alertTable,
  correlation,
  judgeModel,
  runJudge,
  runCorrelation,
  alertCount,
  showJudge = true,
}: {
  stats: AggregateStats
  alertTable: AlertTableRow[]
  correlation: CorrelationResult | null
  judgeModel: string
  runJudge: boolean
  runCorrelation?: boolean
  alertCount?: number
  // false for JevK5 results - hides the judge boxes and column.
  showJudge?: boolean
}) {
  const distData = [1, 2, 3, 4, 5].map((r) => ({ rank: String(r), count: stats.rank_counts[r - 1] }))
  // Only meaningful with 2+ runs per alert - with 1 run there's nothing to
  // be "consistent" across (it's trivially always 1/1).
  const nRuns = alertTable[0]?.ranks.length ?? 1

  return (
    <>
      <SectionLabel>Severity rank distribution (all runs)</SectionLabel>
      <div className="chart-box">
        <BarChart width={600} height={240} data={distData}>
          <CartesianGrid strokeDasharray="3 3" stroke="#27354a" />
          <XAxis dataKey="rank" stroke="#8b949e" />
          <YAxis stroke="#8b949e" allowDecimals={false} />
          <Tooltip {...TOOLTIP_STYLE} />
          <Bar dataKey="count" fill={SEVERITY_COLORS[1]} name="# judgments" />
        </BarChart>
      </div>

      {showJudge ? (
        <MetricGrid>
          <MetricCard label="Alerts Ranked" value={stats.total_alerts} accent="blue" />
          {nRuns > 1 && (
            <MetricCard
              label={`Consistent (across ${nRuns} runs)`}
              value={`${stats.consistent_count}/${stats.total_alerts}`}
              accent="green"
            />
          )}
          <MetricCard label="Avg Judge Score" value={stats.avg_judge != null ? stats.avg_judge.toFixed(2) : '-'} accent="purple" />
          <MetricCard label="Judge Model" value={runJudge ? judgeModel : 'Skipped'} accent="red" />
        </MetricGrid>
      ) : (
        // JevK5 results: just one or two small numbers left, so they go in
        // compact chips instead of full-width metric boxes.
        <div className="stat-chips">
          <span className="stat-chip">Alerts ranked: <b>{stats.total_alerts}</b></span>
          {nRuns > 1 && (
            <span className="stat-chip">
              Consistent ({nRuns} runs): <b>{stats.consistent_count}/{stats.total_alerts}</b>
            </span>
          )}
        </div>
      )}

      <SectionLabel>Per-alert ranking</SectionLabel>
      <AlertTable rows={alertTable} showJudge={showJudge} />

      {correlation !== null ? (
        <CorrelationSection correlation={correlation} />
      ) : (
        runCorrelation &&
        (alertCount ?? 0) <= 1 && (
          <>
            <SectionLabel>Combined / correlated alert groups</SectionLabel>
            <Callout kind="info">
              Needs 2 or more alerts in the batch to look for - skipped for this single-alert run.
            </Callout>
          </>
        )
      )}
    </>
  )
}

export function AlertSharedContext({ runs }: { runs: RunDetail[] }) {
  const ruleDocBlock = runs[0]?.rule_doc_block ?? ''
  const retrieved = runs[0]?.retrieved_context ?? ''
  const chunks = retrieved
    .slice(0, 4000)
    .split('<<<CHUNK_BREAK>>>')
    .map((c) => c.trim())
    .filter(Boolean)

  return (
    <>
      {ruleDocBlock ? (
        <RuleCard title="Rule documentation used (exact sid lookup, not RAG-retrieved)" body={ruleDocBlock} accent="blue" />
      ) : (
        <p className="small-muted">
          No rule documentation entry found for this alert's sid - model relied on alert data + retrieved context
          only.
        </p>
      )}
      {chunks.length > 0 && (
        <RuleCard
          title={`NIST/ISO context retrieved (${chunks.length} chunks, same for all runs)`}
          body={chunks.map((c, i) => `(${i + 1}) ${c}`).join('\n\n')}
          accent="green"
        />
      )}
    </>
  )
}

export function RunDetailCard({ index, run, showJudge = true }: { index: number; run: RunDetail; showJudge?: boolean }) {
  const rank = run.model_severity_rank
  return (
    <div className="run-card">
      <div className="run-card-head">
        {SEVERITY_ICONS[rank] ?? ''} Run {index} — {rank}
        {showJudge && <> · judge score {run.judge_score != null ? run.judge_score.toFixed(2) : '-'}</>}
      </div>
      <p style={{ marginTop: 10, marginBottom: 10 }}>{run.model_justification || '(no justification returned)'}</p>
      {run.model_choice_probabilities && (
        <div style={{ marginBottom: 10 }}>
          <p className="small-muted" style={{ marginBottom: 6 }}>
            JevK5 confidence: {run.model_confidence != null ? (run.model_confidence * 100).toFixed(1) + '%' : '-'}
          </p>
          {Object.entries(run.model_choice_probabilities)
            .sort(([a], [b]) => Number(a) - Number(b))
            .map(([optRank, prob]) => (
              <div key={optRank} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
                <span style={{ width: 54, fontSize: 12 }}>{SEVERITY_ICONS[Number(optRank)] ?? ''} rank {optRank}</span>
                <div style={{ flex: 1, background: 'rgba(255,255,255,0.08)', borderRadius: 4, height: 8 }}>
                  <div
                    style={{
                      width: `${(prob * 100).toFixed(1)}%`,
                      background: SEVERITY_COLORS[Number(optRank)],
                      height: 8,
                      borderRadius: 4,
                    }}
                  />
                </div>
                <span style={{ width: 46, fontSize: 12, textAlign: 'right' }}>{(prob * 100).toFixed(1)}%</span>
              </div>
            ))}
        </div>
      )}
      {showJudge && run.mismatch_with_snort && run.mismatch_justification && (
        <Callout kind="warn" style={{ marginBottom: 10 }}>
          ⚠️ Disagrees with reported priority
          {run.expected_new_rank_range ? ` (reported priority implies rank ${run.expected_new_rank_range[0]}-${run.expected_new_rank_range[1]})` : ''}:{' '}
          {run.mismatch_justification}
        </Callout>
      )}
      {showJudge && run.judge_reasoning && (
        <p className="small-muted" style={{ marginTop: 10 }}>
          🧑⚖️ Judge reasoning: {run.judge_reasoning}
        </p>
      )}
    </div>
  )
}

export function ReasoningView({ processed, showJudge = true }: { processed: ProcessedAlert[]; showJudge?: boolean }) {
  return (
    <div style={{ marginTop: 18 }}>
      {processed.map((item, i) => {
        const alert = item.alert_entry.alert ?? {}
        const majority = modeRank(item.ranks)
        const tag = item.consistent ? 'consistent' : 'varied across runs'
        return (
          <Expander
            key={i}
            title={`${SEVERITY_ICONS[majority] ?? ''} Alert ${item.alert_entry.alert_id} — ${alert.alert_message ?? '(no message)'} · ranks [${item.ranks.join(', ')}] (${tag})`}
          >
            <AlertSharedContext runs={item.runs} />
            <SectionLabel>Run-by-run detail</SectionLabel>
            {item.runs.map((r, ri) => (
              <RunDetailCard key={ri} index={ri + 1} run={r} showJudge={showJudge} />
            ))}
          </Expander>
        )
      })}
    </div>
  )
}

export function ReportView({ markdown, filename }: { markdown: string; filename: string }) {
  return (
    <>
      <button style={{ marginTop: 16 }} onClick={() => downloadBlob(filename, markdown, 'text/markdown')}>
        ⬇ Download full report (.md)
      </button>
      <div className="markdown-body" style={{ marginTop: 14 }}>
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>
      </div>
    </>
  )
}

function timingStageTotals(processed: ProcessedAlert[]): Record<string, number> {
  const totals: Record<string, number> = {}
  for (const item of processed) {
    const t = item.timings
    if (t.retrieval) totals['rag_retrieval'] = (totals['rag_retrieval'] ?? 0) + t.retrieval.duration_sec
    for (const stageList of t.runs) {
      for (const s of stageList) totals[s.stage] = (totals[s.stage] ?? 0) + s.duration_sec
    }
  }
  return totals
}

function correlationTimingTotal(correlation: CorrelationResult | null): number {
  if (!correlation?.timings) return 0
  return correlation.timings.reduce((acc, t) => acc + t.duration_sec, 0)
}

function mergeCorrelationIntoTotals(totals: Record<string, number>, correlation: CorrelationResult | null) {
  for (const t of correlation?.timings ?? []) totals[t.stage] = (totals[t.stage] ?? 0) + t.duration_sec
  return totals
}

/** Ollama reports model load / prefill / decode for each call; JevK5 (a
 * decision readout, not text generation) reports none of them, so those
 * columns only appear when at least one attempt actually has them. */
function hasOllamaBreakdown(a: TimingAttempt): boolean {
  return !!a.model_load_sec || a.prompt_tokens != null || a.prompt_eval_sec != null || a.response_eval_sec != null
}

function AttemptsTable({ attempts }: { attempts: TimingAttempt[] }) {
  const hasBreakdown = attempts.some(hasOllamaBreakdown)
  const hasRound = attempts.some((a) => a.round != null)
  const hasKaggle = attempts.some((a) => a.kaggle_sec != null)
  const hasNetwork = attempts.some((a) => a.network_sec != null)
  return (
    <div className="table-scroll">
      <table className="data-table">
        <thead>
          <tr>
            {hasRound && <th>Round</th>}
            <th>Attempt</th>
            <th>Start</th>
            <th>End</th>
            <th>Duration</th>
            {hasKaggle && <th style={{ color: KAGGLE_COLOR }}>Kaggle GPU</th>}
            {hasNetwork && <th style={{ color: NETWORK_COLOR }}>Network</th>}
            {hasKaggle && <th>{hasNetwork ? 'Local' : 'Local + network'}</th>}
            {hasBreakdown && (
              <>
                <th>Model load</th>
                <th>Prompt tokens</th>
                <th>Reading prompt (prefill)</th>
                <th>Generating answer (decode)</th>
              </>
            )}
            <th>Outcome</th>
          </tr>
        </thead>
        <tbody>
          {attempts.map((a, i) => (
            <tr key={i}>
              {hasRound && <td>{a.round ?? '-'}</td>}
              <td>{a.attempt}</td>
              <td>{a.start_ts}</td>
              <td>{a.end_ts}</td>
              <td>{a.kaggle_sec != null ? formatDurationPrecise(a.duration_sec) : formatDuration(a.duration_sec)}</td>
              {hasKaggle && <td style={{ color: KAGGLE_COLOR }}>{a.kaggle_sec != null ? formatDurationPrecise(a.kaggle_sec) : '-'}</td>}
              {hasNetwork && <td style={{ color: NETWORK_COLOR }}>{a.network_sec != null ? formatDurationPrecise(a.network_sec) : '-'}</td>}
              {hasKaggle && <td>{a.local_sec != null ? formatDurationPrecise(a.local_sec) : '-'}</td>}
              {hasBreakdown && (
                <>
                  <td>{a.model_load_sec ? formatDuration(a.model_load_sec) : '-'}</td>
                  <td>{a.prompt_tokens != null ? String(a.prompt_tokens) : '-'}</td>
                  <td>{a.prompt_eval_sec != null ? formatDuration(a.prompt_eval_sec) : '-'}</td>
                  <td>{a.response_eval_sec != null ? formatDuration(a.response_eval_sec) : '-'}</td>
                </>
              )}
              <td>{a.outcome}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function StageTable({ stageList }: { stageList: TimingStage[] }) {
  return (
    <>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>Stage</th>
              <th>Start</th>
              <th>End</th>
              <th>Duration</th>
            </tr>
          </thead>
          <tbody>
            {stageList.map((s, si) => (
              <React.Fragment key={si}>
                <tr>
                  <td>{STAGE_LABELS[s.stage] ?? s.stage}</td>
                  <td>{s.start_ts}</td>
                  <td>{s.end_ts}</td>
                  <td>{s.kaggle_sec != null ? formatDurationPrecise(s.duration_sec) : formatDuration(s.duration_sec)}</td>
                </tr>
                {s.kaggle_sec != null && (
                  <>
                    <tr className="timing-subrow">
                      <td style={{ color: KAGGLE_COLOR }}>↳ Kaggle GPU (JevK5)</td>
                      <td />
                      <td />
                      <td style={{ color: KAGGLE_COLOR }}>{formatDurationPrecise(s.kaggle_sec)}</td>
                    </tr>
                    {s.network_sec != null && (
                      <tr className="timing-subrow">
                        <td style={{ color: NETWORK_COLOR }}>↳ Network (internet + tunnel)</td>
                        <td />
                        <td />
                        <td style={{ color: NETWORK_COLOR }}>{formatDurationPrecise(s.network_sec)}</td>
                      </tr>
                    )}
                    <tr className="timing-subrow">
                      <td>{s.network_sec != null ? '↳ Local system' : '↳ Local system + network'}</td>
                      <td />
                      <td />
                      <td>{formatDurationPrecise(s.local_sec ?? 0)}</td>
                    </tr>
                  </>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {stageList.map((s, si) =>
        s.attempts && s.attempts.length > 0 ? (
          <div key={si} style={{ marginTop: 10 }}>
            <p className="small-muted">
              ↳ {STAGE_LABELS[s.stage] ?? s.stage} — {s.attempts.length} attempt(s)
            </p>
            <AttemptsTable attempts={s.attempts} />
          </div>
        ) : null,
      )}
    </>
  )
}

export function AlertTimingDetail({ item }: { item: ProcessedAlert }) {
  const t = item.timings
  return (
    <>
      <p className="small-muted">
        ⏱️ Alert span: {t.alert_start_ts} → {t.alert_end_ts} (total {formatDuration(t.alert_duration_sec)})
      </p>
      {t.retrieval && (
        <p className="small-muted">
          🔍 RAG retrieval: {t.retrieval.start_ts} → {t.retrieval.end_ts} ({formatDuration(t.retrieval.duration_sec)}) -
          shared by all {t.runs.length} run(s) below
        </p>
      )}
      {t.runs.map((stageList, ri) =>
        stageList.length === 0 ? null : (
          <div key={ri} style={{ marginTop: ri > 0 ? 16 : 0 }}>
            <b>Run {ri + 1}</b>
            <StageTable stageList={stageList} />
          </div>
        ),
      )}
      {t.runs.some((r) => r.some((s) => (s.attempts ?? []).some(hasOllamaBreakdown))) && (
      <p className="small-muted" style={{ marginTop: 10 }}>
        "Reading prompt" = time Ollama spent processing the input (prefill); "Generating answer" = time spent
        producing the response (decode) - straight from Ollama's own response metadata, not estimated. "Model
        load" only shows up when Ollama had to load the model fresh (usually just the very first call).
      </p>
      )}
      {t.runs.some((r) => r.some((s) => s.kaggle_sec != null)) && (
        <p className="small-muted">
          <span style={{ color: KAGGLE_COLOR }}>Kaggle GPU</span> = time the request spent on Kaggle (JevK5 compute +
          waiting for the model), as reported by the Kaggle server.{' '}
          <span style={{ color: NETWORK_COLOR }}>Network</span> = the trip to Kaggle and back over the internet and the
          ngrok tunnel (HTTP round trip minus the Kaggle time). "Local system" = the rest of the call on this machine
          (building the request, reading the reply). Older results without a network figure show "Local system +
          network" combined.
        </p>
      )}
    </>
  )
}

export function CorrelationTimingDetail({ correlation }: { correlation: CorrelationResult | null }) {
  const timings = correlation?.timings ?? []
  if (timings.length === 0) return null
  return <StageTable stageList={timings} />
}

export function TimingView({
  processed,
  correlation,
  timingText,
  filename,
}: {
  processed: ProcessedAlert[]
  correlation: CorrelationResult | null
  timingText: string
  filename: string
}) {
  const alertDurations = processed.map((p) => p.timings.alert_duration_sec ?? 0)
  const corrTotal = correlationTimingTotal(correlation)
  const totalDuration = alertDurations.reduce((a, b) => a + b, 0) + corrTotal
  const avgDuration = processed.length ? alertDurations.reduce((a, b) => a + b, 0) / processed.length : 0
  const totals = mergeCorrelationIntoTotals(timingStageTotals(processed), correlation)

  const kaggleSplit = kaggleSplitTotals(processed)
  const r2 = (n: number) => Math.round(n * 100) / 100
  const hasNetwork = kaggleSplit?.network != null
  // Only the ranking call has a Kaggle / network / local split. Every other
  // stage (RAG retrieval, rule doc lookup, ...) gets a single plain "Time"
  // bar, and null (not 0) for the split keys so the tooltip leaves them out.
  const chartData = STAGE_ORDER.filter((s) => totals[s] != null).map((s) => {
    const seconds = r2(totals[s])
    if (s === 'ranking_llm_call' && kaggleSplit) {
      const kaggle = r2(kaggleSplit.kaggle)
      const network = hasNetwork ? r2(kaggleSplit.network ?? 0) : null
      return {
        stage: STAGE_LABELS[s], seconds, kaggle, network,
        local: r2(Math.max(seconds - kaggle - (network ?? 0), 0)),
        other: null, splitLabel: seconds, otherLabel: null,
      }
    }
    return {
      stage: STAGE_LABELS[s], seconds, kaggle: null, network: null, local: null,
      other: seconds, splitLabel: null, otherLabel: seconds,
    }
  })

  return (
    <>
      <SectionLabel>Time spent per stage (summed across all alerts & runs)</SectionLabel>
      <div className="chart-box">
        <BarChart
          width={700}
          height={Math.max(160, chartData.length * 40)}
          data={chartData}
          layout="vertical"
          margin={{ top: 5, right: 50, bottom: 5, left: 5 }}
        >
          <CartesianGrid strokeDasharray="3 3" stroke="#27354a" />
          <XAxis type="number" stroke="#8b949e" />
          <YAxis type="category" dataKey="stage" width={220} stroke="#8b949e" />
          <Tooltip {...TOOLTIP_STYLE} formatter={(v: number, name: string) => [`${v}s`, name]} />
          {kaggleSplit && <Bar dataKey="kaggle" stackId="t" name="Kaggle GPU (JevK5)" fill={KAGGLE_COLOR} />}
          {hasNetwork && <Bar dataKey="network" stackId="t" name="Network (internet + tunnel)" fill={NETWORK_COLOR} />}
          {kaggleSplit && (
            <Bar dataKey="local" stackId="t" name={hasNetwork ? 'Local system' : 'Local system + network'} fill={LOCAL_COLOR}>
              <LabelList dataKey="splitLabel" position="right" formatter={(v: number) => `${v}s`} fill="#c9d1d9" fontSize={12} />
            </Bar>
          )}
          <Bar
            dataKey="other"
            stackId="t"
            name={kaggleSplit ? 'Time' : 'Seconds'}
            fill={kaggleSplit ? OTHER_STAGE_COLOR : LOCAL_COLOR}
            legendType={kaggleSplit ? 'none' : undefined}
          >
            <LabelList dataKey="otherLabel" position="right" formatter={(v: number) => `${v}s`} fill="#c9d1d9" fontSize={12} />
          </Bar>
          {kaggleSplit && <Legend wrapperStyle={{ fontSize: 12 }} />}
        </BarChart>
      </div>

      <MetricGrid>
        <MetricCard label="Total batch time" value={formatDuration(totalDuration)} accent="blue" />
        <MetricCard label="Avg time / alert" value={formatDuration(avgDuration)} accent="purple" />
        <MetricCard label="Alerts timed" value={processed.length} accent="green" />
        {kaggleSplit && <MetricCard label="Kaggle GPU time (JevK5)" value={formatDurationPrecise(kaggleSplit.kaggle)} accent={KAGGLE_COLOR} />}
        {kaggleSplit && (
          <MetricCard
            label="Local + network time"
            accent="orange"
            value={
              kaggleSplit.network == null ? (
                formatDurationPrecise(kaggleSplit.local)
              ) : (
                <>
                  {formatDurationPrecise(r2(kaggleSplit.local) + r2(kaggleSplit.network))}
                  <div className="metric-split">
                    <span style={{ color: NETWORK_COLOR }}>● Network: {formatDurationPrecise(r2(kaggleSplit.network))}</span>
                    <span style={{ color: LOCAL_COLOR }}>● Local: {formatDurationPrecise(r2(kaggleSplit.local))}</span>
                  </div>
                </>
              )
            }
          />
        )}
        <MetricCard
          label="Combined/correlated check"
          value={correlation !== null ? formatDuration(corrTotal) : 'Skipped'}
          accent="red"
        />
      </MetricGrid>

      {correlation?.timings && correlation.timings.length > 0 && (
        <>
          <SectionLabel>Combined/correlated alert check timing</SectionLabel>
          <Expander title={`Combined/correlated alert check  ⏱️ ${formatDuration(corrTotal)}`}>
            <CorrelationTimingDetail correlation={correlation} />
          </Expander>
        </>
      )}

      <SectionLabel>Per-alert timing detail</SectionLabel>
      {processed.map((item, i) => {
        const alert = item.alert_entry.alert ?? {}
        return (
          <Expander key={i} title={`Alert ${item.alert_entry.alert_id} — ${alert.alert_message ?? ''} ⏱️ ${formatDuration(item.timings.alert_duration_sec)}`}>
            <AlertTimingDetail item={item} />
          </Expander>
        )
      })}

      <div style={{ marginTop: 10 }}>
        <button onClick={() => downloadBlob(filename, timingText, 'text/plain')}>⬇ Download full timing report (.txt)</button>
      </div>
    </>
  )
}
