import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import type { AlertEntry, MetaInfo } from '../api/types'
import { AlertCountField, useAlertCount } from './FileSelector'
import { Callout, Expander, ProgressBar, Tabs } from './Common'
import { AlertTypeAnalysis } from './AlertTypeAnalysis'
import { EventClassification } from './EventClassification'
import { TopSignatures } from './TopSignatures'
import { IsoCompliance } from './IsoCompliance'
import { RankingOverview, ReasoningView, ReportView, TimingView } from './RankingShared'

// Ranking-only models: no judge / mismatch / correlation for them.
const EXTRAS_UNSUPPORTED_MODELS = new Set(['jevk5-gguf'])

export function SingleModelPanel({
  entries,
  autoRunLimit,
  models,
  meta,
  onBusyChange,
  collapseSignal,
  onModelChange,
  isoScoreLabel = 'ISO control score',
}: {
  entries: AlertEntry[]
  autoRunLimit: number
  models: string[]
  meta: MetaInfo | undefined
  onBusyChange: (busy: boolean) => void
  collapseSignal?: number
  onModelChange?: (model: string) => void
  /** Label of the ISO average in the Compliance tab ("Device ISO control score" in the Devices window). */
  isoScoreLabel?: string
}) {
  const [model, setModel] = useState(models[0])

  useEffect(() => {
    onModelChange?.(model)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model])
  const [runJudge, setRunJudge] = useState(false)
  const [runMismatch, setRunMismatch] = useState(false)
  const [runCorrelation, setRunCorrelation] = useState(false)
  // JevK5 only picks a severity rank - it can't write the text the judge,
  // mismatch justification and correlation checks need, so those are greyed
  // out and sent as off while it's selected (the user's ticks come back when
  // switching to another model).
  const extrasDisabled = EXTRAS_UNSUPPORTED_MODELS.has(model)
  const judgeOn = runJudge && !extrasDisabled
  const mismatchOn = runMismatch && !extrasDisabled
  const correlationOn = runCorrelation && !extrasDisabled
  // Raw string while editing, not a number - see FileSelector.tsx's
  // AutoRunLimitConfirm for why a controlled number input coerced through
  // Number() on every keystroke breaks.
  const [repeatsText, setRepeatsText] = useState('1')
  const repeats = Math.max(1, Math.trunc(Number(repeatsText)) || 1)
  const [jobId, setJobId] = useState<string | null>(null)
  const alertCount = useAlertCount(entries.length, autoRunLimit)
  const [tab, setTab] = useState('ranking')
  // The exact alerts sent with the last run, so the classification tab
  // counts the same alerts the other tabs show.
  const [ranEntries, setRanEntries] = useState<AlertEntry[]>([])

  const start = useMutation({
    mutationFn: () => {
      const runEntries = entries.slice(0, alertCount.count)
      setRanEntries(runEntries)
      return api.runRanking({
        entries: runEntries, model, run_judge: judgeOn, run_mismatch: mismatchOn, run_correlation: correlationOn, repeats,
      })
    },
    onSuccess: (r) => setJobId(r.job_id),
  })

  const { data: job } = useQuery({
    queryKey: ['ranking-job', jobId],
    queryFn: () => api.rankingJob(jobId!),
    enabled: !!jobId,
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 1500 : false),
  })

  useEffect(() => {
    onBusyChange(job?.status === 'running' || start.isPending)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.status, start.isPending])

  const result = job?.status === 'done' ? job.result : null

  // JevK5 results: no judge or mismatch justification ever runs for that
  // model, so their boxes, columns and lines are hidden.
  const rankOnlyResult = !!result && EXTRAS_UNSUPPORTED_MODELS.has(result.model ?? model)

  return (
    <div>
      <Expander title="⚙️ Ranking options" defaultOpen collapseSignal={collapseSignal}>
        <div className="options-card">
          <div className="opt-row">
            <div className="opt-checks">
              <span className="field-label">Optional extra checks</span>
              <div
                className={`checkbox-group ${extrasDisabled ? 'disabled' : ''}`}
                title={extrasDisabled ? `Not available for ${model} - it only picks a severity rank and doesn't write text.` : undefined}
              >
                <label className={`toggle-chip ${judgeOn ? 'checked' : ''} ${extrasDisabled ? 'disabled' : ''}`}>
                  <input type="checkbox" checked={judgeOn} disabled={extrasDisabled} onChange={(e) => setRunJudge(e.target.checked)} />
                  <span className="chip-dot" /> Judge LLM
                </label>
                <label className={`toggle-chip ${mismatchOn ? 'checked' : ''} ${extrasDisabled ? 'disabled' : ''}`}>
                  <input type="checkbox" checked={mismatchOn} disabled={extrasDisabled} onChange={(e) => setRunMismatch(e.target.checked)} />
                  <span className="chip-dot" /> Mismatch justification
                </label>
                <label className={`toggle-chip ${correlationOn ? 'checked' : ''} ${extrasDisabled ? 'disabled' : ''}`}>
                  <input type="checkbox" checked={correlationOn} disabled={extrasDisabled} onChange={(e) => setRunCorrelation(e.target.checked)} />
                  <span className="chip-dot" /> Combined/correlated analysis
                </label>
              </div>
              {extrasDisabled && (
                <span className="small-muted extras-note">Not available for {model}: it only picks a severity rank and doesn't write text.</span>
              )}
            </div>
            <AlertCountField total={entries.length} text={alertCount.text} setText={alertCount.setText} />
            <label title="How many times to re-rank each alert, to check consistency. Each run is a separate LLM call, so more runs take proportionally longer.">
              <span className="field-label">Runs per alert</span>
              <input type="number" min={1} value={repeatsText} onChange={(e) => setRepeatsText(e.target.value)} style={{ width: 80 }} />
            </label>
            <label>
              <span className="field-label">Ranking model</span>
              <select value={model} onChange={(e) => setModel(e.target.value)}>
                {models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>
            <button className="btn-primary" onClick={() => start.mutate()} disabled={job?.status === 'running' || start.isPending}>
              ▶ Run ranking
            </button>
          </div>
        </div>
      </Expander>

      {job?.status === 'running' && (
        <ProgressBar current={job.progress.current} total={job.progress.total} label={`⏳ ${job.progress.message}`} />
      )}
      {job?.status === 'error' && <Callout kind="error">{job.error}</Callout>}

      {!result ? null : (
        <>
          <Tabs
            active={tab}
            onChange={setTab}
            tabs={[
              { key: 'ranking', label: '📋 Ranking' },
              { key: 'reasoning', label: '🧠 Reasoning' },
              { key: 'report', label: '📄 Report & Material' },
              { key: 'timing', label: '⏱️ Timing' },
              { key: 'analysis', label: '🧩 Analysis' },
              { key: 'classification', label: '🥧 Event Classification' },
              { key: 'signatures', label: '📊 Top Signatures' },
              { key: 'iso', label: '🛡️ Compliance (ISO · NIST)' },
            ]}
          />
          {tab === 'ranking' && (
            <RankingOverview
              stats={result.stats}
              alertTable={result.alert_table}
              correlation={result.correlation}
              judgeModel={meta?.judge_model ?? 'gemma2:2b'}
              runJudge={runJudge && !EXTRAS_UNSUPPORTED_MODELS.has(result.model ?? model)}
              runCorrelation={runCorrelation && !EXTRAS_UNSUPPORTED_MODELS.has(result.model ?? model)}
              alertCount={entries.length}
              showJudge={!rankOnlyResult}
            />
          )}
          {tab === 'reasoning' && <ReasoningView processed={result.processed} showJudge={!rankOnlyResult} />}
          {tab === 'report' && (
            <ReportView markdown={result.report_markdown} filename={`alerts_report_${model.replace(':', '_')}.md`} />
          )}
          {tab === 'analysis' && <AlertTypeAnalysis
              columns={[{ label: result.model ?? model, rows: result.alert_table }]}
              filename={`alert_type_analysis_${(result.model ?? model).replace(':', '_')}.xlsx`}
            />}
          {tab === 'classification' && (
            <EventClassification entries={ranEntries} filename="event_classification.pdf" />
          )}
          {tab === 'signatures' && <TopSignatures entries={ranEntries} filename="top_signatures.pdf" />}
          {tab === 'iso' && <IsoCompliance entries={ranEntries} filename="compliance_iso_nist.pdf" scoreLabel={isoScoreLabel} />}
          {tab === 'timing' && (
            <TimingView
              processed={result.processed}
              correlation={result.correlation}
              timingText={result.timing_text}
              filename={`timing_report_${model.replace(':', '_')}.txt`}
            />
          )}
        </>
      )}
    </div>
  )
}
