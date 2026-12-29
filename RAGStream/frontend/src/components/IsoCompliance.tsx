import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import type { AlertEntry, IsoByControl, IsoControlAlert, IsoResult, IsoScore } from '../api/types'
import { Callout, SectionLabel } from './Common'


export const SCORE_LABEL: Record<string, string> = { '1': 'Followed', '0.5': 'Partially followed', '0': 'Not followed', NA: 'Not applicable' }

export const scoreText = (s: IsoScore) => (s === 'NA' ? 'N/A' : String(s))
const scoreClass = (s: IsoScore) => (s === 'NA' ? 'na' : s === 1 ? 'ok' : s === 0.5 ? 'partial' : 'fail')
/** How the controls were found - shared by the tab and its PDF. */
export const ISO_INTRO =
  'Each alert\'s rule is looked up in a one-time mapping of IDS rules to related Annex A controls, made rule by rule by ' +
  'Foundation-Sec-8B-Instruct (run on Kaggle). A rule it has not mapped yet is shown as not mapped and left out of the total.'
/** How the per-control and device scores are worked out - shared by the tab and its PDF. */
export const ISO_METHOD =
  'Score per alert: 1 followed, 0.5 partially followed, 0 not followed, N/A not applicable. A control\'s final score is the ' +
  'score most of its alerts gave (a tie goes to the lower score). The device score is the average of all controls\' final ' +
  'scores; N/A and not-mapped alerts are left out.'

export const pctText = (v: number | null) => (v == null ? '—' : `${v.toFixed(1)}%`)

/** Same rule repeated in many alerts -> one line with a count. */
export interface RuleGroup { message: string; rule: string; score: IsoScore; count: number }
export function groupByRule(alerts: IsoControlAlert[]): RuleGroup[] {
  const m = new Map<string, RuleGroup>()
  for (const a of alerts) {
    const k = `${a.rule}|${a.score}`
    const g = m.get(k)
    if (g) g.count += a.count
    else m.set(k, { message: a.message, rule: a.rule, score: a.score, count: a.count })
  }
  return [...m.values()].sort((a, b) => b.count - a.count)
}

/** One row per alert per control, with Foundation-Sec's reason (N/A alerts at the end). */
export interface ReasonRow { control: string; name: string; message: string; rule: string; score: IsoScore; reason: string; count: number; description: string }
export function reasonRows(data: IsoResult): ReasonRow[] {
  const out: ReasonRow[] = []
  const seen = new Map<string, ReasonRow>()
  const add = (control: string, name: string, a: { message: string; rule: string; score: IsoScore; reason: string; count: number }) => {
    const k = `${control}|${a.rule}|${a.score}|${a.reason}`
    const prev = seen.get(k)
    if (prev) prev.count += a.count
    else {
      const row = { control, name, message: a.message, rule: a.rule, score: a.score, reason: a.reason, count: a.count,
        description: data.descriptions?.[a.rule] ?? '' }
      seen.set(k, row)
      out.push(row)
    }
  }
  for (const c of data.by_control) for (const a of c.alerts) add(c.control, c.name, a)
  for (const r of data.rows) {
    if (r.status !== 'na') continue
    add('N/A', '', { message: r.message, rule: r.rule, score: 'NA', reason: r.controls[0]?.reason ?? '', count: 1 })
  }
  return out
}

const Badge = ({ s }: { s: IsoScore }) => <span className={`iso-badge iso-${scoreClass(s)}`}>{scoreText(s)}</span>

function RuleLine({ g }: { g: RuleGroup }) {
  return (
    <div className="iso-rule-line">
      <Badge s={g.score} /> <span>{g.message}</span> <span className="iso-rule">{g.rule}</span>
      {g.count > 1 && <span className="small-muted"> ×{g.count}</span>}
    </div>
  )
}

/** Short lists are shown in the cell; longer ones in a dropdown. */
function AlertsCell({ c }: { c: IsoByControl }) {
  const groups = groupByRule(c.alerts)
  if (groups.length <= 3) return <>{groups.map((g) => <RuleLine key={`${g.rule}|${g.score}`} g={g} />)}</>
  return (
    <details className="iso-dropdown">
      <summary>
        {c.total} alert{c.total === 1 ? '' : 's'} · {groups.length} rules
      </summary>
      <div className="iso-dropdown-list">
        {groups.map((g) => <RuleLine key={`${g.rule}|${g.score}`} g={g} />)}
      </div>
    </details>
  )
}

const Count = ({ n, kind }: { n: number; kind: string }) =>
  n ? <span className={`iso-count iso-${kind}`}>{n}</span> : <span className="small-muted">0</span>

export function IsoCompliance({ entries, filename, scoreLabel }: { entries: AlertEntry[]; filename: string; scoreLabel: string }) {
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)

  const { data, error, isLoading } = useQuery({
    queryKey: ['iso-compliance', entries],
    queryFn: () => api.isoCompliance(entries),
    staleTime: Infinity,
  })

  if (isLoading) return <Callout kind="info">Looking up ISO controls for each alert…</Callout>
  if (error) return <Callout kind="error">Could not load the ISO assessment: {String(error)}</Callout>
  if (!data || !data.total) return <Callout kind="info">No alerts to assess.</Callout>

  const download = async () => {
    setDownloading(true)
    setDownloadError(null)
    try {
      const { isoCompliancePdf } = await import('../pdf/reports')
      isoCompliancePdf(data, scoreLabel, filename)
    } catch (e) {
      setDownloadError(`Download failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setDownloading(false)
    }
  }

  const reasons = reasonRows(data)

  return (
    <>
      <SectionLabel>ISO/IEC 27001:2022 Compliance</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>{ISO_INTRO} {ISO_METHOD}</p>

      <div className="stat-chips">
        <span className="stat-chip">Alerts assessed: <b>{data.total}</b></span>
        <span className="stat-chip">Scored: <b>{data.scored}</b></span>
        <span className="stat-chip">N/A: <b>{data.na}</b></span>
        <span className="stat-chip">Not mapped yet: <b>{data.not_mapped}</b></span>
        <span className="stat-chip">Controls: <b>{data.by_control.length}</b></span>
        <span className="stat-chip iso-score-chip">{scoreLabel}: <b>{pctText(data.score)}</b></span>
      </div>
      <p className="small-muted" style={{ margin: '8px 0 0' }}>
        Foundation-Sec has mapped <b>{data.rules_model}</b> of the{' '}
        {data.rules_total} rule{data.rules_total === 1 ? '' : 's'} in these alerts.
      </p>

      {data.by_control.length ? (
        <div className="table-scroll tall" style={{ marginTop: 12 }}>
          <table className="data-table iso-table">
            <thead>
              <tr>
                <th className="num">#</th>
                <th>Control</th>
                <th className="num">Followed (1)</th>
                <th className="num">Partially (0.5)</th>
                <th className="num">Not followed (0)</th>
                <th>Alerts using this control</th>
                <th className="num">Final score</th>
              </tr>
            </thead>
            <tbody>
              {data.by_control.map((c, i) => (
                <tr key={c.control}>
                  <td className="num row-num">{i + 1}</td>
                  <td className="iso-ctrl"><b>{c.control}</b><div className="small-muted">{c.name}</div></td>
                  <td className="num"><Count n={c.followed} kind="ok" /></td>
                  <td className="num"><Count n={c.partial} kind="partial" /></td>
                  <td className="num"><Count n={c.not_followed} kind="fail" /></td>
                  <td><AlertsCell c={c} /></td>
                  <td className="num"><Badge s={c.final} /></td>
                </tr>
              ))}
              <tr className="iso-total">
                <td />
                <td colSpan={5}>
                  {scoreLabel}{' '}
                  <span className="small-muted">
                    (average of {data.by_control.length} control final score{data.by_control.length === 1 ? '' : 's'})
                  </span>
                </td>
                <td className="num">{pctText(data.score)}</td>
              </tr>
            </tbody>
          </table>
        </div>
      ) : (
        <p className="small-muted">No scored controls — every alert is N/A or not mapped yet.</p>
      )}

      <SectionLabel>What Foundation-Sec said</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>
        Foundation-Sec's reason for each score, per control and alert, and what the rule itself detects (from the rule's own documentation). The same rule seen many times is shown once with a count.
      </p>
      <div className="table-scroll tall" style={{ marginTop: 6 }}>
        <table className="data-table iso-table iso-reasons">
          <thead>
            <tr>
              <th>Control</th>
              <th>Alert</th>
              <th>Rule</th>
              <th className="num">Alerts</th>
              <th className="num">Score</th>
              <th>Foundation-Sec reason</th>
              <th>Rule description</th>
            </tr>
          </thead>
          <tbody>
            {reasons.map((r, i) => (
              <tr key={i}>
                <td className="iso-ctrl"><b>{r.control}</b>{r.name && <div className="small-muted">{r.name}</div>}</td>
                <td className="iso-alert">{r.message}</td>
                <td className="iso-rule">{r.rule}</td>
                <td className="num">{r.count}</td>
                <td className="num"><Badge s={r.score} /></td>
                <td>{r.reason}</td>
                <td className="iso-desc">{r.description || <span className="small-muted">No description in the rule database</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div style={{ marginTop: 10 }}>
        <button onClick={download} disabled={downloading}>
          {downloading ? 'Preparing…' : '⬇ Download ISO compliance (.pdf)'}
        </button>
        {downloadError && <p className="intel-note error">{downloadError}</p>}
      </div>
    </>
  )
}
