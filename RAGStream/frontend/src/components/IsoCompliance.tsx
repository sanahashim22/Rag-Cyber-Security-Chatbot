import { Fragment, useState } from 'react'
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

/** Status mark for a control's final score: tick followed, dash partial, cross not followed. */
export const STATUS_MARK: Record<string, string> = { '1': '\u2713', '0.5': '\u2013', '0': '\u2717', NA: 'N/A' }
const Mark = ({ s }: { s: IsoScore }) => (
  <span className={`iso-mark iso-${scoreClass(s)}`} title={SCORE_LABEL[String(s)]}>{STATUS_MARK[String(s)]}</span>
)

/** The alerts behind one control (or the N/A alerts), shown when the eye is clicked. */
function DetailBox({ rows, c }: { rows: ReasonRow[]; c?: IsoByControl }) {
  return (
    <div className="iso-detail">
      {c && (
        <div className="small-muted" style={{ marginBottom: 6 }}>
          Followed (1): <b>{c.followed}</b> · Partially (0.5): <b>{c.partial}</b> · Not followed (0): <b>{c.not_followed}</b>
          {' '}· {c.total} alert{c.total === 1 ? '' : 's'}. The same rule seen many times is shown once with a count.
        </div>
      )}
      <table className="data-table iso-table iso-reasons">
        <thead>
          <tr>
            <th>Alert</th>
            <th>Rule</th>
            <th className="num">Alerts</th>
            <th className="num">Score</th>
            <th>Score reason</th>
            <th>Rule description</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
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
  )
}

function EyeButton({ open, onClick }: { open: boolean; onClick: () => void }) {
  return (
    <button type="button" className={`iso-eye${open ? ' open' : ''}`} onClick={onClick}
      title={open ? 'Hide alerts' : 'Show alerts, score reasons and rule descriptions'} aria-expanded={open}>
      {'\u{1F441}'}
    </button>
  )
}

export function IsoCompliance({ entries, filename, scoreLabel }: { entries: AlertEntry[]; filename: string; scoreLabel: string }) {
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const [open, setOpen] = useState<Record<string, boolean>>({})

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
  const byControl = new Map<string, ReasonRow[]>()
  for (const r of reasons) {
    const list = byControl.get(r.control)
    if (list) list.push(r)
    else byControl.set(r.control, [r])
  }
  const naRows = byControl.get('N/A') ?? []
  const toggle = (k: string) => setOpen((o) => ({ ...o, [k]: !o[k] }))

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
        {' '}{STATUS_MARK['1']} followed · {STATUS_MARK['0.5']} partially followed · {STATUS_MARK['0']} not followed.
        {' '}Click {'\u{1F441}'} to see a control's alerts, score reasons and rule descriptions.
      </p>

      {data.by_control.length || naRows.length ? (
        <div className="table-scroll tall" style={{ marginTop: 12 }}>
          <table className="data-table iso-table iso-compact">
            <thead>
              <tr>
                <th>Control</th>
                <th className="center">Status</th>
                <th className="num">Final score</th>
              </tr>
            </thead>
            <tbody>
              {data.by_control.map((c) => (
                <Fragment key={c.control}>
                  <tr>
                    <td className="iso-ctrl">
                      <div className="iso-ctrl-cell">
                        <div><b>{c.control}</b><div className="small-muted">{c.name}</div></div>
                        <EyeButton open={!!open[c.control]} onClick={() => toggle(c.control)} />
                      </div>
                    </td>
                    <td className="center"><Mark s={c.final} /></td>
                    <td className="num"><Badge s={c.final} /></td>
                  </tr>
                  {open[c.control] && (
                    <tr className="iso-detail-row"><td colSpan={3}><DetailBox rows={byControl.get(c.control) ?? []} c={c} /></td></tr>
                  )}
                </Fragment>
              ))}
              {naRows.length > 0 && (
                <>
                  <tr>
                    <td className="iso-ctrl">
                      <div className="iso-ctrl-cell">
                        <div><b>N/A</b><div className="small-muted">{data.na} alert{data.na === 1 ? '' : 's'} with no control (left out of the score)</div></div>
                        <EyeButton open={!!open['N/A']} onClick={() => toggle('N/A')} />
                      </div>
                    </td>
                    <td className="center"><Mark s="NA" /></td>
                    <td className="num"><span className="small-muted">—</span></td>
                  </tr>
                  {open['N/A'] && (
                    <tr className="iso-detail-row"><td colSpan={3}><DetailBox rows={naRows} /></td></tr>
                  )}
                </>
              )}
              <tr className="iso-total">
                <td colSpan={2}>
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

      <div style={{ marginTop: 10 }}>
        <button onClick={download} disabled={downloading}>
          {downloading ? 'Preparing…' : '⬇ Download ISO compliance (.pdf)'}
        </button>
        {downloadError && <p className="intel-note error">{downloadError}</p>}
      </div>
    </>
  )
}
