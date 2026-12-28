import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import type { AlertEntry, IsoControlScore, IsoScore } from '../api/types'
import { Callout, SectionLabel } from './Common'


export const SCORE_LABEL: Record<string, string> = { '1': 'Followed', '0.5': 'Partially followed', '0': 'Not followed', NA: 'Not applicable' }

export const scoreText = (s: IsoScore) => (s === 'NA' ? 'N/A' : String(s))
const scoreClass = (s: IsoScore) => (s === 'NA' ? 'na' : s === 1 ? 'ok' : s === 0.5 ? 'partial' : 'fail')
/** How the controls were found - shared by the tab and its PDF. */
export const ISO_INTRO =
  'Each alert\'s rule is looked up in a one-time mapping of IDS rules to related Annex A controls, made rule by rule by ' +
  'Foundation-Sec-8B-Instruct (run on Kaggle). A rule it has not mapped yet is shown as not mapped and left out of the total.'

export const pctText = (v: number | null) => (v == null ? '—' : `${v.toFixed(1)}%`)

function ControlBadge({ c }: { c: IsoControlScore }) {
  return (
    <div className="iso-control" title={c.reason}>
      <span className={`iso-badge iso-${scoreClass(c.score)}`}>{scoreText(c.score)}</span>
      {c.control ? (
        <span>
          <b>{c.control}</b> {c.name}
          <span className="small-muted"> — {c.reason}</span>
        </span>
      ) : (
        <span className="small-muted">{c.reason}</span>
      )}
    </div>
  )
}

/** Control | Name | Alerts - same layout as the PDF's summary tables. */
function ControlTable({ rows, kind }: { rows: { control: string; name: string; alerts: number }[]; kind: 'fail' | 'partial' }) {
  return (
    <div className="table-scroll iso-summary-wrap" style={{ marginTop: 4, marginBottom: 12 }}>
      <table className={`data-table iso-summary iso-summary-${kind}`}>
        <thead>
          <tr>
            <th>Control</th>
            <th>Name</th>
            <th className="num">Alerts</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={c.control}>
              <td className="iso-summary-id">{c.control}</td>
              <td>{c.name}</td>
              <td className="num">{c.alerts}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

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

  return (
    <>
      <SectionLabel>ISO/IEC 27001:2022 Compliance</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>
        {ISO_INTRO}{' '}
        Score per control: <b>1</b> followed · <b>0.5</b> partially followed · <b>0</b> not followed · <b>N/A</b> not
        applicable. An alert's Following % is the average of its scored controls; N/A and not-mapped alerts are left out
        of the total.
      </p>

      <div className="stat-chips">
        <span className="stat-chip">Alerts assessed: <b>{data.total}</b></span>
        <span className="stat-chip">Scored: <b>{data.scored}</b></span>
        <span className="stat-chip">N/A: <b>{data.na}</b></span>
        <span className="stat-chip">Not mapped yet: <b>{data.not_mapped}</b></span>
        <span className="stat-chip iso-score-chip">{scoreLabel}: <b>{pctText(data.score)}</b></span>
      </div>
      <p className="small-muted" style={{ margin: '8px 0 0' }}>
        Foundation-Sec has mapped <b>{data.rules_model}</b> of the{' '}
        {data.rules_total} rule{data.rules_total === 1 ? '' : 's'} in these alerts.
      </p>

      <div className="table-scroll tall" style={{ marginTop: 12 }}>
        <table className="data-table iso-table">
          <thead>
            <tr>
              <th className="num">#</th>
              <th>Alert</th>
              <th>Rule</th>
              <th>Related controls</th>
              <th>Not followed</th>
              <th>Partially followed</th>
              <th className="num">Following %</th>
              <th className="num">Not following %</th>
            </tr>
          </thead>
          <tbody>
            {data.rows.map((r) => (
              <tr key={r.index}>
                <td className="num row-num">{r.index}</td>
                <td className="iso-alert">{r.message}</td>
                <td className="iso-rule">
                  {r.rule}
                </td>
                <td>
                  {r.status === 'not_mapped' ? (
                    <span className="small-muted">Not mapped by Foundation-Sec yet</span>
                  ) : (
                    r.controls.map((c, k) => <ControlBadge key={k} c={c} />)
                  )}
                </td>
                <td>{r.not_followed.join(', ') || <span className="small-muted">—</span>}</td>
                <td>{r.partially_followed.join(', ') || <span className="small-muted">—</span>}</td>
                <td className="num">{r.status === 'scored' ? pctText(r.following) : <span className="small-muted">{r.status === 'na' ? 'N/A' : '—'}</span>}</td>
                <td className="num">{r.status === 'scored' ? pctText(r.not_following) : <span className="small-muted">{r.status === 'na' ? 'N/A' : '—'}</span>}</td>
              </tr>
            ))}
            <tr className="iso-total">
              <td />
              <td colSpan={5}>
                {scoreLabel}{' '}
                <span className="small-muted">(average of {data.scored} scored alert{data.scored === 1 ? '' : 's'})</span>
              </td>
              <td className="num">{pctText(data.score)}</td>
              <td className="num">{pctText(data.not_following)}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <SectionLabel>Controls not followed</SectionLabel>
      {data.failed_controls.length ? (
        <ControlTable rows={data.failed_controls} kind="fail" />
      ) : (
        <p className="small-muted" style={{ marginTop: 0 }}>None — no alert showed a control clearly failing.</p>
      )}
      {data.partial_controls.length > 0 && (
        <>
          <SectionLabel>Controls partially followed</SectionLabel>
          <ControlTable rows={data.partial_controls} kind="partial" />
        </>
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
