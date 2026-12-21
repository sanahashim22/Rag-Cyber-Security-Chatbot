import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import type { AlertEntry, IsoControlScore, IsoPrefer, IsoScore } from '../api/types'
import { Callout, SectionLabel } from './Common'

export const ISO_NOTE = 'Indicative score from IDS network evidence only — not an ISO certification assessment.'

export const SCORE_LABEL: Record<string, string> = { '1': 'Followed', '0.5': 'Partially followed', '0': 'Not followed', NA: 'Not applicable' }

export const scoreText = (s: IsoScore) => (s === 'NA' ? 'N/A' : String(s))
const scoreClass = (s: IsoScore) => (s === 'NA' ? 'na' : s === 1 ? 'ok' : s === 0.5 ? 'partial' : 'fail')
export const SOURCE_LABEL: Record<string, string> = {
  rule: 'hand-mapped', model: 'Foundation-Sec', pattern: 'intel.db pattern', class: 'via class', none: '',
}

/** How the controls were found - shared by the tab and its PDF. */
export const isoIntro = (prefer: IsoPrefer) =>
  'Each alert\'s rule is looked up in a one-time mapping of IDS rules to related Annex A controls: ' +
  (prefer === 'model'
    ? 'Foundation-Sec-8B-Instruct\'s per-rule mapping (run on Kaggle) is used first, then the rules hand-mapped by Claude Opus 5.5, '
    : 'rules hand-mapped by Claude Opus 5.5 are used first, then Foundation-Sec-8B-Instruct\'s per-rule mapping (run on Kaggle), ') +
  'then a pattern mapping of every other intel.db rule, and anything else falls back to its class.'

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

export function IsoCompliance({ entries, filename, scoreLabel }: { entries: AlertEntry[]; filename: string; scoreLabel: string }) {
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const [prefer, setPrefer] = useState<IsoPrefer>(() => (localStorage.getItem('iso-prefer') === 'hand' ? 'hand' : 'model'))
  const choose = (p: IsoPrefer) => {
    setPrefer(p)
    localStorage.setItem('iso-prefer', p)
  }

  const { data, error, isLoading } = useQuery({
    queryKey: ['iso-compliance', entries, prefer],
    queryFn: () => api.isoCompliance(entries, prefer),
    staleTime: Infinity,
  })

  const picker = (
    <div className="iso-prefer">
      <span className="small-muted">Use first:</span>
      {(['model', 'hand'] as IsoPrefer[]).map((p) => (
        <label key={p} className={`toggle-chip${prefer === p ? ' checked' : ''}`}>
          <input type="radio" name="iso-prefer" checked={prefer === p} onChange={() => choose(p)} />
          <span className="chip-dot" />
          {p === 'hand' ? 'Hand-mapped (Claude)' : 'Foundation-Sec (Kaggle results)'}
        </label>
      ))}
    </div>
  )

  if (isLoading) return <>{picker}<Callout kind="info">Looking up ISO controls for each alert…</Callout></>
  if (error) return <>{picker}<Callout kind="error">Could not load the ISO assessment: {String(error)}</Callout></>
  if (!data || !data.total) return <Callout kind="info">No alerts to assess.</Callout>
  const bySource = (['rule', 'model', 'pattern', 'class', 'none'] as const)
    .filter((s) => data.sources?.[s])
    .map((s) => `${s === 'none' ? 'not mapped' : SOURCE_LABEL[s]} ${data.sources[s]}`)
    .join(' · ')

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
      {picker}
      <p className="small-muted" style={{ marginTop: 0 }}>
        {isoIntro(prefer)}{' '}
        Score per control: <b>1</b> followed · <b>0.5</b> partially followed · <b>0</b> not followed · <b>N/A</b> not
        applicable. An alert's Following % is the average of its scored controls; N/A and not-mapped alerts are left out
        of the total.
      </p>

      <div className="stat-chips">
        <span className="stat-chip">Alerts assessed: <b>{data.total}</b></span>
        <span className="stat-chip">Scored: <b>{data.scored}</b></span>
        <span className="stat-chip">N/A: <b>{data.na}</b></span>
        <span className="stat-chip">Not mapped: <b>{data.not_mapped}</b></span>
        <span className="stat-chip iso-score-chip">{scoreLabel}: <b>{pctText(data.score)}</b></span>
      </div>
      <p className="small-muted" style={{ margin: '8px 0 0' }}>
        Controls from: {bySource || '—'} (alerts) · Foundation-Sec has mapped <b>{data.rules_model}</b> of the{' '}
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
                  <div className="small-muted">{SOURCE_LABEL[r.source]}{r.source === 'class' ? ` ${r.classification}` : ''}</div>
                </td>
                <td>
                  {r.status === 'not_mapped' ? (
                    <span className="small-muted">Not mapped</span>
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
        <ul className="iso-failed">
          {data.failed_controls.map((c) => (
            <li key={c.control}>
              <span className="iso-badge iso-fail">0</span> <b>{c.control}</b> {c.name}
              <span className="small-muted"> — {c.alerts} alert{c.alerts === 1 ? '' : 's'}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="small-muted" style={{ marginTop: 0 }}>None — no alert showed a control clearly failing.</p>
      )}
      {data.partial_controls.length > 0 && (
        <p className="small-muted">
          Partially followed: {data.partial_controls.map((c) => `${c.control} ${c.name} (${c.alerts})`).join(' · ')}
        </p>
      )}

      <p className="small-muted iso-note">{ISO_NOTE}</p>

      <div style={{ marginTop: 10 }}>
        <button onClick={download} disabled={downloading}>
          {downloading ? 'Preparing…' : '⬇ Download ISO compliance (.pdf)'}
        </button>
        {downloadError && <p className="intel-note error">{downloadError}</p>}
      </div>
    </>
  )
}
