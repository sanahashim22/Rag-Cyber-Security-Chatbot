import { Fragment, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Cell, Pie, PieChart, Tooltip } from 'recharts'
import { api, downloadBase64 } from '../api/client'
import type { AlertEntry, ClassificationRow } from '../api/types'
import { SEVERITY_COLORS } from '../constants'
import { Callout, SectionLabel } from './Common'

/** Categorical slots, fixed order, checked for colour-blind separation and
 * contrast against the dark card background. A 9th class and beyond fold
 * into "Other" in the pie (the table still lists every class). */
const SLICE_COLORS = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263']
const OTHER_COLOR = '#768390'
const CARD_SURFACE = '#0f1520'

const SOURCE_LABEL: Record<ClassificationRow['source'], string> = {
  ids: 'From the IDS',
  assigned: 'Assigned by us',
  mixed: 'IDS + assigned by us',
  none: 'No class',
  unknown: 'Not in official list',
}

const pct = (n: number) => `${n.toFixed(1)}%`

const PRIORITY_WORD: Record<number, string> = { 1: 'High', 2: 'Medium', 3: 'Low', 4: 'Very low' }

interface Slice {
  key: string
  name: string
  value: number
  percent: number
  color: string
}

function buildSlices(classes: ClassificationRow[]): Slice[] {
  const top = classes.slice(0, SLICE_COLORS.length)
  const rest = classes.slice(SLICE_COLORS.length)
  const slices: Slice[] = top.map((c, i) => ({
    key: c.short, name: c.short, value: c.total, percent: c.percent, color: SLICE_COLORS[i],
  }))
  if (rest.length) {
    slices.push({
      key: '__other',
      name: `Other (${rest.length} classes)`,
      value: rest.reduce((n, c) => n + c.total, 0),
      percent: Math.round(rest.reduce((n, c) => n + c.percent, 0) * 100) / 100,
      color: OTHER_COLOR,
    })
  }
  return slices
}

function colorFor(index: number) {
  return index < SLICE_COLORS.length ? SLICE_COLORS[index] : OTHER_COLOR
}

function PriorityChip({ priority }: { priority: number | null }) {
  if (priority == null) return <span className="small-muted">—</span>
  return (
    <span className="prio-chip">
      <span className="legend-dot" style={{ background: SEVERITY_COLORS[priority] ?? '#8b949e' }} />
      {priority} · {PRIORITY_WORD[priority] ?? ''}
    </span>
  )
}

function SliceTooltip({ active, payload }: { active?: boolean; payload?: { payload: Slice }[] }) {
  if (!active || !payload?.length) return null
  const s = payload[0].payload
  return (
    <div className="ec-tooltip">
      <div className="ec-tooltip-title">
        <span className="legend-dot" style={{ background: s.color }} /> {s.name}
      </div>
      <div>{s.value} {s.value === 1 ? 'event' : 'events'} · {pct(s.percent)}</div>
    </div>
  )
}

export function EventClassification({ entries, filename }: { entries: AlertEntry[]; filename: string }) {
  const [open, setOpen] = useState<string | null>(null)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)

  const { data, error, isLoading } = useQuery({
    queryKey: ['classification', entries],
    queryFn: () => api.classification(entries),
    staleTime: Infinity,
  })

  if (isLoading) return <Callout kind="info">Counting events per classification…</Callout>
  if (error) return <Callout kind="error">Could not load the classification: {String(error)}</Callout>
  if (!data || !data.total) return <Callout kind="info">No events to classify.</Callout>

  const slices = buildSlices(data.classes)
  const assignedTotal = data.classes.reduce((n, c) => n + c.assigned, 0)

  const download = async () => {
    setDownloading(true)
    setDownloadError(null)
    try {
      const headers = ['Classification', 'Description', 'Priority', 'Snort', 'Suricata', 'Total events', '% of events', 'Source', 'Rules (events)']
      const rows = data.classes.map((c) => [
        c.short,
        c.description,
        c.priority == null ? '-' : `${c.priority} (${PRIORITY_WORD[c.priority] ?? ''})`,
        c.snort,
        c.suricata,
        c.total,
        pct(c.percent),
        SOURCE_LABEL[c.source] + (c.assigned && c.source === 'mixed' ? ` (${c.assigned} assigned)` : ''),
        c.rules.map((r) => `${r.engine} ${r.gid}:${r.sid} - ${r.message} (${r.count})`).join('\n'),
      ])
      rows.push(['Total', '', '', data.classes.reduce((n, c) => n + c.snort, 0), data.classes.reduce((n, c) => n + c.suricata, 0), data.total, '100%', '', ''])
      const { excel_base64 } = await api.tableXlsx({ title: 'Events by Classification', sheet_name: 'Classification', header_groups: [], headers, rows })
      downloadBase64(filename, excel_base64, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    } catch (e) {
      setDownloadError(`Download failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setDownloading(false)
    }
  }

  return (
    <>
      <SectionLabel>Events by Classification</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>
        Each event's class comes from the IDS rule itself (Snort <code>class</code>, Suricata <code>category</code>),
        matched to the official Snort 3 / Suricata classtype list for its short name and default priority.
        {assignedTotal > 0 && (
          <> Snort's built-in rules carry no class; their {assignedTotal} events were <b>assigned a class by us</b>.</>
        )}
      </p>

      <div className="ec-card">
        <div className="ec-pie">
          <PieChart width={300} height={300}>
            <Pie
              data={slices}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              outerRadius={140}
              startAngle={90}
              endAngle={-270}
              stroke={CARD_SURFACE}
              strokeWidth={2}
              isAnimationActive={false}
            >
              {slices.map((s) => (
                <Cell key={s.key} fill={s.color} />
              ))}
            </Pie>
            <Tooltip content={<SliceTooltip />} />
          </PieChart>
        </div>
        <ul className="ec-legend">
          {slices.map((s) => (
            <li key={s.key}>
              <span className="ec-swatch" style={{ background: s.color }} />
              <span className="ec-legend-name">{s.name}</span>
              <span className="ec-legend-count">{s.value}</span>
              <span className="ec-legend-pct">{pct(s.percent)}</span>
            </li>
          ))}
          <li className="ec-legend-total">
            <span className="ec-swatch" style={{ background: 'transparent' }} />
            <span className="ec-legend-name">Total</span>
            <span className="ec-legend-count">{data.total}</span>
            <span className="ec-legend-pct">100.0%</span>
          </li>
        </ul>
      </div>

      <SectionLabel>Classification details</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>Click a row to see the rules behind that class.</p>
      <div className="table-scroll">
        <table className="data-table ec-table">
          <thead>
            <tr>
              <th>Classification</th>
              <th>Description</th>
              <th>Priority</th>
              <th className="num">Snort</th>
              <th className="num">Suricata</th>
              <th className="num">Total</th>
              <th className="num">%</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {data.classes.map((c, i) => (
              <Fragment key={c.short}>
                <tr className="ec-row" onClick={() => setOpen(open === c.short ? null : c.short)}>
                  <td>
                    <span className="ec-caret">{open === c.short ? '▾' : '▸'}</span>
                    <span className="ec-swatch" style={{ background: colorFor(i) }} />
                    <b>{c.short}</b>
                  </td>
                  <td>{c.description}</td>
                  <td><PriorityChip priority={c.priority} /></td>
                  <td className="num">{c.snort || '—'}</td>
                  <td className="num">{c.suricata || '—'}</td>
                  <td className="num"><b>{c.total}</b></td>
                  <td className="num">{pct(c.percent)}</td>
                  <td>
                    <span className={`ec-source ${c.source}`}>{SOURCE_LABEL[c.source]}</span>
                    {c.source === 'mixed' && <div className="small-muted">{c.assigned} of {c.total} assigned by us</div>}
                  </td>
                </tr>
                {open === c.short && (
                  <tr className="ec-rules-row">
                    <td colSpan={8}>
                      <table className="ec-rules">
                        <thead>
                          <tr><th>Engine</th><th>Rule (gid:sid)</th><th>Message</th><th className="num">Events</th><th>Class from</th></tr>
                        </thead>
                        <tbody>
                          {c.rules.map((r) => (
                            <tr key={`${r.engine}:${r.gid}:${r.sid}`}>
                              <td>{r.engine === 'snort' ? 'Snort' : 'Suricata'}</td>
                              <td>{r.gid}:{r.sid}</td>
                              <td>{r.message}</td>
                              <td className="num">{r.count}</td>
                              <td>{r.assigned ? <span title={r.why}>Assigned by us — {r.why}</span> : 'IDS rule'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      <div style={{ marginTop: 10 }}>
        <button onClick={download} disabled={downloading}>
          {downloading ? 'Preparing…' : '⬇ Download classification (.xlsx)'}
        </button>
        {downloadError && <p className="intel-note error">{downloadError}</p>}
      </div>
    </>
  )
}
