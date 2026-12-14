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

// Pie geometry - the labels around it need room on both sides.
const PIE_W = 470
const PIE_H = 340
const PIE_R = 125
const LABEL_GAP = 17 // min vertical distance between two labels on one side
const RAD = Math.PI / 180
// Start at 3 o'clock: slices are largest-first, so the thin ones end up just
// above 3 o'clock, where labels have the most vertical room to spread.
const PIE_START = 0

interface LabelPos {
  edge: [number, number] // point on the slice's outer edge
  elbow: [number, number] // where the leader line bends
  end: [number, number] // where the text starts
  right: boolean
}

/** Places each slice's % label outside the pie, Alert Logic style. Labels
 * of thin neighbouring slices would sit on top of each other, so on each
 * side they're pushed apart to at least LABEL_GAP, keeping their order. */
function layoutLabels(slices: Slice[], total: number): LabelPos[] {
  const cx = PIE_W / 2
  const cy = PIE_H / 2
  let cum = 0
  const raw = slices.map((s, i) => {
    const mid = PIE_START - (360 * (cum + s.value / 2)) / total // same direction as the pie (clockwise)
    cum += s.value
    const cos = Math.cos(-mid * RAD)
    const sin = Math.sin(-mid * RAD)
    return {
      i,
      right: cos >= 0,
      edge: [cx + PIE_R * cos, cy + PIE_R * sin] as [number, number],
      elbow: [cx + (PIE_R + 14) * cos, cy + (PIE_R + 14) * sin] as [number, number],
      y: cy + (PIE_R + 14) * sin,
    }
  })
  const out: LabelPos[] = new Array(slices.length)
  for (const right of [true, false]) {
    const side = raw.filter((r) => r.right === right).sort((a, b) => a.y - b.y)
    // push down, then pull back up if the last one ran off the bottom
    for (let k = 1; k < side.length; k++) side[k].y = Math.max(side[k].y, side[k - 1].y + LABEL_GAP)
    const overflow = side.length ? side[side.length - 1].y - (PIE_H - 8) : 0
    if (overflow > 0) {
      side[side.length - 1].y -= overflow
      for (let k = side.length - 2; k >= 0; k--) side[k].y = Math.min(side[k].y, side[k + 1].y - LABEL_GAP)
    }
    for (const r of side) {
      const x = right ? cx + PIE_R + 30 : cx - PIE_R - 30
      out[r.i] = { edge: r.edge, elbow: [r.elbow[0], r.y], end: [x, r.y], right }
    }
  }
  return out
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
  const labels = layoutLabels(slices, data.total)
  const assignedTotal = data.classes.reduce((n, c) => n + c.assigned, 0)

  const download = async () => {
    setDownloading(true)
    setDownloadError(null)
    try {
      const headers = ['Classification', 'Description', 'Priority', 'Snort', 'Suricata', 'Total', '% of total', 'Rules (events)']
      const rows = data.classes.map((c) => [
        c.short,
        c.description,
        c.priority == null ? '-' : `${c.priority} (${PRIORITY_WORD[c.priority] ?? ''})`,
        c.snort,
        c.suricata,
        c.total,
        pct(c.percent),
        c.rules.map((r) => `${r.engine} ${r.gid}:${r.sid} - ${r.message} (${r.count})`).join('\n'),
      ])
      rows.push(['Total', '', '', data.classes.reduce((n, c) => n + c.snort, 0), data.classes.reduce((n, c) => n + c.suricata, 0), data.total, '100.0%', ''])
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
          <PieChart width={PIE_W} height={PIE_H}>
            <Pie
              data={slices}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              outerRadius={PIE_R}
              startAngle={PIE_START}
              endAngle={PIE_START - 360}
              stroke={CARD_SURFACE}
              strokeWidth={2}
              isAnimationActive={false}
              labelLine={false}
              label={({ index }: { index: number }) => {
                const l = labels[index]
                const s = slices[index]
                if (!l || !s) return null
                return (
                  <g key={`lbl-${s.key}`} className="ec-pie-label">
                    <polyline
                      points={`${l.edge.join(',')} ${l.elbow.join(',')} ${l.end[0] + (l.right ? -4 : 4)},${l.end[1]}`}
                      fill="none"
                      stroke="#768390"
                      strokeWidth={1}
                    />
                    <text x={l.end[0]} y={l.end[1]} dy="0.35em" textAnchor={l.right ? 'start' : 'end'}>
                      {pct(s.percent)}
                    </text>
                  </g>
                )
              }}
            >
              {slices.map((s) => (
                <Cell key={s.key} fill={s.color} />
              ))}
            </Pie>
            <Tooltip content={<SliceTooltip />} />
          </PieChart>
        </div>
        <ul className="ec-legend">
          <li className="ec-legend-head">
            <span />
            <span>Classification</span>
            <span className="ec-legend-count">Events</span>
            <span className="ec-legend-pct">% of total</span>
          </li>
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
              <th className="num">% of total</th>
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
                </tr>
                {open === c.short && (
                  <tr className="ec-rules-row">
                    <td colSpan={7}>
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
