import type { AlertTableRow } from '../api/types'
import { SEVERITY_COLORS } from '../constants'
import { SectionLabel } from './Common'
import { downloadBlob } from '../api/client'

/** One column of model results to compare against the actual ranking.
 * Every column's rows must be in the same alert order (they are: each
 * model ranks the same entries list). */
export interface AnalysisColumn {
  label: string
  rows: AlertTableRow[]
}

interface Group {
  name: string
  sid: string
  indexes: number[]
}

function groupAlerts(rows: AlertTableRow[]): Group[] {
  const groups = new Map<string, Group>()
  rows.forEach((r, i) => {
    const name = String(r.alert_message ?? '(no message)')
    const sid = String(r.sid ?? '?')
    const key = `${sid}::${name}`
    if (!groups.has(key)) groups.set(key, { name, sid, indexes: [] })
    groups.get(key)!.indexes.push(i)
  })
  return [...groups.values()].sort((a, b) => b.indexes.length - a.indexes.length || a.name.localeCompare(b.name))
}

/** Counts how many alerts got each rank, most common first. */
function distribution(values: unknown[]): [string, number][] {
  const counts = new Map<string, number>()
  for (const v of values) {
    const k = v == null || v === '' ? '?' : String(v)
    counts.set(k, (counts.get(k) ?? 0) + 1)
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
}

function RankDistribution({ values }: { values: unknown[] }) {
  return (
    <div className="rank-dist">
      {distribution(values).map(([rank, n]) => (
        <span key={rank} className="rank-dist-chip" style={{ borderColor: SEVERITY_COLORS[Number(rank)] ?? 'var(--border-card)' }}>
          <span className="legend-dot" style={{ background: SEVERITY_COLORS[Number(rank)] ?? '#8b949e' }} />
          {n} {n === 1 ? "alert" : "alerts"}: rank {rank}
        </span>
      ))}
    </div>
  )
}

/** The actual ranking can be a plain number (4) or a label with the number
 * at the end ("Low - 4", "Critical - 1") - take that trailing number. */
function actualRankNumber(value: unknown): number | null {
  if (typeof value === 'number') return value
  const m = String(value ?? '').match(/(\d+)\s*$/)
  return m ? Number(m[1]) : null
}

/** "Same" only if every alert in the group got exactly its actual rank. */
function allSame(indexes: number[], base: AlertTableRow[], rows: AlertTableRow[]): boolean {
  return indexes.every((i) => {
    const actual = actualRankNumber(base[i]?.actual_ranking)
    return actual !== null && actual === rows[i]?.majority_rank
  })
}

function MatchBadge({ same }: { same: boolean }) {
  return <span className={`match-badge ${same ? 'same' : 'different'}`}>{same ? 'Same' : 'Different'}</span>
}

function distributionText(values: unknown[]): string {
  return distribution(values)
    .map(([rank, n]) => `${n} ${n === 1 ? 'alert' : 'alerts'}: rank ${rank}`)
    .join('; ')
}

function csvCell(v: unknown): string {
  const s = String(v ?? '')
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

function buildCsv(groups: Group[], base: AlertTableRow[], columns: AnalysisColumn[]): string {
  const multi = columns.length > 1
  const header = [
    'Alert name',
    'SID',
    'Alerts',
    'Actual ranking',
    ...columns.map((c) => (multi ? c.label : `Model ranking (${c.label})`)),
    ...columns.map((c) => (multi ? `Actual vs ${c.label}` : 'Actual vs model')),
  ]
  const lines = [header.map(csvCell).join(',')]
  for (const g of groups) {
    lines.push(
      [
        g.name,
        g.sid,
        g.indexes.length,
        distributionText(g.indexes.map((i) => base[i]?.actual_ranking)),
        ...columns.map((c) => distributionText(g.indexes.map((i) => c.rows[i]?.majority_rank))),
        ...columns.map((c) => (allSame(g.indexes, base, c.rows) ? 'Same' : 'Different')),
      ]
        .map(csvCell)
        .join(','),
    )
  }
  // Leading BOM so Excel opens it as UTF-8 (alert names can contain non-ASCII)
  return '﻿' + lines.join('\r\n')
}

export function AlertTypeAnalysis({ columns, filename }: { columns: AnalysisColumn[]; filename: string }) {
  const base = columns[0]?.rows ?? []
  const groups = groupAlerts(base)
  const multiRun = base.some((r) => (r.ranks?.length ?? 0) > 1)

  return (
    <>
      <SectionLabel>Combined analysis by alert type</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>
        Alerts with the same name and SID are grouped together. Each cell shows how many of that group's alerts got
        each rank - the actual (reported) ranking next to {columns.length > 1 ? "each model's" : "the model's"} ranking
        {multiRun ? ' (the majority rank across runs, per alert)' : ''}. "Actual vs model" is <b>Same</b> only when
        every alert in the group got exactly its actual rank, otherwise <b>Different</b>.
      </p>
      <div className="table-scroll">
        <table className="data-table analysis-table">
          <thead>
            <tr>
              <th>Alert name</th>
              <th>SID</th>
              <th>Alerts</th>
              <th>Actual ranking</th>
              {columns.map((c) => (
                <th key={c.label}>{columns.length > 1 ? c.label : `Model ranking (${c.label})`}</th>
              ))}
              <th>Actual vs model</th>
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <tr key={`${g.sid}::${g.name}`}>
                <td>{g.name}</td>
                <td>{g.sid}</td>
                <td>{g.indexes.length}</td>
                <td>
                  <RankDistribution values={g.indexes.map((i) => base[i]?.actual_ranking)} />
                </td>
                {columns.map((c) => (
                  <td key={c.label}>
                    <RankDistribution values={g.indexes.map((i) => c.rows[i]?.majority_rank)} />
                  </td>
                ))}
                <td>
                  {columns.length === 1 ? (
                    <MatchBadge same={allSame(g.indexes, base, columns[0].rows)} />
                  ) : (
                    <div className="match-list">
                      {columns.map((c) => (
                        <span key={c.label} className="match-list-item">
                          <span className="small-muted">{c.label}:</span> <MatchBadge same={allSame(g.indexes, base, c.rows)} />
                        </span>
                      ))}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div style={{ marginTop: 10 }}>
        <button onClick={() => downloadBlob(filename, buildCsv(groups, base, columns), 'text/csv;charset=utf-8')}>
          ⬇ Download analysis (.csv)
        </button>
      </div>
    </>
  )
}
