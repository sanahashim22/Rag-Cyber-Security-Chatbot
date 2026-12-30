/** PDF versions of the Event Classification and Top Signatures tabs: the
 * chart/bar box, the totals, the details table and every row's expanded
 * details, laid out for print on A4. Loaded on demand (dynamic import) so
 * jsPDF isn't in the main bundle. */
import { jsPDF } from 'jspdf'
import { autoTable, type CellHookData, type RowInput, type UserOptions } from 'jspdf-autotable'
import type { ClassificationResult, CountedValue, IsoResult, IsoScore, TopSignaturesResult } from '../api/types'
import { ISO_INTRO, ISO_METHOD, frameworks, pctText, reasonRows, scoreText } from '../components/IsoCompliance'
import { formatPKT } from '../components/Common'
import { PRIORITY_WORD, buildSlices, colorFor, pct } from '../components/EventClassification'
import { ENGINE_COLORS, ENGINE_LABEL, ruleId, time } from '../components/TopSignatures'

const PAGE_W = 210
const PAGE_H = 297
const M = 14 // page margin, mm
const HEAD_FILL: [number, number, number] = [22, 35, 58]
const MUTED: [number, number, number] = [100, 110, 122]
const TEXT: [number, number, number] = [25, 30, 38]

/** The built-in PDF fonts only cover Latin-1 (plus a few typographic
 * marks); anything else would print as garbage. */
const clean = (s: unknown) =>
  String(s ?? '')
    .replace(/→/g, '->')
    .replace(/[^\x00-\xFF–—‘’“”•]/g, '?')

const rgb = (hex: string): [number, number, number] => {
  const n = parseInt(hex.replace('#', ''), 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

const lastY = (doc: jsPDF) => (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY

const TABLE_BASE: Partial<UserOptions> = {
  theme: 'grid',
  margin: { left: M, right: M, top: M, bottom: M + 4 },
  styles: { font: 'helvetica', fontSize: 8, cellPadding: 1.6, textColor: TEXT, lineColor: [215, 220, 228], lineWidth: 0.15, overflow: 'linebreak' },
  headStyles: { fillColor: HEAD_FILL, textColor: 255, fontStyle: 'bold' },
  footStyles: { fillColor: [235, 239, 245], textColor: TEXT, fontStyle: 'bold' },
  alternateRowStyles: { fillColor: [248, 249, 251] },
}

function table(doc: jsPDF, opts: UserOptions) {
  autoTable(doc, {
    ...TABLE_BASE,
    ...opts,
    styles: { ...TABLE_BASE.styles, ...opts.styles },
    // columnStyles only reach body rows: line the header and Total row up
    // with the numbers below/above them too.
    didParseCell: (d) => {
      const halign = (opts.columnStyles?.[d.column.index] as { halign?: 'right' } | undefined)?.halign
      if (halign && d.section !== 'body') d.cell.styles.halign = halign
      opts.didParseCell?.(d)
    },
  })
  return lastY(doc)
}

/** Start a new page if `need` mm won't fit below y. */
function ensure(doc: jsPDF, y: number, need: number) {
  if (y + need <= PAGE_H - M - 4) return y
  doc.addPage()
  return M
}

function heading(doc: jsPDF, y: number, text: string, size = 12) {
  y = ensure(doc, y, size + 8)
  doc.setFont('helvetica', 'bold').setFontSize(size).setTextColor(...TEXT)
  doc.text(clean(text), M, y + size * 0.35)
  return y + size * 0.35 + 3
}

function paragraph(doc: jsPDF, y: number, text: string, size = 8.5, color = MUTED) {
  doc.setFont('helvetica', 'normal').setFontSize(size).setTextColor(...color)
  const lines = doc.splitTextToSize(clean(text), PAGE_W - 2 * M) as string[]
  const lh = size * 0.42
  y = ensure(doc, y, lines.length * lh)
  doc.text(lines, M, y + lh * 0.8)
  return y + lines.length * lh + 2
}

function startReport(title: string, total: number) {
  const doc = new jsPDF({ unit: 'mm', format: 'a4', orientation: 'portrait' })
  doc.setProperties({ title })
  doc.setFont('helvetica', 'bold').setFontSize(17).setTextColor(...TEXT)
  doc.text(title, M, M + 5)
  doc.setFont('helvetica', 'normal').setFontSize(8.5).setTextColor(...MUTED)
  doc.text(clean(`Generated ${formatPKT(new Date().toISOString())} · ${total} events`), M, M + 11)
  doc.setDrawColor(...HEAD_FILL).setLineWidth(0.5).line(M, M + 14, PAGE_W - M, M + 14)
  return { doc, y: M + 19 }
}

function finish(doc: jsPDF, title: string, filename: string) {
  const pages = doc.getNumberOfPages()
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p)
    doc.setFont('helvetica', 'normal').setFontSize(7.5).setTextColor(...MUTED)
    doc.text(title, M, PAGE_H - 7)
    doc.text(`Page ${p} of ${pages}`, PAGE_W - M, PAGE_H - 7, { align: 'right' })
  }
  doc.save(filename)
}

function swatch(doc: jsPDF, hex: string, x: number, y: number, size = 3) {
  doc.setFillColor(...rgb(hex)).rect(x, y, size, size, 'F')
}

// ---------------------------------------------------------------- pie chart

interface PdfSlice { name: string; value: number; percent: number; color: string }

/** Pie with % labels outside on leader lines (same idea as the tab):
 * largest slice first, clockwise from 3 o'clock, labels pushed apart so thin
 * neighbouring slices don't overlap. */
function drawPie(doc: jsPDF, slices: PdfSlice[], total: number, cx: number, cy: number, r: number) {
  const RAD = Math.PI / 180
  let start = 0
  const mids: number[] = []
  for (const s of slices) {
    const sweep = (360 * s.value) / total
    const end = start + sweep
    mids.push(start + sweep / 2)
    doc.setFillColor(...rgb(s.color))
    if (sweep >= 359.99) {
      doc.circle(cx, cy, r, 'F')
    } else {
      const pts: [number, number][] = [[cx, cy]]
      const steps = Math.max(2, Math.ceil(sweep / 2))
      for (let k = 0; k <= steps; k++) {
        const a = (start + (sweep * k) / steps) * RAD
        pts.push([cx + r * Math.cos(a), cy + r * Math.sin(a)])
      }
      const deltas = pts.slice(1).map((p, k) => [p[0] - pts[k][0], p[1] - pts[k][1]])
      doc.lines(deltas, cx, cy, [1, 1], 'F', true)
    }
    start = end
  }
  // white gaps between slices
  if (slices.length > 1) {
    doc.setDrawColor(255, 255, 255).setLineWidth(0.6)
    let a = 0
    for (const s of slices) {
      doc.line(cx, cy, cx + r * Math.cos(a * RAD), cy + r * Math.sin(a * RAD))
      a += (360 * s.value) / total
    }
  }
  // labels
  const GAP = 4.2
  const raw = mids.map((m, i) => {
    const cos = Math.cos(m * RAD)
    const sin = Math.sin(m * RAD)
    return {
      i, right: cos >= 0,
      edge: [cx + r * cos, cy + r * sin],
      elbowX: cx + (r + 3.5) * cos,
      y: cy + (r + 3.5) * sin,
    }
  })
  doc.setFont('helvetica', 'normal').setFontSize(7.5).setTextColor(...TEXT)
  for (const right of [true, false]) {
    const side = raw.filter((p) => p.right === right).sort((a, b) => a.y - b.y)
    for (let k = 1; k < side.length; k++) side[k].y = Math.max(side[k].y, side[k - 1].y + GAP)
    const over = side.length ? side[side.length - 1].y - (cy + r + 8) : 0
    if (over > 0) {
      side[side.length - 1].y -= over
      for (let k = side.length - 2; k >= 0; k--) side[k].y = Math.min(side[k].y, side[k + 1].y - GAP)
    }
    for (const p of side) {
      const x = right ? cx + r + 8 : cx - r - 8
      doc.setDrawColor(150, 158, 168).setLineWidth(0.2)
      doc.line(p.edge[0], p.edge[1], p.elbowX, p.y)
      doc.line(p.elbowX, p.y, x + (right ? -1 : 1), p.y)
      doc.text(pct(slices[p.i].percent), x, p.y + 1, { align: right ? 'left' : 'right' })
    }
  }
}

// ---------------------------------------------------- Event Classification

export function classificationPdf(data: ClassificationResult, filename: string) {
  const title = 'Events by Classification'
  let { doc, y } = startReport(title, data.total)
  const noneRow = data.classes.find((c) => c.short === 'none')
  y = paragraph(doc, y,
    "Each event's class comes from the IDS rule itself (Snort class, Suricata category), matched to the official " +
    'Snort 3 / Suricata classtype list for its short name and default priority.' +
    (noneRow
      ? ` "none" is shown exactly as Snort reports it: its ${noneRow.total} events come from Snort's built-in rules ` +
        "(written in Snort's code, not a rules file), which have no classtype."
      : ''))

  // pie on the left, legend table on the right
  const slices = buildSlices(data.classes)
  const r = 30
  const top = y + 4
  drawPie(doc, slices, data.total, M + 46, top + r + 10, r)
  const legendY = table(doc, {
    startY: top,
    margin: { left: 112, right: M },
    head: [['', 'Classification', 'Events', '% of total']],
    body: slices.map((s) => ['', clean(s.name), s.value, pct(s.percent)]),
    foot: [['', 'Total', data.total, '100.0%']],
    columnStyles: { 0: { cellWidth: 6 }, 2: { halign: 'right', cellWidth: 15 }, 3: { halign: 'right', cellWidth: 19 } },
    didDrawCell: (d: CellHookData) => {
      if (d.section === 'body' && d.column.index === 0) swatch(doc, slices[d.row.index].color, d.cell.x + 1.5, d.cell.y + d.cell.height / 2 - 1.5)
    },
  })
  y = Math.max(top + 2 * r + 22, legendY) + 6

  y = heading(doc, y, 'Classification details')
  y = table(doc, {
    startY: y,
    head: [['', 'Classification', 'Description', 'Priority', 'Snort', 'Suricata', 'Total', '% of total']],
    body: data.classes.map((c) => [
      '', clean(c.short), clean(c.description),
      c.priority == null ? '-' : `${c.priority} · ${PRIORITY_WORD[c.priority] ?? ''}`,
      c.snort || '-', c.suricata || '-', c.total, pct(c.percent),
    ]),
    foot: [['', 'Total', '', '',
      data.classes.reduce((n, c) => n + c.snort, 0), data.classes.reduce((n, c) => n + c.suricata, 0), data.total, '100.0%']],
    columnStyles: {
      0: { cellWidth: 6 }, 1: { fontStyle: 'bold', cellWidth: 42 }, 3: { cellWidth: 20 },
      4: { halign: 'right', cellWidth: 13 }, 5: { halign: 'right', cellWidth: 15 }, 6: { halign: 'right', cellWidth: 13 }, 7: { halign: 'right', cellWidth: 17 },
    },
    didDrawCell: (d: CellHookData) => {
      if (d.section === 'body' && d.column.index === 0) swatch(doc, colorFor(d.row.index), d.cell.x + 1.5, d.cell.y + 2)
    },
  }) + 6

  y = heading(doc, y, 'Rules behind each classification')
  const body: RowInput[] = []
  for (const c of data.classes) {
    c.rules.forEach((rule, k) => {
      const row: RowInput = []
      if (k === 0) row.push({ content: clean(c.short), rowSpan: c.rules.length, styles: { fontStyle: 'bold', valign: 'top' } })
      row.push(rule.engine === 'snort' ? 'Snort' : 'Suricata', `${rule.gid}:${rule.sid}`, clean(rule.message), rule.count)
      body.push(row)
    })
  }
  table(doc, {
    startY: y,
    head: [['Classification', 'Engine', 'Rule (gid:sid)', 'Message', 'Events']],
    body,
    alternateRowStyles: {},
    columnStyles: { 0: { cellWidth: 42 }, 1: { cellWidth: 16 }, 2: { cellWidth: 22 }, 4: { halign: 'right', cellWidth: 14 } },
  })

  finish(doc, title, filename)
}

// ---------------------------------------------------------- Top Signatures

export function topSignaturesPdf(data: TopSignaturesResult, filename: string) {
  const sigs = data.signatures
  const limited = data.unique_signatures > sigs.length
  const title = limited ? `Top ${sigs.length} Signatures` : 'Signatures'
  const timesArePKT = sigs.some((s) => /^\d{4}-\d{2}-\d{2}T/.test(s.first_seen ?? ''))
  let { doc, y } = startReport(title, data.total)
  y = paragraph(doc, y,
    (limited
      ? `The ${sigs.length} signatures with the most events, out of ${data.unique_signatures} in these ${data.total} events. `
      : `All ${data.unique_signatures} signatures in these ${data.total} events. `) +
    "A signature is one rule of one engine (engine + gid:sid), so Snort's and Suricata's rules for the same traffic are counted separately.")

  // engine legend
  y += 1
  let x = M
  doc.setFont('helvetica', 'normal').setFontSize(8).setTextColor(...TEXT)
  for (const e of ['snort', 'suricata'] as const) {
    if (!sigs.some((s) => s.engine === e)) continue
    swatch(doc, ENGINE_COLORS[e], x, y - 0.5)
    doc.text(ENGINE_LABEL[e], x + 4.5, y + 2)
    x += 6 + doc.getTextWidth(ENGINE_LABEL[e]) + 6
  }
  y += 5

  // the bar list
  const maxCount = Math.max(...sigs.map((s) => s.count), 1)
  const body: RowInput[] = sigs.map((s) => [clean(s.message), s.count, pct(s.percent), ''])
  if (data.other_count) {
    body.push([{ content: `Other signatures (${data.unique_signatures - sigs.length})`, styles: { fontStyle: 'italic' } },
      data.other_count, pct((100 * data.other_count) / data.total), ''])
  }
  y = table(doc, {
    startY: y,
    head: [['Signature', 'Events', '% of total', '']],
    body,
    foot: [['Total', data.total, '100.0%', '']],
    theme: 'plain',
    styles: { lineWidth: 0 },
    headStyles: { fillColor: HEAD_FILL, textColor: 255, fontStyle: 'bold' },
    columnStyles: { 1: { halign: 'right', cellWidth: 15 }, 2: { halign: 'right', cellWidth: 19 }, 3: { cellWidth: 52 } },
    didDrawCell: (d: CellHookData) => {
      if (d.section !== 'body' || d.column.index !== 3) return
      const s = sigs[d.row.index]
      if (!s) return
      const w = Math.max(0.6, ((d.cell.width - 3) * s.count) / maxCount)
      doc.setFillColor(...rgb(ENGINE_COLORS[s.engine])).rect(d.cell.x + 1.5, d.cell.y + d.cell.height / 2 - 1.4, w, 2.8, 'F')
    },
  }) + 6

  const tz = timesArePKT ? ' (PKT)' : ''
  y = heading(doc, y, 'Signature details')
  y = table(doc, {
    startY: y,
    head: [['#', 'Signature', 'Engine', 'Rule (gid:sid:rev)', 'Events', `First seen${tz}`, `Last seen${tz}`]],
    body: sigs.map((s, i) => [i + 1, clean(s.message), `    ${ENGINE_LABEL[s.engine]}`, ruleId(s), s.count, time(s.first_seen), time(s.last_seen)]),
    columnStyles: {
      0: { halign: 'right', cellWidth: 8 }, 1: { fontStyle: 'bold' }, 2: { cellWidth: 20 }, 3: { cellWidth: 24 },
      4: { halign: 'right', cellWidth: 13 }, 5: { cellWidth: 27 }, 6: { cellWidth: 27 },
    },
    didDrawCell: (d: CellHookData) => {
      if (d.section === 'body' && d.column.index === 2) swatch(doc, ENGINE_COLORS[sigs[d.row.index].engine], d.cell.x + 1.6, d.cell.y + 2, 2.6)
    },
  }) + 6

  y = heading(doc, y, 'Where each signature\'s events came from and went to')
  y = paragraph(doc, y, 'Every value with how many of that signature\'s events had it; each list adds up to the signature\'s events. ' +
    'A "none" row counts events that have no such value, and says why.')
  sigs.forEach((s, i) => {
    y = ensure(doc, y + 2, 22)
    doc.setFont('helvetica', 'bold').setFontSize(9).setTextColor(...TEXT)
    const name = doc.splitTextToSize(clean(`#${i + 1}  ${s.message}`), PAGE_W - 2 * M) as string[]
    doc.text(name, M, y + 3)
    y += name.length * 3.8 + 0.5
    doc.setFont('helvetica', 'normal').setFontSize(7.5).setTextColor(...MUTED)
    doc.text(clean(`${ENGINE_LABEL[s.engine]} ${ruleId(s)} · ${s.count} events · ${pct(s.percent)}`), M, y + 2.5)
    y += 4
    const lists: [string, CountedValue[]][] = [
      ['Source -> destination', s.top_pairs],
      ['Source IPs', s.top_sources],
      ['Destination IPs', s.top_destinations],
      ['Destination ports', s.top_destination_ports],
      ['Protocols', s.protocols],
    ]
    if ((s.mac_pairs ?? []).length) lists.push(['MAC source -> destination', s.mac_pairs])
    const rows: RowInput[] = []
    for (const [label, items] of lists) {
      if (!items.length) continue
      items.forEach((it, k) => {
        const row: RowInput = []
        if (k === 0) row.push({ content: label, rowSpan: items.length, styles: { fontStyle: 'bold', valign: 'top' } })
        row.push(it.value == null
          ? { content: clean(`none - ${it.reason ?? ''}`), styles: { fontStyle: 'italic', textColor: MUTED } }
          : clean(it.value))
        row.push(it.count)
        rows.push(row)
      })
    }
    y = table(doc, {
      startY: y,
      head: [['Breakdown', 'Value', 'Events']],
      body: rows,
      styles: { fontSize: 7.5, cellPadding: 1.2 },
      headStyles: { fillColor: [60, 72, 92], textColor: 255, fontStyle: 'bold' },
      alternateRowStyles: {},
      columnStyles: { 0: { cellWidth: 42 }, 2: { halign: 'right', cellWidth: 15 } },
    }) + 4
  })

  finish(doc, title, filename)
}

// ---------------------------------------------------------- Compliance (ISO + NIST)

const ISO_COLORS: Record<string, [number, number, number]> = {
  ok: [46, 160, 67], partial: [214, 140, 0], fail: [215, 58, 58], na: [120, 128, 140],
}
const isoKey = (s: IsoScore) => (s === 'NA' ? 'na' : s === 1 ? 'ok' : s === 0.5 ? 'partial' : 'fail')

export function isoCompliancePdf(full: IsoResult, scoreLabel: string, filename: string) {
  const title = 'Compliance: ISO/IEC 27001:2022 and NIST CSF 2.0'
  let { doc, y } = startReport(title, full.total)
  y = paragraph(doc, y, ISO_INTRO + ' ' + ISO_METHOD, 10)
  const descriptions = full.descriptions ?? {}
  const fws = frameworks(full, scoreLabel)

  // headline: both device scores
  y += 2
  doc.setFont('helvetica', 'bold').setFontSize(13.5).setTextColor(...TEXT)
  fws.forEach((fw, i) => doc.text(clean(`${fw.scoreLabel}: ${pctText(fw.data.score)}`), M, y + 5 + i * 7))
  y += 5 + fws.length * 7
  y = paragraph(doc, y, 'Status: tick = followed (1), dash = partially followed (0.5), cross = not followed (0).', 10) + 2

  // ZapfDingbats '4' = tick, '8' = cross; partial is a dash
  const DING: Record<string, string> = { ok: '4', fail: '8' }
  const statusCell = (s: IsoScore) => DING[isoKey(s)] ?? (isoKey(s) === 'partial' ? '-' : 'N/A')

  for (const fw of fws) {
    const data = fw.data
    const Unit = fw.unit[0].toUpperCase() + fw.unit.slice(1)
    y = heading(doc, y + 3, fw.title, 15)
    doc.setFont('helvetica', 'normal').setFontSize(10).setTextColor(...MUTED)
    y = ensure(doc, y, 12)
    doc.text(clean(`Alerts assessed ${data.total} · scored ${data.scored} · N/A ${data.na} · not mapped yet ${data.not_mapped} · ${fw.units.toLowerCase()} ${data.by_control.length}`), M, y + 3.5)
    doc.text(clean(`Foundation-Sec has mapped ${data.rules_model} of the ${data.rules_total} rules in these alerts`), M, y + 9)
    y += 13

    // compact table: control | status mark | final score (the alert details follow below)
    const reasons = reasonRows(data, descriptions)
    const naRows = reasons.filter((r) => r.control === 'N/A')
    const summary: { label: string; final: IsoScore | null }[] = [
      ...data.by_control.map((c) => ({ label: `${c.control}\n${c.name}`, final: c.final as IsoScore })),
      ...(naRows.length ? [{ label: `N/A\n${data.na} alerts with no ${fw.unit} (left out of the score)`, final: null }] : []),
    ]
    if (summary.length) {
      y = table(doc, {
        startY: y,
        head: [[Unit, 'Status', 'Final score']],
        body: summary.map((r) => [clean(r.label), r.final == null ? 'N/A' : statusCell(r.final), r.final == null ? '-' : scoreText(r.final)]),
        foot: [[{ content: clean(`${fw.scoreLabel} (average of ${data.by_control.length} ${fw.unit} final scores)`), colSpan: 2 }, pctText(data.score)]],
        showFoot: 'lastPage',
        tableWidth: 160,
        styles: { fontSize: 10, cellPadding: 2 },
        columnStyles: { 0: { fontStyle: 'bold' }, 1: { halign: 'center', cellWidth: 22 }, 2: { halign: 'center', cellWidth: 26 } },
        didParseCell: (d: CellHookData) => {
          if (d.section !== 'body') return
          const r = summary[d.row.index]
          if (!r || r.final == null || d.column.index === 0) return
          d.cell.styles.textColor = ISO_COLORS[isoKey(r.final)]
          d.cell.styles.fontStyle = 'bold'
          if (d.column.index === 1 && DING[isoKey(r.final)]) { d.cell.styles.font = 'zapfdingbats'; d.cell.styles.fontStyle = 'normal'; d.cell.styles.fontSize = 13 }
        },
      }) + 5
    } else {
      y = paragraph(doc, y, `No scored ${fw.units.toLowerCase()} - every alert is N/A or not mapped yet.`, 10)
    }

    // details per control / subcategory (in the app these sit behind the eye button; a PDF shows them all)
    y = heading(doc, y, `${fw.title}: alerts and score reasons per ${fw.unit}`, 12.5)
    const detail = (rows: typeof reasons) => table(doc, {
      startY: y,
      head: [['Alert', 'Rule', 'Alerts', 'Score', 'Score reason', 'Rule description']],
      body: rows.map((r) => [clean(r.message), r.rule, r.count, scoreText(r.score), clean(r.reason), clean(r.description || '-')]),
      styles: { fontSize: 8.4, cellPadding: 1.6 },
      columnStyles: {
        0: { cellWidth: 40 }, 1: { cellWidth: 27 }, 2: { halign: 'right', cellWidth: 13 },
        3: { halign: 'center', cellWidth: 13 }, 4: { cellWidth: 40 },
      },
      didParseCell: (d: CellHookData) => {
        if (d.section !== 'body' || d.column.index !== 3) return
        const r = rows[d.row.index]
        if (r) { d.cell.styles.textColor = ISO_COLORS[isoKey(r.score)]; d.cell.styles.fontStyle = 'bold' }
      },
    }) + 5
    for (const c of data.by_control) {
      y = heading(doc, y, `${c.control} ${c.name} - final score ${scoreText(c.final)}`, 11)
      y = paragraph(doc, y, `Followed (1): ${c.followed} · Partially (0.5): ${c.partial} · Not followed (0): ${c.not_followed} · ${c.total} alerts`, 9.5) + 1
      y = detail(reasons.filter((r) => r.control === c.control))
    }
    if (naRows.length) {
      y = heading(doc, y, `N/A - ${data.na} alerts with no ${fw.unit} (left out of the score)`, 11)
      y = detail(naRows)
    }
  }
  finish(doc, title, filename)
}
