import { Fragment, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, downloadBase64 } from '../api/client'
import type { AlertEntry, CountedValue, TopSignature } from '../api/types'
import { Callout, SectionLabel, formatPKT } from './Common'
import { pct } from './EventClassification'

/** Bars are coloured by engine - the one thing worth telling apart at a
 * glance across up to 20 rows (20 separate hues couldn't be told apart). */
const ENGINE_COLORS: Record<TopSignature['engine'], string> = { snort: '#338ced', suricata: '#e76624' }
const ENGINE_LABEL: Record<TopSignature['engine'], string> = { snort: 'Snort', suricata: 'Suricata' }

/** Date and time on two lines, so the two time columns stay narrow. */
function TimeCell({ t }: { t: string | null }) {
  const text = time(t)
  const cut = text.indexOf(' ')
  if (cut < 0) return <>{text}</>
  return (
    <>
      {text.slice(0, cut)}
      <br />
      <span className="small-muted">{text.slice(cut + 1)}</span>
    </>
  )
}

const ruleId = (s: TopSignature) => `${s.gid}:${s.sid}${s.rev != null ? `:${s.rev}` : ''}`

/** ISO times in PKT like the rest of the app. Snort's own "MM/DD-HH:MM:SS.ffffff"
 * has no year - parsing it as a date would invent one - so it's shown as is. */
const time = (t: string | null) => (!t ? '—' : /^\d{4}-\d{2}-\d{2}T/.test(t) ? formatPKT(t).replace(/ PKT$/, '') : t.replace(/\.\d+$/, ''))

/** Every value with how many of this signature's events had it - the
 * counts add up to the signature's events. A "none" row counts the events
 * that have no such value at all, and says why. */
function CountedList({ title, items }: { title: string; items: CountedValue[] }) {
  const distinct = items.filter((i) => i.value != null).length
  return (
    <div className="ts-breakdown">
      <div className="ts-breakdown-title">
        {title}
        {distinct > 1 && <span className="small-muted"> ({distinct})</span>}
      </div>
      <ul>
        {items.map((i) => (
          <li key={i.value ?? '__none'} className={i.value == null ? 'ts-none' : undefined}>
            <span className="ts-breakdown-value">
              {i.value ?? <>none <span className="small-muted">— {i.reason}</span></>}
            </span>
            <span className="ts-breakdown-count">{i.count}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function TopSignatures({ entries, filename }: { entries: AlertEntry[]; filename: string }) {
  const [open, setOpen] = useState<string | null>(null)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)

  const { data, error, isLoading } = useQuery({
    queryKey: ['top-signatures', entries],
    queryFn: () => api.topSignatures(entries),
    staleTime: Infinity,
  })

  if (isLoading) return <Callout kind="info">Counting events per signature…</Callout>
  if (error) return <Callout kind="error">Could not load the top signatures: {String(error)}</Callout>
  if (!data || !data.total) return <Callout kind="info">No events to count.</Callout>

  const sigs = data.signatures
  const maxCount = Math.max(...sigs.map((s) => s.count), 1)
  const enginesShown = (['snort', 'suricata'] as const).filter((e) => sigs.some((s) => s.engine === e))
  const limited = data.unique_signatures > sigs.length
  const timesArePKT = sigs.some((s) => /^\d{4}-\d{2}-\d{2}T/.test(s.first_seen ?? ''))

  const download = async () => {
    setDownloading(true)
    setDownloadError(null)
    try {
      const headers = ['#', 'Signature', 'Engine', 'Rule (gid:sid:rev)', 'Events', '% of total',
        `First seen${timesArePKT ? ' (PKT)' : ''}`, `Last seen${timesArePKT ? ' (PKT)' : ''}`, 'Top source → destination', 'Top destination ports', 'Protocols']
      const list = (items: CountedValue[]) => items.map((i) => `${i.value ?? `none - ${i.reason}`} (${i.count})`).join('\n')
      const rows: (string | number)[][] = sigs.map((s, i) => [
        i + 1, s.message, ENGINE_LABEL[s.engine], ruleId(s), s.count, pct(s.percent), time(s.first_seen), time(s.last_seen),
        list(s.top_pairs), list(s.top_destination_ports), list(s.protocols),
      ])
      if (data.other_count) {
        rows.push(['', `Other signatures (${data.unique_signatures - sigs.length})`, '', '', data.other_count,
          pct((100 * data.other_count) / data.total), '', '', '', '', ''])
      }
      rows.push(['', 'Total', '', '', data.total, '100.0%', '', '', '', '', ''])
      const { excel_base64 } = await api.tableXlsx({ title: 'Top Signatures', sheet_name: 'Top signatures', header_groups: [], headers, rows })
      downloadBase64(filename, excel_base64, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    } catch (e) {
      setDownloadError(`Download failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setDownloading(false)
    }
  }

  return (
    <>
      <SectionLabel>{limited ? `Top ${sigs.length} Signatures` : 'Signatures'}</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>
        {limited
          ? `The ${sigs.length} signatures with the most events, out of ${data.unique_signatures} in these ${data.total} events. `
          : `All ${data.unique_signatures} signatures in these ${data.total} events. `}
        A signature is one rule of one engine (engine + gid:sid), so Snort's and Suricata's rules for the same traffic
        are counted separately.
      </p>

      <div className="ts-card">
        <div className="ts-legend">
          {enginesShown.map((e) => (
            <span key={e} className="ts-legend-item">
              <span className="ec-swatch" style={{ background: ENGINE_COLORS[e] }} /> {ENGINE_LABEL[e]}
            </span>
          ))}
        </div>
        <div className="ts-list">
          <div className="ts-list-row ts-list-head">
            <span>Signature</span>
            <span className="num">Events</span>
            <span className="num">% of total</span>
            <span />
          </div>
          {sigs.map((s) => (
            <div key={s.key} className="ts-list-row" title={`${ENGINE_LABEL[s.engine]} ${ruleId(s)} · ${s.count} events · ${pct(s.percent)}`}>
              <span className="ts-sig-name">{s.message}</span>
              <span className="num">{s.count}</span>
              <span className="num ts-muted">{pct(s.percent)}</span>
              <span className="ts-bar-track">
                <span className="ts-bar" style={{ width: `${(100 * s.count) / maxCount}%`, background: ENGINE_COLORS[s.engine] }} />
              </span>
            </div>
          ))}
          {data.other_count > 0 && (
            <div className="ts-list-row ts-list-other">
              <span className="ts-sig-name">Other signatures ({data.unique_signatures - sigs.length})</span>
              <span className="num">{data.other_count}</span>
              <span className="num ts-muted">{pct((100 * data.other_count) / data.total)}</span>
              <span />
            </div>
          )}
          <div className="ts-list-row ts-list-total">
            <span>Total</span>
            <span className="num">{data.total}</span>
            <span className="num">100.0%</span>
            <span />
          </div>
        </div>
      </div>

      <SectionLabel>Signature details</SectionLabel>
      <p className="small-muted" style={{ marginTop: 0 }}>Click a row to see where that signature's events came from and went to.</p>
      <div className="table-scroll">
        <table className="data-table ec-table">
          <thead>
            <tr>
              <th className="num">#</th>
              <th>Signature</th>
              <th>Engine</th>
              <th>Rule (gid:sid:rev)</th>
              <th>First seen{timesArePKT ? ' (PKT)' : ''}</th>
              <th>Last seen{timesArePKT ? ' (PKT)' : ''}</th>
            </tr>
          </thead>
          <tbody>
            {sigs.map((s, i) => (
              <Fragment key={s.key}>
                <tr className="ec-row" onClick={() => setOpen(open === s.key ? null : s.key)}>
                  <td className="num ts-nowrap">
                    <span className="ec-caret">{open === s.key ? '▾' : '▸'}</span>
                    {i + 1}
                  </td>
                  <td className="ts-sig-cell"><b>{s.message}</b></td>
                  <td className="ts-nowrap">
                    <span className="ec-swatch" style={{ background: ENGINE_COLORS[s.engine] }} />
                    {ENGINE_LABEL[s.engine]}
                  </td>
                  <td className="ts-nowrap">{ruleId(s)}</td>
                  <td className="ts-time"><TimeCell t={s.first_seen} /></td>
                  <td className="ts-time"><TimeCell t={s.last_seen} /></td>
                </tr>
                {open === s.key && (
                  <tr className="ec-rules-row">
                    <td colSpan={6}>
                      <div className="ts-breakdowns">
                        <CountedList title="Source → destination" items={s.top_pairs} />
                        <CountedList title="Source IPs" items={s.top_sources} />
                        <CountedList title="Destination IPs" items={s.top_destinations} />
                        <CountedList title="Destination ports" items={s.top_destination_ports} />
                        <CountedList title="Protocols" items={s.protocols} />
                        {(s.mac_pairs ?? []).length > 0 && (
                          <CountedList title="MAC source → destination" items={s.mac_pairs} />
                        )}
                      </div>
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
          {downloading ? 'Preparing…' : '⬇ Download top signatures (.xlsx)'}
        </button>
        {downloadError && <p className="intel-note error">{downloadError}</p>}
      </div>
    </>
  )
}
