import { useEffect, useState } from 'react'
import type { ScanResult } from '../api/types'
import { Expander } from './Common'

const ALL_FILES_CHOICE = 'All files (combined)'

export { ALL_FILES_CHOICE }

export function FileDropdown({
  scan,
  value,
  onChange,
  collapseSignal,
}: {
  scan: ScanResult
  value: string
  onChange: (v: string) => void
  collapseSignal?: number
}) {
  return (
    <Expander
      collapseSignal={collapseSignal}
      title="📄 Which file do you want to rank?"
    >
      <select value={value} onChange={(e) => onChange(e.target.value)} style={{ minWidth: 320, maxWidth: '100%' }}>
        <option value={ALL_FILES_CHOICE}>{ALL_FILES_CHOICE}</option>
        {scan.file_summaries.map((f) => (
          <option key={f.name} value={f.name}>
            {f.name} ({f.count})
          </option>
        ))}
      </select>
    </Expander>
  )
}

/** "How many alerts to process" state for a ranking panel. Defaults to
 * min(autoRunLimit, total) and resets whenever the alert list changes
 * (e.g. a different file is picked). Kept as a raw string while editing -
 * a controlled number input coerced through Number() on every keystroke
 * snaps an emptied field to "0" and then produces "02" etc. */
export function useAlertCount(total: number, autoRunLimit: number) {
  const defaultCount = Math.min(autoRunLimit, total)
  const [text, setText] = useState(String(defaultCount))
  useEffect(() => {
    setText(String(defaultCount))
  }, [defaultCount, total])
  const parsed = Number(text)
  const count = !text || Number.isNaN(parsed) ? 1 : Math.min(Math.max(1, Math.trunc(parsed)), Math.max(total, 1))
  return { text, setText, count }
}

export function AlertCountField({
  total,
  text,
  setText,
}: {
  total: number
  text: string
  setText: (v: string) => void
}) {
  return (
    <label title="Ranking many alerts (multiple runs per alert, x4 models in the 4-Model Comparison tab) can take a while on local models.">
      <span className="field-label">Alerts to process</span>
      <span className="alert-count-field">
        <input type="number" min={1} max={total} value={text} onChange={(e) => setText(e.target.value)} style={{ width: 100 }} />
        <span className="small-muted">of {total}</span>
        <button type="button" onClick={() => setText(String(total))} disabled={Number(text) === total}>
          All {total}
        </button>
      </span>
    </label>
  )
}
