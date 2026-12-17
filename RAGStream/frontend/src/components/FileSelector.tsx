import { useEffect, useRef, useState } from 'react'
import type { ScanResult } from '../api/types'

const ALL_FILES_CHOICE = 'All files (combined)'

export { ALL_FILES_CHOICE }

/** File picker, shown as a section of the ⋮ settings menu. A custom
 * list instead of a native <select>: the browser draws a native option
 * list outside the menu and on one line, so long file names spilled past
 * the panel. This one opens inside the card and wraps names over lines. */
export function FileDropdown({
  scan,
  value,
  onChange,
}: {
  scan?: ScanResult
  value: string
  onChange: (v: string) => void
}) {
  const files = scan?.file_summaries ?? []
  const options = [
    { value: ALL_FILES_CHOICE, label: ALL_FILES_CHOICE },
    ...files.map((f) => ({ value: f.name, label: `${f.name} (${f.count})` })),
  ]
  return (
    <>
      <div className="info-card-title">📄 Which file do you want to rank?</div>
      {files.length === 0 ? (
        <p className="small-muted" style={{ margin: 0 }}>
          No alert files yet - pull some above.
        </p>
      ) : (
        <PickList options={options} value={value} onChange={onChange} />
      )}
    </>
  )
}

/** The dropdown itself - a custom list rather than a native <select>
 * (see FileDropdown) - shared by the alert-file and device-file pickers. */
export function PickList({
  options,
  value,
  onChange,
  placeholder,
}: {
  options: { value: string; label: string }[]
  value: string
  onChange: (v: string) => void
  // Shown (greyed) while nothing is chosen (value '').
  placeholder?: string
}) {
  const [open, setOpen] = useState(false)
  const boxRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey, true)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [open])
  const current = options.find((o) => o.value === value)?.label ?? value

  return (
    <div className="file-pick" ref={boxRef}>
      <button
        type="button"
        className="file-pick-current"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <span className={`file-pick-text${!value && placeholder ? ' placeholder' : ''}`}>{!value && placeholder ? placeholder : current}</span>
        <span className="file-pick-caret">{open ? '▴' : '▾'}</span>
      </button>
      {open && (
        <ul className="file-pick-list" role="listbox">
          {options.map((o) => (
            <li key={o.value}>
              <button
                type="button"
                role="option"
                aria-selected={o.value === value}
                className={`file-pick-option${o.value === value ? ' selected' : ''}`}
                onClick={() => {
                  onChange(o.value)
                  setOpen(false)
                }}
              >
                {o.label}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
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
