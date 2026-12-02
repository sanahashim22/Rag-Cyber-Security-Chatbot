import { useEffect, useRef, useState } from 'react'
import type { MetaInfo } from '../api/types'
import { SeverityLegend } from './Common'

export function SettingsMenu({ meta }: { meta: MetaInfo | undefined }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onClick)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onClick)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  return (
    <div className="settings-menu" ref={ref}>
      <button className="settings-menu-trigger" onClick={() => setOpen((v) => !v)} title="Settings" aria-label="Settings" aria-haspopup="true" aria-expanded={open} type="button">
        ⋮
      </button>
      {open && (
        <div className="settings-menu-panel">
          {!meta ? (
            <p className="small-muted" style={{ margin: 0 }}>
              Loading…
            </p>
          ) : (
            <>
              <div className="info-card-title">⚙️ Ollama target</div>
              <p style={{ margin: 0 }}>
                {meta.ollama_is_local ? '🖥️ Local (CPU)' : '🌐 Remote (GPU test)'}
                <br />
                <code>{meta.ollama_host}</code>
              </p>
              <div className="info-card-title">🎯 Severity scale</div>
              <SeverityLegend meanings={meta.severity_meanings} />
            </>
          )}
        </div>
      )}
    </div>
  )
}
