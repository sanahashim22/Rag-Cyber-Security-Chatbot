import { useEffect, useRef, useState, type ReactNode } from 'react'
import type { MetaInfo, ScanResult } from '../api/types'
import { SeverityLegend } from './Common'
import { IntelDbPanel } from './IntelDbPanel'
import { ReceiveFromIdsDashboard } from './ReceiveFromIdsDashboard'
import { FileDropdown } from './FileSelector'

export function SettingsMenu({
  meta,
  idsBaseUrl,
  idsToken,
  scan,
  fileChoice,
  onFileChange,
  showDevices,
  devicesSections,
}: {
  meta: MetaInfo | undefined
  idsBaseUrl: string
  idsToken: string
  scan?: ScanResult
  fileChoice: string
  onFileChange: (v: string) => void
  // Devices view: the menu shows the device sections instead of the
  // alert ones (which stay mounted, hidden - see below).
  showDevices?: boolean
  devicesSections?: ReactNode
}) {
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
      {/* Always mounted, just hidden when closed - the intel.db download job
          is tracked in IntelDbPanel's local state, so unmounting on close
          would lose its progress while it's still running on the backend. */}
      <div className="settings-menu-panel" style={{ display: open ? 'block' : 'none' }}>
          {/* Each part sits in its own tinted card so the pull controls,
              the DB controls and the read-only info don't run together. */}
          {showDevices && devicesSections}
          <div style={{ display: showDevices ? 'none' : 'block' }}>
          <section className="settings-section tone-pull settings-ids-pull">
            <ReceiveFromIdsDashboard baseUrl={idsBaseUrl} token={idsToken} />
          </section>
          <section className="settings-section tone-file">
            <FileDropdown scan={scan} value={fileChoice} onChange={onFileChange} />
          </section>
          <section className="settings-section tone-db">
            <IntelDbPanel baseUrl={idsBaseUrl} token={idsToken} />
          </section>
          <section className="settings-section tone-info">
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
          </section>
          </div>
      </div>
    </div>
  )
}
