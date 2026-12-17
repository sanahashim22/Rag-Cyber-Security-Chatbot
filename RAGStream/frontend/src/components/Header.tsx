import type { ReactNode } from 'react'
import type { MetaInfo, ScanResult } from '../api/types'
import { SettingsMenu } from './SettingsMenu'

export type AppView = 'alerts' | 'devices'

const VIEWS: { key: AppView; label: string }[] = [
  { key: 'alerts', label: '🚨 Alerts' },
  { key: 'devices', label: '📟 Devices' },
]

/** Slim top bar: short name and the two views (Alerts / Devices) on the
 * left, settings menu on the right. */
export function Header({
  meta,
  idsBaseUrl,
  idsToken,
  scan,
  fileChoice,
  onFileChange,
  view,
  onViewChange,
  devicesMenu,
}: {
  meta?: MetaInfo
  idsBaseUrl: string
  idsToken: string
  scan?: ScanResult
  fileChoice: string
  onFileChange: (v: string) => void
  view: AppView
  onViewChange: (v: AppView) => void
  // The ⋮ menu's content in the Devices view.
  devicesMenu?: ReactNode
}) {
  return (
    <div className="hero-card">
      <div className="hero-left">
        <div className="hero-title">🛡️ Alert Severity Ranking</div>
        <nav className="view-tabs" role="tablist">
          {VIEWS.map((v) => (
            <button
              key={v.key}
              type="button"
              role="tab"
              aria-selected={view === v.key}
              className={`view-tab${view === v.key ? ' active' : ''}`}
              onClick={() => onViewChange(v.key)}
            >
              {v.label}
            </button>
          ))}
        </nav>
      </div>
      <SettingsMenu
        meta={meta}
        idsBaseUrl={idsBaseUrl}
        idsToken={idsToken}
        scan={scan}
        fileChoice={fileChoice}
        onFileChange={onFileChange}
        showDevices={view === 'devices'}
        devicesSections={devicesMenu}
      />
    </div>
  )
}
