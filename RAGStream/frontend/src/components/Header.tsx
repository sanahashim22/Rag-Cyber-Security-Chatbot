import type { MetaInfo, ScanResult } from '../api/types'
import { SettingsMenu } from './SettingsMenu'

/** Slim top bar: short name on the left, settings menu on the right. */
export function Header({
  meta,
  idsBaseUrl,
  idsToken,
  scan,
  fileChoice,
  onFileChange,
}: {
  meta?: MetaInfo
  idsBaseUrl: string
  idsToken: string
  scan?: ScanResult
  fileChoice: string
  onFileChange: (v: string) => void
}) {
  return (
    <div className="hero-card">
      <div className="hero-title">🛡️ Alert Severity Ranking</div>
      <SettingsMenu
        meta={meta}
        idsBaseUrl={idsBaseUrl}
        idsToken={idsToken}
        scan={scan}
        fileChoice={fileChoice}
        onFileChange={onFileChange}
      />
    </div>
  )
}
