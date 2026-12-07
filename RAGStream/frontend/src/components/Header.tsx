import type { MetaInfo } from '../api/types'
import { SettingsMenu } from './SettingsMenu'

/** Slim top bar: short name on the left, settings menu on the right. */
export function Header({
  meta,
  idsBaseUrl,
  idsToken,
  onIdsChange,
}: {
  meta?: MetaInfo
  idsBaseUrl: string
  idsToken: string
  onIdsChange: (baseUrl: string, token: string) => void
}) {
  return (
    <div className="hero-card">
      <div className="hero-title">🛡️ Alert Severity Ranking</div>
      <SettingsMenu meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} onIdsChange={onIdsChange} />
    </div>
  )
}
