import type { MetaInfo } from '../api/types'
import { SettingsMenu } from './SettingsMenu'

/** Slim top bar: short name on the left, settings menu on the right. */
export function Header({
  meta,
  idsBaseUrl,
  idsToken,
}: {
  meta?: MetaInfo
  idsBaseUrl: string
  idsToken: string
}) {
  return (
    <div className="hero-card">
      <div className="hero-title">🛡️ Alert Severity Ranking</div>
      <SettingsMenu meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} />
    </div>
  )
}
