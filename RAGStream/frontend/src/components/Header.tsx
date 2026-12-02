import type { MetaInfo } from '../api/types'
import { DASHBOARD_VERSION } from '../constants'
import { SettingsMenu } from './SettingsMenu'

export function Header({ meta, idsBaseUrl, idsToken }: { meta?: MetaInfo; idsBaseUrl: string; idsToken: string }) {
  return (
    <div className="hero-card">
      <div className="hero-title-row">
        <div className="hero-title">🛡️ Alert Severity Ranking Dashboard</div>
        <span className="version-pill">{DASHBOARD_VERSION}</span>
        <div className="hero-menu">
          <SettingsMenu meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} />
        </div>
      </div>
      <div className="hero-caption">
        AI-assisted Snort/Suricata alert severity ranking, grounded in NIST CSF 2.0, ISO/IEC 27001:2022, and
        each alert's own rule documentation.
      </div>
    </div>
  )
}
