import type { MetaInfo } from '../api/types'
import { DASHBOARD_VERSION } from '../constants'
import { SettingsMenu } from './SettingsMenu'

export function Header({ meta }: { meta?: MetaInfo }) {
  return (
    <div className="hero-card">
      <div className="hero-title-row">
        <div className="hero-title">🛡️ Alert Severity Ranking Dashboard</div>
        <span className="version-pill">{DASHBOARD_VERSION}</span>
        <div style={{ marginLeft: 'auto' }}>
          <SettingsMenu meta={meta} />
        </div>
      </div>
      <div className="hero-caption">
        AI-assisted Snort/Suricata alert severity ranking, grounded in NIST CSF 2.0, ISO/IEC 27001:2022, and
        each alert's own rule documentation.
      </div>
    </div>
  )
}
