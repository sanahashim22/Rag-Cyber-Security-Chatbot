import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api/client'
import { Callout, Expander } from './Common'
import { AlertInputsStatus } from './AlertInputsStatus'

export function ReceiveFromIdsDashboard({
  baseUrl,
  token,
  onChange,
  collapseSignal,
}: {
  baseUrl: string
  token: string
  onChange: (baseUrl: string, token: string) => void
  collapseSignal?: number
}) {
  const [mode, setMode] = useState<'window' | 'last_n'>('window')
  const [window, setWindowLen] = useState('5 minutes')
  // Raw string while editing, not a number - see FileSelector.tsx's
  // AutoRunLimitConfirm for why a controlled number input coerced through
  // Number() on every keystroke breaks (emptying the field snaps to "0",
  // then typing produces "02" etc).
  const [lastNText, setLastNText] = useState('5')
  const lastN = Math.min(Math.max(1, Math.trunc(Number(lastNText)) || 1), 150000)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const queryClient = useQueryClient()

  const { data: lengths } = useQuery({ queryKey: ['ids-window-lengths'], queryFn: api.idsWindowLengths })

  const pull = useMutation({
    mutationFn: () =>
      api.pullAlerts({
        base_url: baseUrl,
        token,
        length: mode === 'window' ? window : undefined,
        last_n: mode === 'last_n' ? lastN : undefined,
      }),
    onSuccess: (res) => {
      setMessage({ ok: res.ok, text: res.message })
      if (res.ok) queryClient.invalidateQueries({ queryKey: ['alerts-scan'] })
    },
  })

  return (
    <Expander title="📥 Receive from IDS-Dashboard" collapseSignal={collapseSignal}>
      <p className="small-muted" style={{ margin: 0 }}>
        Pulls alerts from IDS-Dashboard's export API into <code>alert_inputs/</code> - same as dropping a file in by hand.
      </p>
      <AlertInputsStatus />
      <div className="ids-pull-row">
        <label className="ids-field-grow">
          <span className="field-label">IDS-Dashboard base URL</span>
          <input type="text" value={baseUrl} onChange={(e) => onChange(e.target.value, token)} />
        </label>
        <label className="ids-field-grow">
          <span className="field-label">IDS_API_TOKEN</span>
          <input type="password" value={token} onChange={(e) => onChange(baseUrl, e.target.value)} />
        </label>
        <div>
          <span className="field-label">Pull by</span>
          <div className="checkbox-row ids-mode">
            <label>
              <input type="radio" checked={mode === 'window'} onChange={() => setMode('window')} /> Time window
            </label>
            <label>
              <input type="radio" checked={mode === 'last_n'} onChange={() => setMode('last_n')} /> Last N
            </label>
          </div>
        </div>
        {mode === 'window' ? (
          <label>
            <span className="field-label">Window length</span>
            <select value={window} onChange={(e) => setWindowLen(e.target.value)}>
              {(lengths?.lengths ?? ['5 minutes']).map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <label>
            <span className="field-label">Most-recent alerts</span>
            <input
              type="number"
              min={1}
              max={150000}
              value={lastNText}
              onChange={(e) => setLastNText(e.target.value)}
              style={{ width: 120 }}
            />
          </label>
        )}
        <button className="btn-primary" onClick={() => pull.mutate()} disabled={pull.isPending}>
          {pull.isPending ? 'Pulling…' : '▶ Pull alerts now'}
        </button>
      </div>

      {message && <Callout kind={message.ok ? 'success' : 'error'}>{message.text}</Callout>}
    </Expander>
  )
}
