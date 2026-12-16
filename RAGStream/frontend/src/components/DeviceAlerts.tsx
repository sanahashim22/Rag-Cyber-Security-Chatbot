import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api/client'
import type { DeviceFile, RemoteDevice } from '../api/types'
import { Callout } from './Common'
import { PickList } from './FileSelector'

const deviceLabel = (d: RemoteDevice) =>
  `${d.name ? `${d.name} · ` : ''}${d.address} (${d.alerts.toLocaleString()} alert${d.alerts === 1 ? '' : 's'})`

/** Pull one device's alerts from IDS-Dashboard into device_alerts/. The
 * device list is read live from IDS-Dashboard (refreshed while the menu is
 * open), so devices it adds or drops show up here too. */
export function DevicePull({
  baseUrl,
  token,
  active,
  onPulled,
}: {
  baseUrl: string
  token: string
  active: boolean
  onPulled?: (fileName: string) => void
}) {
  const [length, setLength] = useState('1 hour')
  const [address, setAddress] = useState('')
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const queryClient = useQueryClient()

  const { data: lengths } = useQuery({ queryKey: ['ids-window-lengths'], queryFn: api.idsWindowLengths })
  const { data, isFetching, refetch } = useQuery({
    queryKey: ['ids-devices', baseUrl, length],
    queryFn: () => api.remoteDevices({ base_url: baseUrl, token, length }),
    enabled: active,
    refetchInterval: active ? 30_000 : false,
  })
  const devices = data?.ok ? data.devices ?? [] : []
  const chosen = devices.find((d) => d.address === address)

  // Pick the busiest device first; keep the choice while it's still listed.
  useEffect(() => {
    if (devices.length && !devices.some((d) => d.address === address)) setAddress(devices[0].address)
  }, [devices, address])

  const pull = useMutation({
    mutationFn: () => api.pullDevice({ base_url: baseUrl, token, address, name: chosen?.name ?? null, length }),
    onSuccess: async (res) => {
      setMessage({ ok: res.ok, text: res.message })
      if (res.ok) {
        // Wait for the new list first, else the "chosen file is gone" fallback
        // in App would swap the new file straight back out.
        await queryClient.invalidateQueries({ queryKey: ['device-files'] })
        if (res.saved_as) onPulled?.(res.saved_as) // the file just pulled becomes the chosen one
      }
    },
    onError: (e) => setMessage({ ok: false, text: String(e) }),
  })

  return (
    <>
      <div className="info-card-title">📟 Pull a device's alerts</div>
      <div className="device-pull">
        <label>
          <span className="field-label">Last</span>
          <select value={length} onChange={(e) => setLength(e.target.value)}>
            {(lengths?.lengths ?? ['1 hour']).map((l) => (
              <option key={l} value={l}>{l}</option>
            ))}
          </select>
        </label>
        <label className="device-pull-device">
          <span className="field-label">
            Device{' '}
            <button type="button" className="link-btn" onClick={() => refetch()} disabled={isFetching} title="Read the device list again">
              {isFetching ? 'loading…' : '↻'}
            </button>
          </span>
          <select value={address} onChange={(e) => setAddress(e.target.value)} disabled={!devices.length}>
            {!devices.length && <option value="">{isFetching ? 'Loading devices…' : 'No devices'}</option>}
            {devices.map((d) => (
              <option key={d.address} value={d.address}>{deviceLabel(d)}</option>
            ))}
          </select>
        </label>
        <button
          className="btn-primary"
          type="button"
          onClick={() => pull.mutate()}
          disabled={pull.isPending || !chosen || chosen.alerts === 0}
          title={chosen?.alerts === 0 ? 'No alerts from or to this device in this time' : undefined}
        >
          {pull.isPending ? 'Pulling…' : '▶ Pull'}
        </button>
      </div>
      {data && !data.ok && <p className="intel-note error">{data.error}</p>}
      {message && <Callout kind={message.ok ? 'success' : 'error'}>{message.text}</Callout>}
    </>
  )
}

/** Which device file to use - every file in device_alerts/, pulled here or
 * sent from IDS-Dashboard's Devices page, newest first. */
export function DeviceFileBox({
  files,
  value,
  onChange,
}: {
  files: DeviceFile[]
  value: string
  onChange: (v: string) => void
}) {
  const options = files.map((f) => ({
    value: f.name,
    label: f.problem ? `${f.name} (${f.problem})` : `${f.name} (${f.count})`,
  }))
  return (
    <>
      <div className="info-card-title">🗂️ Which device file do you want to use?</div>
      {files.length === 0 ? (
        <p className="small-muted" style={{ margin: 0 }}>
          No device files yet - pull one above, or Send one from IDS-Dashboard's Devices page.
        </p>
      ) : (
        <PickList options={options} value={value} onChange={onChange} />
      )}
    </>
  )
}

/** The Devices view: pull a device's alerts, pick the device file to use.
 * The device report (filled in by the LLM from the chosen file plus the
 * Event Classification and Top Signatures results) comes here next. */
export function DevicesPage({
  baseUrl,
  token,
  active,
  files,
  value,
  onChange,
}: {
  baseUrl: string
  token: string
  active: boolean
  files: DeviceFile[]
  value: string
  onChange: (v: string) => void
}) {
  return (
    <div className="devices-page">
      <section className="settings-section tone-device devices-card">
        <DevicePull baseUrl={baseUrl} token={token} active={active} onPulled={onChange} />
      </section>
      <section className="settings-section tone-device-file devices-card">
        <DeviceFileBox files={files} value={value} onChange={onChange} />
      </section>
    </div>
  )
}
