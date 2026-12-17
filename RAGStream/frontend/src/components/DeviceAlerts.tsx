import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api/client'
import type { DeviceFile, RemoteDevice } from '../api/types'
import { Callout, Expander } from './Common'
import { PickList } from './FileSelector'

// Same text as the backend's device_service.ALL_DEVICE_FILES.
export const ALL_DEVICE_FILES = 'All device files (combined)'

const deviceLabel = (d: RemoteDevice) =>
  `${d.name ? `${d.name} · ` : ''}${d.address} (${d.alerts.toLocaleString()} alert${d.alerts === 1 ? '' : 's'})`

/** The Devices view - one row like the Ranking options box: the time
 * window, the device (read live from IDS-Dashboard, refreshed while this
 * view is open, so devices it adds or drops show up), Pull, and which
 * device file to use (every file in device_alerts/, pulled or sent from
 * IDS-Dashboard's Devices page, newest first). The device report comes
 * here next. */
export function DevicesPage({
  baseUrl,
  token,
  active,
  files,
  value,
  onChange,
  collapseSignal,
}: {
  baseUrl: string
  token: string
  active: boolean
  files: DeviceFile[]
  value: string
  onChange: (v: string) => void
  // Bumped when a ranking run starts or finishes - closes the box so the
  // results get the screen space (same as the Ranking options box).
  collapseSignal?: number
}) {
  const [length, setLength] = useState('1 day')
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

  // Back to "Choose a device" when the chosen one drops off the list.
  useEffect(() => {
    if (address && data?.ok && !chosen) setAddress('')
  }, [address, data, chosen])

  const pull = useMutation({
    mutationFn: () => api.pullDevice({ base_url: baseUrl, token, address, name: chosen?.name ?? null, length }),
    onSuccess: async (res) => {
      setMessage({ ok: res.ok, text: res.message })
      if (res.ok) {
        // Wait for the new list first, else the "chosen file is gone" fallback
        // in App would swap the new file straight back out.
        await queryClient.invalidateQueries({ queryKey: ['device-files'] })
        if (res.saved_as) onChange(res.saved_as) // the file just pulled becomes the chosen one
      }
    },
    onError: (e) => setMessage({ ok: false, text: String(e) }),
  })

  const fileOptions = [
    { value: ALL_DEVICE_FILES, label: `${ALL_DEVICE_FILES} (${files.reduce((n, f) => n + f.count, 0)})` },
    ...files.map((f) => ({
      value: f.name,
      label: f.problem ? `${f.name} (${f.problem})` : `${f.name} (${f.count})`,
    })),
  ]

  return (
    <div className="devices-page">
      <Expander title="📟 Device alerts" defaultOpen collapseSignal={collapseSignal}>
        <div className="options-card">
          <div className="opt-row">
            <label title="The device list shows the devices with alerts in this time (and named ones), like IDS-Dashboard's Devices page with the same Last.">
              <span className="field-label">Last</span>
              <select value={length} onChange={(e) => setLength(e.target.value)}>
                {(lengths?.lengths ?? ['1 day']).map((l) => (
                  <option key={l} value={l}>{l}</option>
                ))}
              </select>
            </label>
            <label className="device-field">
              <span className="field-label">
                Device{devices.length ? ` (${devices.length})` : ''}
                <button type="button" className="link-btn" onClick={() => refetch()} disabled={isFetching} title="Read the device list again">
                  {isFetching ? 'loading…' : '↻'}
                </button>
              </span>
              <select value={address} onChange={(e) => setAddress(e.target.value)}>
                <option value="">{isFetching && !devices.length ? 'Loading devices…' : 'Choose a device'}</option>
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
              title={!chosen ? 'Choose a device first' : chosen.alerts === 0 ? 'No alerts from or to this device in this time' : undefined}
            >
              {pull.isPending ? 'Pulling…' : '▶ Pull'}
            </button>
            <div className="device-file-field">
              <span className="field-label">Device file to use{files.length ? ` (${files.length})` : ''}</span>
              {files.length === 0 ? (
                <div className="small-muted device-file-empty">None yet - pull one, or Send one from IDS-Dashboard's Devices page.</div>
              ) : (
                <PickList options={fileOptions} value={value} onChange={onChange} placeholder="Choose a file" />
              )}
            </div>
          </div>
          {data && !data.ok && <Callout kind="error">{data.error}</Callout>}
          {message && <Callout kind={message.ok ? 'success' : 'error'}>{message.text}</Callout>}
        </div>
      </Expander>
    </div>
  )
}
