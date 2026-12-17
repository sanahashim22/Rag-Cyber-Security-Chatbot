import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from './api/client'
import { Header, type AppView } from './components/Header'
import { DevicesPage, ALL_DEVICE_FILES } from './components/DeviceAlerts'
import { ALL_FILES_CHOICE } from './components/FileSelector'
import { Callout } from './components/Common'
import { SingleModelPanel } from './components/SingleModelPanel'
import { ChatWidget } from './components/ChatWidget'

const DEFAULT_CHAT_MODEL = 'llama3.2'
// Ranking-only models that can't generate a chat answer.
const NON_CHAT_MODELS = new Set(['jevk5-gguf'])

// Counts how many times `value` has changed (starts at 0).
function useChangeCounter(value: unknown) {
  const [count, setCount] = useState(0)
  const prev = useRef(value)
  useEffect(() => {
    if (prev.current !== value) setCount((n) => n + 1)
    prev.current = value
  }, [value])
  return count
}

export default function App() {
  const { data: meta } = useQuery({ queryKey: ['meta'], queryFn: api.meta })
  const { data: modelsInfo } = useQuery({ queryKey: ['models'], queryFn: api.models })
  const { data: scan } = useQuery({ queryKey: ['alerts-scan'], queryFn: api.scanAlerts, refetchInterval: 4000 })

  // IDS-Dashboard connection - not shown in the UI; change it here.
  const idsBaseUrl = 'http://172.16.16.128:8501'
  const idsToken = 'waa9-75nh-ahvr-mjdt'
  const [fileChoice, setFileChoice] = useState(ALL_FILES_CHOICE)
  const [alertsBusy, setAlertsBusy] = useState(false)
  const [devicesBusy, setDevicesBusy] = useState(false)
  const anyBusy = alertsBusy || devicesBusy

  // Device files (device_alerts/): pulled in the Devices view or sent from
  // IDS-Dashboard's Devices page. The chosen one is kept across reloads and
  // falls back to all files combined when it's gone (or none was chosen yet).
  const { data: deviceFilesResult } = useQuery({ queryKey: ['device-files'], queryFn: api.deviceFiles, refetchInterval: 4000 })
  const deviceFiles = deviceFilesResult?.files ?? []
  const [deviceFile, setDeviceFileState] = useState(() => localStorage.getItem('device-file') || ALL_DEVICE_FILES)
  const setDeviceFile = (v: string) => {
    setDeviceFileState(v)
    localStorage.setItem('device-file', v)
  }
  const deviceFileGone = deviceFile !== ALL_DEVICE_FILES && !deviceFiles.some((f) => f.name === deviceFile)
  useEffect(() => {
    if (deviceFilesResult && deviceFileGone) setDeviceFileState(ALL_DEVICE_FILES)
  }, [deviceFilesResult, deviceFileGone])

  const [view, setViewState] = useState<AppView>(() => (localStorage.getItem('app-view') === 'devices' ? 'devices' : 'alerts'))
  const setView = (v: AppView) => {
    setViewState(v)
    localStorage.setItem('app-view', v)
  }
  const headerProps = { meta, idsBaseUrl, idsToken, scan, fileChoice, onFileChange: setFileChoice, view, onViewChange: setView }
  // Close a view's ranking option boxes whenever its
  // ranking run starts or finishes, so the results get the screen space.
  const alertsCollapse = useChangeCounter(alertsBusy)
  const devicesCollapse = useChangeCounter(devicesBusy)
  const devicesPage = (
    <DevicesPage baseUrl={idsBaseUrl} token={idsToken} active={view === 'devices'}
      files={deviceFiles} value={deviceFile} onChange={setDeviceFile} collapseSignal={devicesCollapse} />
  )

  // The selected device file's alerts - the Devices view runs the same
  // ranking pipeline and tabs on them as the Alerts view does on alert_inputs/.
  const { data: deviceEntriesResult } = useQuery({
    // For "All device files" the key also carries the file list, so a newly
    // pulled or received file is added to the combined alerts.
    queryKey: ['device-entries', deviceFile, deviceFile === ALL_DEVICE_FILES ? deviceFiles.map((f) => `${f.name}:${f.count}`).join('|') : ''],
    queryFn: () => api.deviceEntries(deviceFile),
    enabled: deviceFiles.length > 0,
    placeholderData: (prev) => prev,
  })
  const deviceFileInfo = deviceFiles.find((f) => f.name === deviceFile)


  const { data: entriesResult } = useQuery({
    queryKey: ['alert-entries', fileChoice],
    queryFn: () => api.getEntries(fileChoice === ALL_FILES_CHOICE ? undefined : fileChoice),
    enabled: !!scan && scan.file_summaries.length > 0,
  })

  // The assistant follows the ranking model selected in the open view -
  // except JevK5, which only picks a severity rank and can't write answers,
  // so chat falls back to the default model then.
  const [alertsModel, setAlertsModel] = useState(DEFAULT_CHAT_MODEL)
  const [devicesModel, setDevicesModel] = useState(DEFAULT_CHAT_MODEL)
  const rankingModel = view === 'devices' ? devicesModel : alertsModel
  const chatModel = NON_CHAT_MODELS.has(rankingModel) ? DEFAULT_CHAT_MODEL : rankingModel

  if (!scan || !modelsInfo) {
    return (
      <div className="app-shell">
        <div className="app-main">
          <Header {...headerProps} />
          {view === 'devices' ? devicesPage : <Callout kind="info">Loading…</Callout>}
        </div>
      </div>
    )
  }

  const autoRunLimit = modelsInfo.auto_run_limit
  const totalInFile =
    fileChoice === ALL_FILES_CHOICE
      ? scan.total_parsed
      : scan.file_summaries.find((f) => f.name === fileChoice)?.count ?? 0

  const rankableEntries = entriesResult?.entries ?? []

  return (
    <div className="app-shell">
      <div className="app-main">
        <Header {...headerProps} />

        {/* Both views stay mounted - switching views mustn't lose a
            ranking run or its results. */}
        <div style={{ display: view === 'devices' ? 'block' : 'none' }}>
          {devicesPage}
          {deviceFiles.length === 0 ? null : deviceFileInfo?.problem || deviceFileInfo?.count === 0 ? (
            <Callout kind="warn">No valid alerts found in `{deviceFile}`.</Callout>
          ) : !deviceEntriesResult ? (
            <Callout kind="info">Loading device alerts…</Callout>
          ) : deviceEntriesResult.error ? (
            <Callout kind="error">{deviceEntriesResult.error}</Callout>
          ) : deviceEntriesResult.entries.length === 0 ? (
            <Callout kind="warn">No valid alerts found in `{deviceFile}`.</Callout>
          ) : (
            <SingleModelPanel
              key={deviceFile}
              entries={deviceEntriesResult.entries}
              autoRunLimit={autoRunLimit}
              models={modelsInfo.models}
              meta={meta}
              onBusyChange={setDevicesBusy}
              collapseSignal={devicesCollapse}
              onModelChange={setDevicesModel}
            />
          )}
        </div>
        <div style={{ display: view === 'alerts' ? 'block' : 'none' }}>
          {scan.file_summaries.length === 0 ? (
            <Callout kind="info">
              No alert files yet. Open ⋮ (top right) → 📥 Receive from IDS-Dashboard to pull alerts, or drop a file into{' '}
              <code>alert_inputs/</code>.
            </Callout>
          ) : totalInFile === 0 ? (
            <Callout kind="warn">No valid alerts found in `{fileChoice}`.</Callout>
          ) : !entriesResult ? (
            <Callout kind="info">Loading alerts…</Callout>
          ) : (
            <SingleModelPanel
              entries={rankableEntries}
              autoRunLimit={autoRunLimit}
              models={modelsInfo.models}
              meta={meta}
              onBusyChange={setAlertsBusy}
              collapseSignal={alertsCollapse}
              onModelChange={setAlertsModel}
            />
          )}
        </div>
        <ChatWidget model={chatModel} busy={anyBusy} />
      </div>
    </div>
  )
}
