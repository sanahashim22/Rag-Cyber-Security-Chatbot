import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from './api/client'
import { Header, type AppView } from './components/Header'
import { DevicesPage } from './components/DeviceAlerts'
import { ALL_FILES_CHOICE } from './components/FileSelector'
import { Callout } from './components/Common'
import { SingleModelPanel } from './components/SingleModelPanel'
import { ChatWidget } from './components/ChatWidget'

const DEFAULT_CHAT_MODEL = 'llama3.2'
// Ranking-only models that can't generate a chat answer.
const NON_CHAT_MODELS = new Set(['jevk5-gguf'])

export default function App() {
  const { data: meta } = useQuery({ queryKey: ['meta'], queryFn: api.meta })
  const { data: modelsInfo } = useQuery({ queryKey: ['models'], queryFn: api.models })
  const { data: scan } = useQuery({ queryKey: ['alerts-scan'], queryFn: api.scanAlerts, refetchInterval: 4000 })

  // IDS-Dashboard connection - not shown in the UI; change it here.
  const idsBaseUrl = 'http://172.16.16.128:8501'
  const idsToken = 'waa9-75nh-ahvr-mjdt'
  const [fileChoice, setFileChoice] = useState(ALL_FILES_CHOICE)
  const [anyBusy, setBusy] = useState(false)

  // Device files (device_alerts/): pulled from the ⋮ menu or sent from
  // IDS-Dashboard's Devices page. The chosen one is kept across reloads and
  // falls back to the newest file when it's gone (or none was chosen yet).
  const { data: deviceFilesResult } = useQuery({ queryKey: ['device-files'], queryFn: api.deviceFiles, refetchInterval: 4000 })
  const deviceFiles = deviceFilesResult?.files ?? []
  const [deviceFile, setDeviceFileState] = useState(() => localStorage.getItem('device-file') ?? '')
  const setDeviceFile = (v: string) => {
    setDeviceFileState(v)
    localStorage.setItem('device-file', v)
  }
  const newestDeviceFile = deviceFiles[0]?.name ?? ''
  const deviceFileGone = !deviceFiles.some((f) => f.name === deviceFile)
  useEffect(() => {
    if (deviceFilesResult && deviceFileGone && newestDeviceFile !== deviceFile) setDeviceFileState(newestDeviceFile)
  }, [deviceFilesResult, deviceFileGone, newestDeviceFile, deviceFile])

  const [view, setViewState] = useState<AppView>(() => (localStorage.getItem('app-view') === 'devices' ? 'devices' : 'alerts'))
  const setView = (v: AppView) => {
    setViewState(v)
    localStorage.setItem('app-view', v)
  }
  const headerProps = { meta, idsBaseUrl, idsToken, scan, fileChoice, onFileChange: setFileChoice, view, onViewChange: setView }
  const devicesPage = (
    <DevicesPage baseUrl={idsBaseUrl} token={idsToken} active={view === 'devices'}
      files={deviceFiles} value={deviceFile} onChange={setDeviceFile} />
  )

  // Close the ranking options box whenever a
  // ranking run starts or finishes, so the results get the screen space.
  const [collapseSignal, setCollapseSignal] = useState(0)
  const prevBusy = useRef(anyBusy)
  useEffect(() => {
    if (prevBusy.current !== anyBusy) setCollapseSignal((n) => n + 1)
    prevBusy.current = anyBusy
  }, [anyBusy])

  const { data: entriesResult } = useQuery({
    queryKey: ['alert-entries', fileChoice],
    queryFn: () => api.getEntries(fileChoice === ALL_FILES_CHOICE ? undefined : fileChoice),
    enabled: !!scan && scan.file_summaries.length > 0,
  })

  const [chatModel, setChatModel] = useState(DEFAULT_CHAT_MODEL)
  // The assistant follows the selected ranking model - except JevK5, which
  // only picks a severity rank and can't write answers, so chat falls back
  // to the default model then.
  const followRankingModel = (m: string) => setChatModel(NON_CHAT_MODELS.has(m) ? DEFAULT_CHAT_MODEL : m)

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

        {/* Both views stay mounted - switching to Devices mustn't lose a
            ranking run or its results. */}
        <div style={{ display: view === 'devices' ? 'block' : 'none' }}>{devicesPage}</div>
        <div style={{ display: view === 'alerts' ? 'block' : 'none' }}>
        {scan.file_summaries.length === 0 ? (
          <>
            <Callout kind="info">
              No alert files yet. Open ⋮ (top right) → 📥 Receive from IDS-Dashboard to pull alerts, or drop a file into{' '}
              <code>alert_inputs/</code>.
            </Callout>
            <ChatWidget model={chatModel} busy={anyBusy} />
          </>
        ) : (
          <>
            {totalInFile === 0 ? (
              <>
                <Callout kind="warn">No valid alerts found in `{fileChoice}`.</Callout>
                <ChatWidget model={chatModel} busy={anyBusy} />
              </>
            ) : !entriesResult ? (
              <Callout kind="info">Loading alerts…</Callout>
            ) : (
              <>
                <SingleModelPanel
                  entries={rankableEntries}
                  autoRunLimit={autoRunLimit}
                  models={modelsInfo.models}
                  meta={meta}
                  onBusyChange={setBusy}
                  collapseSignal={collapseSignal}
                  onModelChange={followRankingModel}
                />

                <ChatWidget model={chatModel} busy={anyBusy} />
              </>
            )}
          </>
        )}
        </div>
      </div>
    </div>
  )
}
