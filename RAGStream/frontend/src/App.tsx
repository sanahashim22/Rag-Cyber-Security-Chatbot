import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from './api/client'
import { Header } from './components/Header'
import { ALL_FILES_CHOICE, FileDropdown } from './components/FileSelector'
import { Callout } from './components/Common'
import { SingleModelPanel } from './components/SingleModelPanel'
import { ChatWidget } from './components/ChatWidget'

export default function App() {
  const { data: meta } = useQuery({ queryKey: ['meta'], queryFn: api.meta })
  const { data: modelsInfo } = useQuery({ queryKey: ['models'], queryFn: api.models })
  const { data: scan } = useQuery({ queryKey: ['alerts-scan'], queryFn: api.scanAlerts, refetchInterval: 4000 })

  const [idsBaseUrl, setIdsBaseUrl] = useState('http://172.16.20.142:8501')
  const [idsToken, setIdsToken] = useState('waa9-75nh-ahvr-mjdt')
  const setIds = (b: string, t: string) => {
    setIdsBaseUrl(b)
    setIdsToken(t)
  }
  const [fileChoice, setFileChoice] = useState(ALL_FILES_CHOICE)
  const [anyBusy, setBusy] = useState(false)

  // Close the input boxes (file picker, ranking options) whenever a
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

  const [chatModel, setChatModel] = useState('llama3.2')

  if (!scan || !modelsInfo) {
    return (
      <div className="app-shell">
        <div className="app-main">
          <Header meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} onIdsChange={setIds} />
          <Callout kind="info">Loading…</Callout>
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
        <Header meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} onIdsChange={setIds} />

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
            <FileDropdown scan={scan} value={fileChoice} onChange={setFileChoice} collapseSignal={collapseSignal} />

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
                  onModelChange={setChatModel}
                />

                <ChatWidget model={chatModel} busy={anyBusy} />
              </>
            )}
          </>
        )}
      </div>
    </div>
  )
}
