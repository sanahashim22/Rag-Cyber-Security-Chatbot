import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from './api/client'
import { Header } from './components/Header'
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
  const idsBaseUrl = 'http://172.16.20.142:8501'
  const idsToken = 'waa9-75nh-ahvr-mjdt'
  const [fileChoice, setFileChoice] = useState(ALL_FILES_CHOICE)
  const [anyBusy, setBusy] = useState(false)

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
          <Header meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} scan={scan} fileChoice={fileChoice} onFileChange={setFileChoice} />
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
        <Header meta={meta} idsBaseUrl={idsBaseUrl} idsToken={idsToken} scan={scan} fileChoice={fileChoice} onFileChange={setFileChoice} />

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
  )
}
