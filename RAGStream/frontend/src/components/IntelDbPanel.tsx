import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api/client'
import { formatPKT } from './Common'

export function IntelDbPanel({ baseUrl, token }: { baseUrl: string; token: string }) {
  const queryClient = useQueryClient()
  const [remoteInfo, setRemoteInfo] = useState<{ ok: boolean; info?: any; error?: string } | null>(null)
  const [downloadJobId, setDownloadJobId] = useState<string | null>(null)

  const { data: local } = useQuery({ queryKey: ['intel-local'], queryFn: api.intelLocal })

  const checkRemote = useMutation({
    mutationFn: () => api.intelRemote({ base_url: baseUrl, token }),
    onSuccess: setRemoteInfo,
  })

  const startDownload = useMutation({
    mutationFn: () => api.intelDownloadStart({ base_url: baseUrl, token }),
    onSuccess: (r) => setDownloadJobId(r.job_id),
  })

  const { data: downloadJob } = useQuery({
    queryKey: ['intel-download-job', downloadJobId],
    queryFn: () => api.intelDownloadStatus(downloadJobId!),
    enabled: !!downloadJobId,
    refetchInterval: (query) => (query.state.data?.status === 'running' ? 1000 : false),
  })

  // Refresh the local status once when a download finishes (not on every
  // render - this panel stays mounted inside the settings menu).
  const downloadDone = downloadJob?.status === 'done'
  useEffect(() => {
    if (downloadDone) queryClient.invalidateQueries({ queryKey: ['intel-local'] })
  }, [downloadDone, queryClient])

  const mb = (b?: number) => `${Math.round((b ?? 0) / (1 << 20))} MB`
  const sources = local?.status ? Object.entries(local.status.sources).map(([n, d]) => `${n} (${d})`).join(', ') : ''

  return (
    <div className="intel-section">
      <div
        className="info-card-title"
        title="Shared DB from the IDS sensor PC (Talos rule docs, CVEs, MITRE ATT&CK). Ranking checks it first, then falls back to rule_docs_preprocessed_by_sid.json."
      >
        🗄️ Threat-intel DB
      </div>
      <p className="intel-status" title={sources || undefined}>
        {!local?.downloaded ? (
          <>Not downloaded - using local rule docs only</>
        ) : (
          <>
            ✅ {mb(local.status!.bytes)} · {formatPKT(local.status!.modified)}
          </>
        )}
      </p>

      <div className="intel-buttons">
        <button onClick={() => checkRemote.mutate()} disabled={checkRemote.isPending} type="button">
          🔍 Check
        </button>
        <button
          className="btn-primary"
          onClick={() => startDownload.mutate()}
          disabled={startDownload.isPending || downloadJob?.status === 'running'}
          type="button"
        >
          ⬇ {local?.downloaded ? 'Update' : 'Download'}
        </button>
      </div>

      {remoteInfo && (
        <p className={`intel-note ${remoteInfo.ok ? '' : 'error'}`}>
          {remoteInfo.ok
            ? `On IDS: ${mb(remoteInfo.info.bytes)} · ${formatPKT(remoteInfo.info.modified)}`
            : remoteInfo.error}
        </p>
      )}
      {downloadJob?.status === 'running' && <p className="intel-note">{downloadJob.progress.message}</p>}
      {downloadJob?.status === 'done' && (
        <p className={`intel-note ${downloadJob.result?.ok ? 'ok' : 'error'}`}>{downloadJob.result?.message}</p>
      )}
    </div>
  )
}
