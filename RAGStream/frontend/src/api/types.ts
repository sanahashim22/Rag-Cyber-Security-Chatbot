// Shapes verified directly against the running backend (api/ranking_service.py,
// snort_ranking.py) - see RunDetail for exactly what rank_one_alert() returns.

export interface AlertEntry {
  alert_id: number | string
  alert: Record<string, any>
  [key: string]: any
}

export interface ScanResult {
  file_summaries: { name: string; count: number }[]
  warnings: string[]
  fhash: string
  total_parsed: number
  alert_inputs_dir: string
}

export interface EntriesResult {
  entries: AlertEntry[]
  warnings: string[]
  fhash: string
}

export interface RunDetail {
  model_severity_rank: number
  model_justification: string
  model_defaulted: boolean
  retrieved_context: string
  rag_relevance_score: number
  rule_doc_sid: any
  rule_doc_block: string
  rule_doc_source: string
  snort_priority: any
  expected_new_rank_range: [number, number] | null
  mismatch_with_snort: boolean
  mismatch_justification: string | null
  reported_sid: any
  sid_match: boolean
  judge_score: number | null
  judge_reasoning: string | null
  judge_model: string | null
  // Only present for jevk5-gguf (a calibrated decision-readout, not a chat
  // LLM) - see snort_ranking.py's JEVK5_MODEL_NAME branch in rank_one_alert.
  model_confidence?: number | null
  model_choice_probabilities?: Record<string, number> | null
  timings: TimingStage[]
}

export interface TimingStage {
  stage: string
  start_ts: string
  end_ts: string
  duration_sec: number
  attempts?: TimingAttempt[]
  // jevk5-gguf only: the ranking call split into time spent on Kaggle
  // (JevK5 compute + queue wait, reported by the server), network/tunnel
  // transit, and this machine. Absent for every other model. Older runs
  // have no network_sec - their local_sec is local + network combined.
  kaggle_sec?: number
  local_sec?: number
  network_sec?: number
}

export interface TimingAttempt {
  round?: number
  attempt: number
  start_ts: string
  end_ts: string
  duration_sec: number
  model_load_sec?: number
  prompt_tokens?: number
  prompt_eval_sec?: number
  response_eval_sec?: number
  kaggle_sec?: number
  local_sec?: number
  network_sec?: number
  outcome: string
}

export interface AlertTimings {
  alert_start_ts: string
  alert_end_ts: string
  alert_duration_sec: number
  retrieval: TimingStage | null
  runs: TimingStage[][]
}

export interface ProcessedAlert {
  alert_entry: AlertEntry
  runs: RunDetail[]
  ranks: number[]
  consistent: boolean
  timings: AlertTimings
}

export interface CorrelationGroup {
  kind: string
  alert_ids: string[]
  combined_severity_rank: number | null
  event_description: string
}

export interface CorrelationResult {
  groups: CorrelationGroup[]
  timings?: TimingStage[]
  [key: string]: any
}

export interface AggregateStats {
  total_alerts: number
  n_judgments: number
  consistent_count: number
  rank_counts: number[]
  avg_judge: number | null
}

export interface AlertTableRow {
  alert_id: number | string
  source: string
  alert_message: string
  actual_ranking: any
  sid: any
  majority_rank: number
  ranks: number[]
  consistent: boolean
  avg_judge_score: number | null
  confidence: number | null
}

export interface SingleRunResult {
  kind: 'single'
  model: string
  processed: ProcessedAlert[]
  correlation: CorrelationResult | null
  stats: AggregateStats
  alert_table: AlertTableRow[]
  correlation_table: ReturnType<typeof Object>[]
  report_markdown: string
  timing_text: string
}

export interface ComparisonModelRow {
  majority_rank: number
  ranks: number[]
  avg_judge_score: number | null
}

export interface ComparisonRow {
  alert_id: number | string
  source: string
  alert_message: string
  actual_ranking: any
  sid: any
  models: Record<string, ComparisonModelRow>
}

export interface ComparisonResult {
  kind: 'comparison'
  models: string[]
  per_model: Record<
    string,
    {
      processed: ProcessedAlert[]
      correlation: CorrelationResult | null
      stats: AggregateStats
      alert_table: AlertTableRow[]
      correlation_table: any[]
      report_markdown: string
      timing_text: string
    }
  >
  comparison_rows: ComparisonRow[]
  model_summary: (AggregateStats & { model: string })[]
  timing_text: string
  excel_base64: string
}

export interface JobStatus<T = SingleRunResult | ComparisonResult> {
  id: string
  status: 'running' | 'done' | 'error'
  progress: { message: string; current: number; total: number }
  result: T | null
  error: string | null
}

export interface MetaInfo {
  ollama_host: string
  ollama_is_local: boolean
  doc_names: string[]
  judge_model: string
  severity_meanings: Record<string, string>
}

export interface IntelLocalStatus {
  downloaded: boolean
  status: { bytes: number; modified: string; sources: Record<string, string> } | null
}

export interface ClassificationRule {
  engine: 'snort' | 'suricata'
  gid: number | null
  sid: number | null
  message: string
  count: number
}

export interface ClassificationRow {
  short: string
  description: string
  priority: number | null
  /** false for "none" (no classtype) and for classes not in the official lists */
  official: boolean
  snort: number
  suricata: number
  total: number
  percent: number
  rules: ClassificationRule[]
}

export interface ClassificationResult {
  total: number
  classes: ClassificationRow[]
  sources: Record<string, string>
}

export interface CountedValue {
  /** null = the events that have no value at all (e.g. IGMP has no ports) */
  value: string | null
  count: number
  /** why there's no value - only on the null row */
  reason?: string
}

export interface TopSignature {
  key: string
  engine: 'snort' | 'suricata'
  gid: number | null
  sid: number | null
  rev: number | null
  message: string
  classification: string
  classification_description: string
  priority: number | null
  count: number
  percent: number
  first_seen: string | null
  last_seen: string | null
  unique_sources: number
  unique_destinations: number
  top_sources: CountedValue[]
  top_destinations: CountedValue[]
  top_pairs: CountedValue[]
  top_destination_ports: CountedValue[]
  protocols: CountedValue[]
  /** Ethernet addresses of the events that have no IP layer (e.g. ARP) */
  mac_pairs: CountedValue[]
}

export interface TopSignaturesResult {
  total: number
  unique_signatures: number
  top_n: number
  signatures: TopSignature[]
  other_count: number
}

/** A lab device on IDS-Dashboard, with its alerts in the chosen window. */
export interface RemoteDevice {
  address: string
  name: string | null
  alerts: number
}

/** A file in device_alerts/ - one device's alerts, pulled or sent. */
export interface DeviceFile {
  name: string
  count: number
  bytes: number
  modified_ms: number
  problem: string | null
}

/** Score of one ISO control for one rule: 1 followed, 0.5 partially, 0 not followed, "NA" not applicable. */
export type IsoScore = 0 | 0.5 | 1 | 'NA'

export interface IsoControlScore {
  control: string | null
  name: string | null
  score: IsoScore
  reason: string
}

export interface IsoRow {
  index: number
  alert_id: number | string | null
  message: string
  rule: string
  classification: string
  /** "model": Foundation-Sec-8B-Instruct's per-rule mapping; "none": not mapped by it yet */
  source: 'model' | 'none'
  controls: IsoControlScore[]
  not_followed: string[]
  partially_followed: string[]
  status: 'scored' | 'na' | 'not_mapped'
  following: number | null
  not_following: number | null
}

export interface IsoControlCount {
  control: string
  name: string
  alerts: number
}

/** Alerts of one rule with the same score and reason, grouped with a count. */
export interface IsoControlAlert {
  message: string
  rule: string
  score: IsoScore
  reason: string
  count: number
}

/** One control across all alerts: counts per score and the majority final score. */
export interface IsoByControl {
  control: string
  name: string
  followed: number
  partial: number
  not_followed: number
  total: number
  /** score most alerts gave this control (a tie goes to the lower score) */
  final: 0 | 0.5 | 1
  alerts: IsoControlAlert[]
}

export interface IsoResult {
  total: number
  scored: number
  na: number
  not_mapped: number
  /** device score: average of the controls' final scores, in % */
  score: number | null
  not_following: number | null
  /** older per-alert average, kept for reference */
  alert_score: number | null
  by_control: IsoByControl[]
  failed_controls: IsoControlCount[]
  partial_controls: IsoControlCount[]
  rows: IsoRow[]
  /** distinct rules in these alerts / how many of them Foundation-Sec has mapped */
  rules_total: number
  rules_model: number
  /** what each rule detects, from its own documentation (Talos / Suricata / Snort built-in), keyed by rule */
  descriptions?: Record<string, string>
  mapped_by: string
  source: string
  /** "ISO/IEC 27001:2022 Annex A" or "NIST CSF 2.0" */
  framework?: string
  /** "control" (ISO) or "subcategory" (NIST) */
  unit?: string
  /** the same alerts assessed against NIST CSF 2.0 Subcategories (only its N/A rows are sent) */
  nist?: IsoResult
}
