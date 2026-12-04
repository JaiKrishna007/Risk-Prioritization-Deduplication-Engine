export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type ConfidenceBucket =
  | "Confirmed"
  | "Needs Review"
  | "Likely False Positive";

export type VulnStatus = "Open" | "Confirmed" | "False Positive" | "Fixed";

export type ScannerTool = "zap" | "nuclei" | "trivy" | "sarif";

export type SsvcDecision = "Act" | "Attend" | "Track*" | "Track";

export type AssetExposure = "public" | "internal";

export type AssetCriticality = "critical" | "high" | "medium" | "low";

export interface ScoreBreakdown {
  cvss_contribution?: number;
  epss_contribution?: number;
  kev_contribution?: number;
  asset_contribution?: number;
  asset_criticality_score?: number;
  cvss_component?: number;
  epss_component?: number;
  kev_component?: number;
  asset_component?: number;
  cvss?: number;
  epss?: number;
  kev?: number;
  asset?: number;
}

export type VexJustification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_not_in_execute_path"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "inline_mitigations_already_exist";

export interface DecisionSnapshot {
  exposure: string;
  exploitation: string;
  automatability: string;
  technical_impact: string;
  evaluated_at: string;
}

export interface TierChangeEvent {
  timestamp: string;
  previous_ssvc: SsvcDecision;
  new_ssvc: SsvcDecision;
  previous_risk_score: number;
  new_risk_score: number;
  trigger_reason: string;
}

export interface VulnerabilityResponse {
  id: string;
  fingerprint: string;
  host: string;
  normalized_path: string;
  raw_endpoint: string;
  cve_id: string | null;
  cwe_id: string | null;
  title: string;
  description: string;
  severity: SeverityLevel;
  cvss_score: number;
  epss_score: number;
  in_cisa_kev: boolean;
  risk_score: number;
  confidence_score: number;
  confidence_bucket: ConfidenceBucket;
  sources: string[];
  evidence: string[];
  occurrence_count: number;
  status: VulnStatus;
  first_seen: string;
  last_seen: string;
  score_breakdown?: ScoreBreakdown | null;
  ssvc_decision?: SsvcDecision | null;
  sla_days?: number | null;
  sla_due_at?: string | null;
  decision_snapshot?: DecisionSnapshot | null;
  tier_history?: TierChangeEvent[];
  suppression_reason?: string | null;
  suppression_expires_at?: string | null;
  vex_justification?: VexJustification | null;
  active_verification_status?: string | null;
  active_verification_note?: string | null;
}

export interface IngestResponse {
  scan_id: string;
  raw_alert_count: number;
  new_unique_count: number;
  merged_duplicate_count: number;
  suppressed_count: number;
  health_warning?: string | null;
}

export interface MetricsResponse {
  total_raw_alerts: number;
  total_unique: number;
  noise_reduction_pct: number;
  bucket_counts: Record<string, number>;
  ssvc_counts?: Record<string, number>;
}

export interface AssetResponse {
  id: string;
  host: string;
  name: string;
  exposure: AssetExposure;
  criticality: AssetCriticality;
}

export interface AssetCreatePayload {
  host: string;
  name: string;
  exposure: AssetExposure;
  criticality: AssetCriticality;
}

export interface ScanRunRecord {
  scan_id: string;
  source_tool: string;
  ingested_at: string;
  raw_alert_count: number;
  new_unique_count: number;
  merged_duplicate_count: number;
  suppressed_count: number;
  status: "success" | "failed";
  target_hosts?: string[];
  target_host?: string | null;
  filename?: string | null;
}

export interface PaginatedResult<T> {
  items: T[];
  totalCount: number;
}

export type ApiHealthStatus = "online" | "fallback" | "unreachable";

export interface AssetUpdate {
  name?: string;
  exposure: AssetExposure;
  criticality: AssetCriticality;
}

export interface RescoreResponse {
  rescored_count: number;
  message?: string;
}

export interface TriageRequest {
  status: VulnStatus;
  suppression_reason?: string | null;
  suppression_days?: number;
  vex_justification?: VexJustification | null;
}

export interface EscalatedFinding {
  id: string;
  cve_id?: string | null;
  title: string;
  host: string;
  previous_ssvc: SsvcDecision;
  new_ssvc: SsvcDecision;
  previous_risk_score: number;
  new_risk_score: number;
  reopened: boolean;
}

export interface ThreatSpikeResponse {
  cve_id: string;
  escalated_count: number;
  escalated_findings: EscalatedFinding[];
}

export interface RemediationBriefResponse {
  vulnerability_id: string;
  title: string;
  root_cause: string;
  merged_evidence_summary: string;
  recommended_fix_steps: string[];
  verification_checklist: string[];
  markdown_brief: string;
  generator_mode: "llm_gemini" | "llm_openai" | "offline_template";
}

export interface DemoLoadResponse {
  total_raw_alerts?: number;
  total_unique?: number;
  scans_loaded?: number;
  message?: string;
}

export interface EvaluationMetricsResponse {
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  recall_pct: number;
  precision_pct: number;
  fp_reduction_pct: number;
  total_labeled?: number;
}
