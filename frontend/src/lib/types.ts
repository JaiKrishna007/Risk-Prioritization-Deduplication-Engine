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
  cvss_component?: number;
  epss_component?: number;
  kev_component?: number;
  asset_component?: number;
  cvss?: number;
  epss?: number;
  kev?: number;
  asset?: number;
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
  suppression_reason?: string | null;
  suppression_expires_at?: string | null;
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
}

export interface AssetResponse {
  id: string;
  host: string;
  name: string;
  exposure: AssetExposure;
  criticality: AssetCriticality;
}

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
