import type {
  AssetCriticality,
  AssetExposure,
  SeverityLevel,
  SsvcDecision,
  VulnStatus,
} from "./types";

export const VULN_STATUSES: VulnStatus[] = [
  "Open",
  "Confirmed",
  "False Positive",
  "Fixed",
];

export const ASSET_EXPOSURES: AssetExposure[] = ["public", "internal"];

export const ASSET_CRITICALITIES: AssetCriticality[] = [
  "critical",
  "high",
  "medium",
  "low",
];

export const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  CRITICAL: "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]",
  HIGH: "border-[#FED7AA] bg-[#FFF7ED] text-[#C2410C]",
  MEDIUM: "border-[#FEF08A] bg-[#FEFCE8] text-[#A16207]",
  LOW: "border-[#E5E7EB] bg-[#F3F4F6] text-[#374151]",
  INFO: "border-[#E5E7EB] bg-[#F9FAFB] text-[#4B5563]",
};

export const SSVC_STYLES: Record<SsvcDecision, string> = {
  Act: "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]",
  Attend: "border-[#FED7AA] bg-[#FFF7ED] text-[#C2410C]",
  "Track*": "border-[#FEF08A] bg-[#FEFCE8] text-[#A16207]",
  Track: "border-[#D9DEE7] bg-[#F3F4F6] text-[#374151]",
};

export const SSVC_DEFAULT_SLA_DAYS: Record<SsvcDecision, number> = {
  Act: 3,
  Attend: 14,
  "Track*": 30,
  Track: 60,
};

const TOOL_LABELS: Record<string, string> = {
  zap: "OWASP ZAP",
  nuclei: "Nuclei",
  trivy: "Trivy",
  sarif: "Semgrep SARIF",
};

export function formatToolName(tool: string): string {
  const key = tool.toLowerCase();
  return TOOL_LABELS[key] ?? tool;
}

export function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}
