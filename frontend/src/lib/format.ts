import type { SeverityLevel, SsvcDecision, VulnStatus } from "@/lib/types";

export const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  CRITICAL:
    "bg-red-50 text-red-700 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-900/70",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950/50 dark:text-orange-300 dark:border-orange-900/70",
  MEDIUM:
    "bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-900/70",
  LOW: "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/50 dark:text-sky-300 dark:border-sky-900/70",
  INFO: "bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-zinc-700",
};

export const VULN_STATUSES: VulnStatus[] = [
  "Open",
  "Confirmed",
  "False Positive",
  "Fixed",
];

export const ASSET_EXPOSURES = ["public", "internal"] as const;
export const ASSET_CRITICALITIES = ["critical", "high", "medium", "low"] as const;

export const SSVC_STYLES: Record<SsvcDecision, string> = {
  Act: "bg-red-50 text-red-700 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-900/70",
  Attend:
    "bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950/50 dark:text-orange-300 dark:border-orange-900/70",
  "Track*":
    "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/50 dark:text-sky-300 dark:border-sky-900/70",
  Track:
    "bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-zinc-700",
};

export const SSVC_DEFAULT_SLA_DAYS: Record<SsvcDecision, number> = {
  Act: 3,
  Attend: 14,
  "Track*": 30,
  Track: 60,
};

export function formatToolName(tool: string): string {
  switch (tool.toLowerCase()) {
    case "zap":
      return "OWASP ZAP";
    case "nuclei":
      return "Nuclei";
    case "trivy":
      return "Trivy";
    case "sarif":
      return "Semgrep SARIF";
    default:
      return tool;
  }
}

export function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(1)} MB`;
}
