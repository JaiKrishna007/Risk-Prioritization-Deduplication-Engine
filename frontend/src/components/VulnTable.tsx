"use client";

import { ShieldAlert } from "lucide-react";
import {
  SEVERITY_STYLES,
  SSVC_STYLES,
  VULN_STATUSES,
  formatToolName,
} from "@/lib/format";
import type { VulnerabilityResponse, VulnStatus } from "@/lib/types";

interface VulnTableProps {
  vulnerabilities: VulnerabilityResponse[];
  loading: boolean;
  updatingId: string | null;
  onSelectVuln: (vuln: VulnerabilityResponse) => void;
  onStatusChange: (id: string, status: VulnStatus) => void;
}

function getSlaBadge(vuln: VulnerabilityResponse): { label: string; style: string } {
  if (vuln.status === "Fixed") {
    return {
      label: "Resolved",
      style: "border-[#D9DEE7] bg-[#F3F4F6] text-[#4B5563]",
    };
  }
  if (vuln.status === "False Positive") {
    return {
      label: "Suppressed",
      style: "border-[#D9DEE7] bg-[#F3F4F6] text-[#4B5563]",
    };
  }

  const dueIso = vuln.sla_due_at;
  let daysLeft: number;
  if (dueIso) {
    const diffMs = new Date(dueIso).getTime() - Date.now();
    daysLeft = Math.ceil(diffMs / (1000 * 60 * 60 * 24));
  } else {
    daysLeft = vuln.sla_days ?? 60;
  }

  if (daysLeft < 0) {
    return {
      label: `Overdue (${Math.abs(daysLeft)}d)`,
      style: "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]",
    };
  }
  if (daysLeft <= 3) {
    return {
      label: `${daysLeft}d left`,
      style: "border-[#FDE68A] bg-[#FFFBEB] text-[#92400E]",
    };
  }
  return {
    label: `${daysLeft}d left`,
    style: "border-[#D9DEE7] bg-[#F8FAFC] text-[#374151]",
  };
}

export function VulnTable({
  vulnerabilities,
  loading,
  updatingId,
  onSelectVuln,
  onStatusChange,
}: VulnTableProps) {
  const sorted = [...vulnerabilities].sort(
    (a, b) => b.risk_score - a.risk_score
  );

  if (loading) {
    return (
      <div className="divide-y divide-[#E5E7EB] bg-white">
        {Array.from({ length: 4 }).map((_, idx) => (
          <div key={idx} className="flex items-center gap-4 px-5 py-4">
            <div className="h-6 w-14 animate-pulse rounded bg-[#E5E7EB]" />
            <div className="flex-1 space-y-2">
              <div className="h-4 w-1/3 animate-pulse rounded bg-[#E5E7EB]" />
              <div className="h-3 w-1/4 animate-pulse rounded bg-[#F3F4F6]" />
            </div>
            <div className="h-6 w-24 animate-pulse rounded bg-[#E5E7EB]" />
          </div>
        ))}
      </div>
    );
  }

  if (sorted.length === 0) {
    return (
      <div className="bg-white px-6 py-12 text-center">
        <p className="text-sm font-medium text-[#111827]">
          No vulnerabilities in this bucket
        </p>
        <p className="mt-1 text-xs text-[#6B7280]">
          Ingest a scanner report above or switch confidence tabs to inspect other findings.
        </p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto bg-white">
      <table className="min-w-full divide-y divide-[#D9DEE7] text-left text-sm">
        <thead className="bg-[#FAFBFD] text-xs font-medium text-[#4B5563]">
          <tr>
            <th scope="col" className="w-28 px-4 py-3">
              Risk Score
            </th>
            <th scope="col" className="px-4 py-3">
              Vulnerability &amp; Endpoint
            </th>
            <th scope="col" className="px-4 py-3">
              CVE / CWE
            </th>
            <th scope="col" className="px-4 py-3">
              Sources
            </th>
            <th scope="col" className="w-28 px-4 py-3">
              Confidence
            </th>
            <th scope="col" className="w-40 px-4 py-3">
              Status
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[#E5E7EB]">
          {sorted.map((vuln) => {
            const isUpdating = updatingId === vuln.id;

            return (
              <tr
                key={vuln.id}
                tabIndex={0}
                onClick={() => onSelectVuln(vuln)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectVuln(vuln);
                  }
                }}
                className="cursor-pointer transition-colors hover:bg-[#F8FAFC] focus:outline-none focus-visible:bg-[#EFF6FF] focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#0F4C81]"
              >
                <td className="px-4 py-3.5 align-top">
                  <div className="flex flex-col items-start gap-1">
                    <div className="flex items-center gap-1.5">
                      <span className="text-base font-semibold text-[#111827] tabular-nums">
                        {vuln.risk_score.toFixed(1)}
                      </span>
                      {vuln.ssvc_decision && (
                        <span
                          className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                            SSVC_STYLES[vuln.ssvc_decision]
                          }`}
                        >
                          {vuln.ssvc_decision}
                        </span>
                      )}
                    </div>
                    <span
                      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold ${
                        SEVERITY_STYLES[vuln.severity]
                      }`}
                    >
                      {vuln.severity}
                    </span>
                    {(() => {
                      const sla = getSlaBadge(vuln);
                      return (
                        <span
                          className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium tabular-nums ${sla.style}`}
                        >
                          {sla.label}
                        </span>
                      );
                    })()}
                  </div>
                </td>

                <td className="max-w-md px-4 py-3.5 align-top">
                  <div className="font-medium text-[#111827]">
                    {vuln.title}
                  </div>
                  <div className="mt-1 truncate font-mono text-xs text-[#4B5563]">
                    {vuln.host}
                    {vuln.normalized_path}
                  </div>
                </td>

                <td className="px-4 py-3.5 align-top">
                  <div className="flex flex-col items-start gap-1">
                    {vuln.cve_id ? (
                      <span className="font-mono text-xs font-medium text-[#111827]">
                        {vuln.cve_id}
                      </span>
                    ) : null}
                    {vuln.cwe_id ? (
                      <span className="font-mono text-xs text-[#4B5563]">
                        {vuln.cwe_id}
                      </span>
                    ) : null}
                    {!vuln.cve_id && !vuln.cwe_id ? (
                      <span className="text-xs text-[#9CA3AF]">—</span>
                    ) : null}
                    {vuln.in_cisa_kev && (
                      <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 text-[11px] font-semibold text-[#B91C1C]">
                        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        CISA KEV
                      </span>
                    )}
                  </div>
                </td>

                <td className="px-4 py-3.5 align-top">
                  <div className="flex flex-wrap gap-1.5">
                    {vuln.sources.map((src) => (
                      <span
                        key={src}
                        className="inline-flex items-center rounded border border-[#D9DEE7] bg-[#F6F7F9] px-2 py-0.5 text-xs font-medium text-[#374151]"
                      >
                        {formatToolName(src)}
                      </span>
                    ))}
                  </div>
                </td>

                <td className="px-4 py-3.5 align-top">
                  <span className="font-mono text-sm font-medium text-[#111827] tabular-nums">
                    {vuln.confidence_score}%
                  </span>
                </td>

                <td
                  className="px-4 py-3.5 align-top"
                  onClick={(e) => e.stopPropagation()}
                  onKeyDown={(e) => e.stopPropagation()}
                >
                  <label className="sr-only" htmlFor={`status-${vuln.id}`}>
                    Status for {vuln.title}
                  </label>
                  <select
                    id={`status-${vuln.id}`}
                    value={vuln.status}
                    disabled={isUpdating}
                    onChange={(e) =>
                      onStatusChange(vuln.id, e.target.value as VulnStatus)
                    }
                    className="block w-full rounded border border-[#D9DEE7] bg-white px-2.5 py-1.5 text-xs font-medium text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:cursor-wait disabled:opacity-60"
                  >
                    {VULN_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {status}
                      </option>
                    ))}
                  </select>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
