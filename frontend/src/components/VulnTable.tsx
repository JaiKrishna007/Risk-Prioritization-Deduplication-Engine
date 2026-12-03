"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { ChevronRight, ShieldAlert } from "lucide-react";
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
  onStatusChange: (id: string, status: VulnStatus) => void;
}

function getSlaBadge(vuln: VulnerabilityResponse): { label: string; style: string } {
  if (vuln.status === "Fixed") {
    return {
      label: "Resolved",
      style:
        "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/50 dark:text-emerald-300",
    };
  }
  if (vuln.status === "False Positive") {
    return {
      label: "Suppressed",
      style:
        "border-slate-200 bg-slate-100 text-slate-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300",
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
      style:
        "border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300",
    };
  }
  if (daysLeft <= 3) {
    return {
      label: `${daysLeft}d left`,
      style:
        "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/50 dark:text-amber-300",
    };
  }
  return {
    label: `${daysLeft}d left`,
    style:
      "border-slate-200 bg-slate-100 text-slate-700 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300",
  };
}

export function VulnTable({
  vulnerabilities,
  loading,
  updatingId,
  onStatusChange,
}: VulnTableProps) {
  const router = useRouter();
  const sorted = [...vulnerabilities].sort(
    (a, b) => b.risk_score - a.risk_score
  );

  if (loading) {
    return (
      <div className="divide-y divide-slate-200 bg-white dark:divide-zinc-800 dark:bg-[#0a0a0a]">
        {Array.from({ length: 4 }).map((_, idx) => (
          <div key={idx} className="flex items-center gap-4 px-5 py-4">
            <div className="h-6 w-14 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="flex-1 space-y-2">
              <div className="h-4 w-1/3 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
              <div className="h-3 w-1/4 animate-pulse rounded bg-slate-100 dark:bg-slate-800/60" />
            </div>
            <div className="h-6 w-24 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
          </div>
        ))}
      </div>
    );
  }

  if (sorted.length === 0) {
    return (
      <div className="bg-white px-6 py-12 text-center dark:bg-[#0a0a0a]">
        <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
          No vulnerabilities match the current filters
        </p>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Adjust your filters, switch confidence tabs, or ingest a new scan on{" "}
          <Link
            href="/ingest"
            className="font-medium text-indigo-600 hover:underline dark:text-indigo-400"
          >
            Scans &amp; Ingestion
          </Link>
          .
        </p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto bg-white dark:bg-[#0a0a0a]">
      <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-zinc-800">
        <thead className="bg-slate-50 text-xs font-medium text-slate-600 dark:bg-black/70 dark:text-slate-400">
          <tr>
            <th scope="col" className="w-32 px-4 py-3">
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
            <th scope="col" className="w-8 px-2 py-3">
              <span className="sr-only">Open detail</span>
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-zinc-800">
          {sorted.map((vuln) => {
            const isUpdating = updatingId === vuln.id;
            const detailHref = `/vulnerabilities/${encodeURIComponent(vuln.id)}`;
            const sla = getSlaBadge(vuln);

            return (
              <tr
                key={vuln.id}
                tabIndex={0}
                onClick={() => router.push(detailHref)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    router.push(detailHref);
                  }
                }}
                className="group cursor-pointer transition-colors hover:bg-slate-50 focus:outline-none focus-visible:bg-slate-50 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-indigo-600 dark:hover:bg-slate-800/50 dark:focus-visible:bg-slate-800/50"
              >
                <td className="px-4 py-3.5 align-top">
                  <div className="flex flex-col items-start gap-1">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                        {vuln.risk_score.toFixed(1)}
                      </span>
                      {vuln.ssvc_decision && (
                        <span
                          className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none font-semibold ${
                            SSVC_STYLES[vuln.ssvc_decision]
                          }`}
                        >
                          {vuln.ssvc_decision}
                        </span>
                      )}
                    </div>
                    <span
                      className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 text-[10px] leading-none font-semibold ${
                        SEVERITY_STYLES[vuln.severity]
                      }`}
                    >
                      {vuln.severity}
                    </span>
                    <span
                      className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none font-medium tabular-nums ${sla.style}`}
                    >
                      {sla.label}
                    </span>
                  </div>
                </td>

                <td className="max-w-md px-4 py-3.5 align-top">
                  <Link
                    href={detailHref}
                    onClick={(e) => e.stopPropagation()}
                    className="font-medium text-slate-900 hover:text-indigo-600 dark:text-slate-100 dark:hover:text-indigo-400"
                  >
                    {vuln.title}
                  </Link>
                  <div className="mt-1 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                    {vuln.host}
                    {vuln.normalized_path}
                  </div>
                </td>

                <td className="px-4 py-3.5 align-top">
                  <div className="flex flex-col items-start gap-1">
                    {vuln.cve_id ? (
                      <span className="whitespace-nowrap font-mono text-xs font-medium text-slate-800 dark:text-slate-200">
                        {vuln.cve_id}
                      </span>
                    ) : null}
                    {vuln.cwe_id ? (
                      <span className="whitespace-nowrap font-mono text-xs text-slate-500 dark:text-slate-400">
                        {vuln.cwe_id}
                      </span>
                    ) : null}
                    {!vuln.cve_id && !vuln.cwe_id ? (
                      <span className="text-xs text-slate-400 dark:text-slate-500">—</span>
                    ) : null}
                    {vuln.in_cisa_kev && (
                      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-red-200 bg-red-50 px-1.5 py-0.5 text-[10px] leading-none font-semibold text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300">
                        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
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
                        className="inline-flex items-center whitespace-nowrap rounded border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300"
                      >
                        {formatToolName(src)}
                      </span>
                    ))}
                  </div>
                </td>

                <td className="px-4 py-3.5 align-top">
                  <div className="font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                    {vuln.confidence_score}%
                  </div>
                  <div className="mt-1 h-1.5 w-16 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                    <div
                      className="h-full rounded-full bg-indigo-600 dark:bg-indigo-500"
                      style={{ width: `${Math.min(100, vuln.confidence_score)}%` }}
                    />
                  </div>
                </td>

                <td
                  className="px-4 py-3.5 align-top"
                  onClick={(e) => e.stopPropagation()}
                  onKeyDown={(e) => e.stopPropagation()}
                >
                  <label htmlFor={`status-${vuln.id}`} className="sr-only">
                    Status for {vuln.title}
                  </label>
                  <select
                    id={`status-${vuln.id}`}
                    value={vuln.status}
                    disabled={isUpdating}
                    onClick={(e) => e.stopPropagation()}
                    onKeyDown={(e) => e.stopPropagation()}
                    onChange={(e) => {
                      e.stopPropagation();
                      onStatusChange(vuln.id, e.target.value as VulnStatus);
                    }}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
                  >
                    {VULN_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {status}
                      </option>
                    ))}
                  </select>
                </td>

                <td className="px-2 py-3.5 align-middle text-right">
                  <ChevronRight
                    className="h-4 w-4 text-slate-300 transition-transform group-hover:translate-x-0.5 group-hover:text-indigo-500 dark:text-slate-600 dark:group-hover:text-indigo-400"
                    aria-hidden="true"
                  />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
