"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, RefreshCw, ShieldAlert } from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { EvalMetricsCard } from "@/components/EvalMetricsCard";
import { KpiBar } from "@/components/KpiBar";
import { fetchEvaluationMetrics, fetchVulnerabilities } from "@/lib/api";
import { SEVERITY_STYLES, SSVC_STYLES, formatToolName } from "@/lib/format";
import type {
  EvaluationMetricsResponse,
  VulnerabilityResponse,
} from "@/lib/types";

export default function OverviewPage() {
  const { metrics, loadingMetrics, metricsError, refreshMetrics, escalations } =
    useConsole();
  const [actFindings, setActFindings] = useState<VulnerabilityResponse[]>([]);
  const [evalMetrics, setEvalMetrics] =
    useState<EvaluationMetricsResponse | null>(null);
  const [loadingPage, setLoadingPage] = useState(true);

  const loadOverviewData = useCallback(async () => {
    setLoadingPage(true);
    try {
      const [actList, evalData] = await Promise.all([
        fetchVulnerabilities({ ssvc_decision: "Act" }),
        fetchEvaluationMetrics().catch(() => null),
      ]);
      const sorted = [...actList]
        .filter((v) => v.status !== "Fixed" && v.status !== "False Positive")
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 5);
      setActFindings(sorted);
      setEvalMetrics(evalData);
    } finally {
      setLoadingPage(false);
    }
  }, []);

  useEffect(() => {
    void loadOverviewData();
  }, [loadOverviewData, escalations]);

  async function handleRefresh() {
    await Promise.all([refreshMetrics(), loadOverviewData()]);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Security Posture Overview
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Deduplication efficiency, BOD 26-04 SSVC distribution, and immediate Act-tier priorities
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleRefresh()}
          className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {metricsError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
        >
          {metricsError}
        </div>
      )}

      <KpiBar metrics={metrics} loading={loadingMetrics} />

      <section
        aria-label="Priority Action Spotlight"
        className="rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3 dark:border-zinc-800 dark:bg-black/60">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-red-600 dark:text-red-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Priority Action Spotlight (Top 5 Active SSVC Act)
            </h2>
          </div>
          <Link
            href="/vulnerabilities?ssvc_decision=Act"
            className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
          >
            View Full Queue
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        {loadingPage ? (
          <div className="space-y-2 p-4">
            <div className="h-10 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="h-10 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
          </div>
        ) : actFindings.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-600 dark:text-slate-400">
            No active{" "}
            <span className="font-mono font-semibold text-red-700 dark:text-red-400">
              Act
            </span>
            -tier findings.{" "}
            <Link
              href="/ingest"
              className="font-medium text-indigo-600 hover:underline dark:text-indigo-400"
            >
              Ingest scans
            </Link>{" "}
            to populate the spotlight.
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-zinc-800">
            {actFindings.map((vuln) => (
              <Link
                key={vuln.id}
                href={`/vulnerabilities/${encodeURIComponent(vuln.id)}`}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${SEVERITY_STYLES[vuln.severity]}`}
                    >
                      {vuln.severity}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${SSVC_STYLES[vuln.ssvc_decision ?? "Act"]}`}
                    >
                      {vuln.ssvc_decision ?? "Act"}
                    </span>
                    <span className="truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                      {vuln.title}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-slate-500 dark:text-slate-400">
                    <span>
                      {vuln.host}
                      {vuln.normalized_path}
                    </span>
                    {vuln.cve_id && <span>· {vuln.cve_id}</span>}
                    <span>
                      · {vuln.sources.map((s) => formatToolName(s)).join(", ")}
                    </span>
                  </div>
                </div>
                <div className="text-right">
                  <div className="font-mono text-base font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                    {vuln.risk_score.toFixed(1)}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Risk Score
                  </div>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>

      <EvalMetricsCard metrics={evalMetrics} loading={loadingPage} />
    </div>
  );
}
