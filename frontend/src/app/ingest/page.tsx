"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronLeft, ChevronRight, History, Play } from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { UploadPanel } from "@/components/UploadPanel";
import {
  ApiError,
  fetchAssets,
  fetchScanRunsPage,
  loadDemoScans,
} from "@/lib/api";
import { formatTimestamp, formatToolName } from "@/lib/format";
import type { AssetResponse, ScanRunRecord, ScannerTool } from "@/lib/types";

const PAGE_SIZE = 10;

const TOOL_FILTER_OPTIONS: { value: "" | ScannerTool; label: string }[] = [
  { value: "", label: "All Tools" },
  { value: "zap", label: "OWASP ZAP" },
  { value: "nuclei", label: "Nuclei" },
  { value: "trivy", label: "Trivy" },
  { value: "sarif", label: "Semgrep SARIF" },
];

export default function IngestPage() {
  const { refreshMetrics, showToast } = useConsole();
  const [scanRuns, setScanRuns] = useState<ScanRunRecord[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(1);
  const [toolFilter, setToolFilter] = useState<"" | ScannerTool>("");
  const [knownAssets, setKnownAssets] = useState<AssetResponse[]>([]);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [demoFeedback, setDemoFeedback] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  const loadRuns = useCallback(async () => {
    setLoadingRuns(true);
    try {
      const offset = (page - 1) * PAGE_SIZE;
      const result = await fetchScanRunsPage({
        limit: toolFilter ? 100 : PAGE_SIZE,
        offset: toolFilter ? 0 : offset,
        source_tool: toolFilter || undefined,
      });
      setScanRuns(result.items);
      setTotalCount(result.totalCount);
    } catch {
      // Keep existing list on transient errors
    } finally {
      setLoadingRuns(false);
    }
  }, [page, toolFilter]);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    void fetchAssets()
      .then(setKnownAssets)
      .catch(() => {
        // Non-blocking
      });
  }, []);

  const filteredRuns = useMemo(() => {
    if (!toolFilter) return scanRuns;
    return scanRuns.filter(
      (r) => r.source_tool.toLowerCase() === toolFilter.toLowerCase()
    );
  }, [scanRuns, toolFilter]);

  const isClientSliced = Boolean(toolFilter) || filteredRuns.length > PAGE_SIZE;
  const effectiveTotal = isClientSliced
    ? filteredRuns.length
    : Math.max(totalCount, filteredRuns.length);
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  const visibleRuns = useMemo(() => {
    if (!isClientSliced) return filteredRuns;
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredRuns.slice(start, start + PAGE_SIZE);
  }, [filteredRuns, isClientSliced, safePage]);

  async function handleIngestComplete() {
    await Promise.all([refreshMetrics(), loadRuns()]);
  }

  async function handleLoadDemo() {
    setLoadingDemo(true);
    setDemoFeedback(null);
    try {
      const res = await loadDemoScans();
      await Promise.all([refreshMetrics(), loadRuns()]);
      const msg =
        res.message ||
        "Loaded all 4 demo scans (OWASP ZAP, Nuclei, Trivy, Semgrep SARIF).";
      setDemoFeedback({ type: "success", message: msg });
      showToast(msg, "success");
    } catch (err) {
      const msg =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to load demo scans.";
      setDemoFeedback({ type: "error", message: msg });
      showToast(msg, "error");
    } finally {
      setLoadingDemo(false);
    }
  }

  const rangeStart = effectiveTotal === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1;
  const rangeEnd = Math.min(effectiveTotal, safePage * PAGE_SIZE);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Scans &amp; Ingestion
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Upload raw scanner outputs, inspect scanner health warnings, and audit recent ingestion runs
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleLoadDemo()}
          disabled={loadingDemo}
          className="inline-flex items-center gap-1.5 rounded bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          {loadingDemo ? "Loading Demo..." : "Load Demo Scans"}
        </button>
      </div>

      {demoFeedback && (
        <div
          role={demoFeedback.type === "error" ? "alert" : "status"}
          className={`rounded-md border px-4 py-2.5 text-xs font-medium ${
            demoFeedback.type === "error"
              ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
              : "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-300"
          }`}
        >
          {demoFeedback.message}
        </div>
      )}

      <UploadPanel
        onIngestComplete={handleIngestComplete}
        knownAssets={knownAssets}
      />

      <section
        aria-label="Recent Ingestion History"
        className="overflow-hidden rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3 dark:border-zinc-800 dark:bg-black/60">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <History
              className="h-4 w-4 text-indigo-600 dark:text-indigo-400"
              aria-hidden="true"
            />
            <span>Recent Ingestion History</span>
          </div>

          <div className="flex items-center gap-3">
            <select
              aria-label="Filter ingestion history by tool"
              value={toolFilter}
              onChange={(e) => {
                setToolFilter(e.target.value as "" | ScannerTool);
                setPage(1);
              }}
              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
            >
              {TOOL_FILTER_OPTIONS.map((opt) => (
                <option key={opt.value || "all"} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <span className="font-mono text-xs text-slate-600 tabular-nums dark:text-slate-400">
              {effectiveTotal} run(s)
            </span>
          </div>
        </div>

        {loadingRuns ? (
          <div className="space-y-2 p-4">
            <div className="h-9 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="h-9 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
          </div>
        ) : visibleRuns.length === 0 ? (
          <div className="px-4 py-10 text-center text-xs text-slate-600 dark:text-slate-400">
            No scan runs match the current filter. Upload a report or click{" "}
            <strong className="text-slate-900 dark:text-slate-100">
              Load Demo Scans
            </strong>{" "}
            above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-zinc-800">
              <thead className="bg-slate-50 text-slate-600 dark:bg-black/70 dark:text-slate-400">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Tool
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Target Host
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Filename
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Ingested At
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Raw
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    New
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Merged
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Suppressed
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Status
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-zinc-800">
                {visibleRuns.map((run) => {
                  const hostDisplay =
                    run.target_host ||
                    (run.target_hosts && run.target_hosts.length > 0
                      ? run.target_hosts.join(", ")
                      : "—");

                  return (
                    <tr
                      key={run.scan_id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="whitespace-nowrap px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                        {formatToolName(run.source_tool)}
                      </td>
                      <td className="max-w-[160px] truncate px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                        {hostDisplay}
                      </td>
                      <td className="max-w-[180px] truncate px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                        {run.filename || "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                        {formatTimestamp(run.ingested_at)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-slate-900 tabular-nums dark:text-slate-100">
                        {run.raw_alert_count}
                      </td>
                      <td
                        className={`px-4 py-2.5 text-right font-mono tabular-nums ${
                          run.new_unique_count > 0
                            ? "font-medium text-emerald-700 dark:text-emerald-400"
                            : "text-slate-400 dark:text-slate-500"
                        }`}
                      >
                        {run.new_unique_count}
                      </td>
                      <td
                        className={`px-4 py-2.5 text-right font-mono tabular-nums ${
                          run.merged_duplicate_count > 0
                            ? "font-medium text-indigo-600 dark:text-indigo-400"
                            : "text-slate-400 dark:text-slate-500"
                        }`}
                      >
                        {run.merged_duplicate_count}
                      </td>
                      <td
                        className={`px-4 py-2.5 text-right font-mono tabular-nums ${
                          run.suppressed_count > 0
                            ? "font-medium text-amber-700 dark:text-amber-400"
                            : "text-slate-400 dark:text-slate-500"
                        }`}
                      >
                        {run.suppressed_count}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                            run.status === "success"
                              ? "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-300"
                              : "border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
                          }`}
                        >
                          {run.status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {!loadingRuns && effectiveTotal > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-600 dark:border-zinc-800 dark:bg-black/60 dark:text-slate-400">
            <span className="font-mono tabular-nums">
              Showing {rangeStart}–{rangeEnd} of {effectiveTotal}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Previous
              </button>
              <span className="font-mono tabular-nums">
                Page {safePage} / {totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
