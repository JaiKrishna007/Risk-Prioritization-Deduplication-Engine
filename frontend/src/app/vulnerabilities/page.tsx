"use client";

import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ChevronLeft, ChevronRight, Filter, Search, X } from "lucide-react";
import { BucketTabs } from "@/components/BucketTabs";
import { useConsole } from "@/components/ConsoleContext";
import { VulnTable } from "@/components/VulnTable";
import {
  ApiError,
  fetchVulnerabilitiesPage,
  updateVulnerabilityStatus,
} from "@/lib/api";
import { VULN_STATUSES } from "@/lib/format";
import type {
  ConfidenceBucket,
  SsvcDecision,
  VulnerabilityResponse,
  VulnStatus,
} from "@/lib/types";

const SSVC_OPTIONS: SsvcDecision[] = ["Act", "Attend", "Track*", "Track"];
const VALID_BUCKETS: ConfidenceBucket[] = [
  "Confirmed",
  "Needs Review",
  "Likely False Positive",
];
const PAGE_SIZE = 25;

function FindingsQueueContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { metrics, refreshMetrics, escalations, showToast } = useConsole();

  const bucketParam = searchParams.get("confidence_bucket") as ConfidenceBucket | null;
  const activeBucket: ConfidenceBucket =
    bucketParam && VALID_BUCKETS.includes(bucketParam) ? bucketParam : "Confirmed";

  const ssvcParam = (searchParams.get("ssvc_decision") as SsvcDecision | null) ?? "";
  const statusParam = (searchParams.get("status") as VulnStatus | null) ?? "";
  const hostParam = searchParams.get("host") ?? "";
  const queryParam = searchParams.get("q") ?? "";

  const [page, setPage] = useState(1);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityResponse[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setPage(1);
  }, [activeBucket, ssvcParam, statusParam, hostParam, queryParam]);

  const updateUrlParams = useCallback(
    (updates: Record<string, string | null>) => {
      const next = new URLSearchParams(searchParams.toString());
      for (const [k, v] of Object.entries(updates)) {
        if (!v) next.delete(k);
        else next.set(k, v);
      }
      const qs = next.toString();
      router.replace(qs ? `/vulnerabilities?${qs}` : "/vulnerabilities");
    },
    [router, searchParams]
  );

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const offset = (page - 1) * PAGE_SIZE;
      const result = await fetchVulnerabilitiesPage({
        confidence_bucket: activeBucket,
        ssvc_decision: ssvcParam || undefined,
        status: statusParam || undefined,
        host: hostParam || undefined,
        limit: queryParam.trim() ? undefined : PAGE_SIZE,
        offset: queryParam.trim() ? undefined : offset,
      });
      setVulnerabilities(result.items);
      setTotalCount(result.totalCount);
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to load findings."
      );
    } finally {
      setLoading(false);
    }
  }, [activeBucket, ssvcParam, statusParam, hostParam, page, queryParam]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings, escalations]);

  const filteredFindings = useMemo(() => {
    const q = queryParam.trim().toLowerCase();
    if (!q) return vulnerabilities;
    return vulnerabilities.filter(
      (v) =>
        v.title.toLowerCase().includes(q) ||
        (v.cve_id && v.cve_id.toLowerCase().includes(q)) ||
        (v.cwe_id && v.cwe_id.toLowerCase().includes(q)) ||
        v.normalized_path.toLowerCase().includes(q) ||
        v.host.toLowerCase().includes(q)
    );
  }, [vulnerabilities, queryParam]);

  // Support both server-side pagination (items.length <= PAGE_SIZE & X-Total-Count)
  // and client-side slicing fallback when backend returns all rows.
  const isClientSliced =
    Boolean(queryParam.trim()) || filteredFindings.length > PAGE_SIZE;
  const effectiveTotal = isClientSliced
    ? filteredFindings.length
    : Math.max(totalCount, filteredFindings.length);
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  const visibleFindings = useMemo(() => {
    if (!isClientSliced) return filteredFindings;
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredFindings.slice(start, start + PAGE_SIZE);
  }, [filteredFindings, isClientSliced, safePage]);

  async function handleStatusChange(id: string, status: VulnStatus) {
    setUpdatingId(id);
    setError(null);
    try {
      await updateVulnerabilityStatus(id, status);
      showToast(`Finding status updated to ${status}.`, "success");
      await Promise.all([loadFindings(), refreshMetrics()]);
    } catch (err) {
      const msg =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to update vulnerability status.";
      setError(msg);
      showToast(msg, "error");
    } finally {
      setUpdatingId(null);
    }
  }

  const hasFilters = Boolean(ssvcParam || statusParam || hostParam || queryParam);
  const rangeStart = effectiveTotal === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1;
  const rangeEnd = Math.min(effectiveTotal, safePage * PAGE_SIZE);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Findings Queue
        </h1>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Prioritized vulnerabilities grouped by confidence bucket and BOD 26-04 SSVC decision
        </p>
      </div>

      <div className="rounded-md border border-slate-200 bg-white p-4 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[220px] flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500"
              aria-hidden="true"
            />
            <input
              type="text"
              value={queryParam}
              onChange={(e) => updateUrlParams({ q: e.target.value || null })}
              placeholder="Search title, CVE, CWE, or path..."
              aria-label="Search findings"
              className="w-full rounded border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Filter className="h-4 w-4 text-slate-400 dark:text-slate-500" aria-hidden="true" />
            <select
              aria-label="Filter by SSVC decision"
              value={ssvcParam}
              onChange={(e) =>
                updateUrlParams({ ssvc_decision: e.target.value || null })
              }
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
            >
              <option value="">All SSVC Tiers</option>
              {SSVC_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  SSVC: {opt}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by status"
              value={statusParam}
              onChange={(e) => updateUrlParams({ status: e.target.value || null })}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
            >
              <option value="">All Statuses</option>
              {VULN_STATUSES.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>

            <input
              type="text"
              value={hostParam}
              onChange={(e) => updateUrlParams({ host: e.target.value || null })}
              placeholder="Host filter..."
              aria-label="Filter by host"
              className="w-36 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100 dark:placeholder:text-slate-500"
            />

            {hasFilters && (
              <button
                type="button"
                onClick={() =>
                  updateUrlParams({
                    ssvc_decision: null,
                    status: null,
                    host: null,
                    q: null,
                  })
                }
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                Clear
              </button>
            )}
          </div>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
        >
          {error}
        </div>
      )}

      <section
        aria-label="Prioritized vulnerabilities"
        className="overflow-hidden rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
      >
        <BucketTabs
          activeBucket={activeBucket}
          onSelectBucket={(b) => updateUrlParams({ confidence_bucket: b })}
          bucketCounts={metrics?.bucket_counts ?? {}}
        />

        <VulnTable
          vulnerabilities={visibleFindings}
          loading={loading}
          updatingId={updatingId}
          onStatusChange={handleStatusChange}
        />

        {!loading && effectiveTotal > 0 && (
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

export default function VulnerabilitiesPage() {
  return (
    <Suspense
      fallback={
        <div className="rounded-md border border-slate-200 bg-white p-8 text-sm text-slate-600 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a] dark:text-slate-400">
          Loading findings queue...
        </div>
      }
    >
      <FindingsQueueContent />
    </Suspense>
  );
}
