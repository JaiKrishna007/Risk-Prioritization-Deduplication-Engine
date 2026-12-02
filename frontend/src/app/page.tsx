"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import { BucketTabs } from "@/components/BucketTabs";
import { DetailModal } from "@/components/DetailModal";
import { EvalMetricsCard } from "@/components/EvalMetricsCard";
import { KpiBar } from "@/components/KpiBar";
import { UploadPanel } from "@/components/UploadPanel";
import { VulnTable } from "@/components/VulnTable";
import { WhatIfPanel } from "@/components/WhatIfPanel";
import {
  ApiError,
  fetchAssets,
  fetchEvaluationMetrics,
  fetchMetrics,
  fetchVulnerabilities,
  fetchVulnerabilityById,
  updateVulnerabilityStatus,
} from "@/lib/api";
import type {
  AssetResponse,
  ConfidenceBucket,
  EvaluationMetricsResponse,
  MetricsResponse,
  VulnerabilityResponse,
  VulnStatus,
} from "@/lib/types";

export default function DashboardPage() {
  const [activeBucket, setActiveBucket] =
    useState<ConfidenceBucket>("Confirmed");
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [evalMetrics, setEvalMetrics] =
    useState<EvaluationMetricsResponse | null>(null);
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<
    VulnerabilityResponse[]
  >([]);
  const [selectedVuln, setSelectedVuln] =
    useState<VulnerabilityResponse | null>(null);

  const [loadingMetrics, setLoadingMetrics] = useState(true);
  const [loadingEval, setLoadingEval] = useState(true);
  const [loadingAssets, setLoadingAssets] = useState(true);
  const [loadingTable, setLoadingTable] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);

  const loadDashboard = useCallback(async (bucket: ConfidenceBucket) => {
    setLoadingMetrics(true);
    setLoadingEval(true);
    setLoadingAssets(true);
    setLoadingTable(true);
    setPageError(null);

    try {
      const [metricsData, vulnData, assetsData, evalData] = await Promise.all([
        fetchMetrics(),
        fetchVulnerabilities({ confidence_bucket: bucket }),
        fetchAssets().catch(() => [] as AssetResponse[]),
        fetchEvaluationMetrics().catch(() => null),
      ]);
      setMetrics(metricsData);
      setVulnerabilities(vulnData);
      setAssets(assetsData);
      setEvalMetrics(evalData);
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Unable to connect to the risk engine API.";
      setPageError(message);
    } finally {
      setLoadingMetrics(false);
      setLoadingEval(false);
      setLoadingAssets(false);
      setLoadingTable(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard(activeBucket);
  }, [activeBucket, loadDashboard]);

  async function handleRefreshAll() {
    await loadDashboard(activeBucket);
  }

  async function handleSelectVuln(vuln: VulnerabilityResponse) {
    setSelectedVuln(vuln);
    try {
      const fresh = await fetchVulnerabilityById(vuln.id);
      setSelectedVuln(fresh);
    } catch {
      // Keep the row snapshot already shown in the modal if detail refresh fails
    }
  }

  async function refreshSummaryMetrics() {
    const [metricsData, evalData] = await Promise.all([
      fetchMetrics(),
      fetchEvaluationMetrics().catch(() => null),
    ]);
    setMetrics(metricsData);
    setEvalMetrics(evalData);
  }

  async function handleVulnUpdated(updated: VulnerabilityResponse) {
    setVulnerabilities((prev) =>
      prev.map((item) => (item.id === updated.id ? updated : item))
    );
    if (selectedVuln?.id === updated.id) {
      setSelectedVuln(updated);
    }
    try {
      await refreshSummaryMetrics();
    } catch {
      // Ignore secondary refresh error if the primary update succeeded
    }
  }

  async function handleStatusChange(id: string, status: VulnStatus) {
    setUpdatingId(id);
    setPageError(null);

    try {
      const updated = await updateVulnerabilityStatus(id, status);
      await handleVulnUpdated(updated);
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to update vulnerability status.";
      setPageError(message);
    } finally {
      setUpdatingId(null);
    }
  }

  return (
    <div className="min-h-screen bg-[#F6F7F9] text-[#111827]">
      <header className="border-b border-[#D9DEE7] bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded border border-[#D9DEE7] bg-[#0F4C81] text-white">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-[#111827] sm:text-lg">
                Risk Prioritization &amp; Deduplication Engine
              </h1>
              <p className="text-xs text-[#4B5563]">
                Multi-scanner alert deduplication, threat-intel enrichment, SSVC triage, and context-aware prioritization
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadDashboard(activeBucket)}
            disabled={loadingMetrics || loadingTable}
            className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${
                loadingMetrics || loadingTable ? "animate-spin" : ""
              }`}
              aria-hidden="true"
            />
            Refresh
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6 lg:px-8">
        {pageError && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-sm text-[#991B1B]"
          >
            <div className="flex items-center gap-2.5">
              <AlertTriangle
                className="h-4 w-4 shrink-0 text-[#B91C1C]"
                aria-hidden="true"
              />
              <span>{pageError}</span>
            </div>
            <button
              type="button"
              onClick={() => void loadDashboard(activeBucket)}
              className="rounded border border-[#FECACA] bg-white px-3 py-1 text-xs font-medium text-[#991B1B] hover:bg-[#FEE2E2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#B91C1C]"
            >
              Retry
            </button>
          </div>
        )}

        <KpiBar metrics={metrics} loading={loadingMetrics} />

        <WhatIfPanel
          assets={assets}
          loading={loadingAssets}
          onRefreshAll={handleRefreshAll}
        />

        <EvalMetricsCard metrics={evalMetrics} loading={loadingEval} />

        <UploadPanel onIngestSuccess={handleRefreshAll} />

        <section
          aria-label="Prioritized vulnerabilities"
          className="overflow-hidden rounded-md border border-[#D9DEE7] bg-white"
        >
          <BucketTabs
            activeBucket={activeBucket}
            onSelectBucket={setActiveBucket}
            bucketCounts={metrics?.bucket_counts ?? {}}
          />

          <VulnTable
            vulnerabilities={vulnerabilities}
            loading={loadingTable}
            updatingId={updatingId}
            onSelectVuln={(vuln) => void handleSelectVuln(vuln)}
            onStatusChange={(id, status) => void handleStatusChange(id, status)}
          />
        </section>
      </main>

      <DetailModal
        vulnerability={selectedVuln}
        updating={selectedVuln !== null && updatingId === selectedVuln.id}
        onClose={() => setSelectedVuln(null)}
        onStatusChange={(id, status) => void handleStatusChange(id, status)}
        onVulnUpdated={(updated) => void handleVulnUpdated(updated)}
      />
    </div>
  );
}
