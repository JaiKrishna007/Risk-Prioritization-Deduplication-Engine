"use client";

import { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  Play,
  RefreshCw,
  Server,
} from "lucide-react";
import {
  ApiError,
  getExportUrl,
  loadDemoScans,
  rescoreAll,
  updateAsset,
} from "@/lib/api";
import { ASSET_CRITICALITIES, ASSET_EXPOSURES } from "@/lib/format";
import type {
  AssetCriticality,
  AssetExposure,
  AssetResponse,
} from "@/lib/types";

interface WhatIfPanelProps {
  assets: AssetResponse[];
  loading: boolean;
  onRefreshAll: () => Promise<void>;
}

interface AssetDraft {
  exposure: AssetExposure;
  criticality: AssetCriticality;
}

export function WhatIfPanel({
  assets,
  loading,
  onRefreshAll,
}: WhatIfPanelProps) {
  const [expanded, setExpanded] = useState(true);
  const [drafts, setDrafts] = useState<Record<string, AssetDraft>>({});
  const [savingHost, setSavingHost] = useState<string | null>(null);
  const [rescoring, setRescoring] = useState(false);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [feedback, setFeedback] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  useEffect(() => {
    const next: Record<string, AssetDraft> = {};
    for (const asset of assets) {
      next[asset.host] = {
        exposure: asset.exposure,
        criticality: asset.criticality,
      };
    }
    setDrafts(next);
  }, [assets]);

  function handleDraftChange(
    host: string,
    field: keyof AssetDraft,
    value: AssetExposure | AssetCriticality
  ) {
    setDrafts((prev) => {
      const current = prev[host] ?? {
        exposure: "internal",
        criticality: "medium",
      };
      return {
        ...prev,
        [host]: {
          ...current,
          [field]: value,
        },
      };
    });
  }

  async function handleApplyAsset(asset: AssetResponse) {
    const draft = drafts[asset.host];
    if (!draft) return;

    setSavingHost(asset.host);
    setFeedback(null);
    try {
      await updateAsset(asset.host, {
        name: asset.name,
        exposure: draft.exposure,
        criticality: draft.criticality,
      });
      await onRefreshAll();
      setFeedback({
        type: "success",
        message: `Updated ${asset.host} (${draft.exposure} / ${draft.criticality}) and re-scored affected findings.`,
      });
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : `Failed to update ${asset.host}.`;
      setFeedback({ type: "error", message });
    } finally {
      setSavingHost(null);
    }
  }

  async function handleRescoreAll() {
    setRescoring(true);
    setFeedback(null);
    try {
      const result = await rescoreAll();
      await onRefreshAll();
      setFeedback({
        type: "success",
        message:
          result.message ||
          `Re-scored ${result.rescored_count} vulnerabilities against current asset & threat-intel context.`,
      });
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to re-score vulnerabilities.";
      setFeedback({ type: "error", message });
    } finally {
      setRescoring(false);
    }
  }

  async function handleLoadDemo() {
    setLoadingDemo(true);
    setFeedback(null);
    try {
      const result = await loadDemoScans();
      await onRefreshAll();
      const summary =
        result.message ||
        (result.total_unique !== undefined
          ? `Demo scans loaded (${result.total_raw_alerts ?? 0} raw alerts -> ${result.total_unique} unique findings).`
          : "Demo scans ingested successfully.");
      setFeedback({ type: "success", message: summary });
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to load demo scans.";
      setFeedback({ type: "error", message });
    } finally {
      setLoadingDemo(false);
    }
  }

  return (
    <section
      aria-label="Asset context simulation and actions"
      className="rounded-md border border-[#D9DEE7] bg-white"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E7EB] bg-[#FAFBFD] px-4 py-3">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex items-center gap-2 text-left text-sm font-semibold text-[#111827] hover:text-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
        >
          {expanded ? (
            <ChevronDown className="h-4 w-4 text-[#4B5563]" aria-hidden="true" />
          ) : (
            <ChevronRight className="h-4 w-4 text-[#4B5563]" aria-hidden="true" />
          )}
          <Server className="h-4 w-4 text-[#0F4C81]" aria-hidden="true" />
          <span>Asset What-If Simulation &amp; Demo Controls</span>
          <span className="rounded bg-[#E5E7EB] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#374151] tabular-nums">
            {assets.length} assets
          </span>
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleLoadDemo()}
            disabled={loadingDemo || rescoring}
            className="inline-flex items-center gap-1.5 rounded bg-[#0F4C81] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#0C3E6B] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] focus-visible:ring-offset-1 disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {loadingDemo ? "Loading Demo..." : "Load Demo Scans"}
          </button>

          <button
            type="button"
            onClick={() => void handleRescoreAll()}
            disabled={rescoring || loadingDemo}
            className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${rescoring ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            {rescoring ? "Re-Scoring..." : "Re-Score All"}
          </button>

          <a
            href={getExportUrl("csv")}
            download
            className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export CSV
          </a>

          <a
            href={getExportUrl("github")}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
          >
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            GitHub Issue
          </a>
        </div>
      </div>

      {feedback && (
        <div
          role={feedback.type === "error" ? "alert" : "status"}
          className={`border-b px-4 py-2.5 text-xs font-medium ${
            feedback.type === "error"
              ? "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]"
              : "border-[#BBF7D0] bg-[#F0FDF4] text-[#166534]"
          }`}
        >
          {feedback.message}
        </div>
      )}

      {expanded && (
        <div className="p-4">
          {loading ? (
            <div className="space-y-2">
              <div className="h-9 animate-pulse rounded bg-[#F3F4F6]" />
              <div className="h-9 animate-pulse rounded bg-[#F3F4F6]" />
            </div>
          ) : assets.length === 0 ? (
            <p className="text-xs text-[#6B7280]">
              No registered assets found. Ingest a scan or click &ldquo;Load Demo Scans&rdquo; to populate assets.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-[#E5E7EB] text-left text-xs">
                <thead>
                  <tr className="text-[#4B5563]">
                    <th scope="col" className="pb-2 pr-4 font-medium">
                      Host
                    </th>
                    <th scope="col" className="pb-2 pr-4 font-medium">
                      Asset Name
                    </th>
                    <th scope="col" className="pb-2 pr-4 font-medium">
                      Exposure
                    </th>
                    <th scope="col" className="pb-2 pr-4 font-medium">
                      Criticality
                    </th>
                    <th scope="col" className="pb-2 text-right font-medium">
                      Action
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F3F4F6]">
                  {assets.map((asset) => {
                    const draft = drafts[asset.host] ?? {
                      exposure: asset.exposure,
                      criticality: asset.criticality,
                    };
                    const isDirty =
                      draft.exposure !== asset.exposure ||
                      draft.criticality !== asset.criticality;
                    const isSaving = savingHost === asset.host;

                    return (
                      <tr key={asset.id}>
                        <td className="py-2.5 pr-4 font-mono font-medium text-[#111827]">
                          {asset.host}
                        </td>
                        <td className="py-2.5 pr-4 text-[#374151]">
                          {asset.name}
                        </td>
                        <td className="py-2.5 pr-4">
                          <label
                            className="sr-only"
                            htmlFor={`exposure-${asset.host}`}
                          >
                            Exposure for {asset.host}
                          </label>
                          <select
                            id={`exposure-${asset.host}`}
                            value={draft.exposure}
                            disabled={isSaving}
                            onChange={(e) =>
                              handleDraftChange(
                                asset.host,
                                "exposure",
                                e.target.value as AssetExposure
                              )
                            }
                            className="rounded border border-[#D9DEE7] bg-white px-2.5 py-1 text-xs font-medium text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
                          >
                            {ASSET_EXPOSURES.map((exp) => (
                              <option key={exp} value={exp}>
                                {exp}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="py-2.5 pr-4">
                          <label
                            className="sr-only"
                            htmlFor={`criticality-${asset.host}`}
                          >
                            Criticality for {asset.host}
                          </label>
                          <select
                            id={`criticality-${asset.host}`}
                            value={draft.criticality}
                            disabled={isSaving}
                            onChange={(e) =>
                              handleDraftChange(
                                asset.host,
                                "criticality",
                                e.target.value as AssetCriticality
                              )
                            }
                            className="rounded border border-[#D9DEE7] bg-white px-2.5 py-1 text-xs font-medium text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
                          >
                            {ASSET_CRITICALITIES.map((crit) => (
                              <option key={crit} value={crit}>
                                {crit}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="py-2.5 text-right">
                          <button
                            type="button"
                            onClick={() => void handleApplyAsset(asset)}
                            disabled={isSaving || !isDirty}
                            className="rounded border border-[#0F4C81] bg-[#0F4C81] px-2.5 py-1 text-xs font-medium text-white hover:bg-[#0C3E6B] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:border-[#D9DEE7] disabled:bg-[#F3F4F6] disabled:text-[#6B7280]"
                          >
                            {isSaving ? "Applying..." : "Apply & Re-Score"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
