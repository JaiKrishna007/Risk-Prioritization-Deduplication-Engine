"use client";

import { useEffect, useState } from "react";
import {
  RefreshCw,
  RotateCcw,
  Server,
  Zap,
} from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { ApiError, rescoreAll, updateAsset } from "@/lib/api";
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
  const {
    triggerQuickThreatSpike,
    resetAllThreatSpikes,
    simulatingSpike,
    refreshMetrics,
  } = useConsole();

  const [drafts, setDrafts] = useState<Record<string, AssetDraft>>({});
  const [savingHost, setSavingHost] = useState<string | null>(null);
  const [rescoring, setRescoring] = useState(false);
  const [spikeCve, setSpikeCve] = useState("CVE-2022-24999");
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
      await Promise.all([onRefreshAll(), refreshMetrics()]);
      setFeedback({
        type: "success",
        message: `Updated ${asset.host} (${draft.exposure} / ${draft.criticality}) and re-scored affected findings.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : `Failed to update ${asset.host}.`,
      });
    } finally {
      setSavingHost(null);
    }
  }

  async function handleRescoreAll() {
    setRescoring(true);
    setFeedback(null);
    try {
      const result = await rescoreAll();
      await Promise.all([onRefreshAll(), refreshMetrics()]);
      setFeedback({
        type: "success",
        message:
          result.message ||
          `Re-scored ${result.rescored_count} vulnerabilities against current asset & threat-intel context.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : "Failed to re-score vulnerabilities.",
      });
    } finally {
      setRescoring(false);
    }
  }

  async function handleSimulateSpike() {
    const trimmed = spikeCve.trim().toUpperCase();
    if (!trimmed) return;
    setFeedback(null);
    try {
      const escalated = await triggerQuickThreatSpike(trimmed);
      await onRefreshAll();
      setFeedback({
        type: "success",
        message: `Simulated KEV/EPSS spike for ${trimmed}: ${escalated.length} finding(s) escalated.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : "Failed to simulate threat spike.",
      });
    }
  }

  async function handleResetSpikes() {
    setFeedback(null);
    try {
      const res = await resetAllThreatSpikes();
      await onRefreshAll();
      setFeedback({
        type: "success",
        message: `Cleared ${res.cleared_overrides} threat override(s) and re-scored ${res.rescored_count} findings.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : "Failed to reset threat overrides.",
      });
    }
  }

  return (
    <section
      aria-label="Asset What-If and Threat Spike Simulator"
      className="rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3 dark:border-zinc-800 dark:bg-zinc-900/60">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <Server className="h-4 w-4 text-indigo-600 dark:text-indigo-400" aria-hidden="true" />
          <span>What-If Context &amp; Threat-Feed Simulator</span>
          <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-600 tabular-nums dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300">
            {assets.length} assets
          </span>
        </div>

        <button
          type="button"
          onClick={() => void handleRescoreAll()}
          disabled={rescoring}
          className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${rescoring ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          {rescoring ? "Re-Scoring..." : "Re-Score All"}
        </button>
      </div>

      {feedback && (
        <div
          role={feedback.type === "error" ? "alert" : "status"}
          className={`border-b px-4 py-2.5 text-xs font-medium ${
            feedback.type === "error"
              ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-300"
              : "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/50 dark:bg-emerald-950/30 dark:text-emerald-300"
          }`}
        >
          {feedback.message}
        </div>
      )}

      <div className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-200 bg-slate-50 px-3.5 py-2.5 dark:border-zinc-800 dark:bg-zinc-900/60">
          <div>
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Continuous Threat-Feed Escalation Simulator
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400">
              Inject an in-memory CISA KEV / EPSS (0.92) spike for a dormant CVE and audit tier jumps
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="spike-cve-input" className="sr-only">
              CVE ID for threat spike
            </label>
            <input
              id="spike-cve-input"
              type="text"
              value={spikeCve}
              onChange={(e) => setSpikeCve(e.target.value)}
              placeholder="CVE-2022-24999"
              className="w-40 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-zinc-700 dark:bg-black dark:text-slate-100 dark:placeholder:text-slate-500"
            />
            <button
              type="button"
              onClick={() => void handleSimulateSpike()}
              disabled={simulatingSpike || !spikeCve.trim()}
              className="inline-flex items-center gap-1.5 rounded border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-600 disabled:opacity-60 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300 dark:hover:bg-red-950/70"
            >
              <Zap className="h-3.5 w-3.5" aria-hidden="true" />
              {simulatingSpike ? "Simulating..." : "Simulate New KEV / EPSS Spike"}
            </button>
            <button
              type="button"
              onClick={() => void handleResetSpikes()}
              disabled={simulatingSpike}
              className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Reset Overrides
            </button>
          </div>
        </div>

        {loading ? (
          <div className="space-y-2">
            <div className="h-9 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="h-9 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
          </div>
        ) : assets.length === 0 ? (
          <p className="text-xs text-slate-600 dark:text-slate-400">
            No registered assets found. Register an asset above or load demo scans on Scans &amp; Ingestion.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-zinc-800">
              <thead className="bg-slate-50 text-slate-600 dark:bg-zinc-900/60 dark:text-slate-400">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Host</th>
                  <th scope="col" className="px-3 py-2 font-medium">Asset Name</th>
                  <th scope="col" className="px-3 py-2 font-medium">Exposure</th>
                  <th scope="col" className="px-3 py-2 font-medium">Criticality</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-zinc-800">
                {assets.map((asset) => {
                  const draft = drafts[asset.host] ?? {
                    exposure: asset.exposure,
                    criticality: asset.criticality,
                  };
                  const dirty =
                    draft.exposure !== asset.exposure ||
                    draft.criticality !== asset.criticality;
                  const isSaving = savingHost === asset.host;

                  return (
                    <tr key={asset.host} className="hover:bg-slate-50 dark:hover:bg-zinc-900/50">
                      <td className="px-3 py-2.5 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {asset.host}
                      </td>
                      <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300">{asset.name}</td>
                      <td className="px-3 py-2.5">
                        <label htmlFor={`exposure-${asset.host}`} className="sr-only">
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
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none dark:border-zinc-700 dark:bg-black dark:text-slate-100"
                        >
                          {ASSET_EXPOSURES.map((exp) => (
                            <option key={exp} value={exp}>
                              {exp}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-3 py-2.5">
                        <label htmlFor={`criticality-${asset.host}`} className="sr-only">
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
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none dark:border-zinc-700 dark:bg-black dark:text-slate-100"
                        >
                          {ASSET_CRITICALITIES.map((crit) => (
                            <option key={crit} value={crit}>
                              {crit}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => void handleApplyAsset(asset)}
                          disabled={!dirty || isSaving}
                          className="rounded bg-indigo-600 px-3 py-1 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:cursor-not-allowed disabled:bg-slate-100 disabled:text-slate-400 dark:disabled:bg-slate-800 dark:disabled:text-slate-500"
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
    </section>
  );
}
