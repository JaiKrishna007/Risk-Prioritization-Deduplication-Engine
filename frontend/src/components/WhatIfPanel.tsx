"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  Play,
  RefreshCw,
  RotateCcw,
  Server,
  Zap,
} from "lucide-react";
import {
  ApiError,
  getExportUrl,
  getOpenVexExportUrl,
  loadDemoScans,
  rescoreAll,
  resetThreatSpikes,
  simulateThreatSpike,
  updateAsset,
} from "@/lib/api";
import { ASSET_CRITICALITIES, ASSET_EXPOSURES } from "@/lib/format";
import type {
  AssetCriticality,
  AssetExposure,
  AssetResponse,
  EscalatedFinding,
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
  const [spikeCve, setSpikeCve] = useState("CVE-2022-24999");
  const [simulatingSpike, setSimulatingSpike] = useState(false);
  const [escalations, setEscalations] = useState<EscalatedFinding[]>([]);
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

  async function handleSimulateSpike() {
    const trimmed = spikeCve.trim().toUpperCase();
    if (!trimmed) return;
    setSimulatingSpike(true);
    setFeedback(null);
    try {
      const res = await simulateThreatSpike(trimmed, true, 0.92);
      setEscalations(res.escalated_findings);
      await onRefreshAll();
      setFeedback({
        type: "success",
        message: `Simulated KEV/EPSS spike for ${res.cve_id}: ${res.escalated_count} finding(s) escalated.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof ApiError || err instanceof Error
            ? err.message
            : "Failed to simulate threat spike.",
      });
    } finally {
      setSimulatingSpike(false);
    }
  }

  async function handleResetSpikes() {
    setSimulatingSpike(true);
    setFeedback(null);
    try {
      const res = await resetThreatSpikes();
      setEscalations([]);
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
    } finally {
      setSimulatingSpike(false);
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

          <a
            href={getOpenVexExportUrl()}
            download="openvex.json"
            className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export OpenVEX JSON
          </a>
        </div>
      </div>

      {escalations.length > 0 && (
        <div
          role="alert"
          className="border-b border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#991B1B]"
        >
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-[#B91C1C]" aria-hidden="true" />
            <span>
              Auto-Escalation Alert: {escalations.length} dormant vulnerability(ies) escalated
            </span>
          </div>
          <ul className="mt-1.5 space-y-1 pl-6">
            {escalations.map((item) => (
              <li key={item.id} className="font-mono">
                {item.cve_id || item.title} ({item.host}):{" "}
                <strong>
                  {item.previous_ssvc} → {item.new_ssvc}
                </strong>{" "}
                ({item.previous_risk_score.toFixed(1)} → {item.new_risk_score.toFixed(1)})
                {item.reopened ? " [Reopened from False Positive]" : ""}
              </li>
            ))}
          </ul>
        </div>
      )}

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
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[#E5E7EB] bg-[#FAFBFD] px-3.5 py-2.5">
            <div>
              <div className="text-xs font-semibold text-[#111827]">
                Continuous Threat-Feed Escalation Simulator
              </div>
              <div className="text-[11px] text-[#6B7280]">
                Simulate a new CISA KEV / EPSS (0.92) spike for a dormant CVE and audit tier jumps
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
                className="w-40 rounded border border-[#D9DEE7] bg-white px-2.5 py-1.5 font-mono text-xs text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
              />
              <button
                type="button"
                onClick={() => void handleSimulateSpike()}
                disabled={simulatingSpike || !spikeCve.trim()}
                className="inline-flex items-center gap-1.5 rounded bg-[#B91C1C] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#991B1B] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#B91C1C] disabled:opacity-60"
              >
                <Zap className="h-3.5 w-3.5" aria-hidden="true" />
                {simulatingSpike ? "Simulating..." : "Simulate New KEV / EPSS Spike"}
              </button>
              <button
                type="button"
                onClick={() => void handleResetSpikes()}
                disabled={simulatingSpike}
                className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-2.5 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Reset Overrides
              </button>
            </div>
          </div>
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
