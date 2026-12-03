"use client";

import { useCallback, useEffect, useState } from "react";
import { Download, ExternalLink, Plus, Printer } from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { WhatIfPanel } from "@/components/WhatIfPanel";
import {
  ApiError,
  createAsset,
  fetchAssets,
  getExportUrl,
  getOpenVexExportUrl,
} from "@/lib/api";
import { ASSET_CRITICALITIES, ASSET_EXPOSURES } from "@/lib/format";
import type {
  AssetCriticality,
  AssetExposure,
  AssetResponse,
} from "@/lib/types";

export default function AssetsPage() {
  const { showToast } = useConsole();
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [loading, setLoading] = useState(true);

  const [host, setHost] = useState("");
  const [name, setName] = useState("");
  const [exposure, setExposure] = useState<AssetExposure>("public");
  const [criticality, setCriticality] = useState<AssetCriticality>("high");
  const [creating, setCreating] = useState(false);
  const [createFeedback, setCreateFeedback] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  const loadAssets = useCallback(async () => {
    setLoading(true);
    try {
      const list = await fetchAssets();
      setAssets(list);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAssets();
  }, [loadAssets]);

  async function handleRegisterAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!host.trim() || !name.trim()) {
      setCreateFeedback({
        type: "error",
        message: "Both host and asset name are required.",
      });
      return;
    }

    setCreating(true);
    setCreateFeedback(null);
    try {
      await createAsset({
        host: host.trim().toLowerCase(),
        name: name.trim(),
        exposure,
        criticality,
      });
      setHost("");
      setName("");
      await loadAssets();
      const msg = "Asset registered successfully.";
      setCreateFeedback({
        type: "success",
        message: msg,
      });
      showToast(msg, "success");
    } catch (err) {
      const msg =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to register asset.";
      setCreateFeedback({
        type: "error",
        message: msg,
      });
      showToast(msg, "error");
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Assets, What-If Simulator &amp; Compliance Exports
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Manage asset context, simulate exposure/threat shifts, and export compliance artifacts
          </p>
        </div>

        <div className="no-print flex flex-wrap items-center gap-2">
          <a
            href={getOpenVexExportUrl()}
            download="openvex.json"
            onClick={() => showToast("Downloading OpenVEX v0.2.0 JSON...", "info")}
            className="inline-flex items-center gap-1.5 rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-700 hover:bg-emerald-100 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-300 dark:hover:bg-emerald-950/70"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export OpenVEX JSON
          </a>

          <a
            href={getExportUrl("csv")}
            download
            onClick={() => showToast("Downloading vulnerabilities CSV...", "info")}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export CSV
          </a>

          <a
            href={getExportUrl("github")}
            target="_blank"
            rel="noopener noreferrer"
            onClick={() => showToast("Opening GitHub Issue export...", "info")}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            GitHub Issue
          </a>

          <button
            type="button"
            onClick={() => {
              showToast("Preparing printable PDF view...", "info");
              window.print();
            }}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <Printer className="h-3.5 w-3.5" aria-hidden="true" />
            Export PDF
          </button>
        </div>
      </div>

      <section
        aria-label="Register New Asset"
        className="no-print rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
      >
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Register New Asset
        </h2>
        <form
          onSubmit={(e) => void handleRegisterAsset(e)}
          className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-12 md:items-end"
        >
          <div className="md:col-span-3">
            <label
              htmlFor="new-asset-host"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Host
            </label>
            <input
              id="new-asset-host"
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="e.g. billing-api"
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="md:col-span-4">
            <label
              htmlFor="new-asset-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Asset Name
            </label>
            <input
              id="new-asset-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Billing Service Production"
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="md:col-span-2">
            <label
              htmlFor="new-asset-exposure"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Exposure
            </label>
            <select
              id="new-asset-exposure"
              value={exposure}
              onChange={(e) => setExposure(e.target.value as AssetExposure)}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
            >
              {ASSET_EXPOSURES.map((exp) => (
                <option key={exp} value={exp}>
                  {exp}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <label
              htmlFor="new-asset-crit"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Criticality
            </label>
            <select
              id="new-asset-crit"
              value={criticality}
              onChange={(e) => setCriticality(e.target.value as AssetCriticality)}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
            >
              {ASSET_CRITICALITIES.map((crit) => (
                <option key={crit} value={crit}>
                  {crit}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-1">
            <button
              type="submit"
              disabled={creating}
              className="inline-flex w-full items-center justify-center gap-1 rounded bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Add
            </button>
          </div>
        </form>

        {createFeedback && (
          <p
            role={createFeedback.type === "error" ? "alert" : "status"}
            className={`mt-2 text-xs font-medium ${
              createFeedback.type === "error"
                ? "text-red-700 dark:text-red-400"
                : "text-emerald-700 dark:text-emerald-400"
            }`}
          >
            {createFeedback.message}
          </p>
        )}
      </section>

      <WhatIfPanel
        assets={assets}
        loading={loading}
        onRefreshAll={loadAssets}
      />
    </div>
  );
}
