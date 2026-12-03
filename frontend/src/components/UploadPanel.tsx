"use client";

import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  FileText,
  Upload,
  UploadCloud,
  X,
} from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { ApiError, fetchAssets, ingestScan } from "@/lib/api";
import { formatFileSize, formatToolName } from "@/lib/format";
import type {
  AssetResponse,
  IngestResponse,
  ScannerTool,
} from "@/lib/types";

interface UploadPanelProps {
  onIngestComplete: () => Promise<void>;
  knownAssets?: AssetResponse[];
}

const SCANNER_OPTIONS: { value: ScannerTool; label: string }[] = [
  { value: "zap", label: "OWASP ZAP" },
  { value: "nuclei", label: "Nuclei" },
  { value: "trivy", label: "Trivy" },
  { value: "sarif", label: "Semgrep SARIF" },
];

export function UploadPanel({
  onIngestComplete,
  knownAssets: providedAssets,
}: UploadPanelProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const { showToast } = useConsole();
  const [tool, setTool] = useState<ScannerTool>("zap");
  const [file, setFile] = useState<File | null>(null);
  const [host, setHost] = useState("");
  const [knownAssets, setKnownAssets] = useState<AssetResponse[]>(
    providedAssets ?? []
  );
  const [dragOver, setDragOver] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [summary, setSummary] = useState<IngestResponse | null>(null);
  const [warningDismissed, setWarningDismissed] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (providedAssets) {
      setKnownAssets(providedAssets);
      return;
    }
    let cancelled = false;
    void fetchAssets()
      .then((assets) => {
        if (!cancelled) setKnownAssets(assets);
      })
      .catch(() => {
        // Non-blocking: datalist simply remains empty if assets fail to load
      });
    return () => {
      cancelled = true;
    };
  }, [providedAssets]);

  function handleSelectFile(picked: File | null) {
    setFile(picked);
    setError(null);
  }

  function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    e.stopPropagation();
    setDragOver(false);
    if (submitting) return;
    const dropped = e.dataTransfer.files?.[0] ?? null;
    if (dropped) {
      handleSelectFile(dropped);
    }
  }

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!file) {
      setError("Select a scan report file before submitting.");
      return;
    }

    setSubmitting(true);
    setError(null);
    setSummary(null);
    setWarningDismissed(false);

    try {
      const result = await ingestScan(tool, file, host);
      setSummary(result);
      showToast(
        `${formatToolName(tool)} ingested: ${result.raw_alert_count} raw → ${result.new_unique_count} new, ${result.merged_duplicate_count} merged.`,
        "success"
      );
      setFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      await onIngestComplete();
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Scan ingestion failed.";
      setError(message);
      showToast(message, "error");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section
      aria-label="Scan ingestion"
      className="rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
    >
      <div className="flex flex-col gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Ingest scanner report
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
            Upload raw JSON, JSONL, or SARIF 2.1.0 output to normalize, deduplicate, and score findings.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12 md:items-end">
            <div className="md:col-span-4">
              <label
                htmlFor="scanner-select"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Scanner
              </label>
              <select
                id="scanner-select"
                value={tool}
                onChange={(e) => setTool(e.target.value as ScannerTool)}
                disabled={submitting}
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
              >
                {SCANNER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-5">
              <label
                htmlFor="target-host"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Target asset / host{" "}
                <span className="font-normal text-slate-500 dark:text-slate-400">
                  (optional)
                </span>
              </label>
              <input
                id="target-host"
                type="text"
                list="known-assets"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                disabled={submitting}
                placeholder="Select or type host (e.g. localhost:3000)"
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
              <datalist id="known-assets">
                {knownAssets.map((asset) => (
                  <option key={asset.id} value={asset.host}>
                    {asset.name} ({asset.exposure} / {asset.criticality})
                  </option>
                ))}
              </datalist>
            </div>

            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={submitting || !file}
                className="inline-flex w-full items-center justify-center gap-2 rounded bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400 dark:disabled:bg-slate-800 dark:disabled:text-slate-500"
              >
                <Upload className="h-4 w-4" aria-hidden="true" />
                {submitting ? "Ingesting..." : "Ingest Scan"}
              </button>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              if (!submitting) setDragOver(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              setDragOver(false);
            }}
            onDrop={handleDrop}
            className={`relative flex flex-col items-center justify-center rounded-md border-2 border-dashed px-4 py-5 text-center transition-colors ${
              dragOver
                ? "border-indigo-500 bg-indigo-50/70 dark:border-indigo-400 dark:bg-indigo-950/30"
                : file
                  ? "border-emerald-300 bg-emerald-50/40 dark:border-emerald-800 dark:bg-emerald-950/20"
                  : "border-slate-300 bg-slate-50/70 hover:border-slate-400 dark:border-zinc-700 dark:bg-zinc-900/40 dark:hover:border-slate-600"
            }`}
          >
            <input
              ref={fileInputRef}
              id="scan-file"
              aria-label="Report file"
              type="file"
              accept=".json,.jsonl,.sarif,.txt"
              disabled={submitting}
              onChange={(e) => {
                const picked = e.target.files?.[0] ?? null;
                handleSelectFile(picked);
              }}
              className="sr-only"
            />

            {file ? (
              <div className="flex flex-wrap items-center justify-center gap-3">
                <div className="flex items-center gap-2 text-xs text-slate-800 dark:text-slate-200">
                  <FileText
                    className="h-4 w-4 text-emerald-600 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                  <span className="font-mono font-medium">{file.name}</span>
                  <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300">
                    {formatFileSize(file.size)}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={submitting}
                    className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  >
                    Change file
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      handleSelectFile(null);
                      if (fileInputRef.current) fileInputRef.current.value = "";
                    }}
                    disabled={submitting}
                    aria-label="Remove selected file"
                    className="rounded p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-1.5">
                <UploadCloud
                  className="h-6 w-6 text-slate-400 dark:text-slate-500"
                  aria-hidden="true"
                />
                <div className="text-xs text-slate-600 dark:text-slate-300">
                  Drag and drop a scanner report here, or{" "}
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={submitting}
                    className="font-semibold text-indigo-600 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:text-indigo-400"
                  >
                    browse files
                  </button>
                </div>
                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  Supports .json, .jsonl, .sarif, .txt
                </div>
              </div>
            )}
          </div>
        </form>

        {summary && (
          <div
            role="status"
            className="flex items-start justify-between gap-3 rounded border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-200"
          >
            <div className="flex items-start gap-2.5">
              <CheckCircle2
                className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium text-emerald-950 dark:text-emerald-100">
                  Scan ingested:
                </span>{" "}
                <span className="tabular-nums">
                  {summary.raw_alert_count} raw alerts processed —{" "}
                  <strong>{summary.new_unique_count}</strong> new unique,{" "}
                  <strong>{summary.merged_duplicate_count}</strong> merged
                  duplicates, <strong>{summary.suppressed_count}</strong>{" "}
                  suppressed.
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSummary(null)}
              aria-label="Dismiss ingestion summary"
              className="rounded p-0.5 text-emerald-700 hover:bg-emerald-100 dark:text-emerald-300 dark:hover:bg-emerald-900/50"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {summary?.health_warning && !warningDismissed && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium text-amber-950 dark:text-amber-100">
                  Scanner health warning:
                </span>{" "}
                {summary.health_warning}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setWarningDismissed(true)}
              aria-label="Dismiss scanner health warning"
              className="rounded p-0.5 text-amber-700 hover:bg-amber-100 dark:text-amber-300 dark:hover:bg-amber-900/50"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium text-red-900 dark:text-red-100">
                  Ingestion failed:
                </span>{" "}
                {error}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setError(null)}
              aria-label="Dismiss error"
              className="rounded p-0.5 text-red-700 hover:bg-red-100 dark:text-red-300 dark:hover:bg-red-900/50"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
