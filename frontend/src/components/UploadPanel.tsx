"use client";

import { useRef, useState } from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, Upload, X } from "lucide-react";
import { ApiError, ingestScan } from "@/lib/api";
import type { IngestResponse, ScannerTool } from "@/lib/types";

interface UploadPanelProps {
  onIngestSuccess: (result: IngestResponse) => Promise<void> | void;
}

const SCANNER_OPTIONS: { value: ScannerTool; label: string }[] = [
  { value: "zap", label: "OWASP ZAP" },
  { value: "nuclei", label: "Nuclei" },
  { value: "trivy", label: "Trivy" },
  { value: "sarif", label: "Semgrep SARIF" },
];

export function UploadPanel({ onIngestSuccess }: UploadPanelProps) {
  const [tool, setTool] = useState<ScannerTool>("zap");
  const [host, setHost] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [summary, setSummary] = useState<IngestResponse | null>(null);
  const [warningDismissed, setWarningDismissed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!file) {
      setError("Select a scanner report file before ingesting.");
      return;
    }

    setSubmitting(true);
    setError(null);
    setSummary(null);
    setWarningDismissed(false);

    try {
      const result = await ingestScan(tool, file, host);
      setSummary(result);
      setFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      await onIngestSuccess(result);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("Failed to ingest scan report. Check that the backend API is running.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section
      aria-label="Scan ingestion"
      className="rounded-md border border-[#D9DEE7] bg-white p-4 sm:p-5"
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-[#111827]">
              Ingest scanner report
            </h2>
            <p className="text-xs text-[#4B5563]">
              Upload raw JSON, JSONL, or SARIF 2.1.0 output to normalize, deduplicate, and score findings.
            </p>
          </div>
        </div>

        <form
          onSubmit={handleSubmit}
          className="grid grid-cols-1 gap-3 md:grid-cols-12 md:items-end"
        >
          <div className="md:col-span-3">
            <label
              htmlFor="scanner-tool"
              className="block text-xs font-medium text-[#374151]"
            >
              Scanner
            </label>
            <select
              id="scanner-tool"
              value={tool}
              onChange={(e) => setTool(e.target.value as ScannerTool)}
              disabled={submitting}
              className="mt-1 block w-full rounded border border-[#D9DEE7] bg-white px-3 py-2 text-sm text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:bg-[#F3F4F6]"
            >
              {SCANNER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-4">
            <label
              htmlFor="scan-file"
              className="block text-xs font-medium text-[#374151]"
            >
              Report file
            </label>
            <input
              ref={fileInputRef}
              id="scan-file"
              type="file"
              accept=".json,.jsonl,.sarif,.txt"
              disabled={submitting}
              onChange={(e) => {
                const picked = e.target.files?.[0] ?? null;
                setFile(picked);
                setError(null);
              }}
              className="mt-1 block w-full rounded border border-[#D9DEE7] bg-white px-2.5 py-1.5 text-sm text-[#374151] file:mr-3 file:rounded file:border-0 file:bg-[#EEF2F6] file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-[#111827] hover:file:bg-[#E2E8F0] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
            />
          </div>

          <div className="md:col-span-3">
            <label
              htmlFor="target-host"
              className="block text-xs font-medium text-[#374151]"
            >
              Target asset / host{" "}
              <span className="font-normal text-[#6B7280]">(optional)</span>
            </label>
            <input
              id="target-host"
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              disabled={submitting}
              placeholder="e.g. localhost:3000"
              className="mt-1 block w-full rounded border border-[#D9DEE7] bg-white px-3 py-2 font-mono text-sm text-[#111827] placeholder:font-sans placeholder:text-[#9CA3AF] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:bg-[#F3F4F6]"
            />
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={submitting || !file}
              className="inline-flex w-full items-center justify-center gap-2 rounded bg-[#0F4C81] px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-[#0C3D68] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:bg-[#9CA3AF]"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              {submitting ? "Ingesting..." : "Ingest Scan"}
            </button>
          </div>
        </form>

        {summary && (
          <div
            role="status"
            className="flex items-start justify-between gap-3 rounded border border-[#A7F3D0] bg-[#ECFDF5] px-3.5 py-2.5 text-sm text-[#065F46]"
          >
            <div className="flex items-start gap-2.5">
              <CheckCircle2
                className="mt-0.5 h-4 w-4 shrink-0 text-[#047857]"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium">Scan ingested:</span>{" "}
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
              className="rounded p-0.5 text-[#047857] hover:bg-[#D1FAE5] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#047857]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {summary?.health_warning && !warningDismissed && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2.5 text-sm text-[#92400E]"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-[#D97706]"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium">Scanner health warning:</span>{" "}
                {summary.health_warning}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setWarningDismissed(true)}
              aria-label="Dismiss scanner health warning"
              className="rounded p-0.5 text-[#B45309] hover:bg-[#FEF3C7] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#B45309]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 text-sm text-[#991B1B]"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]"
                aria-hidden="true"
              />
              <div>
                <span className="font-medium">Ingestion failed:</span> {error}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setError(null)}
              aria-label="Dismiss error"
              className="rounded p-0.5 text-[#B91C1C] hover:bg-[#FEE2E2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#B91C1C]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
