"use client";

import { useEffect, useRef, useState } from "react";
import { Copy, FileCode2, ShieldAlert, X } from "lucide-react";
import { ScoreDrawer } from "@/components/ScoreDrawer";
import { ApiError, generateRemediationBrief } from "@/lib/api";
import {
  SEVERITY_STYLES,
  SSVC_DEFAULT_SLA_DAYS,
  SSVC_STYLES,
  VULN_STATUSES,
  formatTimestamp,
  formatToolName,
} from "@/lib/format";
import type {
  RemediationBriefResponse,
  VulnerabilityResponse,
  VulnStatus,
} from "@/lib/types";

interface DetailModalProps {
  vulnerability: VulnerabilityResponse | null;
  updating: boolean;
  onClose: () => void;
  onStatusChange: (id: string, status: VulnStatus) => void;
  onVulnUpdated: (updated: VulnerabilityResponse) => void;
}

export function DetailModal({
  vulnerability,
  updating,
  onClose,
  onStatusChange,
  onVulnUpdated,
}: DetailModalProps) {
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const [brief, setBrief] = useState<RemediationBriefResponse | null>(null);
  const [generatingBrief, setGeneratingBrief] = useState(false);
  const [briefError, setBriefError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setBrief(null);
    setBriefError(null);
    setCopied(false);
  }, [vulnerability?.id]);

  async function handleGenerateBrief() {
    if (!vulnerability) return;
    setGeneratingBrief(true);
    setBriefError(null);
    try {
      const data = await generateRemediationBrief(vulnerability.id);
      setBrief(data);
    } catch (err) {
      setBriefError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to generate remediation brief."
      );
    } finally {
      setGeneratingBrief(false);
    }
  }

  async function handleCopyBrief() {
    if (!brief) return;
    try {
      await navigator.clipboard.writeText(brief.markdown_brief);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API may be blocked in insecure contexts
    }
  }

  useEffect(() => {
    if (!vulnerability) return;

    closeButtonRef.current?.focus();

    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        onClose();
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [vulnerability, onClose]);

  if (!vulnerability) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#111827]/50 p-4"
      onClick={onClose}
      role="presentation"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="detail-modal-title"
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-md border border-[#D9DEE7] bg-white"
      >
        <header className="flex items-start justify-between gap-4 border-b border-[#D9DEE7] bg-[#FAFBFD] px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${
                  SEVERITY_STYLES[vulnerability.severity]
                }`}
              >
                {vulnerability.severity}
              </span>
              {vulnerability.in_cisa_kev && (
                <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-xs font-semibold text-[#B91C1C]">
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  CISA KEV
                </span>
              )}
              {vulnerability.ssvc_decision && (
                <span
                  className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${
                    SSVC_STYLES[vulnerability.ssvc_decision]
                  }`}
                >
                  {vulnerability.ssvc_decision} [
                  {vulnerability.sla_days ??
                    SSVC_DEFAULT_SLA_DAYS[vulnerability.ssvc_decision]}
                  d]
                </span>
              )}
              {vulnerability.cve_id && (
                <span className="font-mono text-xs font-medium text-[#374151]">
                  {vulnerability.cve_id}
                </span>
              )}
              {vulnerability.cwe_id && (
                <span className="font-mono text-xs text-[#4B5563]">
                  {vulnerability.cwe_id}
                </span>
              )}
            </div>
            <h2
              id="detail-modal-title"
              className="mt-2 text-lg font-semibold text-[#111827]"
            >
              {vulnerability.title}
            </h2>
            <p className="mt-1 break-all font-mono text-xs text-[#4B5563]">
              {vulnerability.host}
              {vulnerability.normalized_path}
              {vulnerability.raw_endpoint &&
              vulnerability.raw_endpoint !==
                `${vulnerability.host}${vulnerability.normalized_path}`
                ? ` (raw: ${vulnerability.raw_endpoint})`
                : ""}
            </p>
          </div>

          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Close vulnerability details"
            className="rounded p-1.5 text-[#4B5563] hover:bg-[#E5E7EB] hover:text-[#111827] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </header>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
          <div className="grid grid-cols-2 gap-3 rounded border border-[#D9DEE7] bg-[#FAFBFD] p-3.5 sm:grid-cols-4">
            <div>
              <div className="text-xs text-[#4B5563]">Risk Score</div>
              <div className="mt-0.5 text-lg font-semibold text-[#111827] tabular-nums">
                {vulnerability.risk_score.toFixed(1)}
                <span className="text-xs font-normal text-[#6B7280]"> / 100</span>
              </div>
            </div>
            <div>
              <div className="text-xs text-[#4B5563]">CVSS Score</div>
              <div className="mt-0.5 text-lg font-semibold text-[#111827] tabular-nums">
                {vulnerability.cvss_score.toFixed(1)}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#4B5563]">EPSS Probability</div>
              <div className="mt-0.5 text-lg font-semibold text-[#111827] tabular-nums">
                {(vulnerability.epss_score * 100).toFixed(1)}%
              </div>
            </div>
            <div>
              <div className="text-xs text-[#4B5563]">Confidence</div>
              <div className="mt-0.5 text-lg font-semibold text-[#111827] tabular-nums">
                {vulnerability.confidence_score}%
              </div>
              <div className="text-[11px] text-[#4B5563]">
                {vulnerability.confidence_bucket}
              </div>
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold text-[#374151]">Description</h3>
            <p className="mt-1.5 max-w-[78ch] whitespace-pre-wrap text-sm leading-relaxed text-[#111827]">
              {vulnerability.description || "No description provided by scanner."}
            </p>
          </div>

          <ScoreDrawer
            vulnerability={vulnerability}
            onUpdated={onVulnUpdated}
          />

          <div className="grid grid-cols-1 gap-4 border-y border-[#E5E7EB] py-4 sm:grid-cols-2">
            <div>
              <h3 className="text-xs font-semibold text-[#374151]">
                Merged Scanner Sources ({vulnerability.sources.length})
              </h3>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {vulnerability.sources.map((src) => (
                  <span
                    key={src}
                    className="inline-flex items-center rounded border border-[#D9DEE7] bg-[#F6F7F9] px-2.5 py-1 text-xs font-medium text-[#111827]"
                  >
                    {formatToolName(src)}
                  </span>
                ))}
              </div>
            </div>

            <div className="space-y-1.5 text-xs text-[#4B5563] tabular-nums">
              <div>
                <span className="font-semibold text-[#374151]">
                  Occurrences:
                </span>{" "}
                {vulnerability.occurrence_count}
              </div>
              <div>
                <span className="font-semibold text-[#374151]">
                  First seen:
                </span>{" "}
                {formatTimestamp(vulnerability.first_seen)}
              </div>
              <div>
                <span className="font-semibold text-[#374151]">
                  Last seen:
                </span>{" "}
                {formatTimestamp(vulnerability.last_seen)}
              </div>
              <div className="truncate font-mono text-[11px] text-[#6B7280]">
                Fingerprint: {vulnerability.fingerprint}
              </div>
            </div>
          </div>

          <div className="rounded-md border border-[#D9DEE7] bg-[#FAFBFD] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#374151]">
                  Developer Remediation Assistant
                </h3>
                <p className="text-[11px] text-[#6B7280]">
                  Generates a structured fix brief from merged evidence &amp; CWE/CVE context
                </p>
              </div>
              <div className="flex items-center gap-2">
                {brief && (
                  <button
                    type="button"
                    onClick={() => void handleCopyBrief()}
                    className="inline-flex items-center gap-1.5 rounded border border-[#D9DEE7] bg-white px-2.5 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
                  >
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    {copied ? "Copied" : "Copy Brief"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleGenerateBrief()}
                  disabled={generatingBrief}
                  className="inline-flex items-center gap-1.5 rounded bg-[#0F4C81] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#0C3E6B] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
                >
                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {generatingBrief ? "Generating..." : "Generate Fix Brief"}
                </button>
              </div>
            </div>

            {briefError && (
              <p role="alert" className="mt-2 text-xs text-[#B91C1C]">
                {briefError}
              </p>
            )}

            {brief && (
              <div className="mt-3 space-y-2">
                <div className="flex items-center justify-between text-[11px] text-[#6B7280]">
                  <span>Mode: <strong className="font-mono text-[#111827]">{brief.generator_mode}</strong></span>
                </div>
                <pre className="max-h-60 overflow-auto rounded border border-[#D9DEE7] bg-white p-3 font-mono text-xs leading-relaxed text-[#111827] whitespace-pre-wrap break-words">
                  {brief.markdown_brief}
                </pre>
              </div>
            )}
          </div>

          <div>
            <h3 className="text-xs font-semibold text-[#374151]">
              Evidence Snippets ({vulnerability.evidence.length})
            </h3>
            {vulnerability.evidence.length === 0 ? (
              <p className="mt-2 rounded border border-dashed border-[#D9DEE7] bg-[#FAFBFD] px-3.5 py-3 text-xs text-[#6B7280]">
                No concrete evidence snippets were recorded for this finding.
              </p>
            ) : (
              <div className="mt-2 space-y-2">
                {vulnerability.evidence.map((snippet, index) => (
                  <pre
                    key={`${index}-${snippet.slice(0, 24)}`}
                    className="max-h-40 overflow-auto rounded border border-[#D9DEE7] bg-[#F6F7F9] p-3 font-mono text-xs leading-relaxed text-[#111827] whitespace-pre-wrap break-words"
                  >
                    {snippet}
                  </pre>
                ))}
              </div>
            )}
          </div>
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-[#D9DEE7] bg-[#FAFBFD] px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <label
              htmlFor="modal-vuln-status"
              className="text-xs font-semibold text-[#374151]"
            >
              Triage status
            </label>
            <select
              id="modal-vuln-status"
              value={vulnerability.status}
              disabled={updating}
              onChange={(e) =>
                onStatusChange(vulnerability.id, e.target.value as VulnStatus)
              }
              className="rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-sm font-medium text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
            >
              {VULN_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded border border-[#D9DEE7] bg-white px-4 py-1.5 text-sm font-medium text-[#111827] hover:bg-[#F3F4F6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
          >
            Close
          </button>
        </footer>
      </div>
    </div>
  );
}
