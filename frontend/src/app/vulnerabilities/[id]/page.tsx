"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  Copy,
  FileCode2,
  ShieldAlert,
  ShieldX,
} from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { ScoreDrawer } from "@/components/ScoreDrawer";
import {
  ApiError,
  fetchVulnerabilityById,
  generateRemediationBrief,
  updateVulnerabilityStatus,
} from "@/lib/api";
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

export default function VulnerabilityDetailPage() {
  const params = useParams<{ id: string }>();
  const vulnId = params?.id ?? "";
  const { refreshMetrics, showToast } = useConsole();

  const [vuln, setVuln] = useState<VulnerabilityResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  const [brief, setBrief] = useState<RemediationBriefResponse | null>(null);
  const [generatingBrief, setGeneratingBrief] = useState(false);
  const [briefError, setBriefError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadDetail = useCallback(async () => {
    if (!vulnId) return;
    setLoading(true);
    setNotFound(false);
    setError(null);
    try {
      const data = await fetchVulnerabilityById(vulnId);
      setVuln(data);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 400)) {
        setNotFound(true);
      } else {
        setError(
          err instanceof Error ? err.message : "Failed to load vulnerability details."
        );
      }
    } finally {
      setLoading(false);
    }
  }, [vulnId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  async function handleStatusChange(nextStatus: VulnStatus) {
    if (!vuln) return;
    setUpdatingStatus(true);
    setError(null);
    try {
      const updated = await updateVulnerabilityStatus(vuln.id, nextStatus);
      setVuln(updated);
      showToast(`Triage status updated to ${nextStatus}.`, "success");
      await refreshMetrics();
    } catch (err) {
      const msg =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to update triage status.";
      setError(msg);
      showToast(msg, "error");
    } finally {
      setUpdatingStatus(false);
    }
  }

  async function handleUpdatedFromDrawer(updated: VulnerabilityResponse) {
    setVuln(updated);
    await refreshMetrics();
  }

  async function handleGenerateBrief() {
    if (!vuln) return;
    setGeneratingBrief(true);
    setBriefError(null);
    try {
      const data = await generateRemediationBrief(vuln.id);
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
      // Clipboard API may be unavailable in insecure contexts
    }
  }

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-5 w-48 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
        <div className="h-44 animate-pulse rounded-md border border-slate-200 bg-white dark:border-zinc-800 dark:bg-[#0a0a0a]" />
      </div>
    );
  }

  if (notFound) {
    return (
      <div className="rounded-md border border-slate-200 bg-white px-6 py-12 text-center shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
        <ShieldX className="mx-auto h-8 w-8 text-slate-400 dark:text-slate-500" aria-hidden="true" />
        <h1 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
          Finding Not Found
        </h1>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          The requested vulnerability ID (<code className="font-mono">{vulnId}</code>) does not exist or is invalid.
        </p>
        <Link
          href="/vulnerabilities"
          className="mt-4 inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Findings Queue
        </Link>
      </div>
    );
  }

  if (!vuln) {
    return (
      <div
        role="alert"
        className="rounded-md border border-red-200 bg-red-50 p-4 text-sm text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
      >
        {error || "Unable to load vulnerability."}
      </div>
    );
  }

  const slaDays =
    vuln.sla_days ??
    (vuln.ssvc_decision ? SSVC_DEFAULT_SLA_DAYS[vuln.ssvc_decision] : 60);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Findings Queue
        </Link>

        <div className="flex items-center gap-2.5">
          <label htmlFor="detail-vuln-status" className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Triage status
          </label>
          <select
            id="detail-vuln-status"
            value={vuln.status}
            disabled={updatingStatus}
            onChange={(e) => void handleStatusChange(e.target.value as VulnStatus)}
            className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 disabled:opacity-60 dark:border-zinc-700 dark:bg-zinc-900 dark:text-slate-100"
          >
            {VULN_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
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

      <section className="rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${
              SEVERITY_STYLES[vuln.severity]
            }`}
          >
            {vuln.severity}
          </span>
          {vuln.in_cisa_kev && (
            <span className="inline-flex items-center gap-1 rounded border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              CISA KEV
            </span>
          )}
          {vuln.ssvc_decision && (
            <span
              className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs font-semibold ${
                SSVC_STYLES[vuln.ssvc_decision]
              }`}
            >
              {vuln.ssvc_decision} [{slaDays}d]
            </span>
          )}
          {vuln.cve_id && (
            <span className="font-mono text-xs font-medium text-slate-800 dark:text-slate-200">
              {vuln.cve_id}
            </span>
          )}
          {vuln.cwe_id && (
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
              {vuln.cwe_id}
            </span>
          )}
        </div>

        <h1 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-100">
          {vuln.title}
        </h1>
        <p className="mt-1 font-mono text-xs text-slate-600 dark:text-slate-400">
          {vuln.host}
          {vuln.normalized_path}{" "}
          <span className="text-slate-400 dark:text-slate-500">
            (raw: {vuln.raw_endpoint})
          </span>
        </p>

        <div className="mt-4 grid grid-cols-2 gap-4 border-t border-slate-200 pt-4 dark:border-zinc-800 sm:grid-cols-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Risk Score</div>
            <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
              {vuln.risk_score.toFixed(1)} / 100
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">CVSS Score</div>
            <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
              {vuln.cvss_score.toFixed(1)}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">EPSS Probability</div>
            <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
              {(vuln.epss_score * 100).toFixed(1)}%
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Confidence</div>
            <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
              {vuln.confidence_score}%{" "}
              <span className="font-sans text-xs font-normal text-slate-600 dark:text-slate-400">
                ({vuln.confidence_bucket})
              </span>
            </div>
          </div>
        </div>

        <div className="mt-4 border-t border-slate-200 pt-4 dark:border-zinc-800">
          <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Description
          </h2>
          <p className="mt-1.5 max-w-[82ch] whitespace-pre-wrap text-sm leading-relaxed text-slate-800 dark:text-slate-200">
            {vuln.description || "No description provided by scanner."}
          </p>
        </div>
      </section>

      <ScoreDrawer
        vulnerability={vuln}
        onUpdated={(updated) => void handleUpdatedFromDrawer(updated)}
      />

      <section className="rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700 dark:text-slate-300">
              Developer Remediation Assistant
            </h2>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Generates a structured fix brief from merged evidence &amp; CWE/CVE context
            </p>
          </div>
          <div className="flex items-center gap-2">
            {brief && (
              <button
                type="button"
                onClick={() => void handleCopyBrief()}
                className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                {copied ? "Copied" : "Copy Brief"}
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleGenerateBrief()}
              disabled={generatingBrief}
              className="inline-flex items-center gap-1.5 rounded bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-60"
            >
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
              {generatingBrief ? "Generating..." : "Generate Fix Brief"}
            </button>
          </div>
        </div>

        {briefError && (
          <p role="alert" className="mt-2 text-xs text-red-700 dark:text-red-400">
            {briefError}
          </p>
        )}

        {brief && (
          <div className="mt-3 space-y-2">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              Mode:{" "}
              <strong className="font-mono text-indigo-600 dark:text-indigo-400">
                {brief.generator_mode}
              </strong>
            </div>
            <pre className="max-h-72 overflow-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed text-slate-900 whitespace-pre-wrap break-words dark:border-zinc-800 dark:bg-black dark:text-slate-100">
              {brief.markdown_brief}
            </pre>
          </div>
        )}
      </section>

      <section className="grid grid-cols-1 gap-4 rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a] sm:grid-cols-2">
        <div>
          <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Merged Scanner Sources ({vuln.sources.length})
          </h2>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {vuln.sources.map((src) => (
              <span
                key={src}
                className="inline-flex items-center rounded border border-slate-200 bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-800 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200"
              >
                {formatToolName(src)}
              </span>
            ))}
          </div>
        </div>

        <div className="space-y-1.5 text-xs text-slate-600 tabular-nums dark:text-slate-400">
          <div>
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              Occurrences:
            </span>{" "}
            {vuln.occurrence_count}
          </div>
          <div>
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              First seen:
            </span>{" "}
            {formatTimestamp(vuln.first_seen)}
          </div>
          <div>
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              Last seen:
            </span>{" "}
            {formatTimestamp(vuln.last_seen)}
          </div>
          <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            Fingerprint: {vuln.fingerprint}
          </div>
        </div>

        <div className="sm:col-span-2 border-t border-slate-200 pt-4 dark:border-zinc-800">
          <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Evidence Snippets ({vuln.evidence.length})
          </h2>
          {vuln.evidence.length === 0 ? (
            <p className="mt-2 rounded border border-dashed border-slate-300 bg-slate-50 px-3.5 py-3 text-xs text-slate-500 dark:border-zinc-700 dark:bg-black/50 dark:text-slate-400">
              No concrete evidence snippets were recorded for this finding.
            </p>
          ) : (
            <div className="mt-2 space-y-2">
              {vuln.evidence.map((snippet, index) => (
                <pre
                  key={`${index}-${snippet.slice(0, 24)}`}
                  className="max-h-44 overflow-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed text-slate-900 whitespace-pre-wrap break-words dark:border-zinc-800 dark:bg-black dark:text-slate-100"
                >
                  {snippet}
                </pre>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
