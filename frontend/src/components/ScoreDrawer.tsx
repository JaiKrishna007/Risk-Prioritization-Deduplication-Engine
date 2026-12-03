"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Globe, ShieldOff } from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import { ApiError, triageVulnerability, verifyVulnerability } from "@/lib/api";
import {
  SSVC_DEFAULT_SLA_DAYS,
  SSVC_STYLES,
  formatTimestamp,
} from "@/lib/format";
import type {
  SsvcDecision,
  VexJustification,
  VulnerabilityResponse,
} from "@/lib/types";

const VEX_JUSTIFICATIONS: { value: VexJustification; label: string }[] = [
  { value: "vulnerable_code_not_in_execute_path", label: "vulnerable_code_not_in_execute_path" },
  { value: "component_not_present", label: "component_not_present" },
  { value: "vulnerable_code_not_present", label: "vulnerable_code_not_present" },
  {
    value: "vulnerable_code_cannot_be_controlled_by_adversary",
    label: "vulnerable_code_cannot_be_controlled_by_adversary",
  },
  { value: "inline_mitigations_already_exist", label: "inline_mitigations_already_exist" },
];

interface ScoreDrawerProps {
  vulnerability: VulnerabilityResponse;
  onUpdated: (updated: VulnerabilityResponse) => void;
}

interface BreakdownItem {
  label: string;
  weightLabel: string;
  value: number;
  max: number;
  barColor: string;
}

function getBreakdownItems(vuln: VulnerabilityResponse): BreakdownItem[] {
  const bd = vuln.score_breakdown;

  const cvssFallback = Number(((vuln.cvss_score / 10) * 35).toFixed(2));
  const epssFallback = Number((vuln.epss_score * 30).toFixed(2));
  const kevFallback = vuln.in_cisa_kev ? 20 : 0;
  const assetFallback = Math.max(
    0,
    Math.min(
      15,
      Number((vuln.risk_score - (cvssFallback + epssFallback + kevFallback)).toFixed(2))
    )
  );

  const cvssVal = bd?.cvss_contribution ?? bd?.cvss_component ?? bd?.cvss ?? cvssFallback;
  const epssVal = bd?.epss_contribution ?? bd?.epss_component ?? bd?.epss ?? epssFallback;
  const kevVal = bd?.kev_contribution ?? bd?.kev_component ?? bd?.kev ?? kevFallback;
  const assetVal = bd?.asset_contribution ?? bd?.asset_component ?? bd?.asset ?? assetFallback;

  return [
    {
      label: "CVSS",
      weightLabel: "35%",
      value: Math.max(0, Math.min(35, cvssVal)),
      max: 35,
      barColor: "bg-indigo-600",
    },
    {
      label: "EPSS",
      weightLabel: "30%",
      value: Math.max(0, Math.min(30, epssVal)),
      max: 30,
      barColor: "bg-sky-600",
    },
    {
      label: "KEV Boost",
      weightLabel: "20%",
      value: Math.max(0, Math.min(20, kevVal)),
      max: 20,
      barColor: "bg-red-600",
    },
    {
      label: "Asset Criticality",
      weightLabel: "15%",
      value: Math.max(0, Math.min(15, assetVal)),
      max: 15,
      barColor: "bg-emerald-600",
    },
  ];
}

function getDefaultExpiryPreview(): string {
  const date = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
  }).format(date);
}

export function ScoreDrawer({ vulnerability, onUpdated }: ScoreDrawerProps) {
  const { showToast } = useConsole();
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const [showVexForm, setShowVexForm] = useState(
    vulnerability.status === "False Positive"
  );
  const [suppressionReason, setSuppressionReason] = useState(
    vulnerability.suppression_reason ?? ""
  );
  const [vexJustification, setVexJustification] = useState<VexJustification>(
    vulnerability.vex_justification ?? "vulnerable_code_not_in_execute_path"
  );
  const [submittingVex, setSubmittingVex] = useState(false);
  const [vexFeedback, setVexFeedback] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  useEffect(() => {
    setShowVexForm(vulnerability.status === "False Positive");
    setSuppressionReason(vulnerability.suppression_reason ?? "");
    setVexJustification(
      vulnerability.vex_justification ?? "vulnerable_code_not_in_execute_path"
    );
    setVerifyError(null);
    setVexFeedback(null);
  }, [
    vulnerability.id,
    vulnerability.status,
    vulnerability.suppression_reason,
    vulnerability.vex_justification,
  ]);

  const breakdownItems = getBreakdownItems(vulnerability);
  const ssvcDecision: SsvcDecision | null = vulnerability.ssvc_decision ?? null;
  const slaDays =
    vulnerability.sla_days ??
    (ssvcDecision ? SSVC_DEFAULT_SLA_DAYS[ssvcDecision] : null);

  async function handleVerifyHttp() {
    setVerifying(true);
    setVerifyError(null);
    try {
      const updated = await verifyVulnerability(vulnerability.id);
      onUpdated(updated);
      showToast("Active HTTP verification probe completed.", "info");
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "HTTP verification probe failed.";
      setVerifyError(message);
      showToast(message, "error");
    } finally {
      setVerifying(false);
    }
  }

  async function handleSubmitVex(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = suppressionReason.trim();
    if (!trimmed) {
      setVexFeedback({
        type: "error",
        message: "Please provide a justification reason for VEX suppression.",
      });
      return;
    }

    setSubmittingVex(true);
    setVexFeedback(null);
    try {
      const updated = await triageVulnerability(vulnerability.id, {
        status: "False Positive",
        suppression_reason: trimmed,
        suppression_days: 30,
        vex_justification: vexJustification,
      });
      onUpdated(updated);
      const msg = "Suppressed as False Positive with 30-day VEX expiry.";
      setVexFeedback({
        type: "success",
        message: msg,
      });
      showToast(msg, "success");
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to save VEX suppression.";
      setVexFeedback({ type: "error", message });
      showToast(message, "error");
    } finally {
      setSubmittingVex(false);
    }
  }

  return (
    <div className="space-y-4 rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-zinc-800 dark:bg-[#0a0a0a]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700 dark:text-slate-300">
          Risk Score Breakdown &amp; SSVC Triage
        </h2>

        {ssvcDecision && (
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs font-semibold ${SSVC_STYLES[ssvcDecision]}`}
          >
            <Clock className="h-3.5 w-3.5" aria-hidden="true" />
            {ssvcDecision}
            {slaDays !== null ? ` [${slaDays}d]` : ""}
          </span>
        )}
      </div>

      <div className="space-y-2.5">
        {breakdownItems.map((item) => {
          const pct = Math.min(100, Math.round((item.value / item.max) * 100));
          return (
            <div key={item.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  {item.label}{" "}
                  <span className="text-slate-500 dark:text-slate-400">({item.weightLabel})</span>
                </span>
                <span className="font-mono font-medium text-slate-900 tabular-nums dark:text-slate-100">
                  {item.value.toFixed(1)} / {item.max}
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className={`h-full rounded-full ${item.barColor}`}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>

      <div className="border-t border-slate-200 pt-3 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Active HTTP Reachability Probe
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              Safe read-only GET/HEAD check against target endpoint
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleVerifyHttp()}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-medium text-indigo-700 hover:bg-indigo-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60 dark:border-indigo-900/60 dark:bg-indigo-950/40 dark:text-indigo-300 dark:hover:bg-indigo-950/70"
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            {verifying ? "Probing..." : "Verify HTTP (Read-Only)"}
          </button>
        </div>

        {verifyError && (
          <p role="alert" className="mt-2 text-xs text-red-700 dark:text-red-400">
            {verifyError}
          </p>
        )}

        {vulnerability.active_verification_status && (
          <div className="mt-2 flex items-start gap-2 rounded border border-slate-200 bg-white px-3 py-2 text-xs dark:border-zinc-800 dark:bg-zinc-900/70">
            <CheckCircle2
              className="mt-0.5 h-3.5 w-3.5 shrink-0 text-indigo-600 dark:text-indigo-400"
              aria-hidden="true"
            />
            <div>
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {vulnerability.active_verification_status}
              </span>
              {vulnerability.active_verification_note && (
                <p className="mt-0.5 text-slate-600 dark:text-slate-300">
                  {vulnerability.active_verification_note}
                </p>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="border-t border-slate-200 pt-3 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
            <ShieldOff className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
            <span>VEX Expiring Suppression</span>
          </div>
          {!showVexForm && (
            <button
              type="button"
              onClick={() => setShowVexForm(true)}
              className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
            >
              Suppress as False Positive
            </button>
          )}
        </div>

        {vulnerability.suppression_reason && (
          <div className="mt-2 rounded border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-300">
            <div>
              <span className="font-semibold text-amber-950 dark:text-amber-200">Suppression reason:</span>{" "}
              {vulnerability.suppression_reason}
            </div>
            {vulnerability.suppression_expires_at && (
              <div className="mt-0.5 font-mono text-[11px]">
                Expires: {formatTimestamp(vulnerability.suppression_expires_at)}
              </div>
            )}
          </div>
        )}

        {showVexForm && (
          <form onSubmit={(e) => void handleSubmitVex(e)} className="mt-2.5 space-y-2.5">
            <div>
              <label
                htmlFor={`vex-reason-${vulnerability.id}`}
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Suppression justification
              </label>
              <input
                id={`vex-reason-${vulnerability.id}`}
                type="text"
                value={suppressionReason}
                onChange={(e) => setSuppressionReason(e.target.value)}
                placeholder="e.g., Endpoint protected by WAF / test-only route"
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-zinc-700 dark:bg-black dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>

            <div>
              <label
                htmlFor={`vex-justification-${vulnerability.id}`}
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                OpenVEX justification
              </label>
              <select
                id={`vex-justification-${vulnerability.id}`}
                value={vexJustification}
                onChange={(e) => setVexJustification(e.target.value as VexJustification)}
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-zinc-700 dark:bg-black dark:text-slate-100"
              >
                {VEX_JUSTIFICATIONS.map((item) => (
                  <option key={item.value} value={item.value}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-slate-500">
                Expiry: 30 days ({getDefaultExpiryPreview()})
              </span>

              <button
                type="submit"
                disabled={submittingVex}
                className="rounded bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60"
              >
                {submittingVex ? "Saving VEX..." : "Apply False Positive (30d)"}
              </button>
            </div>

            {vexFeedback && (
              <p
                role={vexFeedback.type === "error" ? "alert" : "status"}
                className={`text-xs font-medium ${
                  vexFeedback.type === "error"
                    ? "text-red-700"
                    : "text-emerald-700"
                }`}
              >
                {vexFeedback.message}
              </p>
            )}
          </form>
        )}
      </div>

      {vulnerability.decision_snapshot && (
        <div className="border-t border-slate-200 pt-3 dark:border-zinc-800">
          <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            BOD 26-04 SSVC Decision Snapshot
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-800 dark:bg-zinc-900/70">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Exposure</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {vulnerability.decision_snapshot.exposure}
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-800 dark:bg-zinc-900/70">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Exploitation</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {vulnerability.decision_snapshot.exploitation}
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-800 dark:bg-zinc-900/70">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Automatability</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {vulnerability.decision_snapshot.automatability}
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-800 dark:bg-zinc-900/70">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Tech Impact</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {vulnerability.decision_snapshot.technical_impact}
              </div>
            </div>
          </div>
        </div>
      )}

      {vulnerability.tier_history && vulnerability.tier_history.length > 0 && (
        <div className="border-t border-slate-200 pt-3 dark:border-zinc-800">
          <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            SSVC Escalation Audit Trail ({vulnerability.tier_history.length})
          </div>
          <ul className="mt-2 space-y-1.5 text-xs">
            {vulnerability.tier_history.map((ev, idx) => (
              <li
                key={`${ev.timestamp}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 bg-white px-3 py-1.5 dark:border-zinc-800 dark:bg-zinc-900/70"
              >
                <span className="font-mono text-slate-900 dark:text-slate-100">
                  {ev.previous_ssvc} → <strong className="text-red-700 dark:text-red-400">{ev.new_ssvc}</strong>{" "}
                  <span className="text-slate-500 dark:text-slate-400">
                    ({ev.previous_risk_score.toFixed(1)} → {ev.new_risk_score.toFixed(1)})
                  </span>
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  {ev.trigger_reason} · {formatTimestamp(ev.timestamp)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
