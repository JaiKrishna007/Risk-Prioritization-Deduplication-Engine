"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Globe, ShieldOff } from "lucide-react";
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

  const cvssVal = bd?.cvss_component ?? bd?.cvss ?? cvssFallback;
  const epssVal = bd?.epss_component ?? bd?.epss ?? epssFallback;
  const kevVal = bd?.kev_component ?? bd?.kev ?? kevFallback;
  const assetVal = bd?.asset_component ?? bd?.asset ?? assetFallback;

  return [
    {
      label: "CVSS",
      weightLabel: "35%",
      value: Math.max(0, Math.min(35, cvssVal)),
      max: 35,
      barColor: "bg-[#0F4C81]",
    },
    {
      label: "EPSS",
      weightLabel: "30%",
      value: Math.max(0, Math.min(30, epssVal)),
      max: 30,
      barColor: "bg-[#2563EB]",
    },
    {
      label: "KEV Boost",
      weightLabel: "20%",
      value: Math.max(0, Math.min(20, kevVal)),
      max: 20,
      barColor: "bg-[#B91C1C]",
    },
    {
      label: "Asset Criticality",
      weightLabel: "15%",
      value: Math.max(0, Math.min(15, assetVal)),
      max: 15,
      barColor: "bg-[#0D9488]",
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
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "HTTP verification probe failed.";
      setVerifyError(message);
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
      setVexFeedback({
        type: "success",
        message: "Suppressed as False Positive with 30-day VEX expiry.",
      });
    } catch (err) {
      const message =
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to save VEX suppression.";
      setVexFeedback({ type: "error", message });
    } finally {
      setSubmittingVex(false);
    }
  }

  return (
    <div className="space-y-4 rounded-md border border-[#D9DEE7] bg-[#FAFBFD] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-[#374151]">
          Risk Score Breakdown &amp; SSVC Triage
        </h3>

        {ssvcDecision && (
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold ${SSVC_STYLES[ssvcDecision]}`}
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
                <span className="font-medium text-[#374151]">
                  {item.label}{" "}
                  <span className="text-[#6B7280]">({item.weightLabel})</span>
                </span>
                <span className="font-mono font-medium text-[#111827] tabular-nums">
                  {item.value.toFixed(1)} / {item.max}
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-[#E5E7EB]">
                <div
                  className={`h-full rounded-full ${item.barColor}`}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>

      <div className="border-t border-[#E5E7EB] pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-[#374151]">
              Active HTTP Reachability Probe
            </div>
            <div className="text-[11px] text-[#6B7280]">
              Safe read-only GET/HEAD check against target endpoint
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleVerifyHttp()}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded border border-[#0F4C81] bg-white px-3 py-1.5 text-xs font-medium text-[#0F4C81] hover:bg-[#EFF6FF] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            {verifying ? "Probing..." : "Verify HTTP (Read-Only)"}
          </button>
        </div>

        {verifyError && (
          <p role="alert" className="mt-2 text-xs text-[#B91C1C]">
            {verifyError}
          </p>
        )}

        {vulnerability.active_verification_status && (
          <div className="mt-2 flex items-start gap-2 rounded border border-[#D9DEE7] bg-white px-3 py-2 text-xs">
            <CheckCircle2
              className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#0F4C81]"
              aria-hidden="true"
            />
            <div>
              <span className="font-mono font-semibold text-[#111827]">
                {vulnerability.active_verification_status}
              </span>
              {vulnerability.active_verification_note && (
                <p className="mt-0.5 text-[#4B5563]">
                  {vulnerability.active_verification_note}
                </p>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="border-t border-[#E5E7EB] pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-[#374151]">
            <ShieldOff className="h-3.5 w-3.5 text-[#6B7280]" aria-hidden="true" />
            <span>VEX Expiring Suppression</span>
          </div>
          {!showVexForm && (
            <button
              type="button"
              onClick={() => setShowVexForm(true)}
              className="text-xs font-medium text-[#0F4C81] hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
            >
              Suppress as False Positive
            </button>
          )}
        </div>

        {vulnerability.suppression_reason && (
          <div className="mt-2 rounded border border-[#FEF08A] bg-[#FEFCE8] px-3 py-2 text-xs text-[#854D0E]">
            <div>
              <span className="font-semibold">Suppression reason:</span>{" "}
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
                className="block text-xs font-medium text-[#374151]"
              >
                Suppression justification
              </label>
              <input
                id={`vex-reason-${vulnerability.id}`}
                type="text"
                value={suppressionReason}
                onChange={(e) => setSuppressionReason(e.target.value)}
                placeholder="e.g., Endpoint protected by WAF / test-only route"
                className="mt-1 block w-full rounded border border-[#D9DEE7] bg-white px-3 py-1.5 text-xs text-[#111827] placeholder:text-[#9CA3AF] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
              />
            </div>

            <div>
              <label
                htmlFor={`vex-justification-${vulnerability.id}`}
                className="block text-xs font-medium text-[#374151]"
              >
                OpenVEX justification
              </label>
              <select
                id={`vex-justification-${vulnerability.id}`}
                value={vexJustification}
                onChange={(e) => setVexJustification(e.target.value as VexJustification)}
                className="mt-1 block w-full rounded border border-[#D9DEE7] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#0F4C81] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81]"
              >
                {VEX_JUSTIFICATIONS.map((item) => (
                  <option key={item.value} value={item.value}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-[#6B7280]">
                Expiry: 30 days ({getDefaultExpiryPreview()})
              </span>

              <button
                type="submit"
                disabled={submittingVex}
                className="rounded border border-[#D9DEE7] bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1F2937] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] disabled:opacity-60"
              >
                {submittingVex ? "Saving VEX..." : "Apply False Positive (30d)"}
              </button>
            </div>

            {vexFeedback && (
              <p
                role={vexFeedback.type === "error" ? "alert" : "status"}
                className={`text-xs font-medium ${
                  vexFeedback.type === "error"
                    ? "text-[#B91C1C]"
                    : "text-[#166534]"
                }`}
              >
                {vexFeedback.message}
              </p>
            )}
          </form>
        )}
      </div>

      {vulnerability.decision_snapshot && (
        <div className="border-t border-[#E5E7EB] pt-3">
          <div className="text-xs font-semibold text-[#374151]">
            BOD 26-04 SSVC Decision Snapshot
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            <div className="rounded border border-[#E5E7EB] bg-white px-2.5 py-1.5">
              <div className="text-[11px] text-[#6B7280]">Exposure</div>
              <div className="font-mono font-semibold text-[#111827]">
                {vulnerability.decision_snapshot.exposure}
              </div>
            </div>
            <div className="rounded border border-[#E5E7EB] bg-white px-2.5 py-1.5">
              <div className="text-[11px] text-[#6B7280]">Exploitation</div>
              <div className="font-mono font-semibold text-[#111827]">
                {vulnerability.decision_snapshot.exploitation}
              </div>
            </div>
            <div className="rounded border border-[#E5E7EB] bg-white px-2.5 py-1.5">
              <div className="text-[11px] text-[#6B7280]">Automatability</div>
              <div className="font-mono font-semibold text-[#111827]">
                {vulnerability.decision_snapshot.automatability}
              </div>
            </div>
            <div className="rounded border border-[#E5E7EB] bg-white px-2.5 py-1.5">
              <div className="text-[11px] text-[#6B7280]">Tech Impact</div>
              <div className="font-mono font-semibold text-[#111827]">
                {vulnerability.decision_snapshot.technical_impact}
              </div>
            </div>
          </div>
        </div>
      )}

      {vulnerability.tier_history && vulnerability.tier_history.length > 0 && (
        <div className="border-t border-[#E5E7EB] pt-3">
          <div className="text-xs font-semibold text-[#374151]">
            SSVC Escalation Audit Trail ({vulnerability.tier_history.length})
          </div>
          <ul className="mt-2 space-y-1.5 text-xs">
            {vulnerability.tier_history.map((ev, idx) => (
              <li
                key={`${ev.timestamp}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#E5E7EB] bg-white px-3 py-1.5"
              >
                <span className="font-mono text-[#111827]">
                  {ev.previous_ssvc} → <strong>{ev.new_ssvc}</strong>{" "}
                  <span className="text-[#6B7280]">
                    ({ev.previous_risk_score.toFixed(1)} → {ev.new_risk_score.toFixed(1)})
                  </span>
                </span>
                <span className="text-[11px] text-[#4B5563]">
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
