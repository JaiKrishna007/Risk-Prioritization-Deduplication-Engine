"use client";

import { useState } from "react";
import { BarChart3, ChevronDown, ChevronRight } from "lucide-react";
import type { EvaluationMetricsResponse } from "@/lib/types";

interface EvalMetricsCardProps {
  metrics: EvaluationMetricsResponse | null;
  loading: boolean;
}

export function EvalMetricsCard({ metrics, loading }: EvalMetricsCardProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <section
      aria-label="Evaluation metrics and confusion matrix"
      className="rounded-md border border-[#D9DEE7] bg-white"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#FAFBFD] px-4 py-3">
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
          <BarChart3 className="h-4 w-4 text-[#0F4C81]" aria-hidden="true" />
          <span>Model Evaluation &amp; Confusion Matrix</span>
        </button>

        {!loading && metrics ? (
          <div className="flex flex-wrap items-center gap-4 text-xs tabular-nums">
            <span className="text-[#4B5563]">
              Recall:{" "}
              <strong className="font-semibold text-[#166534]">
                {metrics.recall_pct.toFixed(1)}%
              </strong>
            </span>
            <span className="text-[#4B5563]">
              Precision:{" "}
              <strong className="font-semibold text-[#111827]">
                {metrics.precision_pct.toFixed(1)}%
              </strong>
            </span>
            <span className="text-[#4B5563]">
              FP Reduction:{" "}
              <strong className="font-semibold text-[#0F4C81]">
                {metrics.fp_reduction_pct.toFixed(1)}%
              </strong>
            </span>
          </div>
        ) : null}
      </div>

      {expanded && (
        <div className="border-t border-[#E5E7EB] p-4">
          {loading ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <div
                  key={i}
                  className="h-16 animate-pulse rounded bg-[#F3F4F6]"
                />
              ))}
            </div>
          ) : !metrics ? (
            <p className="text-xs text-[#6B7280]">
              Evaluation metrics unavailable. Triage findings as Confirmed or False Positive to compute confusion matrix stats.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-semibold text-[#374151]">
                  Confusion Matrix
                </h3>
                <div className="grid grid-cols-2 gap-2.5 text-xs tabular-nums">
                  <div className="rounded border border-[#BBF7D0] bg-[#F0FDF4] p-3">
                    <div className="font-medium text-[#166534]">
                      True Positives (TP)
                    </div>
                    <div className="mt-1 text-xl font-semibold text-[#14532D]">
                      {metrics.true_positives}
                    </div>
                  </div>
                  <div className="rounded border border-[#FED7AA] bg-[#FFF7ED] p-3">
                    <div className="font-medium text-[#9A3412]">
                      False Positives (FP)
                    </div>
                    <div className="mt-1 text-xl font-semibold text-[#7C2D12]">
                      {metrics.false_positives}
                    </div>
                  </div>
                  <div className="rounded border border-[#FECACA] bg-[#FEF2F2] p-3">
                    <div className="font-medium text-[#991B1B]">
                      False Negatives (FN)
                    </div>
                    <div className="mt-1 text-xl font-semibold text-[#7F1D1D]">
                      {metrics.false_negatives}
                    </div>
                  </div>
                  <div className="rounded border border-[#D9DEE7] bg-[#F6F7F9] p-3">
                    <div className="font-medium text-[#374151]">
                      True Negatives (TN)
                    </div>
                    <div className="mt-1 text-xl font-semibold text-[#111827]">
                      {metrics.true_negatives}
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <h3 className="mb-2 text-xs font-semibold text-[#374151]">
                  Classification Performance
                </h3>
                <div className="grid grid-cols-3 gap-2.5 text-xs tabular-nums">
                  <div className="rounded border border-[#D9DEE7] bg-[#FAFBFD] p-3">
                    <div className="text-[#4B5563]">Recall</div>
                    <div className="mt-1 text-xl font-semibold text-[#166534]">
                      {metrics.recall_pct.toFixed(1)}%
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#6B7280]">
                      TP / (TP + FN)
                    </div>
                  </div>
                  <div className="rounded border border-[#D9DEE7] bg-[#FAFBFD] p-3">
                    <div className="text-[#4B5563]">Precision</div>
                    <div className="mt-1 text-xl font-semibold text-[#111827]">
                      {metrics.precision_pct.toFixed(1)}%
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#6B7280]">
                      TP / (TP + FP)
                    </div>
                  </div>
                  <div className="rounded border border-[#D9DEE7] bg-[#FAFBFD] p-3">
                    <div className="text-[#4B5563]">FP Reduction</div>
                    <div className="mt-1 text-xl font-semibold text-[#0F4C81]">
                      {metrics.fp_reduction_pct.toFixed(1)}%
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#6B7280]">
                      Noise filtered
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
