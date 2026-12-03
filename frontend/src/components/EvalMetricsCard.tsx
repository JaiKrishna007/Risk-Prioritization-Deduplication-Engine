"use client";

import { useState } from "react";
import { BarChart3, ChevronDown, ChevronRight } from "lucide-react";
import type { EvaluationMetricsResponse } from "@/lib/types";

interface EvalMetricsCardProps {
  metrics: EvaluationMetricsResponse | null;
  loading: boolean;
}

export function EvalMetricsCard({ metrics, loading }: EvalMetricsCardProps) {
  const [expanded, setExpanded] = useState(true);

  return (
    <section
      aria-label="Evaluation metrics and confusion matrix"
      className="rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 px-4 py-3 dark:bg-black/60">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex items-center gap-2 text-left text-sm font-semibold text-slate-900 hover:text-indigo-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:text-slate-100 dark:hover:text-indigo-400"
        >
          {expanded ? (
            <ChevronDown className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
          ) : (
            <ChevronRight className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
          )}
          <BarChart3 className="h-4 w-4 text-indigo-600 dark:text-indigo-400" aria-hidden="true" />
          <span>Model Evaluation &amp; Confusion Matrix</span>
        </button>

        {!loading && metrics ? (
          <div className="flex flex-wrap items-center gap-4 text-xs tabular-nums">
            <span className="text-slate-600 dark:text-slate-400">
              Recall:{" "}
              <strong className="font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                {metrics.recall_pct.toFixed(1)}%
              </strong>
            </span>
            <span className="text-slate-600 dark:text-slate-400">
              Precision:{" "}
              <strong className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {metrics.precision_pct.toFixed(1)}%
              </strong>
            </span>
            <span className="text-slate-600 dark:text-slate-400">
              FP Reduction:{" "}
              <strong className="font-mono font-semibold text-indigo-600 dark:text-indigo-400">
                {metrics.fp_reduction_pct.toFixed(1)}%
              </strong>
            </span>
          </div>
        ) : null}
      </div>

      {expanded && (
        <div className="border-t border-slate-200 p-4 dark:border-zinc-800">
          {loading ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <div
                  key={i}
                  className="h-16 animate-pulse rounded bg-slate-200 dark:bg-slate-800"
                />
              ))}
            </div>
          ) : !metrics ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Evaluation metrics unavailable. Ingest demo scans to compute Recall &amp; Confusion Matrix stats.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Confusion Matrix
                </h3>
                <div className="grid grid-cols-2 gap-2.5 text-xs tabular-nums">
                  <div className="rounded border border-emerald-200 bg-emerald-50 p-3 dark:border-emerald-900/70 dark:bg-emerald-950/40">
                    <div className="font-medium text-emerald-800 dark:text-emerald-300">
                      True Positives (TP)
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold text-slate-900 dark:text-slate-100">
                      {metrics.true_positives}
                    </div>
                  </div>
                  <div className="rounded border border-orange-200 bg-orange-50 p-3 dark:border-orange-900/70 dark:bg-orange-950/40">
                    <div className="font-medium text-orange-800 dark:text-orange-300">
                      False Positives (FP)
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold text-slate-900 dark:text-slate-100">
                      {metrics.false_positives}
                    </div>
                  </div>
                  <div className="rounded border border-red-200 bg-red-50 p-3 dark:border-red-900/70 dark:bg-red-950/40">
                    <div className="font-medium text-red-800 dark:text-red-300">
                      False Negatives (FN)
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold text-slate-900 dark:text-slate-100">
                      {metrics.false_negatives}
                    </div>
                  </div>
                  <div className="rounded border border-sky-200 bg-sky-50 p-3 dark:border-sky-900/70 dark:bg-sky-950/40">
                    <div className="font-medium text-sky-800 dark:text-sky-300">
                      True Negatives (TN)
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold text-slate-900 dark:text-slate-100">
                      {metrics.true_negatives}
                    </div>
                  </div>
                </div>
              </div>

              <div className="flex flex-col justify-between rounded border border-slate-200 bg-slate-50 p-4 dark:border-zinc-800 dark:bg-black/50">
                <div>
                  <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    High-Recall Guardrail Performance
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    Evaluates deduplicated findings against{" "}
                    <code className="rounded bg-slate-200/70 px-1 py-0.5 text-slate-800 dark:bg-slate-800 dark:text-slate-200">labeled_eval_dataset.json</code>{" "}
                    with zero silent deletion of low-confidence alerts.
                  </p>
                </div>

                <div className="mt-4 grid grid-cols-3 gap-3 border-t border-slate-200 pt-3 text-center tabular-nums dark:border-zinc-800">
                  <div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">Recall (TPR)</div>
                    <div className="mt-0.5 font-mono text-lg font-semibold text-emerald-700 dark:text-emerald-400">
                      {metrics.recall_pct.toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">Precision</div>
                    <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 dark:text-slate-100">
                      {metrics.precision_pct.toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">FP Reduction</div>
                    <div className="mt-0.5 font-mono text-lg font-semibold text-indigo-600 dark:text-indigo-400">
                      {metrics.fp_reduction_pct.toFixed(1)}%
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
