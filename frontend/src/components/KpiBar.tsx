import type { MetricsResponse } from "@/lib/types";

interface KpiBarProps {
  metrics: MetricsResponse | null;
  loading: boolean;
}

const SSVC_TIERS = [
  {
    key: "Act",
    label: "Act (3d)",
    dot: "bg-red-600",
    text: "text-red-700 dark:text-red-400",
  },
  {
    key: "Attend",
    label: "Attend (14d)",
    dot: "bg-orange-500",
    text: "text-orange-700 dark:text-orange-400",
  },
  {
    key: "Track*",
    label: "Track* (30d)",
    dot: "bg-sky-600",
    text: "text-sky-700 dark:text-sky-400",
  },
  {
    key: "Track",
    label: "Track (60d)",
    dot: "bg-slate-500",
    text: "text-slate-700 dark:text-slate-300",
  },
] as const;

export function KpiBar({ metrics, loading }: KpiBarProps) {
  const confirmedCount = metrics?.bucket_counts?.["Confirmed"] ?? 0;
  const ssvcCounts = metrics?.ssvc_counts ?? {};
  const totalSsvc = SSVC_TIERS.reduce((acc, t) => acc + (ssvcCounts[t.key] ?? 0), 0);

  const items = [
    {
      label: "Raw Alerts Ingested",
      value: metrics ? metrics.total_raw_alerts.toLocaleString() : "0",
      hint: "Total scanner alerts processed",
    },
    {
      label: "Unique Vulnerabilities",
      value: metrics ? metrics.total_unique.toLocaleString() : "0",
      hint: "After two-tier deduplication",
    },
    {
      label: "Noise Reduction",
      value: metrics ? `${metrics.noise_reduction_pct.toFixed(1)}%` : "0.0%",
      hint: "Duplicates & noise collapsed",
      accent: "text-indigo-600 dark:text-indigo-400",
    },
    {
      label: "Confirmed Findings",
      value: metrics ? confirmedCount.toLocaleString() : "0",
      hint: "Corroborated or KEV/EPSS prioritized",
      accent: "text-emerald-700 dark:text-emerald-400",
    },
  ];

  return (
    <section
      aria-label="Key deduplication metrics"
      className="rounded-md border border-slate-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]"
    >
      <div className="grid grid-cols-1 divide-y divide-slate-200 dark:divide-zinc-800 sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        {items.map((item) => (
          <div key={item.label} className="px-5 py-4">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
              {item.label}
            </div>
            {loading && !metrics ? (
              <div className="mt-2 h-8 w-24 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            ) : (
              <div
                className={`mt-1 text-2xl font-semibold tracking-tight tabular-nums ${
                  item.accent ?? "text-slate-900 dark:text-slate-100"
                }`}
              >
                {item.value}
              </div>
            )}
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {item.hint}
            </div>
          </div>
        ))}
      </div>

      <div className="border-t border-slate-200 bg-slate-50 px-5 py-2.5 dark:border-zinc-800 dark:bg-black/60">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
            SSVC Tier Distribution
          </span>
          <div className="flex flex-wrap items-center gap-4 text-xs tabular-nums">
            {SSVC_TIERS.map((tier) => (
              <span
                key={tier.key}
                className={`inline-flex items-center gap-1.5 font-medium ${tier.text}`}
              >
                <span className={`h-2 w-2 rounded-full ${tier.dot}`} aria-hidden="true" />
                {tier.label}: <strong>{ssvcCounts[tier.key] ?? 0}</strong>
              </span>
            ))}
          </div>
        </div>
        {totalSsvc > 0 && (
          <div className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
            {SSVC_TIERS.map((tier) => {
              const count = ssvcCounts[tier.key] ?? 0;
              if (count === 0) return null;
              const widthPct = (count / totalSsvc) * 100;
              return (
                <div
                  key={tier.key}
                  style={{ width: `${widthPct}%` }}
                  className={tier.dot}
                  title={`${tier.label}: ${count}`}
                />
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
