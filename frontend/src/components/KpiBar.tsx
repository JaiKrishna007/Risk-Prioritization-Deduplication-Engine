import type { MetricsResponse } from "@/lib/types";

interface KpiBarProps {
  metrics: MetricsResponse | null;
  loading: boolean;
}

export function KpiBar({ metrics, loading }: KpiBarProps) {
  const confirmedCount = metrics?.bucket_counts?.["Confirmed"] ?? 0;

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
      accent: "text-[#0F4C81]",
    },
    {
      label: "Confirmed Findings",
      value: metrics ? confirmedCount.toLocaleString() : "0",
      hint: "Corroborated or KEV/EPSS prioritized",
      accent: "text-[#047857]",
    },
  ];

  return (
    <section
      aria-label="Key deduplication metrics"
      className="rounded-md border border-[#D9DEE7] bg-white"
    >
      <div className="grid grid-cols-1 divide-y divide-[#D9DEE7] sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        {items.map((item) => (
          <div key={item.label} className="px-5 py-4">
            <div className="text-xs font-medium text-[#4B5563]">
              {item.label}
            </div>
            {loading && !metrics ? (
              <div className="mt-2 h-8 w-24 animate-pulse rounded bg-[#E5E7EB]" />
            ) : (
              <div
                className={`mt-1 text-2xl font-semibold tracking-tight tabular-nums ${
                  item.accent ?? "text-[#111827]"
                }`}
              >
                {item.value}
              </div>
            )}
            <div className="mt-1 text-xs text-[#6B7280]">{item.hint}</div>
          </div>
        ))}
      </div>
    </section>
  );
}
