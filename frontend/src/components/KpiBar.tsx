import type { MetricsResponse } from "@/lib/types";

interface KpiBarProps {
  metrics: MetricsResponse | null;
  loading: boolean;
}

const SSVC_TIERS = [
  { key: "Act", label: "Act (3d)", dot: "bg-[#B91C1C]", text: "text-[#991B1B]" },
  { key: "Attend", label: "Attend (14d)", dot: "bg-[#D97706]", text: "text-[#92400E]" },
  { key: "Track*", label: "Track* (30d)", dot: "bg-[#2563EB]", text: "text-[#1E40AF]" },
  { key: "Track", label: "Track (60d)", dot: "bg-[#6B7280]", text: "text-[#374151]" },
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

      <div className="border-t border-[#E5E7EB] bg-[#FAFBFD] px-5 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-medium text-[#4B5563]">
            SSVC Tier Distribution
          </span>
          <div className="flex flex-wrap items-center gap-4 text-xs tabular-nums">
            {SSVC_TIERS.map((tier) => (
              <span key={tier.key} className={`inline-flex items-center gap-1.5 font-medium ${tier.text}`}>
                <span className={`h-2 w-2 rounded-full ${tier.dot}`} aria-hidden="true" />
                {tier.label}: <strong>{ssvcCounts[tier.key] ?? 0}</strong>
              </span>
            ))}
          </div>
        </div>
        {totalSsvc > 0 && (
          <div className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-[#E5E7EB]">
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
