import type { ConfidenceBucket } from "@/lib/types";

interface BucketTabsProps {
  activeBucket: ConfidenceBucket;
  onSelectBucket: (bucket: ConfidenceBucket) => void;
  bucketCounts: Record<string, number>;
}

const BUCKETS: {
  id: ConfidenceBucket;
  description: string;
}[] = [
  {
    id: "Confirmed",
    description: "Score 75–100",
  },
  {
    id: "Needs Review",
    description: "Score 40–74",
  },
  {
    id: "Likely False Positive",
    description: "Score 0–39 (preserved)",
  },
];

export function BucketTabs({
  activeBucket,
  onSelectBucket,
  bucketCounts,
}: BucketTabsProps) {
  return (
    <div
      role="tablist"
      aria-label="Confidence buckets"
      className="flex flex-wrap items-center gap-1 border-b border-[#D9DEE7] bg-[#FAFBFD] px-4 pt-2"
    >
      {BUCKETS.map((bucket) => {
        const isActive = activeBucket === bucket.id;
        const count = bucketCounts[bucket.id] ?? 0;

        return (
          <button
            key={bucket.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onSelectBucket(bucket.id)}
            className={`group relative -mb-px flex items-center gap-2 border-b-2 px-3.5 py-2.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0F4C81] focus-visible:ring-offset-1 ${
              isActive
                ? "border-[#0F4C81] bg-white text-[#0F4C81]"
                : "border-transparent text-[#4B5563] hover:border-[#CBD5E1] hover:text-[#111827]"
            }`}
          >
            <span>{bucket.id}</span>
            <span
              className={`rounded px-1.5 py-0.5 text-xs font-semibold tabular-nums ${
                isActive
                  ? "bg-[#0F4C81]/10 text-[#0F4C81]"
                  : "bg-[#E5E7EB] text-[#374151]"
              }`}
            >
              {count}
            </span>
          </button>
        );
      })}
    </div>
  );
}
