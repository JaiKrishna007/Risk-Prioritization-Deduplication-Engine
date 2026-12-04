import type { ConfidenceBucket } from "@/lib/types";

interface BucketTabsProps {
  activeBucket: ConfidenceBucket;
  onSelectBucket: (bucket: ConfidenceBucket) => void;
  bucketCounts: Record<string, number>;
}

const BUCKETS: {
  id: ConfidenceBucket;
}[] = [
  { id: "Confirmed" },
  { id: "Needs Review" },
  { id: "Likely False Positive" },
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
      className="flex flex-wrap items-center gap-1 border-b border-slate-200 bg-slate-50 px-4 pt-2 dark:border-zinc-800 dark:bg-black/60"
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
            className={`relative -mb-px flex items-center gap-2 border-b-2 px-3.5 py-2.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 ${
              isActive
                ? "border-indigo-600 bg-white text-slate-900 dark:border-indigo-400 dark:bg-[#0a0a0a] dark:text-slate-100"
                : "border-transparent text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:text-slate-400 dark:hover:border-slate-700 dark:hover:text-slate-200"
            }`}
          >
            <span>{bucket.id}</span>
            <span
              className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${
                isActive
                  ? "bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300"
                  : "bg-slate-200/70 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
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
