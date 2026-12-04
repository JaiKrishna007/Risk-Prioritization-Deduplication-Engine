export default function Loading() {
  return (
    <div
      aria-busy="true"
      aria-label="Loading console view"
      className="space-y-6"
    >
      <div className="space-y-2">
        <div className="h-6 w-56 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
        <div className="h-3.5 w-80 animate-pulse rounded bg-slate-200/80 dark:bg-slate-800/70" />
      </div>

      <div className="grid grid-cols-1 gap-4 rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a] sm:grid-cols-2 lg:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="space-y-2">
            <div className="h-3 w-28 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="h-8 w-20 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            <div className="h-3 w-36 animate-pulse rounded bg-slate-100 dark:bg-slate-800/60" />
          </div>
        ))}
      </div>

      <div className="space-y-3 rounded-md border border-slate-200 bg-white p-5 shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
        <div className="h-5 w-48 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
        <div className="h-12 animate-pulse rounded bg-slate-100 dark:bg-slate-800/60" />
        <div className="h-12 animate-pulse rounded bg-slate-100 dark:bg-slate-800/60" />
        <div className="h-12 animate-pulse rounded bg-slate-100 dark:bg-slate-800/60" />
      </div>
    </div>
  );
}
