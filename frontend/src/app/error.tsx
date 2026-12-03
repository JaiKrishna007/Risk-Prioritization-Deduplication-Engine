"use client";

import { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle, RotateCcw } from "lucide-react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    // Log to console for diagnostics during local/CI runs
    console.error("Console route error:", error);
  }, [error]);

  return (
    <div
      role="alert"
      className="mx-auto max-w-lg rounded-md border border-red-200 bg-white p-6 text-center shadow-sm dark:border-red-900/70 dark:bg-[#0a0a0a]"
    >
      <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full border border-red-200 bg-red-50 text-red-600 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-400">
        <AlertTriangle className="h-5 w-5" aria-hidden="true" />
      </div>

      <h1 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
        Something went wrong
      </h1>
      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
        {error.message || "An unexpected error occurred while rendering this view."}
      </p>

      <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
        <button
          type="button"
          onClick={reset}
          className="inline-flex items-center gap-1.5 rounded bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          Try again
        </button>
        <Link
          href="/"
          className="inline-flex items-center rounded border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          Return to Overview
        </Link>
      </div>
    </div>
  );
}
