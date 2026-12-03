import Link from "next/link";
import { ArrowLeft, ShieldQuestion } from "lucide-react";

export default function NotFound() {
  return (
    <div className="mx-auto max-w-lg rounded-md border border-slate-200 bg-white px-6 py-12 text-center shadow-sm dark:border-zinc-800 dark:bg-[#0a0a0a]">
      <ShieldQuestion
        className="mx-auto h-9 w-9 text-slate-400 dark:text-slate-500"
        aria-hidden="true"
      />
      <h1 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
        Page Not Found
      </h1>
      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
        The requested console route does not exist or has moved.
      </p>
      <Link
        href="/"
        className="mt-5 inline-flex items-center gap-1.5 rounded bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        Back to Overview
      </Link>
    </div>
  );
}
