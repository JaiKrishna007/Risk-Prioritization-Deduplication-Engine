"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  LayoutDashboard,
  ListFilter,
  Menu,
  Moon,
  RotateCcw,
  Server,
  ShieldCheck,
  Sun,
  UploadCloud,
  X,
  Zap,
} from "lucide-react";
import { useConsole } from "@/components/ConsoleContext";
import type { ApiHealthStatus } from "@/lib/types";

interface NavItem {
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
  badge?: number;
}

const ROUTE_META: { match: (path: string) => boolean; breadcrumb: string }[] = [
  { match: (p) => p === "/", breadcrumb: "Console / Overview" },
  {
    match: (p) => p === "/vulnerabilities",
    breadcrumb: "Console / Findings Queue",
  },
  {
    match: (p) => p.startsWith("/vulnerabilities/"),
    breadcrumb: "Console / Findings Queue / Detail",
  },
  {
    match: (p) => p === "/ingest",
    breadcrumb: "Console / Scans & Ingestion",
  },
  {
    match: (p) => p === "/assets",
    breadcrumb: "Console / Assets & Simulator",
  },
];

const API_STATUS_META: Record<
  ApiHealthStatus,
  { label: string; dotClass: string; pillClass: string }
> = {
  online: {
    label: "API Online",
    dotClass: "bg-emerald-500",
    pillClass:
      "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-300",
  },
  fallback: {
    label: "Offline Fallback",
    dotClass: "bg-amber-500",
    pillClass:
      "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-300",
  },
  unreachable: {
    label: "API Unreachable",
    dotClass: "bg-red-500",
    pillClass:
      "border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300",
  },
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "/";
  const [mobileOpen, setMobileOpen] = useState(false);
  const [spikeError, setSpikeError] = useState<string | null>(null);
  const {
    metrics,
    escalations,
    clearEscalations,
    simulatingSpike,
    triggerQuickThreatSpike,
    resetAllThreatSpikes,
    theme,
    toggleTheme,
    apiStatus,
    toasts,
    dismissToast,
  } = useConsole();

  const actCount = metrics?.ssvc_counts?.["Act"] ?? 0;
  const confirmedCount = metrics?.bucket_counts?.["Confirmed"] ?? 0;

  const navItems: NavItem[] = [
    { href: "/", label: "Overview", icon: LayoutDashboard },
    {
      href: "/vulnerabilities",
      label: "Findings Queue",
      icon: ListFilter,
      badge: actCount > 0 ? actCount : confirmedCount,
    },
    { href: "/ingest", label: "Scans & Ingestion", icon: UploadCloud },
    { href: "/assets", label: "Assets & Simulator", icon: Server },
  ];

  const currentMeta =
    ROUTE_META.find((r) => r.match(pathname)) ?? {
      breadcrumb: "Console",
    };

  const statusMeta = API_STATUS_META[apiStatus];
  const hideGlobalSpikeButton = pathname === "/assets";

  async function handleQuickSpike() {
    setSpikeError(null);
    try {
      await triggerQuickThreatSpike("CVE-2022-24999");
    } catch (err) {
      setSpikeError(err instanceof Error ? err.message : "Threat spike failed.");
    }
  }

  async function handleResetSpikes() {
    setSpikeError(null);
    try {
      await resetAllThreatSpikes();
    } catch (err) {
      setSpikeError(err instanceof Error ? err.message : "Reset failed.");
    }
  }

  function isActive(href: string): boolean {
    if (href === "/") return pathname === "/";
    return pathname === href || pathname.startsWith(`${href}/`);
  }

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-black dark:text-slate-100">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-900/50 backdrop-blur-[1px] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        aria-label="Primary navigation"
        className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-150 dark:border-zinc-800 dark:bg-[#0a0a0a] lg:sticky lg:top-0 lg:h-screen lg:shrink-0 lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-slate-200 px-4 dark:border-zinc-800">
          <Link
            href="/"
            className="flex items-center gap-2.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded border border-indigo-200 bg-indigo-50 text-indigo-600 dark:border-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-400">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="leading-tight">
              <div className="text-xs font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                RiskEngine
              </div>
              <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                BOD 26-04 · SSVC
              </div>
            </div>
          </Link>

          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation menu"
            className="rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = isActive(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center justify-between rounded-md border px-3 py-2 text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 ${
                  active
                    ? "border-indigo-200 bg-indigo-50 text-indigo-700 dark:border-indigo-800/80 dark:bg-indigo-950/60 dark:text-indigo-300"
                    : "border-transparent text-slate-600 hover:border-slate-200 hover:bg-slate-50 hover:text-slate-900 dark:text-slate-400 dark:hover:border-slate-800 dark:hover:bg-slate-800/60 dark:hover:text-slate-100"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 ${
                      active
                        ? "text-indigo-600 dark:text-indigo-400"
                        : "text-slate-400 dark:text-slate-500"
                    }`}
                    aria-hidden="true"
                  />
                  {item.label}
                </span>
                {typeof item.badge === "number" && (
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                      actCount > 0 && item.href === "/vulnerabilities"
                        ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300"
                        : "border-slate-200 bg-slate-100 text-slate-700 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-300"
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        <div className="shrink-0 space-y-3 border-t border-slate-200 p-3 text-[11px] text-slate-500 dark:border-zinc-800 dark:text-slate-400">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span>Unique findings</span>
              <span className="font-mono font-medium text-slate-700 tabular-nums dark:text-slate-200">
                {metrics?.total_unique ?? 0}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>SSVC Act tier</span>
              <span className="font-mono font-medium text-red-700 tabular-nums dark:text-red-400">
                {actCount}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${statusMeta.pillClass}`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${statusMeta.dotClass}`}
                aria-hidden="true"
              />
              {statusMeta.label}
            </span>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={
                theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
              }
              title={
                theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
              }
              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                  <span>Dark</span>
                </>
              )}
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-zinc-800 dark:bg-[#0a0a0a]/95">
          <div className="flex min-h-[3.25rem] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                aria-label="Open navigation menu"
                className="rounded border border-slate-200 bg-white p-1.5 text-slate-700 hover:bg-slate-100 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 lg:hidden"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <nav aria-label="Breadcrumb">
                <span className="font-mono text-xs font-medium text-slate-600 dark:text-slate-300">
                  {currentMeta.breadcrumb}
                </span>
              </nav>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {!hideGlobalSpikeButton && (
                <button
                  type="button"
                  onClick={() => void handleQuickSpike()}
                  disabled={simulatingSpike}
                  className="inline-flex items-center gap-1.5 rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs font-medium text-red-700 hover:bg-red-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-600 disabled:opacity-60 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300 dark:hover:bg-red-950/70"
                >
                  <Zap className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {simulatingSpike ? "Simulating..." : "Simulate Threat Spike"}
                  </span>
                  <span className="rounded bg-red-100 px-1 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide text-red-700 dark:bg-red-900/70 dark:text-red-200">
                    DEMO
                  </span>
                </button>
              )}

              {!hideGlobalSpikeButton && escalations.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleResetSpikes()}
                  disabled={simulatingSpike}
                  className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 disabled:opacity-60 dark:border-zinc-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Reset Overrides
                </button>
              )}
            </div>
          </div>

          {spikeError && (
            <div
              role="alert"
              className="border-t border-red-200 bg-red-50 px-6 py-2 text-xs text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300"
            >
              {spikeError}
            </div>
          )}

          {escalations.length > 0 && (
            <div
              role="alert"
              className="border-t border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-200 sm:px-6"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-semibold text-red-800 dark:text-red-200">
                    <AlertTriangle
                      className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400"
                      aria-hidden="true"
                    />
                    <span>
                      Auto-Escalation Alert: {escalations.length} finding(s) escalated
                    </span>
                  </div>
                  <ul className="space-y-0.5 pl-6 font-mono text-[11px]">
                    {escalations.map((ev) => (
                      <li key={ev.id}>
                        {ev.cve_id || ev.title} ({ev.host}):{" "}
                        <strong>
                          {ev.previous_ssvc} → {ev.new_ssvc}
                        </strong>{" "}
                        ({ev.previous_risk_score.toFixed(1)} →{" "}
                        {ev.new_risk_score.toFixed(1)})
                        {ev.reopened ? " [Reopened from False Positive]" : ""}
                      </li>
                    ))}
                  </ul>
                </div>
                <button
                  type="button"
                  onClick={clearEscalations}
                  aria-label="Dismiss escalation alert"
                  className="rounded p-1 text-red-700 hover:bg-red-100 dark:text-red-300 dark:hover:bg-red-900/50"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          {children}
        </main>
      </div>

      {toasts.length > 0 && (
        <div
          aria-live="polite"
          aria-label="Notifications"
          className="no-print fixed bottom-4 right-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2"
        >
          {toasts.map((toast) => {
            const Icon =
              toast.variant === "error"
                ? AlertCircle
                : toast.variant === "info"
                  ? Info
                  : CheckCircle2;
            const style =
              toast.variant === "error"
                ? "border-red-200 bg-white text-red-800 dark:border-red-900/80 dark:bg-[#0a0a0a] dark:text-red-200"
                : toast.variant === "info"
                  ? "border-indigo-200 bg-white text-slate-800 dark:border-indigo-800/80 dark:bg-[#0a0a0a] dark:text-slate-100"
                  : "border-emerald-200 bg-white text-emerald-800 dark:border-emerald-900/80 dark:bg-[#0a0a0a] dark:text-emerald-200";
            const iconColor =
              toast.variant === "error"
                ? "text-red-600 dark:text-red-400"
                : toast.variant === "info"
                  ? "text-indigo-600 dark:text-indigo-400"
                  : "text-emerald-600 dark:text-emerald-400";

            return (
              <div
                key={toast.id}
                role="status"
                className={`flex items-start justify-between gap-2.5 rounded-md border px-3.5 py-2.5 text-xs font-medium shadow-lg ${style}`}
              >
                <div className="flex items-start gap-2">
                  <Icon
                    className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`}
                    aria-hidden="true"
                  />
                  <span>{toast.message}</span>
                </div>
                <button
                  type="button"
                  onClick={() => dismissToast(toast.id)}
                  aria-label="Dismiss notification"
                  className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
