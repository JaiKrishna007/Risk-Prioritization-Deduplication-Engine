"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import {
  ApiError,
  checkApiHealth,
  fetchMetrics,
  resetThreatSpikes,
  simulateThreatSpike,
} from "@/lib/api";
import type {
  ApiHealthStatus,
  EscalatedFinding,
  MetricsResponse,
} from "@/lib/types";

export type ThemeMode = "light" | "dark";
export type ToastVariant = "success" | "error" | "info";

export interface ToastMessage {
  id: string;
  message: string;
  variant: ToastVariant;
}

const THEME_STORAGE_KEY = "risk-engine-theme";

interface ConsoleContextValue {
  metrics: MetricsResponse | null;
  loadingMetrics: boolean;
  metricsError: string | null;
  refreshMetrics: () => Promise<void>;
  escalations: EscalatedFinding[];
  setEscalations: (items: EscalatedFinding[]) => void;
  clearEscalations: () => void;
  simulatingSpike: boolean;
  triggerQuickThreatSpike: (cveId?: string) => Promise<EscalatedFinding[]>;
  resetAllThreatSpikes: () => Promise<{
    cleared_overrides: number;
    rescored_count: number;
  }>;
  theme: ThemeMode;
  toggleTheme: () => void;
  apiStatus: ApiHealthStatus;
  toasts: ToastMessage[];
  showToast: (message: string, variant?: ToastVariant) => void;
  dismissToast: (id: string) => void;
}

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

function applyThemeToDom(theme: ThemeMode) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
}

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [loadingMetrics, setLoadingMetrics] = useState(true);
  const [metricsError, setMetricsError] = useState<string | null>(null);
  const [escalations, setEscalations] = useState<EscalatedFinding[]>([]);
  const [simulatingSpike, setSimulatingSpike] = useState(false);

  const [theme, setTheme] = useState<ThemeMode>("light");
  const [apiStatus, setApiStatus] = useState<ApiHealthStatus>("online");
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      const initial: ThemeMode = saved === "dark" ? "dark" : "light";
      setTheme(initial);
      applyThemeToDom(initial);
    } catch {
      applyThemeToDom("light");
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === "dark" ? "light" : "dark";
      applyThemeToDom(next);
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // Ignore storage write failures in private browsing
      }
      return next;
    });
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (message: string, variant: ToastVariant = "success") => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, message, variant }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4000);
    },
    []
  );

  const refreshMetrics = useCallback(async () => {
    setLoadingMetrics(true);
    try {
      const [data, health] = await Promise.all([
        fetchMetrics(),
        checkApiHealth(),
      ]);
      setMetrics(data);
      setMetricsError(null);
      setApiStatus(health === "unreachable" ? "online" : health);
    } catch (err) {
      setMetricsError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "Failed to load console metrics."
      );
      const health = await checkApiHealth();
      setApiStatus(health);
    } finally {
      setLoadingMetrics(false);
    }
  }, []);

  useEffect(() => {
    void refreshMetrics();
  }, [refreshMetrics]);

  const clearEscalations = useCallback(() => {
    setEscalations([]);
  }, []);

  const triggerQuickThreatSpike = useCallback(
    async (cveId = "CVE-2022-24999") => {
      setSimulatingSpike(true);
      try {
        const res = await simulateThreatSpike(cveId, true, 0.92);
        setEscalations(res.escalated_findings);
        await refreshMetrics();
        return res.escalated_findings;
      } finally {
        setSimulatingSpike(false);
      }
    },
    [refreshMetrics]
  );

  const resetAllThreatSpikes = useCallback(async () => {
    setSimulatingSpike(true);
    try {
      const res = await resetThreatSpikes();
      setEscalations([]);
      await refreshMetrics();
      return res;
    } finally {
      setSimulatingSpike(false);
    }
  }, [refreshMetrics]);

  return (
    <ConsoleContext.Provider
      value={{
        metrics,
        loadingMetrics,
        metricsError,
        refreshMetrics,
        escalations,
        setEscalations,
        clearEscalations,
        simulatingSpike,
        triggerQuickThreatSpike,
        resetAllThreatSpikes,
        theme,
        toggleTheme,
        apiStatus,
        toasts,
        showToast,
        dismissToast,
      }}
    >
      {children}
    </ConsoleContext.Provider>
  );
}

export function useConsole(): ConsoleContextValue {
  const ctx = useContext(ConsoleContext);
  if (!ctx) {
    throw new Error("useConsole must be used inside ConsoleProvider");
  }
  return ctx;
}
