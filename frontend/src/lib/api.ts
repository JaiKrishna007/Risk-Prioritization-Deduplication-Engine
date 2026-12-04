import type {
  ApiHealthStatus,
  AssetCreatePayload,
  AssetResponse,
  AssetUpdate,
  ConfidenceBucket,
  DemoLoadResponse,
  EvaluationMetricsResponse,
  IngestResponse,
  MetricsResponse,
  PaginatedResult,
  RemediationBriefResponse,
  RescoreResponse,
  ScanRunRecord,
  ScannerTool,
  SsvcDecision,
  ThreatSpikeResponse,
  TriageRequest,
  VulnerabilityResponse,
  VulnStatus,
} from "./types";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") ||
  "http://localhost:8000";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { detail?: unknown; message?: string };
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail;
    }
    if (Array.isArray(data.detail) && data.detail.length > 0) {
      const first = data.detail[0] as { msg?: string };
      if (first?.msg) return first.msg;
    }
    if (typeof data.message === "string" && data.message.trim()) {
      return data.message;
    }
  } catch {
    // Fallback to status text if response body is not JSON
  }
  return `Request failed with status ${res.status} (${res.statusText || "Error"})`;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    cache: "no-store",
  });
  if (!res.ok) {
    const message = await parseErrorMessage(res);
    throw new ApiError(message, res.status);
  }
  return (await res.json()) as T;
}

async function requestPaginated<T>(
  url: string
): Promise<PaginatedResult<T>> {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) {
    const message = await parseErrorMessage(res);
    throw new ApiError(message, res.status);
  }
  const items = (await res.json()) as T[];
  const rawHeader = res.headers.get("X-Total-Count");
  const parsedTotal = rawHeader !== null ? Number.parseInt(rawHeader, 10) : NaN;
  const totalCount =
    Number.isFinite(parsedTotal) && parsedTotal >= 0
      ? parsedTotal
      : items.length;
  return { items, totalCount };
}

export async function checkApiHealth(): Promise<ApiHealthStatus> {
  try {
    const res = await fetch(`${API_BASE_URL}/readyz`, { cache: "no-store" });
    if (!res.ok) {
      return "unreachable";
    }
    const data = (await res.json()) as {
      status?: string;
      mode?: string;
      offline_fallback?: boolean;
    };
    if (data.offline_fallback || data.mode === "fallback") {
      return "fallback";
    }
    return "online";
  } catch {
    return "unreachable";
  }
}

export async function fetchMetrics(): Promise<MetricsResponse> {
  return requestJson<MetricsResponse>(`${API_BASE_URL}/api/metrics`);
}

export async function fetchEvaluationMetrics(): Promise<EvaluationMetricsResponse> {
  return requestJson<EvaluationMetricsResponse>(
    `${API_BASE_URL}/api/metrics/evaluation`
  );
}

export interface FetchVulnerabilitiesParams {
  confidence_bucket?: ConfidenceBucket;
  ssvc_decision?: SsvcDecision;
  status?: VulnStatus;
  host?: string;
  limit?: number;
  offset?: number;
}

function buildVulnerabilitiesUrl(params?: FetchVulnerabilitiesParams): string {
  const search = new URLSearchParams();
  if (params?.confidence_bucket) {
    search.set("confidence_bucket", params.confidence_bucket);
  }
  if (params?.ssvc_decision) {
    search.set("ssvc_decision", params.ssvc_decision);
  }
  if (params?.status) {
    search.set("status", params.status);
  }
  if (params?.host) {
    search.set("host", params.host);
  }
  if (typeof params?.limit === "number") {
    search.set("limit", String(params.limit));
  }
  if (typeof params?.offset === "number") {
    search.set("offset", String(params.offset));
  }
  const qs = search.toString();
  return `${API_BASE_URL}/api/vulnerabilities${qs ? `?${qs}` : ""}`;
}

export async function fetchVulnerabilities(
  params?: FetchVulnerabilitiesParams
): Promise<VulnerabilityResponse[]> {
  return requestJson<VulnerabilityResponse[]>(buildVulnerabilitiesUrl(params));
}

export async function fetchVulnerabilitiesPage(
  params?: FetchVulnerabilitiesParams
): Promise<PaginatedResult<VulnerabilityResponse>> {
  return requestPaginated<VulnerabilityResponse>(buildVulnerabilitiesUrl(params));
}

export async function fetchVulnerabilityById(
  id: string
): Promise<VulnerabilityResponse> {
  return requestJson<VulnerabilityResponse>(
    `${API_BASE_URL}/api/vulnerabilities/${encodeURIComponent(id)}`
  );
}

export async function updateVulnerabilityStatus(
  id: string,
  status: VulnStatus
): Promise<VulnerabilityResponse> {
  return requestJson<VulnerabilityResponse>(
    `${API_BASE_URL}/api/vulnerabilities/${encodeURIComponent(id)}/status`,
    {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ status }),
    }
  );
}

export async function triageVulnerability(
  id: string,
  payload: TriageRequest
): Promise<VulnerabilityResponse> {
  return requestJson<VulnerabilityResponse>(
    `${API_BASE_URL}/api/vulnerabilities/${encodeURIComponent(id)}/triage`,
    {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    }
  );
}

export async function verifyVulnerability(
  id: string
): Promise<VulnerabilityResponse> {
  return requestJson<VulnerabilityResponse>(
    `${API_BASE_URL}/api/vulnerabilities/${encodeURIComponent(id)}/verify`,
    {
      method: "POST",
    }
  );
}

export async function ingestScan(
  tool: ScannerTool,
  file: File,
  host?: string
): Promise<IngestResponse> {
  const search = new URLSearchParams({ tool });
  const trimmedHost = host?.trim();
  if (trimmedHost) {
    search.set("host", trimmedHost);
  }

  const formData = new FormData();
  formData.append("file", file);

  return requestJson<IngestResponse>(
    `${API_BASE_URL}/api/ingest?${search.toString()}`,
    {
      method: "POST",
      body: formData,
    }
  );
}

export async function fetchAssets(): Promise<AssetResponse[]> {
  return requestJson<AssetResponse[]>(`${API_BASE_URL}/api/assets`);
}

export async function createAsset(
  payload: AssetCreatePayload
): Promise<AssetResponse> {
  return requestJson<AssetResponse>(`${API_BASE_URL}/api/assets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export interface FetchScanRunsParams {
  limit?: number;
  offset?: number;
  source_tool?: string;
}

function buildScanRunsUrl(params?: FetchScanRunsParams): string {
  const search = new URLSearchParams();
  search.set("limit", String(params?.limit ?? 50));
  if (typeof params?.offset === "number") {
    search.set("offset", String(params.offset));
  }
  if (params?.source_tool) {
    search.set("source_tool", params.source_tool);
  }
  return `${API_BASE_URL}/api/scan-runs?${search.toString()}`;
}

export async function fetchScanRuns(limit = 50): Promise<ScanRunRecord[]> {
  return requestJson<ScanRunRecord[]>(buildScanRunsUrl({ limit }));
}

export async function fetchScanRunsPage(
  params?: FetchScanRunsParams
): Promise<PaginatedResult<ScanRunRecord>> {
  return requestPaginated<ScanRunRecord>(buildScanRunsUrl(params));
}

export async function updateAsset(
  host: string,
  payload: AssetUpdate
): Promise<AssetResponse> {
  return requestJson<AssetResponse>(
    `${API_BASE_URL}/api/assets/${encodeURIComponent(host)}`,
    {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    }
  );
}

export async function rescoreAll(): Promise<RescoreResponse> {
  return requestJson<RescoreResponse>(`${API_BASE_URL}/api/rescore`, {
    method: "POST",
  });
}

export async function loadDemoScans(): Promise<DemoLoadResponse> {
  return requestJson<DemoLoadResponse>(`${API_BASE_URL}/api/demo/load`, {
    method: "POST",
  });
}

export function getExportUrl(format: "csv" | "github" | string): string {
  const search = new URLSearchParams({ format });
  return `${API_BASE_URL}/api/vulnerabilities/export?${search.toString()}`;
}

export function getOpenVexExportUrl(): string {
  return `${API_BASE_URL}/api/export/openvex`;
}

export async function simulateThreatSpike(
  cveId: string,
  forceKev = true,
  epssScore = 0.92
): Promise<ThreatSpikeResponse> {
  return requestJson<ThreatSpikeResponse>(
    `${API_BASE_URL}/api/simulate/threat-spike`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        cve_id: cveId.trim().toUpperCase(),
        force_kev: forceKev,
        epss_score: epssScore,
      }),
    }
  );
}

export async function resetThreatSpikes(): Promise<{
  cleared_overrides: number;
  rescored_count: number;
}> {
  return requestJson<{ cleared_overrides: number; rescored_count: number }>(
    `${API_BASE_URL}/api/simulate/threat-spike`,
    { method: "DELETE" }
  );
}

export async function generateRemediationBrief(
  id: string
): Promise<RemediationBriefResponse> {
  return requestJson<RemediationBriefResponse>(
    `${API_BASE_URL}/api/vulnerabilities/${encodeURIComponent(id)}/remediation-brief`,
    { method: "POST" }
  );
}
