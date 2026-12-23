import {
  API_PREFIX,
  ApiErrorDetail,
  ApiErrorResponse,
  CheckCreateRequest,
  CheckRun,
  ComparisonResult,
  Fact,
  FactStatusFilter,
  FactsListResponse,
  JuryRound,
  LabSummaryResponse,
  ManualFactCreateRequest,
  ManualFactRevokeRequest,
  PlanPreviewRequest,
  PlanPreviewResponse,
  Report,
  Role,
  RoundShownRequest,
  RoundStartRequest,
  Snapshot,
  SnapshotListResponse,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly details: ApiErrorDetail[];

  constructor(
    status: number,
    errorCode: string,
    message: string,
    details: ApiErrorDetail[] = []
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.details = details;
  }
}

export interface RequestOptions {
  role?: Role;
  signal?: AbortSignal;
}

function isApiErrorResponse(value: unknown): value is ApiErrorResponse {
  if (!value || typeof value !== "object") {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return typeof obj.error_code === "string" && typeof obj.message === "string";
}

export class ApiClient {
  private readonly baseUrl: string;
  private defaultRole: Role;

  constructor(baseUrl: string = API_PREFIX, defaultRole: Role = "operator") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.defaultRole = defaultRole;
  }

  setRole(role: Role): void {
    this.defaultRole = role;
  }

  getRole(): Role {
    return this.defaultRole;
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    options: RequestOptions = {}
  ): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("X-Role", options.role ?? this.defaultRole);
    if (init.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
      signal: options.signal,
    });

    if (!response.ok) {
      let parsed: unknown = null;
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }

      if (isApiErrorResponse(parsed)) {
        throw new ApiError(
          response.status,
          parsed.error_code,
          parsed.message,
          Array.isArray(parsed.details) ? parsed.details : []
        );
      }

      throw new ApiError(
        response.status,
        `http_${response.status}`,
        `Ошибка запроса к API (${response.status})`
      );
    }

    return (await response.json()) as T;
  }

  getLab(options?: RequestOptions): Promise<LabSummaryResponse> {
    return this.request<LabSummaryResponse>("/lab", { method: "GET" }, options);
  }

  createCheck(body: CheckCreateRequest = {}, options?: RequestOptions): Promise<CheckRun> {
    return this.request<CheckRun>(
      "/checks",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }

  getCheck(checkId: string, options?: RequestOptions): Promise<CheckRun> {
    return this.request<CheckRun>(
      `/checks/${encodeURIComponent(checkId)}`,
      { method: "GET" },
      options
    );
  }

  listSnapshots(options?: RequestOptions): Promise<SnapshotListResponse> {
    return this.request<SnapshotListResponse>("/snapshots", { method: "GET" }, options);
  }

  getSnapshot(snapshotId: string, options?: RequestOptions): Promise<Snapshot> {
    return this.request<Snapshot>(
      `/snapshots/${encodeURIComponent(snapshotId)}`,
      { method: "GET" },
      options
    );
  }

  getReport(snapshotId: string, options?: RequestOptions): Promise<Report> {
    return this.request<Report>(
      `/reports/${encodeURIComponent(snapshotId)}`,
      { method: "GET" },
      options
    );
  }

  previewPlan(body: PlanPreviewRequest, options?: RequestOptions): Promise<PlanPreviewResponse> {
    return this.request<PlanPreviewResponse>(
      "/plans/preview",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }

  compareSnapshots(
    before: string,
    after: string,
    options?: RequestOptions
  ): Promise<ComparisonResult> {
    const params = new URLSearchParams({ before, after });
    return this.request<ComparisonResult>(
      `/comparisons?${params.toString()}`,
      { method: "GET" },
      options
    );
  }

  listFacts(filter?: FactStatusFilter, options?: RequestOptions): Promise<FactsListResponse> {
    const params = new URLSearchParams();
    if (filter?.node_id) {
      params.set("node_id", filter.node_id);
    }
    if (filter?.source) {
      params.set("source", filter.source);
    }
    if (filter?.status) {
      params.set("status", filter.status);
    }
    const qs = params.toString();
    return this.request<FactsListResponse>(
      qs ? `/facts?${qs}` : "/facts",
      { method: "GET" },
      options
    );
  }

  createFact(body: ManualFactCreateRequest, options?: RequestOptions): Promise<Fact> {
    return this.request<Fact>(
      "/facts",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }

  revokeFact(
    factId: string,
    body: ManualFactRevokeRequest,
    options?: RequestOptions
  ): Promise<Fact> {
    return this.request<Fact>(
      `/facts/${encodeURIComponent(factId)}/revoke`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }

  startRound(body: RoundStartRequest, options?: RequestOptions): Promise<JuryRound> {
    return this.request<JuryRound>(
      "/rounds",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }

  getRound(roundId: string, options?: RequestOptions): Promise<JuryRound> {
    return this.request<JuryRound>(
      `/rounds/${encodeURIComponent(roundId)}`,
      { method: "GET" },
      options
    );
  }

  markRoundShown(
    roundId: string,
    body: RoundShownRequest,
    options?: RequestOptions
  ): Promise<JuryRound> {
    return this.request<JuryRound>(
      `/rounds/${encodeURIComponent(roundId)}/shown`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      options
    );
  }
}

export const apiClient = new ApiClient();

export const getLab = (options?: RequestOptions) => apiClient.getLab(options);
export const createCheck = (body?: CheckCreateRequest, options?: RequestOptions) =>
  apiClient.createCheck(body, options);
export const getCheck = (checkId: string, options?: RequestOptions) =>
  apiClient.getCheck(checkId, options);
export const listSnapshots = (options?: RequestOptions) => apiClient.listSnapshots(options);
export const getSnapshot = (snapshotId: string, options?: RequestOptions) =>
  apiClient.getSnapshot(snapshotId, options);
export const getReport = (snapshotId: string, options?: RequestOptions) =>
  apiClient.getReport(snapshotId, options);
export const previewPlan = (body: PlanPreviewRequest, options?: RequestOptions) =>
  apiClient.previewPlan(body, options);
export const compareSnapshots = (before: string, after: string, options?: RequestOptions) =>
  apiClient.compareSnapshots(before, after, options);
export const listFacts = (filter?: FactStatusFilter, options?: RequestOptions) =>
  apiClient.listFacts(filter, options);
export const createFact = (body: ManualFactCreateRequest, options?: RequestOptions) =>
  apiClient.createFact(body, options);
export const revokeFact = (
  factId: string,
  body: ManualFactRevokeRequest,
  options?: RequestOptions
) => apiClient.revokeFact(factId, body, options);
export const startRound = (body: RoundStartRequest, options?: RequestOptions) =>
  apiClient.startRound(body, options);
export const getRound = (roundId: string, options?: RequestOptions) =>
  apiClient.getRound(roundId, options);
export const markRoundShown = (
  roundId: string,
  body: RoundShownRequest,
  options?: RequestOptions
) => apiClient.markRoundShown(roundId, body, options);
