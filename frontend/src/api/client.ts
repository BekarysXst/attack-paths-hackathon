import {
  ActionCreateRequest,
  ActionsResponse,
  API_PREFIX,
  ApiErrorDetail,
  ApiErrorResponse,
  CheckCreateRequest,
  CheckRun,
  ComparisonResult,
  Fact,
  FactsListResponse,
  ForesightPathsResponse,
  ForesightResponse,
  JuryRound,
  LabAction,
  LabSummaryResponse,
  ManualFactCreateRequest,
  ManualFactRevokeRequest,
  PlanPreviewRequest,
  PlanPreviewResponse,
  Report,
  Role,
  RoundForecastResponse,
  RoundShownRequest,
  RoundStartRequest,
  RoundStopRequest,
  SnapshotListResponse,
} from "./types";

const REQUEST_TIMEOUT_MS = 15000;

/** Ответ сервера с кодом ошибки. `status === 0` — ответа не было вовсе. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly errorCode: string,
    message: string,
    readonly details: ApiErrorDetail[] = []
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** Нет связи, прокси без сервера за ним или перезапуск: стоит подождать и повторить. */
  get isUnavailable(): boolean {
    return this.status === 0 || this.status >= 502;
  }

  get isForbidden(): boolean {
    return this.status === 401 || this.status === 403;
  }
}

function isApiErrorResponse(value: unknown): value is ApiErrorResponse {
  if (!value || typeof value !== "object") {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return typeof obj.error_code === "string" && typeof obj.message === "string";
}

/** Одно предложение для человека: сообщение сервера и причины без повторов. */
export function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    const reasons = err.details
      .map((d) => (d.field && d.field !== "X-Role" ? `${d.field}: ${d.reason}` : d.reason))
      .filter((r) => r && r !== err.message);
    return reasons.length > 0 ? `${err.message}: ${reasons.join("; ")}` : err.message;
  }
  return err instanceof Error ? err.message : "Не удалось выполнить запрос";
}

export class ApiClient {
  private role: Role = "observer";
  private operatorCode: string | null = null;

  setIdentity(role: Role, operatorCode: string | null): void {
    this.role = role;
    this.operatorCode = operatorCode;
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    identity: { role: Role; operatorCode: string | null } = {
      role: this.role,
      operatorCode: this.operatorCode,
    }
  ): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("X-Role", identity.role);
    if (identity.role === "operator" && identity.operatorCode) {
      headers.set("X-Operator-Code", identity.operatorCode);
    }
    if (init.body !== undefined) {
      headers.set("Content-Type", "application/json");
    }

    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(`${API_PREFIX}${path}`, {
        ...init,
        headers,
        signal: abort.signal,
        cache: "no-store",
      });
      if (!response.ok) {
        const parsed: unknown = await response.json().catch(() => null);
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
          response.status >= 502
            ? "Сервер анализа не отвечает"
            : `Сервер вернул ошибку ${response.status}`
        );
      }
      return (await response.json()) as T;
    } catch (err) {
      if (err instanceof ApiError) {
        throw err;
      }
      throw new ApiError(0, "unreachable", "Нет связи с сервером анализа");
    } finally {
      clearTimeout(timer);
    }
  }

  private post<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>(path, { method: "POST", body: JSON.stringify(body) });
  }

  getLab(): Promise<LabSummaryResponse> {
    return this.request("/lab");
  }

  /** Пробный запрос от имени оператора: сервер сам решает, подходит ли код. */
  getLabAs(role: Role, operatorCode: string | null): Promise<LabSummaryResponse> {
    return this.request("/lab", {}, { role, operatorCode });
  }

  createCheck(body: CheckCreateRequest): Promise<CheckRun> {
    return this.post("/checks", body);
  }

  getCheck(checkId: string): Promise<CheckRun> {
    return this.request(`/checks/${encodeURIComponent(checkId)}`);
  }

  listSnapshots(goalId?: string, limit = 50): Promise<SnapshotListResponse> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (goalId) {
      params.set("goal_id", goalId);
    }
    return this.request(`/snapshots?${params.toString()}`);
  }

  getReport(snapshotId: string): Promise<Report> {
    return this.request(`/reports/${encodeURIComponent(snapshotId)}`);
  }

  previewPlan(body: PlanPreviewRequest): Promise<PlanPreviewResponse> {
    return this.post("/plans/preview", body);
  }

  getForesight(snapshotId: string): Promise<ForesightResponse> {
    return this.request(`/foresight/${encodeURIComponent(snapshotId)}`);
  }

  getForesightPaths(snapshotId: string, changeId: string): Promise<ForesightPathsResponse> {
    return this.request(
      `/foresight/${encodeURIComponent(snapshotId)}/${encodeURIComponent(changeId)}`
    );
  }

  getRoundForecast(roundId: string): Promise<RoundForecastResponse> {
    return this.request(`/rounds/${encodeURIComponent(roundId)}/forecast`);
  }

  compareSnapshots(before: string, after: string): Promise<ComparisonResult> {
    return this.request(`/comparisons?${new URLSearchParams({ before, after }).toString()}`);
  }

  listFacts(): Promise<FactsListResponse> {
    return this.request("/facts");
  }

  createFact(body: ManualFactCreateRequest): Promise<Fact> {
    return this.post("/facts", body);
  }

  revokeFact(factId: string, body: ManualFactRevokeRequest): Promise<Fact> {
    return this.post(`/facts/${encodeURIComponent(factId)}/revoke`, body);
  }

  listActions(): Promise<ActionsResponse> {
    return this.request("/actions");
  }

  startAction(body: ActionCreateRequest): Promise<LabAction> {
    return this.post("/actions", body);
  }

  startRound(body: RoundStartRequest): Promise<JuryRound> {
    return this.post("/rounds", body);
  }

  getRound(roundId: string): Promise<JuryRound> {
    return this.request(`/rounds/${encodeURIComponent(roundId)}`);
  }

  markRoundShown(roundId: string, body: RoundShownRequest): Promise<JuryRound> {
    return this.post(`/rounds/${encodeURIComponent(roundId)}/shown`, body);
  }

  stopRound(roundId: string, body: RoundStopRequest): Promise<JuryRound> {
    return this.post(`/rounds/${encodeURIComponent(roundId)}/stop`, body);
  }
}

export const api = new ApiClient();
