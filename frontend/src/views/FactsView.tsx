import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  ClipboardList,
  Clock,
  Edit3,
  Eye,
  Filter,
  FlaskConical,
  Plus,
  RefreshCw,
  ShieldAlert,
  X,
} from "lucide-react";
import { apiClient, ApiError } from "../api/client";
import {
  AccessLevel,
  Fact,
  FactSource,
  FactStatus,
  FactType,
  LabSummaryResponse,
  MANUAL_FACT_TYPES,
  ManualFactCreateRequest,
  ManualFactType,
  Role,
} from "../api/types";

export interface FactsViewProps {
  lab: LabSummaryResponse | null;
  role: Role;
  onFactsChanged: () => void;
}

interface ValidationErrorState {
  message: string;
  details: Array<{ field: string | null; reason: string }>;
}

const FALLBACK_NODE_IDS = ["ws", "web", "dev", "app", "bak", "db"] as const;

const MANUAL_TYPE_META: Record<
  ManualFactType,
  { label: string; description: string; defaultService: string; defaultPort: string }
> = {
  password_reuse: {
    label: "Совпадение паролей (password_reuse)",
    description:
      "Условная группа совпадения без ввода самих паролей — только идентификатор группы и область действия.",
    defaultService: "ssh",
    defaultPort: "22",
  },
  stored_credential: {
    label: "Сохранённые учётные данные (stored_credential)",
    description:
      "Учебная отметка о наличии сохранённых учётных данных — без секретов и приватных ключей, только условный идентификатор.",
    defaultService: "db",
    defaultPort: "5432",
  },
  simulated_vuln: {
    label: "Имитация уязвимой службы (simulated_vuln)",
    description:
      "Флаг учебного сценария с обязательным названием сценария и явной пометкой «Имитация».",
    defaultService: "http",
    defaultPort: "8080",
  },
};

const FACT_TYPE_LABELS: Record<FactType, string> = {
  open_port: "Открытый порт",
  service: "Служба",
  network_reachability: "Сетевая доступность",
  ssh_key_trust: "Доверие к SSH-ключу",
  ssh_key_identity: "Публичный SSH-ключ",
  password_reuse: "Совпадение паролей",
  stored_credential: "Сохранённые учётные данные",
  simulated_vuln: "Имитация уязвимой службы",
  mgmt_isolation: "Изоляция mgmt",
};

const FACT_STATUS_META: Record<
  FactStatus,
  { label: string; className: string }
> = {
  active: { label: "Активен", className: "badge-ok" },
  stale: { label: "Устарел", className: "badge-warn" },
  revoked: { label: "Отозван", className: "badge-danger" },
  expired: { label: "Просрочен", className: "badge-warn" },
  superseded: { label: "Заменён", className: "badge-neutral" },
};

const inputStyle = {
  width: "100%",
  height: 30,
  padding: "0 8px",
  border: "1px solid var(--border-color)",
  borderRadius: 6,
  background: "var(--bg-surface)",
  color: "var(--text-primary)",
  fontFamily: "var(--font-sans)",
  fontSize: 13,
} as const;

const textareaStyle = {
  width: "100%",
  padding: "6px 8px",
  border: "1px solid var(--border-color)",
  borderRadius: 6,
  background: "var(--bg-surface)",
  color: "var(--text-primary)",
  fontFamily: "var(--font-sans)",
  fontSize: 13,
  resize: "vertical" as const,
} as const;

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) {
    return iso;
  }
  return new Date(ms).toLocaleString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function isoToDatetimeLocalValue(iso: string | null): string {
  if (!iso) {
    return "";
  }
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) {
    return "";
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

function isManualFactType(value: FactType): value is ManualFactType {
  return (MANUAL_FACT_TYPES as readonly string[]).includes(value);
}

function formatApiError(err: unknown): ValidationErrorState {
  if (err instanceof ApiError) {
    return {
      message: err.message,
      details: err.details,
    };
  }
  if (err instanceof Error) {
    return { message: err.message, details: [] };
  }
  return { message: "Не удалось выполнить операцию с фактами.", details: [] };
}

function formatAttributeSummary(fact: Fact): string[] {
  const attrs = fact.attributes ?? {};
  const parts: string[] = [];

  if (typeof attrs.group_id === "string" && attrs.group_id) {
    parts.push(`Группа: ${attrs.group_id}`);
  }
  if (typeof attrs.cred_id === "string" && attrs.cred_id) {
    parts.push(`Идентификатор: ${attrs.cred_id}`);
  }
  if (typeof attrs.scope === "string" && attrs.scope) {
    parts.push(`Область: ${attrs.scope}`);
  }
  if (typeof attrs.service === "string" && attrs.service) {
    parts.push(`Служба: ${attrs.service}`);
  }
  if (typeof attrs.target_service === "string" && attrs.target_service) {
    parts.push(`Целевая служба: ${attrs.target_service}`);
  }
  if (typeof attrs.port === "number") {
    parts.push(`Порт: ${attrs.port}`);
  }
  if (typeof attrs.target_port === "number") {
    parts.push(`Целевой порт: ${attrs.target_port}`);
  }
  if (typeof attrs.network === "string" && attrs.network) {
    parts.push(`Сеть: ${attrs.network}`);
  }
  if (typeof attrs.key_id === "string" && attrs.key_id) {
    parts.push(`Ключ: ${attrs.key_id}`);
  }
  if (typeof attrs.target_user === "string" && attrs.target_user) {
    parts.push(`Пользователь: ${attrs.target_user}`);
  }
  if (typeof attrs.target_access_level === "string" && attrs.target_access_level) {
    parts.push(`Доступ: ${attrs.target_access_level}`);
  }
  if (typeof attrs.grants_access_level === "string" && attrs.grants_access_level) {
    parts.push(`Уровень: ${attrs.grants_access_level}`);
  }
  if (typeof attrs.requires_reachable_from === "string" && attrs.requires_reachable_from) {
    parts.push(`Сеть сценария: ${attrs.requires_reachable_from}`);
  }
  if (Array.isArray(attrs.zones) && attrs.zones.length > 0) {
    parts.push(`Зоны: ${attrs.zones.join(", ")}`);
  }

  return parts;
}

export function FactsView({ lab, role, onFactsChanged }: FactsViewProps) {
  const isObserver = role === "observer";

  const nodeOptions = useMemo(() => {
    if (lab && lab.nodes.length > 0) {
      return lab.nodes.map((n) => ({ id: n.id, label: `${n.name} (${n.id})` }));
    }
    return FALLBACK_NODE_IDS.map((id) => ({ id, label: id }));
  }, [lab]);

  const defaultNodeId = nodeOptions[0]?.id ?? "ws";

  // Filters
  const [filterNodeId, setFilterNodeId] = useState<string>("");
  const [filterSource, setFilterSource] = useState<FactSource | "">("");
  const [filterStatus, setFilterStatus] = useState<FactStatus | "">("");

  // Loaded data
  const [facts, setFacts] = useState<Fact[]>([]);
  const [manualFactsVersion, setManualFactsVersion] = useState<number>(0);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [error, setError] = useState<ValidationErrorState | null>(null);
  const [successNotice, setSuccessNotice] = useState<string | null>(null);

  // Create / Supersede form state
  const [supersedingFactId, setSupersedingFactId] = useState<string | null>(null);
  const [factType, setFactType] = useState<ManualFactType>("password_reuse");
  const [nodeId, setNodeId] = useState<string>(defaultNodeId);
  const [targetNodeId, setTargetNodeId] = useState<string>("");
  const [conditionalId, setConditionalId] = useState<string>("");
  const [scenarioName, setScenarioName] = useState<string>("");
  const [scope, setScope] = useState<string>("");
  const [targetService, setTargetService] = useState<string>("ssh");
  const [targetPort, setTargetPort] = useState<string>("22");
  const [accessLevel, setAccessLevel] = useState<AccessLevel>("any");
  const [requiresReachableFrom, setRequiresReachableFrom] = useState<string>("user");
  const [subject, setSubject] = useState<string>("");
  const [rationale, setRationale] = useState<string>("");
  const [author, setAuthor] = useState<string>("operator");
  const [expiresAtLocal, setExpiresAtLocal] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  // Revoke inline state
  const [revokingFactId, setRevokingFactId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState<string>("");
  const [revokeAuthor, setRevokeAuthor] = useState<string>("operator");
  const [isRevoking, setIsRevoking] = useState<boolean>(false);

  const formSectionRef = useRef<HTMLDivElement | null>(null);
  const loadSeqRef = useRef<number>(0);

  const loadFacts = useCallback(async () => {
    const seq = loadSeqRef.current + 1;
    loadSeqRef.current = seq;
    setIsLoading(true);

    try {
      const response = await apiClient.listFacts(
        {
          node_id: filterNodeId || null,
          source: filterSource || null,
          status: filterStatus || null,
        },
        { role }
      );
      if (loadSeqRef.current !== seq) {
        return;
      }
      setFacts(response.items);
      setManualFactsVersion(response.manual_facts_version);
      setTotalCount(response.total_count);
      setError(null);
    } catch (err) {
      if (loadSeqRef.current !== seq) {
        return;
      }
      setError(formatApiError(err));
    } finally {
      if (loadSeqRef.current === seq) {
        setIsLoading(false);
      }
    }
  }, [filterNodeId, filterSource, filterStatus, role]);

  useEffect(() => {
    void loadFacts();
  }, [loadFacts]);

  const conflictFacts = useMemo(
    () => facts.filter((f) => f.conflict_with_fact_id !== null),
    [facts]
  );

  const resetFormToDefaults = useCallback(
    (nextType: ManualFactType = "password_reuse") => {
      const meta = MANUAL_TYPE_META[nextType];
      setSupersedingFactId(null);
      setFactType(nextType);
      setNodeId(defaultNodeId);
      setTargetNodeId("");
      setConditionalId("");
      setScenarioName("");
      setScope("");
      setTargetService(meta.defaultService);
      setTargetPort(meta.defaultPort);
      setAccessLevel("any");
      setRequiresReachableFrom("user");
      setSubject("");
      setRationale("");
      setExpiresAtLocal("");
    },
    [defaultNodeId]
  );

  const handleFactTypeChange = (nextType: ManualFactType) => {
    const meta = MANUAL_TYPE_META[nextType];
    setFactType(nextType);
    setTargetService(meta.defaultService);
    setTargetPort(meta.defaultPort);
    if (nextType !== "simulated_vuln") {
      setScenarioName("");
    }
  };

  const handleStartSupersede = (fact: Fact) => {
    if (isObserver) {
      return;
    }
    const nextType: ManualFactType = isManualFactType(fact.fact_type)
      ? fact.fact_type
      : "stored_credential";
    const attrs = fact.attributes ?? {};

    setSupersedingFactId(fact.id);
    setFactType(nextType);
    setNodeId(fact.node_id);
    setTargetNodeId(fact.target_node_id ?? "");
    setConditionalId(
      typeof attrs.group_id === "string"
        ? attrs.group_id
        : typeof attrs.cred_id === "string"
          ? attrs.cred_id
          : ""
    );
    setScenarioName(fact.scenario_name ?? "");
    setScope(typeof attrs.scope === "string" ? attrs.scope : "");
    setTargetService(
      typeof attrs.target_service === "string"
        ? attrs.target_service
        : MANUAL_TYPE_META[nextType].defaultService
    );
    setTargetPort(
      typeof attrs.target_port === "number"
        ? String(attrs.target_port)
        : MANUAL_TYPE_META[nextType].defaultPort
    );
    setAccessLevel(
      attrs.target_access_level === "admin" || attrs.grants_access_level === "admin"
        ? "admin"
        : "any"
    );
    setRequiresReachableFrom(
      typeof attrs.requires_reachable_from === "string"
        ? attrs.requires_reachable_from
        : "user"
    );
    setSubject(fact.subject);
    setRationale(fact.rationale);
    setAuthor(fact.author ?? "operator");
    setExpiresAtLocal(isoToDatetimeLocalValue(fact.expires_at));
    setError(null);
    setSuccessNotice(null);
    formSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };

  const handleSubmitFact = async (e: FormEvent) => {
    e.preventDefault();
    if (isObserver) {
      return;
    }

    setError(null);
    setSuccessNotice(null);

    const trimmedSubject = subject.trim();
    const trimmedRationale = rationale.trim();
    const trimmedAuthor = author.trim();
    const trimmedCondId = conditionalId.trim();
    const trimmedScenario = scenarioName.trim();
    const trimmedScope = scope.trim();
    const trimmedService = targetService.trim();
    const parsedPort = targetPort.trim() ? Number(targetPort.trim()) : null;

    if (parsedPort !== null && (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535)) {
      setError({
        message: "Ошибка заполнения формы ручного факта",
        details: [
          {
            field: "target_port",
            reason: "Порт должен быть целым числом от 1 до 65535",
          },
        ],
      });
      return;
    }

    let expiresIso: string | null = null;
    if (expiresAtLocal.trim()) {
      const parsedDate = new Date(expiresAtLocal);
      if (!Number.isFinite(parsedDate.getTime())) {
        setError({
          message: "Ошибка заполнения срока действия",
          details: [
            {
              field: "expires_at",
              reason: "Укажите корректную дату и время окончания срока действия",
            },
          ],
        });
        return;
      }
      expiresIso = parsedDate.toISOString();
    }

    const attributes: Record<string, unknown> = {};
    if (factType === "password_reuse") {
      if (trimmedCondId) {
        attributes.group_id = trimmedCondId;
      }
      attributes.nodes =
        targetNodeId && targetNodeId !== nodeId ? [nodeId, targetNodeId] : [nodeId];
      if (trimmedService) {
        attributes.target_service = trimmedService;
      }
      attributes.target_access_level = accessLevel;
      if (trimmedScope) {
        attributes.scope = trimmedScope;
      }
    } else if (factType === "stored_credential") {
      if (trimmedCondId) {
        attributes.cred_id = trimmedCondId;
      }
      if (trimmedService) {
        attributes.target_service = trimmedService;
      }
      if (parsedPort !== null) {
        attributes.target_port = parsedPort;
      }
      attributes.target_access_level = accessLevel;
      if (trimmedScope) {
        attributes.scope = trimmedScope;
      }
    } else if (factType === "simulated_vuln") {
      if (trimmedService) {
        attributes.target_service = trimmedService;
      }
      if (parsedPort !== null) {
        attributes.target_port = parsedPort;
      }
      attributes.grants_access_level = accessLevel;
      if (requiresReachableFrom.trim()) {
        attributes.requires_reachable_from = requiresReachableFrom.trim();
      }
    }

    const payload: ManualFactCreateRequest = {
      fact_type: factType,
      node_id: nodeId,
      target_node_id: targetNodeId || null,
      subject: trimmedSubject,
      rationale: trimmedRationale,
      author: trimmedAuthor,
      expires_at: expiresIso,
      is_simulation: factType === "simulated_vuln",
      scenario_name: factType === "simulated_vuln" ? trimmedScenario || null : null,
      supersedes_fact_id: supersedingFactId,
      attributes,
    };

    setIsSubmitting(true);
    try {
      const created = await apiClient.createFact(payload, { role });
      setSuccessNotice(
        supersedingFactId
          ? `Создана новая версия факта ${created.id} (заменяет ${supersedingFactId}).`
          : `Добавлен ручной факт ${created.id}.`
      );
      resetFormToDefaults(factType);
      await loadFacts();
      onFactsChanged();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleConfirmRevoke = async (factId: string) => {
    if (isObserver) {
      return;
    }
    setError(null);
    setSuccessNotice(null);

    const trimmedReason = revokeReason.trim();
    const trimmedAuthor = revokeAuthor.trim();

    if (trimmedReason.length < 3) {
      setError({
        message: "Не указана причина отзыва факта",
        details: [
          {
            field: "reason",
            reason: "Причина отзыва должна содержать не менее 3 символов",
          },
        ],
      });
      return;
    }

    setIsRevoking(true);
    try {
      const revoked = await apiClient.revokeFact(
        factId,
        { reason: trimmedReason, author: trimmedAuthor || "operator" },
        { role }
      );
      setRevokingFactId(null);
      setRevokeReason("");
      setSuccessNotice(
        `Факт ${revoked.id} отозван (история сохранена, прежние снимки не изменены).`
      );
      await loadFacts();
      onFactsChanged();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setIsRevoking(false);
    }
  };

  return (
    <section
      className="panel-card"
      aria-label="Факты стенда"
      style={{ flex: 1, minHeight: 0 }}
    >
      <div className="panel-header" style={{ flexWrap: "wrap" }}>
        <h2 className="panel-title">
          <ClipboardList size={16} className="accent-icon" aria-hidden="true" />
          <span>Факты стенда и ручные сведения</span>
        </h2>

        <div className="topbar-controls">
          <span className="status-badge badge-accent">
            <span>
              Версия ручных фактов:{" "}
              <strong className="mono">v{manualFactsVersion}</strong>
            </span>
          </span>
          <span className="status-badge badge-neutral">
            <span>
              Показано: <strong className="mono">{totalCount}</strong>
            </span>
          </span>
          {conflictFacts.length > 0 && (
            <span className="status-badge badge-danger">
              <ShieldAlert size={13} aria-hidden="true" />
              <span>
                Конфликтов источников:{" "}
                <strong className="mono">{conflictFacts.length}</strong>
              </span>
            </span>
          )}
          <button
            type="button"
            className="secondary-btn"
            onClick={() => {
              void loadFacts();
            }}
            disabled={isLoading}
          >
            <RefreshCw
              size={13}
              className={isLoading ? "spin" : undefined}
              aria-hidden="true"
            />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {/* Ошибки валидации ApiErrorResponse */}
        {error && (
          <div className="error-banner" role="alert">
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <div className="error-banner-msg">
                <AlertTriangle size={16} aria-hidden="true" />
                <span>{error.message}</span>
              </div>
              {error.details.length > 0 && (
                <ul style={{ margin: "2px 0 0 22px", padding: 0, fontSize: 12 }}>
                  {error.details.map((d, idx) => (
                    <li key={idx}>
                      {d.field ? (
                        <>
                          Поле <span className="mono">«{d.field}»</span>: {d.reason}
                        </>
                      ) : (
                        d.reason
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <button
              type="button"
              className="secondary-btn"
              onClick={() => setError(null)}
              aria-label="Скрыть ошибку"
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        )}

        {successNotice && (
          <div
            role="status"
            style={{
              padding: "7px 12px",
              borderRadius: 6,
              background: "var(--ok-bg)",
              border: "1px solid var(--ok-border)",
              color: "var(--ok-text)",
              fontSize: 13,
              fontWeight: 600,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <CheckCircle2 size={15} aria-hidden="true" />
              <span>{successNotice}</span>
            </div>
            <button
              type="button"
              className="secondary-btn"
              onClick={() => setSuccessNotice(null)}
              aria-label="Скрыть уведомление"
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Предупреждение о конфликтах источников */}
        {conflictFacts.length > 0 && (
          <div
            role="alert"
            style={{
              padding: "8px 12px",
              borderRadius: 6,
              background: "var(--danger-bg)",
              border: "1px solid var(--danger-border)",
              color: "var(--danger-text)",
              fontSize: 13,
              display: "flex",
              alignItems: "center",
              gap: 8,
            }}
          >
            <AlertTriangle size={16} aria-hidden="true" />
            <span>
              <strong>Обнаружен конфликт источников:</strong> ручной факт противоречит
              свежему автоматическому отчёту узла. Автоматические сведения не затираются —
              проверьте помеченные строки ниже.
            </span>
          </div>
        )}

        {/* Панель фильтров */}
        <div
          className="summary-item"
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            gap: 10,
            background: "var(--bg-muted)",
          }}
        >
          <span className="control-group" style={{ fontWeight: 700 }}>
            <Filter size={14} className="accent-icon" aria-hidden="true" />
            <span>Фильтры:</span>
          </span>

          <label className="control-group" htmlFor="facts-filter-node">
            <span className="control-label">Узел:</span>
            <select
              id="facts-filter-node"
              className="select-input"
              value={filterNodeId}
              onChange={(e) => setFilterNodeId(e.target.value)}
            >
              <option value="">Все узлы</option>
              {nodeOptions.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.label}
                </option>
              ))}
            </select>
          </label>

          <label className="control-group" htmlFor="facts-filter-source">
            <span className="control-label">Источник:</span>
            <select
              id="facts-filter-source"
              className="select-input"
              value={filterSource}
              onChange={(e) => setFilterSource(e.target.value as FactSource | "")}
            >
              <option value="">Все источники</option>
              <option value="auto">Авто (auto)</option>
              <option value="manual">Ручной (manual)</option>
            </select>
          </label>

          <label className="control-group" htmlFor="facts-filter-status">
            <span className="control-label">Актуальность:</span>
            <select
              id="facts-filter-status"
              className="select-input"
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value as FactStatus | "")}
            >
              <option value="">Все статусы</option>
              <option value="active">Активен (active)</option>
              <option value="stale">Устарел (stale)</option>
              <option value="revoked">Отозван (revoked)</option>
              <option value="expired">Просрочен (expired)</option>
              <option value="superseded">Заменён (superseded)</option>
            </select>
          </label>

          {(filterNodeId || filterSource || filterStatus) && (
            <button
              type="button"
              className="secondary-btn"
              onClick={() => {
                setFilterNodeId("");
                setFilterSource("");
                setFilterStatus("");
              }}
            >
              <span>Сбросить</span>
            </button>
          )}
        </div>

        {/* Форма добавления / исправления ручного факта */}
        <div
          ref={formSectionRef}
          className="summary-item"
          style={{
            background: isObserver
              ? "var(--bg-muted)"
              : supersedingFactId
                ? "var(--warn-bg)"
                : "var(--bg-surface)",
            borderColor: supersedingFactId
              ? "var(--warn-border)"
              : "var(--border-color)",
          }}
        >
          <div className="summary-item-top" style={{ marginBottom: 8 }}>
            <span className="summary-item-title" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              {supersedingFactId ? (
                <>
                  <Edit3 size={15} className="accent-icon" aria-hidden="true" />
                  <span>
                    Исправление ручного факта{" "}
                    <span className="mono">{supersedingFactId}</span> (новая версия)
                  </span>
                </>
              ) : (
                <>
                  <Plus size={15} className="accent-icon" aria-hidden="true" />
                  <span>Добавить ручной факт или учебную имитацию</span>
                </>
              )}
            </span>

            <div className="topbar-controls">
              {factType === "simulated_vuln" && (
                <span className="status-badge badge-warn">
                  <FlaskConical size={12} aria-hidden="true" />
                  <span>Имитация</span>
                </span>
              )}
              {supersedingFactId && (
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => resetFormToDefaults("password_reuse")}
                >
                  <span>Отменить исправление</span>
                </button>
              )}
            </div>
          </div>

          {isObserver && (
            <div
              role="status"
              style={{
                padding: "7px 10px",
                marginBottom: 8,
                borderRadius: 6,
                background: "var(--warn-bg)",
                border: "1px solid var(--warn-border)",
                color: "var(--warn-text)",
                fontSize: 13,
                fontWeight: 600,
                display: "flex",
                alignItems: "center",
                gap: 7,
              }}
            >
              <Eye size={15} aria-hidden="true" />
              <span>
                Режим наблюдателя — только чтение. Создание, исправление и отзыв
                ручных фактов доступны только в роли Оператора.
              </span>
            </div>
          )}

          <p className="summary-item-desc" style={{ marginBottom: 8 }}>
            Автоматические категории (открытые порты, службы, доступность, SSH-ключи)
            поступают только от узлов и не вводятся вручную. Поля для паролей, секретов и
            приватных ключей исключены — указываются только условные идентификаторы.
          </p>

          <form onSubmit={(e) => void handleSubmitFact(e)}>
            <fieldset
              disabled={isObserver || isSubmitting}
              style={{
                border: "none",
                margin: 0,
                padding: 0,
                opacity: isObserver ? 0.65 : 1,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div className="grid-3col">
                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Тип ручного факта (строго 3 категории)
                  </span>
                  <select
                    className="select-input"
                    value={factType}
                    onChange={(e) => handleFactTypeChange(e.target.value as ManualFactType)}
                  >
                    {MANUAL_FACT_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {MANUAL_TYPE_META[t].label}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Узел-источник (node_id)
                  </span>
                  <select
                    className="select-input"
                    value={nodeId}
                    onChange={(e) => setNodeId(e.target.value)}
                  >
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Целевой узел (опционально)
                  </span>
                  <select
                    className="select-input"
                    value={targetNodeId}
                    onChange={(e) => setTargetNodeId(e.target.value)}
                  >
                    <option value="">Не указан</option>
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="grid-3col">
                {factType === "simulated_vuln" ? (
                  <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    <span className="control-label" style={{ fontSize: 12 }}>
                      Название сценария имитации (scenario_name) *
                    </span>
                    <input
                      type="text"
                      style={inputStyle}
                      value={scenarioName}
                      onChange={(e) => setScenarioName(e.target.value)}
                      placeholder="Например: SIM-WEB-01"
                      required
                      maxLength={100}
                    />
                  </label>
                ) : (
                  <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    <span className="control-label" style={{ fontSize: 12 }}>
                      {factType === "password_reuse"
                        ? "Условный идентификатор группы (group_id)"
                        : "Условный идентификатор учётных данных (cred_id)"}
                    </span>
                    <input
                      type="text"
                      style={inputStyle}
                      value={conditionalId}
                      onChange={(e) => setConditionalId(e.target.value)}
                      placeholder={
                        factType === "password_reuse"
                          ? "Например: grp-ops-01"
                          : "Например: cred-app-db-rw"
                      }
                      maxLength={100}
                    />
                  </label>
                )}

                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Целевая служба / порт / уровень
                  </span>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input
                      type="text"
                      style={{ ...inputStyle, flex: 1 }}
                      value={targetService}
                      onChange={(e) => setTargetService(e.target.value)}
                      placeholder="ssh / db / http"
                      aria-label="Целевая служба"
                    />
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      style={{ ...inputStyle, width: 78 }}
                      value={targetPort}
                      onChange={(e) => setTargetPort(e.target.value)}
                      placeholder="Порт"
                      aria-label="Целевой порт"
                    />
                    <select
                      className="select-input"
                      value={accessLevel}
                      onChange={(e) => setAccessLevel(e.target.value as AccessLevel)}
                      aria-label="Уровень доступа"
                    >
                      <option value="any">any</option>
                      <option value="admin">admin</option>
                    </select>
                  </div>
                </label>

                {factType === "simulated_vuln" ? (
                  <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    <span className="control-label" style={{ fontSize: 12 }}>
                      Требуемая сеть доступности (опционально)
                    </span>
                    <input
                      type="text"
                      style={inputStyle}
                      value={requiresReachableFrom}
                      onChange={(e) => setRequiresReachableFrom(e.target.value)}
                      placeholder="user или core"
                    />
                  </label>
                ) : (
                  <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    <span className="control-label" style={{ fontSize: 12 }}>
                      Область действия (scope, опционально)
                    </span>
                    <input
                      type="text"
                      style={inputStyle}
                      value={scope}
                      onChange={(e) => setScope(e.target.value)}
                      placeholder="Например: app->db:5432"
                    />
                  </label>
                )}
              </div>

              <div className="grid-3col">
                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Краткое описание (subject) *
                  </span>
                  <input
                    type="text"
                    style={inputStyle}
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="Краткая обезличенная формулировка факта"
                    required
                    minLength={3}
                    maxLength={240}
                  />
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Автор (author) *
                  </span>
                  <input
                    type="text"
                    style={inputStyle}
                    value={author}
                    onChange={(e) => setAuthor(e.target.value)}
                    placeholder="lab-owner / operator"
                    required
                    minLength={1}
                    maxLength={100}
                  />
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Срок действия (expires_at, опционально)
                  </span>
                  <input
                    type="datetime-local"
                    style={inputStyle}
                    value={expiresAtLocal}
                    onChange={(e) => setExpiresAtLocal(e.target.value)}
                  />
                </label>
              </div>

              <div style={{ display: "flex", gap: 10, alignItems: "flex-end", flexWrap: "wrap" }}>
                <label
                  style={{
                    flex: "1 1 420px",
                    display: "flex",
                    flexDirection: "column",
                    gap: 3,
                  }}
                >
                  <span className="control-label" style={{ fontSize: 12 }}>
                    Основание (rationale) *
                  </span>
                  <textarea
                    rows={2}
                    style={textareaStyle}
                    value={rationale}
                    onChange={(e) => setRationale(e.target.value)}
                    placeholder="Основание включения факта в учебную модель (без секретов)"
                    required
                    minLength={3}
                    maxLength={500}
                  />
                </label>

                <div style={{ display: "flex", gap: 8 }}>
                  <button type="submit" className="primary-btn">
                    <Plus size={14} aria-hidden="true" />
                    <span>
                      {isSubmitting
                        ? "Сохранение…"
                        : supersedingFactId
                          ? "Сохранить исправление"
                          : "Добавить факт"}
                    </span>
                  </button>
                </div>
              </div>
            </fieldset>
          </form>
        </div>

        {/* Таблица фактов */}
        {facts.length === 0 ? (
          <div className="empty-state" style={{ minHeight: 160 }}>
            <ClipboardList size={28} className="muted-icon" aria-hidden="true" />
            <h2>Факты по выбранным фильтрам не найдены</h2>
            <p>
              Измените фильтры, дождитесь отчётов узлов или добавьте ручной факт в форме
              выше.
            </p>
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table
              style={{
                width: "100%",
                borderCollapse: "collapse",
                fontSize: 13,
                background: "var(--bg-surface)",
              }}
            >
              <thead>
                <tr
                  style={{
                    textAlign: "left",
                    borderBottom: "1px solid var(--border-color)",
                    background: "var(--bg-muted)",
                  }}
                >
                  <th style={{ padding: "7px 8px" }}>Тип</th>
                  <th style={{ padding: "7px 8px" }}>Узел / цель</th>
                  <th style={{ padding: "7px 8px" }}>Описание и детали</th>
                  <th style={{ padding: "7px 8px" }}>Источник</th>
                  <th style={{ padding: "7px 8px" }}>Наблюдение</th>
                  <th style={{ padding: "7px 8px" }}>Статус</th>
                  <th style={{ padding: "7px 8px" }}>Автор / срок</th>
                  <th style={{ padding: "7px 8px" }}>Действия</th>
                </tr>
              </thead>
              <tbody>
                {facts.map((fact) => {
                  const statusMeta = FACT_STATUS_META[fact.status];
                  const attrParts = formatAttributeSummary(fact);
                  const isManualActive =
                    fact.source === "manual" && fact.status === "active";
                  const isRevokingThis = revokingFactId === fact.id;

                  return (
                    <tr
                      key={fact.id}
                      style={{
                        borderBottom: "1px solid var(--border-subtle)",
                        verticalAlign: "top",
                        background: fact.conflict_with_fact_id
                          ? "var(--danger-bg)"
                          : fact.status === "revoked" || fact.status === "superseded"
                            ? "var(--bg-page)"
                            : undefined,
                      }}
                    >
                      <td style={{ padding: "8px", minWidth: 145 }}>
                        <div style={{ fontWeight: 700 }}>
                          {FACT_TYPE_LABELS[fact.fact_type] ?? fact.fact_type}
                        </div>
                        <div
                          className="mono"
                          style={{ fontSize: 11, color: "var(--text-muted)" }}
                        >
                          {fact.fact_type}
                        </div>
                        <div
                          className="mono"
                          style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}
                        >
                          {fact.id}
                        </div>
                        {fact.supersedes_fact_id && (
                          <div
                            className="mono"
                            style={{ fontSize: 11, color: "var(--accent)", marginTop: 2 }}
                          >
                            заменяет: {fact.supersedes_fact_id}
                          </div>
                        )}
                      </td>

                      <td style={{ padding: "8px", whiteSpace: "nowrap" }}>
                        <span className="mono" style={{ fontWeight: 700 }}>
                          {fact.node_id}
                        </span>
                        {fact.target_node_id && (
                          <span className="mono" style={{ color: "var(--text-secondary)" }}>
                            {" → "}
                            {fact.target_node_id}
                          </span>
                        )}
                      </td>

                      <td style={{ padding: "8px", minWidth: 260 }}>
                        <div style={{ fontWeight: 600 }}>{fact.subject}</div>
                        <div
                          style={{
                            fontSize: 12,
                            color: "var(--text-secondary)",
                            marginTop: 2,
                          }}
                        >
                          {fact.rationale}
                        </div>
                        {attrParts.length > 0 && (
                          <div
                            style={{
                              marginTop: 4,
                              display: "flex",
                              flexWrap: "wrap",
                              gap: 4,
                            }}
                          >
                            {attrParts.map((part, idx) => (
                              <span
                                key={idx}
                                className="meta-chip"
                                style={{ fontSize: 11, padding: "2px 6px" }}
                              >
                                {part}
                              </span>
                            ))}
                          </div>
                        )}
                        {fact.conflict_with_fact_id && (
                          <div
                            role="alert"
                            style={{
                              marginTop: 6,
                              padding: "5px 8px",
                              borderRadius: 6,
                              background: "var(--bg-surface)",
                              border: "1px solid var(--danger-border)",
                              color: "var(--danger-text)",
                              fontSize: 12,
                              fontWeight: 600,
                              display: "flex",
                              alignItems: "center",
                              gap: 6,
                            }}
                          >
                            <AlertTriangle size={14} aria-hidden="true" />
                            <span>
                              Конфликт источников с фактом{" "}
                              <span className="mono">{fact.conflict_with_fact_id}</span>
                            </span>
                          </div>
                        )}
                        {fact.status === "revoked" && fact.revoke_reason && (
                          <div
                            style={{
                              marginTop: 5,
                              fontSize: 12,
                              color: "var(--danger-text)",
                            }}
                          >
                            Причина отзыва: {fact.revoke_reason}
                            {fact.revoked_by ? ` (${fact.revoked_by})` : ""}
                          </div>
                        )}
                      </td>

                      <td style={{ padding: "8px", whiteSpace: "nowrap" }}>
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                            alignItems: "flex-start",
                          }}
                        >
                          <span
                            className={`status-badge ${
                              fact.source === "auto" ? "badge-accent" : "badge-warn"
                            }`}
                          >
                            <span>{fact.source === "auto" ? "Авто" : "Ручной"}</span>
                          </span>
                          {fact.is_simulation && (
                            <span className="status-badge badge-warn">
                              <FlaskConical size={12} aria-hidden="true" />
                              <span>
                                Имитация
                                {fact.scenario_name ? `: ${fact.scenario_name}` : ""}
                              </span>
                            </span>
                          )}
                        </div>
                      </td>

                      <td style={{ padding: "8px", fontSize: 12, whiteSpace: "nowrap" }}>
                        {formatDateTime(fact.observed_at)}
                      </td>

                      <td style={{ padding: "8px", whiteSpace: "nowrap" }}>
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                            alignItems: "flex-start",
                          }}
                        >
                          <span className={`status-badge ${statusMeta.className}`}>
                            {fact.status === "active" ? (
                              <CheckCircle2 size={12} aria-hidden="true" />
                            ) : fact.status === "revoked" ? (
                              <Ban size={12} aria-hidden="true" />
                            ) : (
                              <Clock size={12} aria-hidden="true" />
                            )}
                            <span>{statusMeta.label}</span>
                          </span>
                          {fact.status === "active" && !fact.fresh && (
                            <span
                              style={{ fontSize: 11, color: "var(--warn-text)" }}
                            >
                              Несвежий
                            </span>
                          )}
                        </div>
                      </td>

                      <td style={{ padding: "8px", fontSize: 12, minWidth: 140 }}>
                        {fact.source === "manual" ? (
                          <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                            <div>
                              Автор: <strong>{fact.author ?? "—"}</strong>
                            </div>
                            <div style={{ color: "var(--text-secondary)" }}>
                              Срок:{" "}
                              {fact.expires_at
                                ? formatDateTime(fact.expires_at)
                                : "Бессрочно"}
                            </div>
                            {fact.revoked_at && (
                              <div style={{ color: "var(--danger-text)" }}>
                                Отозван: {formatDateTime(fact.revoked_at)}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                      </td>

                      <td style={{ padding: "8px", minWidth: 185 }}>
                        {isManualActive ? (
                          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="secondary-btn"
                                disabled={isObserver}
                                title={
                                  isObserver
                                    ? "Режим наблюдателя — только чтение"
                                    : "Создать исправленную версию факта (supersedes_fact_id)"
                                }
                                onClick={() => handleStartSupersede(fact)}
                              >
                                <Edit3 size={12} aria-hidden="true" />
                                <span>Исправить</span>
                              </button>
                              <button
                                type="button"
                                className="secondary-btn"
                                disabled={isObserver}
                                title={
                                  isObserver
                                    ? "Режим наблюдателя — только чтение"
                                    : "Отозвать факт с указанием причины"
                                }
                                onClick={() => {
                                  setRevokingFactId(isRevokingThis ? null : fact.id);
                                  setRevokeReason("");
                                  setRevokeAuthor(author || "operator");
                                }}
                              >
                                <Ban size={12} aria-hidden="true" />
                                <span>Отозвать</span>
                              </button>
                            </div>

                            {isRevokingThis && !isObserver && (
                              <div
                                style={{
                                  padding: 8,
                                  borderRadius: 6,
                                  background: "var(--danger-bg)",
                                  border: "1px solid var(--danger-border)",
                                  display: "flex",
                                  flexDirection: "column",
                                  gap: 6,
                                }}
                              >
                                <input
                                  type="text"
                                  style={inputStyle}
                                  value={revokeReason}
                                  onChange={(e) => setRevokeReason(e.target.value)}
                                  placeholder="Причина отзыва (обязательно) *"
                                  aria-label="Причина отзыва факта"
                                  minLength={3}
                                  maxLength={300}
                                />
                                <input
                                  type="text"
                                  style={inputStyle}
                                  value={revokeAuthor}
                                  onChange={(e) => setRevokeAuthor(e.target.value)}
                                  placeholder="Автор отзыва"
                                  aria-label="Автор отзыва"
                                />
                                <div style={{ display: "flex", gap: 6 }}>
                                  <button
                                    type="button"
                                    className="primary-btn"
                                    disabled={isRevoking}
                                    onClick={() => void handleConfirmRevoke(fact.id)}
                                    style={{ height: 26, fontSize: 12, padding: "0 8px" }}
                                  >
                                    <span>
                                      {isRevoking ? "Отзыв…" : "Подтвердить"}
                                    </span>
                                  </button>
                                  <button
                                    type="button"
                                    className="secondary-btn"
                                    disabled={isRevoking}
                                    onClick={() => setRevokingFactId(null)}
                                    style={{ height: 26, fontSize: 12, padding: "0 8px" }}
                                  >
                                    <span>Отмена</span>
                                  </button>
                                </div>
                              </div>
                            )}
                          </div>
                        ) : (
                          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                            {fact.source === "auto"
                              ? "Только автоотчёт"
                              : "Архивный статус"}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

export default FactsView;
