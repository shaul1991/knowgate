import { EXECUTION_NODE_STATES } from "../types/status";
import type {
  CacheMode,
  ClaudeUsageResponse,
  ExecutionNodeState,
  ExecutionStatusResponse,
  InstructionStatusResponse,
  OperatingRule,
  OrchestrationApiResponse,
  RuleHistoryResponse,
  RulesApiResponse,
  SkillsCatalogResponse,
  StatusApiResponse,
  UsageApiResponse,
} from "../types/status";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const data = (await resp.json()) as { detail?: unknown };
      if (typeof data.detail === "string" && data.detail.trim()) {
        detail = data.detail;
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new ApiError(resp.status, detail);
  }
  return (await resp.json()) as T;
}

export function fetchStatus(live = false, signal?: AbortSignal): Promise<StatusApiResponse> {
  return requestJson<StatusApiResponse>(`/status/api?live=${live ? "true" : "false"}`, { signal });
}

export function fetchInstructions(signal?: AbortSignal): Promise<InstructionStatusResponse> {
  return requestJson<InstructionStatusResponse>("/status/api/ai-rules", { signal });
}

function executionCount(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) throw new Error("Malformed execution status");
  return value as number;
}

/** Reads the counts strictly: a missing or unknown value is an error, never a zero. */
export async function fetchExecution(signal?: AbortSignal): Promise<ExecutionStatusResponse> {
  const raw = await requestJson<Partial<Record<keyof ExecutionStatusResponse, unknown>> | null>(
    "/status/api/execution",
    { signal },
  );
  if (raw?.version !== 1 || (raw.mode !== "observe" && raw.mode !== "enforce")) {
    throw new Error("Malformed execution status");
  }
  const nodes = (raw.nodes ?? {}) as Record<string, unknown>;
  return {
    version: 1,
    mode: raw.mode,
    nodes: Object.fromEntries(
      EXECUTION_NODE_STATES.map((state) => [state, executionCount(nodes[state])]),
    ) as Record<ExecutionNodeState, number>,
    open_stops: executionCount(raw.open_stops),
    unconfirmed_effects: executionCount(raw.unconfirmed_effects),
  };
}

export function fetchUsage(window: "24h" | "7d" | "30d", signal?: AbortSignal): Promise<UsageApiResponse> {
  return requestJson<UsageApiResponse>(`/status/api/usage?window=${encodeURIComponent(window)}`, { signal });
}

export function fetchOrchestration(
  params: {
    window: "24h" | "7d" | "30d";
    group: string;
    task?: string;
    offset?: number;
    cache?: CacheMode;
  },
  signal?: AbortSignal,
): Promise<OrchestrationApiResponse> {
  const qs = new URLSearchParams({
    window: params.window,
    group: params.group,
    offset: String(params.offset ?? 0),
  });
  if (params.task?.trim()) qs.set("task", params.task.trim());
  if (params.cache) qs.set("cache", params.cache);
  return requestJson<OrchestrationApiResponse>(`/status/api/orchestration?${qs.toString()}`, { signal });
}

export function fetchClaudeUsage(days: 1 | 7 | 30, signal?: AbortSignal): Promise<ClaudeUsageResponse> {
  return requestJson<ClaudeUsageResponse>(`/status/api/claude-usage?days=${days}`, { signal });
}

export function fetchRules(
  params?: { tags?: string; skillKind?: string; enabledOnly?: boolean },
  signal?: AbortSignal,
): Promise<RulesApiResponse> {
  const qs = new URLSearchParams();
  if (params?.tags?.trim()) qs.set("tags", params.tags.trim());
  if (params?.skillKind && params.skillKind !== "all") qs.set("skill_kind", params.skillKind);
  if (params?.enabledOnly) qs.set("enabled_only", "true");
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson<RulesApiResponse>(`/status/api/rules${suffix}`, { signal });
}

export function fetchSkillsCatalog(kind?: string, signal?: AbortSignal): Promise<SkillsCatalogResponse> {
  const suffix = kind && kind !== "all" ? `?kind=${encodeURIComponent(kind)}` : "";
  return requestJson<SkillsCatalogResponse>(`/status/api/skills${suffix}`, { signal });
}

export function fetchRuleHistory(
  params?: { ruleId?: string; before?: number; limit?: number },
  signal?: AbortSignal,
): Promise<RuleHistoryResponse> {
  const qs = new URLSearchParams();
  if (params?.ruleId) qs.set("rule_id", params.ruleId);
  if (params?.before) qs.set("before", String(params.before));
  if (params?.limit) qs.set("limit", String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson<RuleHistoryResponse>(`/status/api/rules/history${suffix}`, { signal });
}

export interface RulePayload {
  title: string;
  description: string;
  category: string;
  target: string;
  enabled: boolean;
  priority: number;
  rule_key?: string | null;
  tags: string[];
  match_mode: "any" | "all";
}

export function createRule(body: RulePayload): Promise<{ rule: OperatingRule }> {
  return requestJson<{ rule: OperatingRule }>("/status/api/rules", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function updateRule(
  ruleId: string,
  body: Partial<RulePayload> & { expected_updated_at?: string | null },
): Promise<{ rule: OperatingRule }> {
  return requestJson<{ rule: OperatingRule }>(`/status/api/rules/${encodeURIComponent(ruleId)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
}

export function deleteRule(ruleId: string): Promise<{ deleted: boolean; id: string }> {
  return requestJson<{ deleted: boolean; id: string }>(`/status/api/rules/${encodeURIComponent(ruleId)}`, {
    method: "DELETE",
  });
}

export function restoreRule(
  ruleId: string,
  changeId: number,
  expectedUpdatedAt: string | null,
): Promise<{ rule: OperatingRule }> {
  return requestJson<{ rule: OperatingRule }>(`/status/api/rules/${encodeURIComponent(ruleId)}/restore`, {
    method: "POST",
    body: JSON.stringify({
      change_id: changeId,
      expected_updated_at: expectedUpdatedAt,
    }),
  });
}
