export type TabId = "overview" | "clients" | "activity" | "usage" | "database" | "rules" | "weekly";

export type HealthStatus = "ok" | "configured" | "warn" | "fail" | "down" | "degraded" | "off" | string;

export interface StatusViewer {
  email: string;
  issuer: string;
}

export interface StatusRuntime {
  deployment: string;
  storage_backend: string;
  deployed_commit: string;
  server_version: string;
  tools_hash: string;
  tenant_id: string;
  default_workspace: string;
  personal_workspaces: string[];
  jev_profile: string;
  rerank_provider: string;
  embed_provider: string;
  chat_provider: string;
  task_hub_record_to_knowledge: boolean;
}

export interface WorkspaceStats {
  workspace_id: string;
  active_docs: number;
  archived_docs: number;
  tagged_docs: number;
  dated_docs: number;
  active_chunks: number;
  last_updated_at: string | null;
}

export interface Traces24h {
  total: number;
  answered: number;
  abstained: number;
  avg_total_ms: number | null;
}

export interface DatabaseStatus {
  backend: string;
  status: HealthStatus;
  latency_ms?: number;
  extensions?: Record<string, string>;
  forced_rls?: boolean;
  indexes?: string[];
  workspaces: WorkspaceStats[];
  traces_24h?: Traces24h;
  error?: string;
}

export interface AiComponent {
  id: string;
  name: string;
  provider?: string;
  model?: string;
  dimension?: number;
  status: HealthStatus;
  latency_ms?: number;
  detail?: string;
}

export interface IntegrationItem {
  id: string;
  name: string;
  project?: string;
  status: HealthStatus;
  latency_ms?: number;
  detail?: string;
}

export interface IncidentItem {
  name: string;
  status: "ok" | "fail";
  detail: string;
  http_status: number | null;
  failures: number;
  started_at: string | null;
  last_failed_at: string | null;
  recovered_at: string | null;
}

export interface IncidentsState {
  unavailable?: boolean;
  items: IncidentItem[];
  sentry?: boolean;
  discord?: boolean;
}

export interface Client7d {
  client_id: string;
  labeled: boolean;
  client_name: string;
  client_version: string;
  latest_client_version?: string;
  version_status?: "latest" | "outdated" | "unknown";
  protocol_version: string;
  last_schema_commit: string;
  last_schema_hash: string;
  last_schema_at: string | null;
  schema_status?: "current" | "stale" | "legacy";
  last_server_commit: string;
  calls_24h: number;
  calls_7d: number;
  errors_24h: number;
  last_method: string;
  last_tool: string;
  last_ip: string;
  last_seen_at: string;
}

export interface VersionSummary {
  total_clients: number;
  labeled_clients: number;
  unlabeled_clients: number;
  outdated_clients: number;
  stale_schema_clients: number;
  latest_by_agent: Record<string, string>;
}

export interface RecentMcpEvent {
  created_at: string;
  client_id: string;
  labeled: boolean;
  client_name: string;
  mcp_method: string;
  tool_name: string;
  workspace_id: string;
  status: string;
  latency_ms: number | null;
  client_ip: string;
  summary: string;
}

export type OversightLevel = "hitl" | "hotl" | "hootl";

export interface TaskSession {
  task_key: string;
  active_lease: boolean;
  oversight?: OversightLevel | null;
  device: string;
  agent: string;
  lease_until: string | null;
  updated_at: string | null;
  summary_preview: string;
}

export interface RecentQuery {
  created_at: string | null;
  workspace_id: string;
  abstained: boolean;
  abstain_reason: string | null;
  total_ms: number | null;
  query_preview: string;
}

export interface ActivityPayload {
  clients_7d: Client7d[];
  version_summary: VersionSummary;
  recent_events: RecentMcpEvent[];
  task_sessions: TaskSession[];
  recent_queries: RecentQuery[];
}

export interface AlmTrack {
  id: string;
  label: string;
  name: string;
  path: string;
}

export interface AlmStage {
  stage: string;
  key: string;
  label: string;
  role_hint: string;
  skills: string[];
  metric: string;
}

export interface AlmOverview {
  tracks: AlmTrack[];
  stages: AlmStage[];
  active_leases: number;
  learned_rules: number;
  catalog_skills_total: number;
  deployed_commit: string;
}

export interface StatusApiResponse {
  overall: HealthStatus;
  mode: "passive" | "live";
  cached: boolean;
  checked_at: string;
  check_duration_ms: number;
  runtime: StatusRuntime;
  database: DatabaseStatus;
  ai_components: AiComponent[];
  integrations: IntegrationItem[];
  incidents?: IncidentsState;
  mcp: {
    tool_count: number;
    tools: string[];
  };
  activity: ActivityPayload;
  rules_summary: {
    total: number;
    enabled: number;
    disabled: number;
  };
  alm_overview?: AlmOverview;
  viewer: StatusViewer;
}

export interface InstructionDevice {
  device: string;
  state: "current" | "pending" | "held" | "offline" | "error" | "stale" | "unknown";
  checked_at?: string;
  pending?: number;
  last_applied?: number;
  recent?: boolean;
  applied_at?: string | null;
}

export interface InstructionStatusResponse {
  devices: InstructionDevice[];
}

export interface UsageTotals {
  calls: number;
  failures: number;
  measured_calls: number;
  priced_calls: number;
  input_tokens: number | null;
  output_tokens: number | null;
  total_tokens: number | null;
  cost_usd: number | null;
}

export interface UsageModelRow extends UsageTotals {
  provider: string;
  model: string;
  rate_configured: boolean;
  operations: Record<string, UsageTotals>;
}

export interface UsageApiResponse {
  window: "24h" | "7d" | "30d";
  totals: UsageTotals;
  models: UsageModelRow[];
  storage: string;
}

export type CacheMode = "all" | "exclude_read" | "exclude";

export interface SelectedTotals {
  total_tokens: number | null;
  measured: number;
  cost_usd: number | null;
  priced: number;
  retry_tokens?: number | null;
  retry_measured?: number;
  retry_cost_usd?: number | null;
  retry_priced?: number;
}

export interface OrchestrationMetrics {
  runs: number;
  steps?: number;
  failures: number;
  retries: number;
  total_tokens: number | null;
  measured_runs?: number;
  measured?: number;
  cache_read_tokens?: number | null;
  cache_hit_rate?: number | null;
  cost_usd: number | null;
  priced_runs?: number;
  priced?: number;
  duration_ms: number;
  elapsed_ms: number | null;
  selected?: SelectedTotals;
}

export interface OrchestrationGroup extends OrchestrationMetrics {
  label: string;
}

export interface OrchestrationMinimalGroup {
  task_key: string;
  model: string;
  effort: string;
  runs: number;
  tokens: Record<string, number | null>;
  selected?: SelectedTotals;
}

export interface OrchestrationMinimal {
  runs: number;
  tasks: number;
  total_tokens: number;
  groups: OrchestrationMinimalGroup[];
  selected?: SelectedTotals;
}

export interface OrchestrationEvent {
  event_id: string;
  task_key: string;
  step_id: string;
  attempt: number;
  source: string;
  role: string;
  model: string;
  device: string;
  status: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  input_tokens: number | null;
  output_tokens: number | null;
  total_tokens: number | null;
  cost_usd: number | null;
  selected?: {
    total_tokens: number | null;
    cost_usd: number | null;
  };
}

export interface OrchestrationApiResponse {
  window: "24h" | "7d" | "30d";
  task: string | null;
  group: string;
  cache?: CacheMode;
  totals: OrchestrationMetrics;
  minimal: OrchestrationMinimal;
  groups: OrchestrationGroup[];
  offset: number;
  events: OrchestrationEvent[];
  storage: string;
}

export interface OperatingRule {
  id: string;
  rule_key: string;
  category: string;
  title: string;
  description: string;
  target: string;
  enabled: boolean;
  priority: number;
  tags: string[];
  match_mode: "any" | "all";
  scope_type: "global" | "tagged";
  enforcement: "runtime" | "ai_mcp";
  skill_kind: "role" | "tool" | "workflow" | "meta" | "general";
  is_learned: boolean;
  created_at: string;
  updated_at: string;
  matched_by?: string;
  matched_tags?: string[];
}

export interface SkillTaxonomySummary {
  total: number;
  enabled: number;
  learned_total: number;
  learned_enabled: number;
  by_kind: Record<string, { total: number; enabled: number }>;
}

export interface RulesApiResponse {
  rules: OperatingRule[];
  summary: { total: number; enabled: number; disabled: number };
  skill_taxonomy: SkillTaxonomySummary;
  available_tags: string[];
  applied_tags: string[];
}

export interface RuleHistoryEntry {
  id: number;
  rule_id: string;
  rule_key: string;
  operation: "created" | "updated" | "deleted";
  occurred_at: string;
  actor: Record<string, unknown>;
  before_rule: Record<string, unknown> | null;
  after_rule: Record<string, unknown> | null;
}

export interface RuleHistoryResponse {
  changes: RuleHistoryEntry[];
  next_before: number | null;
}

export interface SkillCatalogEntry {
  skill_name: string;
  kind: "role" | "tool" | "workflow" | "meta";
  refresh_cadence: string;
  description: string;
  source_repo: string;
  source_path: string;
  source_commit: string;
  external: boolean;
  updated_at: string;
  synced_at: string;
}

export interface SkillsCatalogResponse {
  skills: SkillCatalogEntry[];
  summary: {
    total: number;
    external: number;
    by_kind: Record<string, number>;
    last_synced_at?: string | null;
  };
}

export interface ClaudeUsageRow {
  date: string;
  account: string;
  model: string;
  agent: "main" | "subagent";
  responses: number;
  input_tokens: number;
  cached_tokens: number;
  cache_write_tokens: number;
  output_tokens: number;
}

export interface ClaudeUsageResponse {
  days: number;
  last_received_at: string | null;
  rows: ClaudeUsageRow[];
  storage: string;
}

export const EXECUTION_NODE_STATES = ["pending", "running", "expired", "blocked", "done", "failed"] as const;
export type ExecutionNodeState = (typeof EXECUTION_NODE_STATES)[number];

export interface ExecutionStatusResponse {
  version: 1;
  mode: "observe" | "enforce";
  nodes: Record<ExecutionNodeState, number>;
  open_stops: number;
  unconfirmed_effects: number;
}

export type InspectorSubject =
  | { kind: "mcp"; item: RecentMcpEvent }
  | { kind: "rag"; item: RecentQuery };
