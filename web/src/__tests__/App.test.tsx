import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { StatusConsole } from "../App";
import type {
  OrchestrationApiResponse,
  RulesApiResponse,
  SkillsCatalogResponse,
  StatusApiResponse,
  UsageApiResponse,
} from "../types/status";

const MOCK_STATUS: StatusApiResponse = {
  overall: "degraded",
  mode: "passive",
  cached: false,
  checked_at: "2026-12-21T08:00:00Z",
  check_duration_ms: 14.2,
  viewer: { email: "owner@example.com", issuer: "https://example.cloudflareaccess.com" },
  runtime: {
    deployment: "selfhost",
    storage_backend: "postgres",
    deployed_commit: "6ff336a99999",
    server_version: "0.1.0",
    tools_hash: "abc12345",
    tenant_id: "personal",
    default_workspace: "main",
    personal_workspaces: ["main", "ops"],
    jev_profile: "personal",
    rerank_provider: "gemini",
    embed_provider: "gemini",
    chat_provider: "gemini",
    task_hub_record_to_knowledge: true,
  },
  database: {
    backend: "postgres",
    status: "ok",
    latency_ms: 4.5,
    extensions: { vector: "0.8.0", pg_trgm: "1.6" },
    forced_rls: true,
    indexes: ["idx_chunks_hnsw", "idx_chunks_fts"],
    workspaces: [
      {
        workspace_id: "main",
        active_docs: 42,
        archived_docs: 2,
        tagged_docs: 30,
        dated_docs: 10,
        active_chunks: 240,
        last_updated_at: "2026-12-21T07:50:00Z",
      },
    ],
    traces_24h: { total: 18, answered: 16, abstained: 2, avg_total_ms: 1450.5 },
  },
  ai_components: [
    {
      id: "embedding",
      name: "Embedding Model",
      provider: "gemini",
      model: "gemini-embedding-001",
      dimension: 768,
      status: "ok",
      detail: "dim=768",
    },
  ],
  integrations: [
    {
      id: "jira_task_hub",
      name: "Jira Task Hub",
      status: "configured",
      detail: "Project HUB enabled",
    },
  ],
  incidents: {
    items: [],
    sentry: true,
    discord: true,
  },
  mcp: {
    tool_count: 2,
    tools: ["ask_knowgate", "get_operating_rules"],
  },
  activity: {
    clients_7d: [
      {
        client_id: "m4/agy",
        labeled: true,
        client_name: "antigravity",
        client_version: "1.2.0",
        latest_client_version: "1.2.0",
        version_status: "latest",
        protocol_version: "2025-03-26",
        last_schema_commit: "6ff336a",
        last_schema_hash: "abc12345",
        last_schema_at: "2026-12-21T07:55:00Z",
        schema_status: "current",
        last_server_commit: "6ff336a",
        calls_24h: 12,
        calls_7d: 50,
        errors_24h: 1,
        last_method: "tools/call",
        last_tool: "ask_knowgate",
        last_ip: "10.0.0.1",
        last_seen_at: "2026-12-21T07:59:00Z",
      },
    ],
    version_summary: {
      total_clients: 1,
      labeled_clients: 1,
      unlabeled_clients: 0,
      outdated_clients: 0,
      stale_schema_clients: 0,
      latest_by_agent: { antigravity: "1.2.0" },
    },
    recent_events: [
      {
        created_at: "2026-12-21T07:59:00Z",
        client_id: "m4/agy",
        labeled: true,
        client_name: "antigravity",
        mcp_method: "tools/call",
        tool_name: "ask_knowgate",
        workspace_id: "main",
        status: "ok",
        latency_ms: 820,
        client_ip: "10.0.0.1",
        summary: "query=status check",
      },
      {
        created_at: "2026-12-21T07:58:00Z",
        client_id: "m1/codex",
        labeled: true,
        client_name: "codex",
        mcp_method: "tools/call",
        tool_name: "save_memory",
        workspace_id: "ops",
        status: "error",
        latency_ms: 120,
        client_ip: "10.0.0.2",
        summary: "stage=github_sink reason=timeout",
      },
    ],
    task_sessions: [
      {
        task_key: "HUB-376",
        active_lease: true,
        oversight: "hitl",
        device: "m4",
        agent: "agy",
        lease_until: "2026-12-21T09:00:00Z",
        updated_at: "2026-12-21T07:59:00Z",
        summary_preview: "Building KnowGate Status Console",
      },
      {
        task_key: "HUB-377",
        active_lease: false,
        oversight: "hotl",
        device: "m4",
        agent: "codex",
        lease_until: null,
        updated_at: "2026-12-21T07:45:00Z",
        summary_preview: "Updated status docs",
      },
      {
        task_key: "HUB-378",
        active_lease: false,
        oversight: "hootl",
        device: "m1",
        agent: "claude",
        lease_until: null,
        updated_at: "2026-12-21T07:30:00Z",
        summary_preview: "Automated audit completed",
      },
      {
        task_key: "HUB-379",
        active_lease: false,
        oversight: null,
        device: "m1",
        agent: "agy",
        lease_until: null,
        updated_at: "2026-12-21T07:15:00Z",
        summary_preview: "Legacy task without oversight",
      },
    ],
    recent_queries: [
      {
        created_at: "2026-12-21T07:57:00Z",
        workspace_id: "main",
        abstained: true,
        abstain_reason: "insufficient_evidence",
        total_ms: 1520,
        query_preview: "unknown deployment flag",
      },
    ],
  },
  rules_summary: { total: 2, enabled: 2, disabled: 0 },
  alm_overview: {
    tracks: [
      { id: "new", label: "alm:new", name: "신규 개발", path: "0→1→2→3→4→5" },
      { id: "enhance", label: "alm:enhance", name: "기능 개선", path: "0→1(경량)→2→3(부분)→4→5" },
      { id: "maint", label: "alm:maint", name: "유지보수·버그", path: "0→2→3(회귀)→4→5" },
      { id: "retire", label: "alm:retire", name: "최적화·폐기", path: "0→1(영향)→2→3(차단)→4→5(정리)" },
    ],
    stages: [
      {
        stage: "0",
        key: "governance",
        label: "0. Align & Guard",
        role_hint: "거버넌스",
        skills: ["alm-lifecycle"],
        metric: "활성 규칙 2/2 · 선점 1",
      },
    ],
    active_leases: 1,
    learned_rules: 1,
    catalog_skills_total: 15,
    deployed_commit: "6ff336a",
  },
};

const MOCK_USAGE: UsageApiResponse = {
  window: "24h",
  storage: "postgres",
  totals: {
    calls: 5,
    failures: 0,
    measured_calls: 5,
    priced_calls: 4,
    input_tokens: 1200,
    output_tokens: 300,
    total_tokens: 1500,
    cost_usd: 0.0042,
  },
  models: [
    {
      provider: "gemini",
      model: "gemini-2.5-flash",
      rate_configured: true,
      calls: 5,
      failures: 0,
      measured_calls: 5,
      priced_calls: 4,
      input_tokens: 1200,
      output_tokens: 300,
      total_tokens: 1500,
      cost_usd: 0.0042,
      operations: {},
    },
    {
      provider: "gemini",
      model: "gemini-embedding-001",
      rate_configured: true,
      calls: 2,
      failures: 0,
      measured_calls: 2,
      priced_calls: 2,
      input_tokens: 300,
      output_tokens: 0,
      total_tokens: 300,
      cost_usd: 0.0001,
      operations: {},
    },
  ],
};

const MOCK_ORCH: OrchestrationApiResponse = {
  window: "24h",
  task: null,
  group: "task_key",
  cache: "exclude_read",
  storage: "postgres",
  offset: 0,
  totals: {
    runs: 3,
    failures: 0,
    retries: 0,
    total_tokens: 9000,
    measured_runs: 2,
    cache_hit_rate: 0.45,
    cost_usd: null,
    priced_runs: 0,
    duration_ms: 4200,
    elapsed_ms: 4200,
    selected: {
      total_tokens: 5000,
      measured: 2,
      cost_usd: null,
      priced: 0,
    },
  },
  minimal: { runs: 0, tasks: 0, total_tokens: 0, groups: [] },
  groups: [
    {
      label: "HUB-376",
      runs: 3,
      failures: 0,
      retries: 0,
      total_tokens: 9000,
      measured_runs: 2,
      cache_hit_rate: 0.45,
      cost_usd: null,
      priced_runs: 0,
      duration_ms: 4200,
      elapsed_ms: 4200,
      selected: {
        total_tokens: 5000,
        measured: 2,
        cost_usd: null,
        priced: 0,
      },
    },
  ],
  events: [],
};

const MOCK_RULES: RulesApiResponse = {
  rules: [
    {
      id: "11111111-1111-1111-1111-111111111111",
      rule_key: "skill-workflow-alm-lifecycle",
      category: "workflow",
      title: "AI-Native ALM 4트랙 절차 준수",
      description: "작업 유형에 맞춰 alm:new|enhance|maint|retire 트랙을 선택한다.",
      target: "mcp",
      enabled: true,
      priority: 70,
      tags: ["skill-workflow", "alm"],
      match_mode: "any",
      scope_type: "tagged",
      enforcement: "ai_mcp",
      skill_kind: "workflow",
      is_learned: false,
      created_at: "2026-12-21T06:00:00Z",
      updated_at: "2026-12-21T06:00:00Z",
    },
  ],
  summary: { total: 1, enabled: 1, disabled: 0 },
  skill_taxonomy: {
    total: 1,
    enabled: 1,
    learned_total: 0,
    learned_enabled: 0,
    by_kind: {
      role: { total: 0, enabled: 0 },
      tool: { total: 0, enabled: 0 },
      workflow: { total: 1, enabled: 1 },
      meta: { total: 0, enabled: 0 },
      general: { total: 0, enabled: 0 },
    },
  },
  available_tags: ["skill-workflow", "alm"],
  applied_tags: [],
};

const MOCK_SKILLS: SkillsCatalogResponse = {
  skills: [
    {
      skill_name: "alm-lifecycle",
      kind: "workflow",
      refresh_cadence: "on-incident",
      description: "4-track AI-Native ALM guide",
      source_repo: "example/skills",
      source_path: ".agents/skills/alm-lifecycle/SKILL.md",
      source_commit: "c650417d",
      external: false,
      updated_at: "2026-12-21T06:00:00Z",
      synced_at: "2026-12-21T06:00:00Z",
    },
  ],
  summary: { total: 1, external: 0, by_kind: { workflow: 1 }, last_synced_at: "2026-12-21T06:00:00Z" },
};

describe("KnowGate StatusConsole", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.localStorage.clear();
    window.history.replaceState(null, "", "#overview");
    fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith("/status/api/usage")) {
        return Promise.resolve(new Response(JSON.stringify(MOCK_USAGE), { status: 200 }));
      }
      if (url.startsWith("/status/api/orchestration")) {
        return Promise.resolve(new Response(JSON.stringify(MOCK_ORCH), { status: 200 }));
      }
      if (url.startsWith("/status/api/skills")) {
        return Promise.resolve(new Response(JSON.stringify(MOCK_SKILLS), { status: 200 }));
      }
      if (url.startsWith("/status/api/rules") && init?.method === "POST") {
        return Promise.resolve(
          new Response(JSON.stringify({ rule: MOCK_RULES.rules[0] }), { status: 201 }),
        );
      }
      if (url.startsWith("/status/api/rules")) {
        return Promise.resolve(new Response(JSON.stringify(MOCK_RULES), { status: 200 }));
      }
      if (url.startsWith("/status/api/ai-rules")) {
        return Promise.resolve(
          new Response(JSON.stringify({ devices: [{ device: "m4", state: "current" }] }), {
            status: 200,
          }),
        );
      }
      return Promise.resolve(new Response(JSON.stringify(MOCK_STATUS), { status: 200 }));
    });
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("renders telemetry HUD, overview ALM section, and instruction banner", async () => {
    render(<StatusConsole orchestrationEnabled={true} instructionsEnabled={true} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });
    expect(screen.getByText(/commit 6ff336a/)).toBeInTheDocument();
    expect(screen.getByText("AI-Native ALM Pipeline")).toBeInTheDocument();
    expect(screen.getByText("전역 지침 동기화 상태")).toBeInTheDocument();

    const hud = screen.getByRole("region", { name: "실시간 관제 핵심 지표" });
    expect(within(hud).getByText("1 / 2")).toBeInTheDocument();
  });

  it("jumps from HUD error tile to Activity errors-only and opens Inspector drawer", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={true} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText("1 / 2")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /최근 MCP 오류/ }));

    expect(screen.getByRole("tab", { name: /호출 내역/ })).toHaveAttribute("aria-selected", "true");
    // Only the failed save_memory call is visible when errorsOnly is active
    const failedCell = screen.getByRole("cell", { name: "save_memory" });
    expect(failedCell).toBeInTheDocument();
    expect(screen.queryByText("query=status check")).not.toBeInTheDocument();

    await user.click(failedCell);
    const dialog = screen.getByRole("dialog", { name: "MCP 호출 상세 인스펙터" });
    expect(
      within(dialog).getAllByText(/stage=github_sink reason=timeout/).length,
    ).toBeGreaterThanOrEqual(2);

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "MCP 호출 상세 인스펙터" })).not.toBeInTheDocument();
  });

  it("shows unpriced cost as 미산정 (never 0) in Agent Orchestration Usage tab", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={true} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("tab", { name: /사용량/ }));
    await user.click(screen.getByRole("button", { name: "에이전트 작업" }));

    await waitFor(() => {
      expect(screen.getByText("HUB-376")).toBeInTheDocument();
    });
    expect(screen.getAllByText(/미산정/).length).toBeGreaterThan(0);
    expect(screen.getByText(/측정 2\/3건/)).toBeInTheDocument();
  });

  it("renders Layer 1 skill catalog, Layer 2 rules, and keyboard shortcut modal", async () => {
    render(<StatusConsole orchestrationEnabled={false} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    // Keyboard shortcut '6' jumps to Rules tab
    fireEvent.keyDown(window, { key: "6" });
    await waitFor(() => {
      expect(screen.getByText("AI-Native ALM 4트랙 절차 준수")).toBeInTheDocument();
    });
    expect(screen.getByText("alm-lifecycle")).toBeInTheDocument();

    // '?' opens shortcut modal
    fireEvent.keyDown(window, { key: "?" });
    expect(screen.getByRole("dialog", { name: "키보드 단축키" })).toBeInTheDocument();
  });

  it("supports auto-refresh interval change and pauses when tab is hidden", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={false} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    const select = screen.getByLabelText("자동 갱신");
    await user.selectOptions(select, "15");
    expect(screen.getByText("15s")).toBeInTheDocument();

    Object.defineProperty(document, "hidden", { value: true, configurable: true });
    fireEvent(document, new Event("visibilitychange"));
    expect(screen.getByText("일시정지")).toBeInTheDocument();

    Object.defineProperty(document, "hidden", { value: false, configurable: true });
    fireEvent(document, new Event("visibilitychange"));
    await user.selectOptions(select, "0");
    expect(screen.getByText("수동")).toBeInTheDocument();
  });

  it("renders proportional native progress bars without inline styles in Usage tab", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={true} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("tab", { name: /사용량/ }));
    await waitFor(() => {
      expect(screen.getByText(/gemini-2.5-flash/)).toBeInTheDocument();
    });

    const bars = screen.getAllByRole("progressbar");
    expect(bars).toHaveLength(2);
    expect(bars[0]).toHaveAttribute("value", "100");
    expect(bars[1]).toHaveAttribute("value", "20");
    expect(document.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("renders dedicated Mobile On-Call layout with bottom nav, card feed, and bottom-sheet inspector", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "matchMedia",
      vi.fn().mockImplementation((query: string) => ({
        matches: query.includes("1023px"),
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    );

    render(<StatusConsole orchestrationEnabled={true} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/commit 6ff336a/)).toBeInTheDocument();
    });

    // Dedicated mobile shell with bottom nav
    expect(document.querySelector('[data-layout="mobile"]')).toBeInTheDocument();
    expect(document.querySelector(".mobile-bottom-nav")).toBeInTheDocument();
    expect(document.querySelector(".desktop-sidebar")).not.toBeInTheDocument();

    // Tap HUD error tile -> jumps to Activity mobile card feed (NO <table>)
    await user.click(screen.getByRole("button", { name: /최근 MCP 오류/ }));
    expect(document.querySelector('[data-view="mobile-cards"]')).toBeInTheDocument();
    expect(document.querySelector("#panel-activity table")).not.toBeInTheDocument();

    // Tap failed mobile card -> opens Bottom Sheet Inspector
    await user.click(screen.getByRole("button", { name: /save_memory/ }));
    const sheet = document.getElementById("activity-inspector");
    expect(sheet).toHaveAttribute("data-presentation", "bottom-sheet");

    // Close inspector and open More sheet -> jump to DB tab
    fireEvent.keyDown(window, { key: "Escape" });
    await user.click(screen.getByRole("button", { name: /더보기/ }));
    await user.click(screen.getByRole("tab", { name: /DB·인덱스/ }));
    expect(document.querySelector("#panel-database [data-view='mobile-cards']")).toBeInTheDocument();
  });

  it("switches between dark, light, and system themes via UI and T shortcut with zero inline styles", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={false} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    const themeGroup = screen.getByRole("group", { name: "화면 테마 선택" });
    await user.click(within(themeGroup).getByRole("button", { name: "라이트" }));
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(window.localStorage.getItem("knowgate.status.themePreference")).toBe("light");

    await user.click(within(themeGroup).getByRole("button", { name: "다크" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(window.localStorage.getItem("knowgate.status.themePreference")).toBe("dark");

    // Keyboard shortcut 'T' cycles dark -> system -> light
    fireEvent.keyDown(window, { key: "t" });
    expect(window.localStorage.getItem("knowgate.status.themePreference")).toBe("system");
    fireEvent.keyDown(window, { key: "T" });
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("renders HITL/HOTL/HOOTL badges and filters Task Hub sessions without inline styles", async () => {
    const user = userEvent.setup();
    render(<StatusConsole orchestrationEnabled={false} instructionsEnabled={false} />);

    await waitFor(() => {
      expect(screen.getByText(/인증됨: owner@example.com/)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("tab", { name: /기기·세션/ }));

    const section = document.getElementById("task-sessions-section");
    expect(section).not.toBeNull();
    const scoped = within(section as HTMLElement);

    // Default "전체" shows all 4 sessions and badges for HITL / HOTL / HOOTL
    expect(scoped.getByText("HUB-376")).toBeInTheDocument();
    expect(scoped.getByText("HUB-377")).toBeInTheDocument();
    expect(scoped.getByText("HUB-378")).toBeInTheDocument();
    expect(scoped.getByText("HUB-379")).toBeInTheDocument();
    expect(scoped.getByText("HITL")).toBeInTheDocument();
    expect(scoped.getByText("HOTL")).toBeInTheDocument();
    expect(scoped.getByText("HOOTL")).toBeInTheDocument();

    const filterGroup = scoped.getByRole("group", { name: "승인 수준" });
    await user.click(within(filterGroup).getByRole("button", { name: "HITL (1)" }));
    expect(scoped.getByText("HUB-376")).toBeInTheDocument();
    expect(scoped.queryByText("HUB-377")).not.toBeInTheDocument();
    expect(scoped.queryByText("HUB-378")).not.toBeInTheDocument();
    expect(scoped.queryByText("HUB-379")).not.toBeInTheDocument();

    await user.click(within(filterGroup).getByRole("button", { name: "HOTL (1)" }));
    expect(scoped.getByText("HUB-377")).toBeInTheDocument();
    expect(scoped.queryByText("HUB-376")).not.toBeInTheDocument();

    await user.click(within(filterGroup).getByRole("button", { name: "HOOTL (1)" }));
    expect(scoped.getByText("HUB-378")).toBeInTheDocument();
    expect(scoped.queryByText("HUB-377")).not.toBeInTheDocument();

    await user.click(within(filterGroup).getByRole("button", { name: "전체 (4)" }));
    expect(scoped.getByText("HUB-376")).toBeInTheDocument();
    expect(scoped.getByText("HUB-379")).toBeInTheDocument();
    expect(document.querySelectorAll("[style]")).toHaveLength(0);
  });
});
