import { useEffect, useState } from "react";
import { fetchOrchestration, fetchUsage } from "../api/client";
import type { ViewportMode } from "../hooks/useViewportMode";
import type {
  CacheMode,
  OrchestrationApiResponse,
  UsageApiResponse,
} from "../types/status";
import {
  formatCount,
  formatDateTime,
  formatMs,
  formatPercent,
  formatTokens,
  formatUsd,
} from "../utils/format";
import { StatusPill } from "../components/StatusPill";
import { ClaudeAccounts } from "./ClaudeAccounts";

const CACHE_LABELS: Record<CacheMode, { label: string; note: string }> = {
  all: {
    label: "캐시 포함",
    note: "입력 + 출력 전체(추론은 출력에, 재시도는 전체에 포함). 미측정·미산정 항목은 0으로 채우지 않습니다.",
  },
  exclude_read: {
    label: "캐시 읽기 제외",
    note: "입력+출력에서 캐시 읽기만 제외한 토큰·환산 비용입니다. 읽기 수가 확인된 실행만 집계합니다.",
  },
  exclude: {
    label: "읽기·쓰기 제외",
    note: "캐시 읽기·쓰기를 모두 제외한 기준입니다. 쓰기 수가 미상인 실행은 합계와 환산액에서 제외됩니다.",
  },
};

const GROUP_LABELS: Array<[string, string]> = [
  ["task_key", "작업별"],
  ["model", "모델별"],
  ["role", "역할별"],
  ["source", "엔진별"],
  ["device", "기기별"],
];

export function UsageTab({
  orchestrationEnabled,
  layout,
  refreshSeq,
}: {
  orchestrationEnabled: boolean;
  layout: ViewportMode;
  refreshSeq: number;
}) {
  const [view, setView] = useState<"server" | "agents" | "claude">("server");
  const [windowKey, setWindowKey] = useState<"24h" | "7d" | "30d">("24h");
  const [serverUsage, setServerUsage] = useState<UsageApiResponse | null>(null);
  const [serverLoading, setServerLoading] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);

  const [agentGroup, setAgentGroup] = useState<string>("task_key");
  const [agentTask, setAgentTask] = useState<string>("");
  const [agentCache, setAgentCache] = useState<CacheMode>("exclude_read");
  const [agentOffset, setAgentOffset] = useState<number>(0);
  const [agentUsage, setAgentUsage] = useState<OrchestrationApiResponse | null>(null);
  const [agentLoading, setAgentLoading] = useState(false);
  const [agentError, setAgentError] = useState<string | null>(null);

  const isMobile = layout === "mobile";

  useEffect(() => {
    const ac = new AbortController();
    setServerLoading(true);
    setServerError(null);
    fetchUsage(windowKey, ac.signal)
      .then((data) => setServerUsage(data))
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setServerError(err instanceof Error ? err.message : "사용량 조회 실패");
      })
      .finally(() => setServerLoading(false));
    return () => ac.abort();
  }, [windowKey, refreshSeq]);

  useEffect(() => {
    if (!orchestrationEnabled || view !== "agents") return;
    const ac = new AbortController();
    setAgentLoading(true);
    setAgentError(null);
    fetchOrchestration(
      {
        window: windowKey,
        group: agentGroup,
        task: agentTask.trim() || undefined,
        offset: agentOffset,
        cache: agentCache,
      },
      ac.signal,
    )
      .then((data) => setAgentUsage(data))
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setAgentError(err instanceof Error ? err.message : "에이전트 사용량 조회 실패");
      })
      .finally(() => setAgentLoading(false));
    return () => ac.abort();
  }, [orchestrationEnabled, view, windowKey, agentGroup, agentTask, agentOffset, agentCache, refreshSeq]);

  const maxModelTokens = Math.max(
    1,
    ...(serverUsage?.models.map((m) => m.total_tokens ?? 0) ?? [1]),
  );

  return (
    <div id="panel-usage" role="tabpanel" aria-labelledby="tab-usage" className="tab-panel">
      <div className="toolbar">
        {orchestrationEnabled && (
          <div className="seg-group" role="group" aria-label="사용량 출처">
            <button
              type="button"
              className="seg-btn"
              aria-pressed={view === "server"}
              onClick={() => setView("server")}
            >
              KnowGate 호출
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-pressed={view === "agents"}
              onClick={() => setView("agents")}
            >
              에이전트 작업
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-pressed={view === "claude"}
              onClick={() => setView("claude")}
            >
              Claude 계정별
            </button>
          </div>
        )}

        {view !== "claude" && (
          <div className="seg-group" role="group" aria-label="집계 기간">
            {(["24h", "7d", "30d"] as const).map((w) => (
              <button
                key={w}
                type="button"
                className="seg-btn"
                aria-pressed={windowKey === w}
                onClick={() => {
                  setWindowKey(w);
                  setAgentOffset(0);
                }}
              >
                {w === "24h" ? "최근 24시간" : w === "7d" ? "7일" : "30일"}
              </button>
            ))}
          </div>
        )}
      </div>

      {view === "claude" ? (
        <ClaudeAccounts layout={layout} refreshSeq={refreshSeq} />
      ) : view === "server" ? (
        <section className="section-block">
          <div className="section-header">
            <h2>KnowGate LLM / 임베딩 사용량 ({windowKey})</h2>
            <span className="section-meta">
              {serverLoading
                ? "불러오는 중..."
                : serverUsage
                  ? `저장소: ${serverUsage.storage}`
                  : ""}
            </span>
          </div>

          {serverError && <div className="alert-banner">{serverError}</div>}

          {serverUsage && (
            <>
              <div className="card-grid-dense mb-sm">
                <div className="surface-card">
                  <div className="section-meta">총 호출 / 실패</div>
                  <div className="hud-value">
                    {formatCount(serverUsage.totals.calls)} / {formatCount(serverUsage.totals.failures)}
                  </div>
                  <div className="section-meta">
                    측정 {serverUsage.totals.measured_calls} · 산정 {serverUsage.totals.priced_calls}
                  </div>
                </div>
                <div className="surface-card">
                  <div className="section-meta">총 토큰</div>
                  <div className="hud-value">{formatTokens(serverUsage.totals.total_tokens)}</div>
                  <div className="section-meta">
                    입력 {formatTokens(serverUsage.totals.input_tokens)} · 출력{" "}
                    {formatTokens(serverUsage.totals.output_tokens)}
                  </div>
                </div>
                <div className="surface-card">
                  <div className="section-meta">추정 비용 (API 환산)</div>
                  <div className="hud-value">{formatUsd(serverUsage.totals.cost_usd)}</div>
                  <div className="section-meta">
                    단가 확인 {serverUsage.totals.priced_calls}/{serverUsage.totals.calls}건
                  </div>
                </div>
              </div>

              {serverUsage.models.length === 0 ? (
                <div className="empty-state">선택한 기간에 기록된 모델 호출이 없습니다.</div>
              ) : isMobile ? (
                <div className="mobile-card-feed" data-view="mobile-cards">
                  {serverUsage.models.map((m) => {
                    const pct = Math.min(
                      100,
                      Math.round(((m.total_tokens ?? 0) / maxModelTokens) * 100),
                    );
                    return (
                      <article key={`${m.provider}/${m.model}`} className="surface-card">
                        <div className="card-head">
                          <h3 className="card-title mono">
                            {m.provider} / {m.model}
                          </h3>
                          <span className="mono">{formatUsd(m.cost_usd)}</span>
                        </div>
                        <progress
                          className="usage-progress"
                          max={100}
                          value={pct}
                          aria-label={`${m.provider}/${m.model} 토큰 비중 ${pct}%`}
                        />
                        <div className="card-meta-row mono">
                          <span>총 {formatTokens(m.total_tokens)}</span>
                          <span>
                            호출 {formatCount(m.calls)} (실패 {formatCount(m.failures)})
                          </span>
                          <span>
                            측정 {m.measured_calls}/{m.calls} · 산정 {m.priced_calls}/{m.calls}
                          </span>
                        </div>
                      </article>
                    );
                  })}
                </div>
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Provider / Model</th>
                        <th className="td-num">호출 (실패)</th>
                        <th className="td-num">측정 / 산정</th>
                        <th className="td-num">입력 토큰</th>
                        <th className="td-num">출력 토큰</th>
                        <th className="td-num">총 토큰</th>
                        <th className="td-num">추정 비용</th>
                      </tr>
                    </thead>
                    <tbody>
                      {serverUsage.models.map((m) => {
                        const pct = Math.min(
                          100,
                          Math.round(((m.total_tokens ?? 0) / maxModelTokens) * 100),
                        );
                        return (
                          <tr key={`${m.provider}/${m.model}`}>
                            <td>
                              <div className="mono">
                                {m.provider} / {m.model}
                              </div>
                              <progress
                                className="usage-progress"
                                max={100}
                                value={pct}
                                aria-label={`${m.provider}/${m.model} 토큰 비중 ${pct}%`}
                              />
                            </td>
                            <td className="td-num mono">
                              {formatCount(m.calls)} ({formatCount(m.failures)})
                            </td>
                            <td className="td-num mono">
                              {m.measured_calls} / {m.priced_calls}
                            </td>
                            <td className="td-num mono">{formatTokens(m.input_tokens)}</td>
                            <td className="td-num mono">{formatTokens(m.output_tokens)}</td>
                            <td className="td-num mono">{formatTokens(m.total_tokens)}</td>
                            <td className="td-num mono">{formatUsd(m.cost_usd)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>
      ) : (
        <section className="section-block">
          <div className="section-header">
            <h2>에이전트 작업 사용량 ({windowKey})</h2>
            <span className="section-meta">
              {agentLoading
                ? "불러오는 중..."
                : agentUsage
                  ? `저장소: ${agentUsage.storage} · 환산액은 API 기준 추정치(결제액·구독 차감과 구분)`
                  : ""}
            </span>
          </div>

          <div className="toolbar">
            <div className="seg-group" role="group" aria-label="캐시 산정 기준">
              {(["all", "exclude_read", "exclude"] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  className="seg-btn"
                  aria-pressed={agentCache === mode}
                  onClick={() => setAgentCache(mode)}
                >
                  {CACHE_LABELS[mode].label}
                </button>
              ))}
            </div>

            <div className="seg-group" role="group" aria-label="비교 기준">
              {GROUP_LABELS.map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className="seg-btn"
                  aria-pressed={agentGroup === key}
                  onClick={() => {
                    setAgentGroup(key);
                    setAgentOffset(0);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>

            <label className="sr-only" htmlFor="agent-task-input">
              작업 키 필터
            </label>
            <input
              id="agent-task-input"
              type="search"
              className="input"
              placeholder="작업 키 (예: HUB-380)"
              value={agentTask}
              onChange={(e) => {
                setAgentTask(e.target.value.toUpperCase());
                setAgentOffset(0);
              }}
            />
          </div>

          <div className="surface-card mb-sm">
            <div className="section-meta">{CACHE_LABELS[agentCache].note}</div>
          </div>

          {agentError && <div className="alert-banner">{agentError}</div>}

          {agentUsage && (
            <>
              <div className="card-grid-dense mb-sm">
                <div className="surface-card">
                  <div className="section-meta">실행 / 실패 / 재시도</div>
                  <div className="hud-value">
                    {formatCount(agentUsage.totals.runs)} / {formatCount(agentUsage.totals.failures)} /{" "}
                    {formatCount(agentUsage.totals.retries)}
                  </div>
                  <div className="section-meta">
                    누적 시간 {formatMs(agentUsage.totals.duration_ms)}
                  </div>
                </div>

                <div className="surface-card">
                  <div className="section-meta">선택 기준 토큰 ({CACHE_LABELS[agentCache].label})</div>
                  <div className="hud-value">
                    {formatTokens(
                      agentUsage.totals.selected?.total_tokens ?? agentUsage.totals.total_tokens,
                    )}
                  </div>
                  <div className="section-meta">
                    측정 {agentUsage.totals.selected?.measured ?? agentUsage.totals.measured_runs ?? 0}/
                    {agentUsage.totals.runs}건 · 캐시 적중률{" "}
                    {formatPercent(agentUsage.totals.cache_hit_rate)}
                  </div>
                </div>

                <div className="surface-card">
                  <div className="section-meta">API 환산 비용 (추정)</div>
                  <div className="hud-value">
                    {formatUsd(
                      agentUsage.totals.selected?.cost_usd ?? agentUsage.totals.cost_usd,
                    )}
                  </div>
                  <div className="section-meta">
                    산정 {agentUsage.totals.selected?.priced ?? agentUsage.totals.priced_runs ?? 0}/
                    {agentUsage.totals.runs}건
                  </div>
                </div>

                <div className="surface-card">
                  <div className="section-meta">최소 측정 항목 (Minimal)</div>
                  <div className="hud-value">{formatCount(agentUsage.minimal.runs)}건</div>
                  <div className="section-meta">
                    작업 {agentUsage.minimal.tasks}개 · 토큰{" "}
                    {formatTokens(
                      agentUsage.minimal.selected?.total_tokens ?? agentUsage.minimal.total_tokens,
                    )}
                  </div>
                </div>
              </div>

              {agentUsage.groups.length === 0 ? (
                <div className="empty-state">선택한 조건에 해당하는 에이전트 실행 기록이 없습니다.</div>
              ) : isMobile ? (
                <div className="mobile-card-feed mb-sm" data-view="mobile-cards">
                  {agentUsage.groups.map((g) => (
                    <article key={g.label} className="surface-card">
                      <div className="card-head">
                        <h3 className="card-title mono">{g.label}</h3>
                        <span className="mono">
                          {formatUsd(g.selected?.cost_usd ?? g.cost_usd)}
                        </span>
                      </div>
                      <div className="card-meta-row mono">
                        <span>
                          토큰 {formatTokens(g.selected?.total_tokens ?? g.total_tokens)} (
                          {g.selected?.measured ?? g.measured_runs ?? 0}/{g.runs})
                        </span>
                        <span>캐시 {formatPercent(g.cache_hit_rate)}</span>
                      </div>
                      <div className="card-meta-row mono">
                        <span>
                          실행 {formatCount(g.runs)} (실패 {g.failures} / 재시도 {g.retries})
                        </span>
                        <span>{formatMs(g.duration_ms)}</span>
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <div className="table-scroll mb-sm">
                  <table>
                    <thead>
                      <tr>
                        <th>기준 ({agentGroup})</th>
                        <th className="td-num">실행 (실패/재시도)</th>
                        <th className="td-num">선택 토큰 (측정/전체)</th>
                        <th className="td-num">캐시 적중률</th>
                        <th className="td-num">API 환산액 (산정/전체)</th>
                        <th className="td-num">누적 시간</th>
                      </tr>
                    </thead>
                    <tbody>
                      {agentUsage.groups.map((g) => (
                        <tr key={g.label}>
                          <td className="mono">{g.label}</td>
                          <td className="td-num mono">
                            {formatCount(g.runs)} ({g.failures}/{g.retries})
                          </td>
                          <td className="td-num mono">
                            {formatTokens(g.selected?.total_tokens ?? g.total_tokens)} (
                            {g.selected?.measured ?? g.measured_runs ?? 0}/{g.runs})
                          </td>
                          <td className="td-num mono">{formatPercent(g.cache_hit_rate)}</td>
                          <td className="td-num mono">
                            {formatUsd(g.selected?.cost_usd ?? g.cost_usd)} (
                            {g.selected?.priced ?? g.priced_runs ?? 0}/{g.runs})
                          </td>
                          <td className="td-num mono">{formatMs(g.duration_ms)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {agentUsage.events.length > 0 && (
                <>
                  <div className="section-header">
                    <h2>최근 실행 이벤트</h2>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={agentOffset === 0}
                        onClick={() => setAgentOffset((prev) => Math.max(0, prev - 50))}
                      >
                        이전
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={agentUsage.events.length < 50}
                        onClick={() => setAgentOffset((prev) => prev + 50)}
                      >
                        다음
                      </button>
                    </div>
                  </div>
                  {isMobile ? (
                    <div className="mobile-card-feed" data-view="mobile-cards">
                      {agentUsage.events.map((ev) => (
                        <article key={ev.event_id} className="surface-card">
                          <div className="card-head">
                            <span className="card-title mono">
                              {ev.task_key} · {ev.step_id}#{ev.attempt}
                            </span>
                            <StatusPill status={ev.status} />
                          </div>
                          <div className="card-sub mono">
                            {ev.source} / {ev.role} / {ev.model}
                          </div>
                          <div className="card-meta-row mono">
                            <span>
                              {formatTokens(ev.selected?.total_tokens ?? ev.total_tokens)}
                            </span>
                            <span>{formatUsd(ev.selected?.cost_usd ?? ev.cost_usd)}</span>
                            <span>{formatMs(ev.duration_ms)}</span>
                          </div>
                        </article>
                      ))}
                    </div>
                  ) : (
                    <div className="table-scroll">
                      <table>
                        <thead>
                          <tr>
                            <th>종료 시각</th>
                            <th>작업 / 단계</th>
                            <th>엔진 / 역할 / 모델</th>
                            <th>상태</th>
                            <th className="td-num">선택 토큰</th>
                            <th className="td-num">환산액</th>
                            <th className="td-num">소요</th>
                          </tr>
                        </thead>
                        <tbody>
                          {agentUsage.events.map((ev) => (
                            <tr key={ev.event_id}>
                              <td className="mono">{formatDateTime(ev.ended_at)}</td>
                              <td className="mono">
                                {ev.task_key} · {ev.step_id}#{ev.attempt}
                              </td>
                              <td className="mono">
                                {ev.source} / {ev.role} / {ev.model}
                              </td>
                              <td>
                                <StatusPill status={ev.status} />
                              </td>
                              <td className="td-num mono">
                                {formatTokens(ev.selected?.total_tokens ?? ev.total_tokens)}
                              </td>
                              <td className="td-num mono">
                                {formatUsd(ev.selected?.cost_usd ?? ev.cost_usd)}
                              </td>
                              <td className="td-num mono">{formatMs(ev.duration_ms)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              )}
            </>
          )}
        </section>
      )}
    </div>
  );
}
