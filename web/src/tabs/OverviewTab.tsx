import type { StatusApiResponse } from "../types/status";
import { formatDateTime, formatMs, shortCommit } from "../utils/format";
import { StatusPill } from "../components/StatusPill";

export function OverviewTab({ status }: { status: StatusApiResponse }) {
  const incidents = status.incidents;
  const alm = status.alm_overview;

  return (
    <div id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" className="tab-panel">
      {incidents && (
        <section className="section-block" aria-label="Gemini 장애 및 복구">
          <div className="section-header">
            <h2>Gemini 장애 및 복구</h2>
            <span className="section-meta">
              알림 연동: Sentry {incidents.sentry ? "ON" : "OFF"} · Discord{" "}
              {incidents.discord ? "ON" : "OFF"}
            </span>
          </div>
          {incidents.unavailable ? (
            <div className="alert-banner">장애 이력을 조회할 수 없습니다.</div>
          ) : incidents.items.length === 0 ? (
            <div className="surface-card">
              <div className="card-head">
                <span className="card-title">최근 기록된 공급자 장애 없음</span>
                <StatusPill status="ok" label="안정" />
              </div>
            </div>
          ) : (
            <div className="card-grid">
              {incidents.items.map((item) => (
                <article key={item.name} className="surface-card">
                  <div className="card-head">
                    <h3 className="card-title">{item.name}</h3>
                    <StatusPill
                      status={item.status}
                      label={item.status === "ok" ? "복구됨" : "장애 진행 중"}
                    />
                  </div>
                  <div className="card-sub">
                    {item.http_status ? `HTTP ${item.http_status} · ` : ""}
                    {item.detail}
                  </div>
                  <div className="card-meta-row">
                    <span>실패 {item.failures}회</span>
                    <span>최근 실패: {formatDateTime(item.last_failed_at)}</span>
                    {item.recovered_at && <span>복구: {formatDateTime(item.recovered_at)}</span>}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      )}

      <section className="section-block" aria-label="AI Pipeline Components">
        <div className="section-header">
          <h2>AI Pipeline Components</h2>
          <span className="section-meta">
            모드: {status.mode === "live" ? "라이브 점검" : "패시브 확인"} ·{" "}
            {formatMs(status.check_duration_ms)}
          </span>
        </div>
        <div className="card-grid">
          {status.ai_components.map((comp) => (
            <article key={comp.id} className="surface-card">
              <div className="card-head">
                <h3 className="card-title">{comp.name}</h3>
                <StatusPill status={comp.status} />
              </div>
              <div className="card-sub mono">
                {[comp.provider, comp.model].filter(Boolean).join(" / ") || "—"}
                {comp.dimension ? ` (${comp.dimension}d)` : ""}
              </div>
              <div className="card-meta-row">
                <span>{comp.detail || "—"}</span>
                {comp.latency_ms !== undefined && (
                  <span className="mono">{formatMs(comp.latency_ms)}</span>
                )}
              </div>
            </article>
          ))}
        </div>
      </section>

      {alm && (
        <section className="section-block" id="alm-section" aria-label="AI-Native ALM Pipeline">
          <div className="section-header">
            <h2>AI-Native ALM Pipeline</h2>
            <span className="section-meta">
              카탈로그 스킬 {alm.catalog_skills_total}개 · 활성 선점 {alm.active_leases}건 · AI 학습 규칙{" "}
              {alm.learned_rules}개 · 배포 {shortCommit(alm.deployed_commit)}
            </span>
          </div>

          <div className="alm-tracks" id="alm-tracks">
            {alm.tracks.map((tr) => (
              <div key={tr.id} className="alm-track-card">
                <div className="card-head">
                  <strong className="mono">{tr.label}</strong>
                  <span className="section-meta">{tr.name}</span>
                </div>
                <div className="card-sub mono">{tr.path}</div>
              </div>
            ))}
          </div>

          <div className="alm-stages" id="alm-stages">
            {alm.stages.map((st) => (
              <article key={st.key} className="alm-stage-card">
                <div className="card-head">
                  <h3 className="card-title">{st.label}</h3>
                  <span className="chip mono">S{st.stage}</span>
                </div>
                <div className="section-meta">{st.role_hint}</div>
                <div className="card-sub">{st.metric}</div>
                {st.skills.length > 0 && (
                  <div className="chip-list">
                    {st.skills.map((sk) => (
                      <span key={sk} className="chip mono">
                        {sk}
                      </span>
                    ))}
                  </div>
                )}
              </article>
            ))}
          </div>
        </section>
      )}

      <section className="section-block" aria-label="Integrations and MCP Tools">
        <div className="section-header">
          <h2>Integrations &amp; MCP Tools</h2>
          <span className="section-meta">
            등록 도구 {status.mcp.tool_count}개 · tools_hash{" "}
            <span className="mono">{status.runtime.tools_hash || "—"}</span>
          </span>
        </div>
        <div className="card-grid">
          {status.integrations.map((item) => (
            <article key={item.id} className="surface-card">
              <div className="card-head">
                <h3 className="card-title">{item.name}</h3>
                <StatusPill status={item.status} />
              </div>
              <div className="card-sub">{item.detail || "—"}</div>
              {item.latency_ms !== undefined && (
                <div className="card-meta-row">
                  <span className="mono">{formatMs(item.latency_ms)}</span>
                </div>
              )}
            </article>
          ))}
        </div>

        {status.mcp.tools.length > 0 && (
          <div className="surface-card mt-sm">
            <div className="card-head">
              <h3 className="card-title">MCP 등록 도구 ({status.mcp.tool_count})</h3>
            </div>
            <div className="chip-list mt-xs">
              {status.mcp.tools.map((tool) => (
                <span key={tool} className="chip mono">
                  {tool}
                </span>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
