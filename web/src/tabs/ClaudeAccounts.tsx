import { useEffect, useState } from "react";
import { fetchClaudeUsage } from "../api/client";
import type { ViewportMode } from "../hooks/useViewportMode";
import type { ClaudeUsageResponse, ClaudeUsageRow } from "../types/status";
import { formatCount, formatDateTime, formatTokens } from "../utils/format";

type Days = 1 | 7 | 30;
type Detail = "date" | "model";

const UNIDENTIFIED = "구분 안 됨";
const UNREGISTERED = "미등록 계정";

interface Totals {
  label: string;
  account: string;
  responses: number;
  subagent: number;
  input: number;
  cached: number;
  cacheWrite: number;
  output: number;
  subagentOutput: number;
}

function totalsBy(rows: ClaudeUsageRow[], label: (row: ClaudeUsageRow) => string): Totals[] {
  const groups = new Map<string, Totals>();
  for (const row of rows) {
    const key = `${label(row)}\n${row.account}`;
    const group = groups.get(key) ?? {
      label: label(row),
      account: row.account,
      responses: 0,
      subagent: 0,
      input: 0,
      cached: 0,
      cacheWrite: 0,
      output: 0,
      subagentOutput: 0,
    };
    group.responses += row.responses;
    group.input += row.input_tokens;
    group.cached += row.cached_tokens;
    group.cacheWrite += row.cache_write_tokens;
    group.output += row.output_tokens;
    if (row.agent === "subagent") {
      group.subagent += row.responses;
      group.subagentOutput += row.output_tokens;
    }
    groups.set(key, group);
  }
  return [...groups.values()];
}

const total = (t: Totals) => t.input + t.output;

export function ClaudeAccounts({ layout, refreshSeq }: { layout: ViewportMode; refreshSeq: number }) {
  const [days, setDays] = useState<Days>(7);
  const [detail, setDetail] = useState<Detail>("date");
  const [usage, setUsage] = useState<ClaudeUsageResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ac = new AbortController();
    setError(null);
    fetchClaudeUsage(days, ac.signal)
      .then(setUsage)
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setUsage(null);
        setError(err instanceof Error ? err.message : "Claude 사용량 조회 실패");
      });
    return () => ac.abort();
  }, [days, refreshSeq]);

  const rows = usage?.rows ?? [];
  const accounts = totalsBy(rows, (r) => r.account).sort((a, b) => total(b) - total(a));
  const details = totalsBy(rows, (r) => (detail === "date" ? r.date : r.model)).sort(
    (a, b) =>
      (detail === "date" ? b.label.localeCompare(a.label) : a.label.localeCompare(b.label)) ||
      total(b) - total(a),
  );

  return (
    <section className="section-block" aria-labelledby="claude-accounts-title">
      <div className="section-header">
        <h2 id="claude-accounts-title">Claude 계정별 전체 사용량</h2>
        <span className="section-meta">
          {usage &&
            (usage.last_received_at
              ? `마지막 수집 ${formatDateTime(usage.last_received_at)}`
              : "아직 수집된 기록이 없습니다")}
        </span>
      </div>

      <div className="toolbar">
        <div className="seg-group" role="group" aria-label="집계 날짜">
          {([1, 7, 30] as const).map((d) => (
            <button key={d} type="button" className="seg-btn" aria-pressed={days === d} onClick={() => setDays(d)}>
              {d === 1 ? "오늘" : `${d}일`}
            </button>
          ))}
        </div>
        <div className="seg-group" role="group" aria-label="내역 기준">
          {(["date", "model"] as const).map((d) => (
            <button
              key={d}
              type="button"
              className="seg-btn"
              aria-pressed={detail === d}
              onClick={() => setDetail(d)}
            >
              {d === "date" ? "날짜별" : "모델별"}
            </button>
          ))}
        </div>
      </div>

      <div className="surface-card mb-sm">
        <div className="section-meta">
          기기에 남은 Claude 기록 전체를 한국 날짜로 셉니다. HUB 작업별 사용량(에이전트 작업)에도 같은 응답이 들어 있으니
          두 숫자를 서로 더하지 마세요.
        </div>
      </div>

      {error && <div className="alert-banner">{error}</div>}

      {usage && rows.length === 0 && (
        <div className="empty-state">선택한 날짜에 수집된 Claude 사용량이 없습니다.</div>
      )}

      {rows.length > 0 && (
        <>
          <div className="card-grid-dense mb-sm">
            {accounts.map((a) => (
              <article key={a.account} className="surface-card" aria-label={`${a.account} 합계`}>
                <div className="section-meta">{a.account} · 입력+출력 (캐시 포함)</div>
                <div className="hud-value">{formatTokens(total(a))}</div>
                <div className="section-meta">
                  입력 {formatTokens(a.input)} (캐시 읽기 {formatTokens(a.cached)} · 쓰기{" "}
                  {formatTokens(a.cacheWrite)})
                </div>
                <div className="section-meta">
                  출력 {formatTokens(a.output)} (하위 에이전트 {formatTokens(a.subagentOutput)})
                </div>
                <div className="section-meta">
                  응답 {formatCount(a.responses)}건 (하위 에이전트 {formatCount(a.subagent)}건)
                </div>
                {a.account === UNIDENTIFIED && (
                  <div className="section-meta">어느 계정이었는지 기기에 근거가 없는 응답입니다.</div>
                )}
                {a.account === UNREGISTERED && (
                  <div className="section-meta">기기의 별칭 설정에 없는 계정입니다.</div>
                )}
              </article>
            ))}
          </div>

          {layout === "mobile" ? (
            <div className="mobile-card-feed" data-view="mobile-cards">
              {details.map((d) => (
                <article key={`${d.label}/${d.account}`} className="surface-card">
                  <div className="card-head">
                    <h3 className="card-title mono">{d.label}</h3>
                    <span>{d.account}</span>
                  </div>
                  <div className="card-meta-row mono">
                    <span>입력 {formatTokens(d.input)}</span>
                    <span>
                      출력 {formatTokens(d.output)} (하위 {formatTokens(d.subagentOutput)})
                    </span>
                  </div>
                  <div className="card-meta-row mono">
                    <span>캐시 읽기 {formatTokens(d.cached)}</span>
                    <span>쓰기 {formatTokens(d.cacheWrite)}</span>
                  </div>
                  <div className="card-meta-row mono">
                    <span>
                      응답 {formatCount(d.responses)} (하위 {formatCount(d.subagent)})
                    </span>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{detail === "date" ? "날짜" : "모델"}</th>
                    <th>계정</th>
                    <th className="td-num">입력 (캐시 포함)</th>
                    <th className="td-num">캐시 읽기</th>
                    <th className="td-num">캐시 쓰기</th>
                    <th className="td-num">출력 (하위 에이전트)</th>
                    <th className="td-num">응답 (하위 에이전트)</th>
                  </tr>
                </thead>
                <tbody>
                  {details.map((d) => (
                    <tr key={`${d.label}/${d.account}`}>
                      <td className="mono">{d.label}</td>
                      <td>{d.account}</td>
                      <td className="td-num mono">{formatTokens(d.input)}</td>
                      <td className="td-num mono">{formatTokens(d.cached)}</td>
                      <td className="td-num mono">{formatTokens(d.cacheWrite)}</td>
                      <td className="td-num mono">
                        {formatTokens(d.output)} ({formatTokens(d.subagentOutput)})
                      </td>
                      <td className="td-num mono">
                        {formatCount(d.responses)} ({formatCount(d.subagent)})
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}
