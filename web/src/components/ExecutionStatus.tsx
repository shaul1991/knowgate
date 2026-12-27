import { useEffect, useId, useState } from "react";
import { ApiError, fetchExecution } from "../api/client";
import type { ExecutionStatusResponse } from "../types/status";
import { formatCount } from "../utils/format";

const TIMEOUT_MS = 12_000;

function Count({ label, hint, value }: { label: string; hint: string; value: number }) {
  const id = useId();
  return (
    <div className="surface-card" role="group" aria-labelledby={id}>
      <div className="section-meta" id={id}>
        {label}
      </div>
      <div className="hud-value">{formatCount(value)}</div>
      <div className="section-meta">{hint}</div>
    </div>
  );
}

/**
 * Operational counts only. What waits for the owner is listed in the owner's inbox, which this page never reads.
 * `refreshKey` is compared by identity: the counts are read again whenever the console has new status data.
 */
export function ExecutionStatus({ refreshKey }: { refreshKey: unknown }) {
  const enabled = document.querySelector('[data-execution="on"]') !== null;
  const [counts, setCounts] = useState<ExecutionStatusResponse | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    setLoading(true);
    fetchExecution(AbortSignal.any([controller.signal, AbortSignal.timeout(TIMEOUT_MS)]))
      .then((next) => {
        if (controller.signal.aborted) return;
        setCounts(next);
        setProblem(null);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setCounts(null); // an old number would look current
        setProblem(
          err instanceof ApiError && (err.status === 401 || err.status === 403)
            ? "실행 상태를 볼 권한을 확인하지 못했습니다. 다시 로그인하세요."
            : "실행 상태를 지금 확인할 수 없습니다.",
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [enabled, refreshKey, retry]);

  if (!enabled) return null;
  return (
    <section className="section-block" aria-labelledby="execution-status-title" aria-busy={loading}>
      <div className="section-header">
        <h2 id="execution-status-title">작업 실행 현황</h2>
        {counts && (
          <span className="section-meta">{counts.mode === "enforce" ? "정책 적용 중" : "관찰만 하는 중"}</span>
        )}
        <button
          type="button"
          className="btn btn-sm"
          aria-label="실행 현황 새로고침"
          disabled={loading}
          onClick={() => setRetry((n) => n + 1)}
        >
          새로고침
        </button>
      </div>
      {problem && (
        <div className="empty-state" role="status">
          {problem}
        </div>
      )}
      {!problem && !counts && <div className="empty-state">실행 현황을 불러오는 중입니다.</div>}
      {counts && (
        <div className="card-grid-dense">
          <Count label="대기" hint="아직 시작하지 않은 단계" value={counts.nodes.pending} />
          <Count label="실행 중" hint="유효한 선점이 있는 단계" value={counts.nodes.running} />
          <Count label="선점 만료" hint="끝내지 못하고 선점이 끝난 단계" value={counts.nodes.expired} />
          <Count label="막힘" hint="결정 대기 포함" value={counts.nodes.blocked} />
          <Count label="완료" hint="검증까지 끝난 단계" value={counts.nodes.done} />
          <Count label="실패" hint="실패로 끝난 단계" value={counts.nodes.failed} />
          <Count label="중단된 작업" hint="심각한 오류나 재시도 한도" value={counts.open_stops} />
          <Count label="미확인 외부 작업" hint="결과 영수증이 없는 요청" value={counts.unconfirmed_effects} />
        </div>
      )}
    </section>
  );
}
