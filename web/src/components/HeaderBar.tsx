import type { AutoRefreshState, RefreshIntervalSec } from "../hooks/useAutoRefresh";
import type { StatusApiResponse } from "../types/status";
import { formatDateTime, formatMs, shortCommit } from "../utils/format";
import { StatusPill } from "./StatusPill";

export function HeaderBar({
  status,
  loading,
  liveProbing,
  autoRefresh,
  onRefresh,
  onLiveProbe,
  onOpenShortcuts,
}: {
  status: StatusApiResponse | null;
  loading: boolean;
  liveProbing: boolean;
  autoRefresh: AutoRefreshState;
  onRefresh: () => void;
  onLiveProbe: () => void;
  onOpenShortcuts: () => void;
}) {
  const overall = status?.overall ?? "configured";
  const runtime = status?.runtime;

  return (
    <header className="console-header">
      <div>
        <div className="console-title-row">
          <h1>KnowGate Personal Status</h1>
          <StatusPill
            status={overall}
            label={
              status
                ? overall === "ok"
                  ? "정상 (OK)"
                  : overall === "degraded"
                    ? "일부 저하 (DEGRADED)"
                    : overall === "down"
                      ? "중단 (DOWN)"
                      : overall.toUpperCase()
                : "로딩 중"
            }
          />
          {status?.mode === "live" && (
            <span className="runtime-tag">
              LIVE {status.cached ? "(캐시)" : ""} · {formatMs(status.check_duration_ms)}
            </span>
          )}
        </div>
        <div className="console-subtitle">
          <span>
            {status?.viewer?.email
              ? `인증됨: ${status.viewer.email}`
              : "인증 상태 확인 중..."}
          </span>
          {runtime && (
            <>
              <span className="runtime-tag mono" title={runtime.deployed_commit}>
                commit {shortCommit(runtime.deployed_commit)}
              </span>
              <span className="runtime-tag mono">
                v{runtime.server_version} · {runtime.deployment}
              </span>
              <span className="runtime-tag">
                확인: {formatDateTime(status?.checked_at)}
              </span>
            </>
          )}
        </div>
      </div>

      <div className="header-controls">
        <div className="refresh-group" role="group" aria-label="자동 새로고침 설정">
          <label htmlFor="auto-refresh-select">자동 갱신</label>
          <select
            id="auto-refresh-select"
            className="refresh-select"
            value={String(autoRefresh.intervalSec)}
            onChange={(e) =>
              autoRefresh.setIntervalSec(Number(e.target.value) as RefreshIntervalSec)
            }
          >
            <option value="0">끄기</option>
            <option value="15">15초</option>
            <option value="30">30초</option>
            <option value="60">60초</option>
          </select>
          <span
            className={`countdown-chip${autoRefresh.pausedByHidden ? " paused" : ""}`}
            aria-live="polite"
            title={autoRefresh.pausedByHidden ? "백그라운드 탭에서 일시정지됨" : "다음 자동 갱신까지 남은 시간"}
          >
            {autoRefresh.intervalSec === 0
              ? "수동"
              : autoRefresh.pausedByHidden
                ? "일시정지"
                : `${autoRefresh.secondsLeft}s`}
          </span>
        </div>

        <button
          id="btn-passive"
          type="button"
          className="btn"
          disabled={loading}
          onClick={onRefresh}
        >
          {loading && !liveProbing ? "갱신 중..." : "새로고침"}
        </button>

        <button
          id="btn-live"
          type="button"
          className="btn btn-primary"
          disabled={loading}
          onClick={onLiveProbe}
        >
          {liveProbing ? "점검 중..." : "전체 라이브 점검"}
        </button>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={onOpenShortcuts}
          aria-label="키보드 단축키 보기"
          title="키보드 단축키 (?)"
        >
          ?
        </button>

        <a className="btn btn-ghost" href="/status/legacy" title="기존 단일 페이지 보기">
          Legacy
        </a>
      </div>
    </header>
  );
}
