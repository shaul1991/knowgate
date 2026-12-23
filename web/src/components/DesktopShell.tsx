import type { ReactNode } from "react";
import type { AutoRefreshState, RefreshIntervalSec } from "../hooks/useAutoRefresh";
import type { ThemeState } from "../hooks/useTheme";
import type { StatusApiResponse, TabId } from "../types/status";
import { formatDateTime, formatMs, shortCommit } from "../utils/format";
import { StatusPill } from "./StatusPill";
import { ThemeSwitcher } from "./ThemeSwitcher";

export interface NavItem {
  id: TabId;
  label: string;
  shortLabel: string;
  shortcut: string;
  badge?: string | number;
  alert?: boolean;
}

export function DesktopShell({
  status,
  activeTab,
  navItems,
  loading,
  liveProbing,
  autoRefresh,
  theme,
  onSelectTab,
  onRefresh,
  onLiveProbe,
  onOpenShortcuts,
  children,
}: {
  status: StatusApiResponse | null;
  activeTab: TabId;
  navItems: NavItem[];
  loading: boolean;
  liveProbing: boolean;
  autoRefresh: AutoRefreshState;
  theme: ThemeState;
  onSelectTab: (tab: TabId) => void;
  onRefresh: () => void;
  onLiveProbe: () => void;
  onOpenShortcuts: () => void;
  children: ReactNode;
}) {
  const overall = status?.overall ?? "configured";
  const runtime = status?.runtime;

  return (
    <div className="desktop-shell" data-layout="desktop">
      <aside className="desktop-sidebar" aria-label="KnowGate 데스크탑 내비게이션">
        <div className="sidebar-brand">
          <div className="sidebar-brand-row">
            <h1>KnowGate</h1>
            <StatusPill
              status={overall}
              label={
                status
                  ? overall === "ok"
                    ? "OK"
                    : overall === "degraded"
                      ? "저하"
                      : overall === "down"
                        ? "중단"
                        : overall.toUpperCase()
                  : "..."
              }
            />
          </div>
          <div className="sidebar-sub">Personal Status Console</div>
        </div>

        <nav className="sidebar-nav" role="tablist" aria-label="Status sections" aria-orientation="vertical">
          {navItems.map((item) => (
            <button
              key={item.id}
              id={`tab-${item.id}`}
              type="button"
              role="tab"
              className="sidebar-nav-btn"
              aria-selected={activeTab === item.id}
              aria-controls={`panel-${item.id}`}
              onClick={() => onSelectTab(item.id)}
            >
              <span className="sidebar-nav-label">
                <span className="kbd sidebar-kbd" aria-hidden="true">
                  {item.shortcut}
                </span>
                <span>{item.label}</span>
              </span>
              {item.badge !== undefined && (
                <span className={`tab-badge${item.alert ? " alert" : ""}`}>{item.badge}</span>
              )}
            </button>
          ))}
        </nav>
          {document.querySelector('[data-inbox="on"]') && (
            <a className="sidebar-nav-btn" href="/inbox/">승인함 열기</a>
          )}

        <div className="sidebar-footer">
          <div className="sidebar-card">
            <div className="sidebar-card-title">
              화면 테마 ({theme.resolved === "light" ? "라이트" : "다크"})
            </div>
            <ThemeSwitcher theme={theme} />
          </div>

          <div className="sidebar-card">
            <div className="sidebar-card-title">자동 새로고침</div>
            <div className="sidebar-refresh-row">
              <label className="sr-only" htmlFor="auto-refresh-select">
                자동 갱신
              </label>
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
              >
                {autoRefresh.intervalSec === 0
                  ? "수동"
                  : autoRefresh.pausedByHidden
                    ? "일시정지"
                    : `${autoRefresh.secondsLeft}s`}
              </span>
            </div>
          </div>

          <div className="sidebar-card">
            <div className="sidebar-card-title">런타임 정보</div>
            <div className="sidebar-meta-list mono">
              <div>commit {shortCommit(runtime?.deployed_commit)}</div>
              <div>v{runtime?.server_version ?? "—"}</div>
              <div>{status?.viewer?.email ?? "인증 확인 중..."}</div>
              <div>확인 {formatDateTime(status?.checked_at)}</div>
            </div>
          </div>

          <div className="sidebar-links">
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={onOpenShortcuts}
              aria-label="키보드 단축키 보기"
            >
              단축키 (?)
            </button>
            <a className="btn btn-sm btn-ghost" href="/status/legacy">
              Legacy
            </a>
          </div>
        </div>
      </aside>

      <div className="desktop-main">
        <header className="desktop-topbar">
          <div>
            <div className="desktop-topbar-title">
              KnowGate Personal Status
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
                <span className="runtime-tag mono">
                  {runtime.deployment} · {runtime.storage_backend}
                </span>
              )}
            </div>
          </div>

          <div className="header-controls">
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
          </div>
        </header>

        <div className="desktop-content">{children}</div>
      </div>
    </div>
  );
}
