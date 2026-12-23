import { type ReactNode, useState } from "react";
import type { AutoRefreshState, RefreshIntervalSec } from "../hooks/useAutoRefresh";
import type { ThemeState } from "../hooks/useTheme";
import type { StatusApiResponse, TabId } from "../types/status";
import { formatDateTime, shortCommit } from "../utils/format";
import type { NavItem } from "./DesktopShell";
import { StatusPill } from "./StatusPill";
import { ThemeSwitcher } from "./ThemeSwitcher";

const PRIMARY_MOBILE_TABS: TabId[] = ["overview", "clients", "activity", "usage"];

export function MobileShell({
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
  children: ReactNode;
}) {
  const [sheetOpen, setSheetOpen] = useState(false);
  const overall = status?.overall ?? "configured";
  const runtime = status?.runtime;

  const primaryItems = navItems.filter((item) => PRIMARY_MOBILE_TABS.includes(item.id));
  const secondaryItems = navItems.filter((item) => !PRIMARY_MOBILE_TABS.includes(item.id));
  const isSecondaryActive = secondaryItems.some((item) => item.id === activeTab);

  return (
    <div className="mobile-shell" data-layout="mobile">
      <header className="mobile-topbar">
        <div className="mobile-topbar-left">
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

        <div className="mobile-topbar-actions">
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
          <button
            id="btn-passive"
            type="button"
            className="btn btn-touch"
            disabled={loading}
            onClick={onRefresh}
            aria-label="새로고침"
          >
            {loading && !liveProbing ? "..." : "갱신"}
          </button>
          <button
            type="button"
            className="btn btn-touch btn-ghost"
            onClick={() => setSheetOpen(true)}
            aria-label="제어 및 메뉴 열기"
            aria-expanded={sheetOpen}
          >
            제어
          </button>
        </div>
      </header>

      <div className="mobile-subbar">
        <span className="mono">
          {runtime ? `commit ${shortCommit(runtime.deployed_commit)}` : "로딩 중..."}
        </span>
        <span>{status?.viewer?.email ?? "인증 확인 중..."}</span>
      </div>

      <div className="mobile-content">{children}</div>

      <nav className="mobile-bottom-nav" role="tablist" aria-label="Status sections">
        {primaryItems.map((item) => (
          <button
            key={item.id}
            id={`tab-${item.id}`}
            type="button"
            role="tab"
            className="bottom-nav-btn"
            aria-selected={activeTab === item.id}
            aria-controls={`panel-${item.id}`}
            onClick={() => {
              setSheetOpen(false);
              onSelectTab(item.id);
            }}
          >
            <span className="bottom-nav-label">{item.shortLabel}</span>
            {item.badge !== undefined && (
              <span className={`bottom-nav-badge${item.alert ? " alert" : ""}`}>{item.badge}</span>
            )}
          </button>
        ))}

        <button
          type="button"
          className={`bottom-nav-btn${isSecondaryActive ? " is-active" : ""}`}
          aria-expanded={sheetOpen}
          aria-label="더보기 (DB·운영 규칙·제어)"
          onClick={() => setSheetOpen(true)}
        >
          <span className="bottom-nav-label">
            {activeTab === "weekly" ? "주간" : activeTab === "database" ? "DB" : activeTab === "rules" ? "규칙" : "더보기"}
          </span>
        </button>
      </nav>

      {sheetOpen && (
        <div
          className="sheet-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="mobile-sheet-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSheetOpen(false);
          }}
        >
          <div className="bottom-sheet" id="mobile-control-sheet">
            <div className="sheet-handle" aria-hidden="true" />
            {document.querySelector('[data-inbox="on"]') && (
              <a className="sidebar-nav-btn" href="/inbox/">승인함 열기</a>
            )}
            <div className="drawer-header">
              <h3 id="mobile-sheet-title">관제 메뉴 및 제어</h3>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setSheetOpen(false)}
              >
                닫기
              </button>
            </div>
            <div className="sheet-body">
              <div className="sheet-section">
                <div className="sidebar-card-title">
                  화면 테마 ({theme.resolved === "light" ? "라이트" : "다크"})
                </div>
                <ThemeSwitcher theme={theme} />
              </div>

              <div className="sheet-section">
                <div className="sidebar-card-title">추가 탭</div>
                <div className="sheet-tab-grid">
                  {secondaryItems.map((item) => (
                    <button
                      key={item.id}
                      id={`tab-${item.id}`}
                      type="button"
                      role="tab"
                      className={`btn btn-touch${activeTab === item.id ? " btn-primary" : ""}`}
                      aria-selected={activeTab === item.id}
                      aria-controls={`panel-${item.id}`}
                      onClick={() => {
                        onSelectTab(item.id);
                        setSheetOpen(false);
                      }}
                    >
                      <span>{item.label}</span>
                      {item.badge !== undefined && (
                        <span className="tab-badge">{item.badge}</span>
                      )}
                    </button>
                  ))}
                </div>
              </div>

              <div className="sheet-section">
                <div className="sidebar-card-title">자동 새로고침</div>
                <div className="sidebar-refresh-row">
                  <label htmlFor="auto-refresh-select">주기</label>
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
                </div>
              </div>

              <div className="sheet-section">
                <button
                  id="btn-live"
                  type="button"
                  className="btn btn-primary btn-touch btn-block"
                  disabled={loading}
                  onClick={() => {
                    onLiveProbe();
                    setSheetOpen(false);
                  }}
                >
                  {liveProbing ? "라이브 점검 중..." : "전체 라이브 점검 실행"}
                </button>
              </div>

              <div className="sheet-section">
                <div className="sidebar-meta-list mono">
                  <div>
                    v{runtime?.server_version ?? "—"} · {runtime?.deployment ?? "—"}
                  </div>
                  <div>최근 확인: {formatDateTime(status?.checked_at)}</div>
                </div>
                <div className="mt-xs">
                  <a className="btn btn-sm btn-ghost" href="/status/legacy">
                    기존 Legacy 화면 열기
                  </a>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
