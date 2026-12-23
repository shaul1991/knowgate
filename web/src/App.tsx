import { WeeklyTab, weeklyEnabled } from "./tabs/WeeklyTab";
import { Component, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { fetchInstructions, fetchStatus } from "./api/client";
import { DesktopShell, type NavItem } from "./components/DesktopShell";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { InstructionNotice } from "./components/InstructionNotice";
import { MobileShell } from "./components/MobileShell";
import { ShortcutModal } from "./components/ShortcutModal";
import { TelemetryHud } from "./components/TelemetryHud";
import { useAutoRefresh } from "./hooks/useAutoRefresh";
import { useKeyboardShortcuts } from "./hooks/useKeyboardShortcuts";
import { useTheme } from "./hooks/useTheme";
import { useViewportMode } from "./hooks/useViewportMode";
import { ActivityTab } from "./tabs/ActivityTab";
import { ClientsTab } from "./tabs/ClientsTab";
import { DatabaseTab } from "./tabs/DatabaseTab";
import { OverviewTab } from "./tabs/OverviewTab";
import { RulesTab } from "./tabs/RulesTab";
import { UsageTab } from "./tabs/UsageTab";
import type {
  InspectorSubject,
  InstructionDevice,
  StatusApiResponse,
  TabId,
} from "./types/status";

const VALID_TABS: TabId[] = ["overview", "clients", "activity", "usage", "database", "rules"];
if (weeklyEnabled) VALID_TABS.push("weekly");

function readInitialTab(): TabId {
  const hash = window.location.hash.replace(/^#/, "").trim().toLowerCase();
  return VALID_TABS.includes(hash as TabId) ? (hash as TabId) : "overview";
}

class ConsoleErrorBoundary extends Component<
  { children: ReactNode },
  { hasError: boolean; message: string }
> {
  state = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message || "예기치 않은 렌더링 오류" };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="console-shell">
          <div className="alert-banner" role="alert">
            <span>대시보드 렌더링 중 오류가 발생했습니다: {this.state.message}</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => window.location.reload()}
            >
              페이지 다시 로드
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function StatusConsole({
  orchestrationEnabled,
  instructionsEnabled,
}: {
  orchestrationEnabled: boolean;
  instructionsEnabled: boolean;
}) {
  const layout = useViewportMode();
  const theme = useTheme();
  const [activeTab, setActiveTab] = useState<TabId>(readInitialTab);
  const [status, setStatus] = useState<StatusApiResponse | null>(null);
  const [instructions, setInstructions] = useState<InstructionDevice[] | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [liveProbing, setLiveProbing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [refreshSeq, setRefreshSeq] = useState<number>(0);

  const [activityErrorsOnly, setActivityErrorsOnly] = useState<boolean>(false);
  const [inspector, setInspector] = useState<InspectorSubject | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState<boolean>(false);

  const selectTab = useCallback((next: TabId) => {
    setActiveTab(next);
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, "", `#${next}`);
    }
  }, []);

  useEffect(() => {
    const onHashChange = () => setActiveTab(readInitialTab());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadStatus = useCallback(
    async (live = false) => {
      setLoading(true);
      setLiveProbing(live);
      setError(null);
      try {
        const [statusRes, instrRes] = await Promise.all([
          fetchStatus(live),
          instructionsEnabled
            ? fetchInstructions().catch(() => null)
            : Promise.resolve(null),
        ]);
        setStatus(statusRes);
        if (instrRes) {
          setInstructions(instrRes.devices);
        }
        setRefreshSeq((n) => n + 1);
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : "상태 조회 실패");
      } finally {
        setLoading(false);
        setLiveProbing(false);
      }
    },
    [instructionsEnabled],
  );

  useEffect(() => {
    void loadStatus(false);
  }, [loadStatus]);

  const autoRefresh = useAutoRefresh(() => {
    void loadStatus(false);
  }, loading);

  const handleManualRefresh = useCallback(() => {
    autoRefresh.resetCountdown();
    void loadStatus(false);
  }, [autoRefresh, loadStatus]);

  const handleLiveProbe = useCallback(() => {
    autoRefresh.resetCountdown();
    void loadStatus(true);
  }, [autoRefresh, loadStatus]);

  const shortcutActions = useMemo(
    () => ({
      onSelectTab: selectTab,
      onRefresh: handleManualRefresh,
      onCycleTheme: theme.cycleTheme,
      onToggleHelp: () => setShortcutsOpen((prev) => !prev),
      onEscape: () => {
        if (inspector) {
          setInspector(null);
        } else if (shortcutsOpen) {
          setShortcutsOpen(false);
        }
      },
    }),
    [selectTab, handleManualRefresh, theme.cycleTheme, inspector, shortcutsOpen],
  );

  useKeyboardShortcuts(shortcutActions);

  const handleHudJump = useCallback(
    (tab: TabId, opts?: { errorsOnly?: boolean }) => {
      if (tab === "activity" && opts?.errorsOnly !== undefined) {
        setActivityErrorsOnly(opts.errorsOnly);
      }
      selectTab(tab);
    },
    [selectTab],
  );

  const clientsCount = status?.activity.clients_7d.length ?? 0;
  const recentEventsCount = status?.activity.recent_events.length ?? 0;
  const recentErrorsCount = (status?.activity.recent_events ?? []).filter(
    (e) => e.status !== "ok",
  ).length;
  const workspacesCount = status?.database.workspaces.length ?? 0;
  const rulesEnabledCount = status?.rules_summary.enabled ?? 0;

  const navItems: NavItem[] = useMemo(
    () => [
      { id: "overview", label: "개요", shortLabel: "개요", shortcut: "1" },
      { id: "clients", label: "기기·세션", shortLabel: "기기", shortcut: "2", badge: clientsCount },
      {
        id: "activity",
        label: "호출 내역",
        shortLabel: "호출",
        shortcut: "3",
        badge: recentErrorsCount > 0 ? `${recentErrorsCount}!` : recentEventsCount,
        alert: recentErrorsCount > 0,
      },
      { id: "usage", label: "사용량", shortLabel: "사용량", shortcut: "4" },
      { id: "database", label: "DB·인덱스", shortLabel: "DB", shortcut: "5", badge: workspacesCount },
      { id: "rules", label: "운영 규칙", shortLabel: "규칙", shortcut: "6", badge: rulesEnabledCount },
      ...(weeklyEnabled ? [{ id: "weekly" as const, label: "주간 리포트", shortLabel: "주간", shortcut: "7" }] : []),
    ],
    [clientsCount, recentErrorsCount, recentEventsCount, workspacesCount, rulesEnabledCount],
  );

  const workspaceBody = (
    <>
      {error && (
        <div id="error-box" className="alert-banner" role="alert">
          <span>상태 조회 오류: {error}</span>
          <button type="button" className="btn btn-sm" onClick={handleManualRefresh}>
            다시 시도
          </button>
        </div>
      )}

      <InstructionNotice devices={instructions} />

      <TelemetryHud status={status} layout={layout} onJump={handleHudJump} />

      <main>
        {!status && loading ? (
          <div className="empty-state mt-sm">KnowGate 상태를 불러오는 중입니다...</div>
        ) : (
          <>
            {activeTab === "overview" && status && <OverviewTab status={status} />}
            {activeTab === "clients" && status && <ClientsTab status={status} layout={layout} />}
            {activeTab === "activity" && status && (
              <ActivityTab
                status={status}
                layout={layout}
                errorsOnly={activityErrorsOnly}
                onChangeErrorsOnly={setActivityErrorsOnly}
                selected={inspector}
                onInspect={setInspector}
              />
            )}
            {activeTab === "usage" && (
              <UsageTab
                orchestrationEnabled={orchestrationEnabled}
                layout={layout}
                refreshSeq={refreshSeq}
              />
            )}
            {weeklyEnabled && activeTab === "weekly" && <WeeklyTab refreshSeq={refreshSeq} />}
            {activeTab === "database" && status && <DatabaseTab status={status} layout={layout} />}
            {activeTab === "rules" && (
              <RulesTab
                refreshSeq={refreshSeq}
                onRulesMutated={() => void loadStatus(false)}
              />
            )}
          </>
        )}
      </main>
    </>
  );

  return (
    <ConsoleErrorBoundary>
      {layout === "mobile" ? (
        <MobileShell
          status={status}
          activeTab={activeTab}
          navItems={navItems}
          loading={loading}
          liveProbing={liveProbing}
          autoRefresh={autoRefresh}
          theme={theme}
          onSelectTab={selectTab}
          onRefresh={handleManualRefresh}
          onLiveProbe={handleLiveProbe}
        >
          {workspaceBody}
        </MobileShell>
      ) : (
        <DesktopShell
          status={status}
          activeTab={activeTab}
          navItems={navItems}
          loading={loading}
          liveProbing={liveProbing}
          autoRefresh={autoRefresh}
          theme={theme}
          onSelectTab={selectTab}
          onRefresh={handleManualRefresh}
          onLiveProbe={handleLiveProbe}
          onOpenShortcuts={() => setShortcutsOpen(true)}
        >
          {workspaceBody}
        </DesktopShell>
      )}

      <InspectorDrawer subject={inspector} layout={layout} onClose={() => setInspector(null)} />
      {layout === "desktop" && (
        <ShortcutModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      )}
    </ConsoleErrorBoundary>
  );
}

export default StatusConsole;
