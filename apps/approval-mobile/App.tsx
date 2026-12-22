import { StatusBar } from "expo-status-bar";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  AppState,
  Pressable,
  StyleSheet,
  Text,
  useColorScheme,
  View,
} from "react-native";
import { SafeAreaProvider, SafeAreaView } from "react-native-safe-area-context";

import {
  ApprovalApiError,
  createApprovalClient,
  resolveAllowInsecureDevHttp,
} from "./src/api/approvalClient";
import {
  configureAndroidNotificationChannels,
  configureForegroundNotifications,
  subscribeToNotificationTaps,
} from "./src/notifications/pushService";
import { HistoryScreen } from "./src/screens/HistoryScreen";
import { PendingScreen } from "./src/screens/PendingScreen";
import { SettingsScreen } from "./src/screens/SettingsScreen";
import { authorizeDecision, authorizeDisableBiometricLock } from "./src/security/biometricGate";
import {
  AppConfig,
  DEFAULT_APP_CONFIG,
  loadAppConfig,
  saveAppConfig,
  saveBiometricRequired,
  saveRegisteredDeviceId,
} from "./src/storage/secureConfig";
import { getPalette } from "./src/theme/colors";
import { ApprovalDecision, ApprovalRecord } from "./src/types/approval";
import { applyApprovalUpdate, getRemainingSeconds, isRecordPending } from "./src/utils/countdown";

type TabId = "pending" | "history" | "settings";

const FOREGROUND_POLL_MS = 5_000;

configureForegroundNotifications();

export default function App(): React.JSX.Element {
  return (
    <SafeAreaProvider>
      <ApprovalAppRoot />
    </SafeAreaProvider>
  );
}

function ApprovalAppRoot(): React.JSX.Element {
  const colorScheme = useColorScheme();
  const palette = getPalette(colorScheme);

  const [booting, setBooting] = useState(true);
  const [activeTab, setActiveTab] = useState<TabId>("pending");
  const [config, setConfig] = useState<AppConfig>(DEFAULT_APP_CONFIG);
  const [records, setRecords] = useState<ApprovalRecord[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [focusedApprovalId, setFocusedApprovalId] = useState<string | null>(null);
  const [pendingDecisions, setPendingDecisions] = useState<
    Record<string, ApprovalDecision | undefined>
  >({});
  const [banner, setBanner] = useState<{ kind: "info" | "error"; text: string } | null>(null);

  const appStateRef = useRef(AppState.currentState);
  const inFlightDecisionsRef = useRef<Set<string>>(new Set());
  const fetchSeqRef = useRef(0);

  const configured = Boolean(config.serverBaseUrl && config.bearerToken);
  const effectiveAllowDevHttp = resolveAllowInsecureDevHttp(config.allowInsecureDevHttp);

  const client = useMemo(() => {
    if (!configured) {
      return null;
    }
    try {
      return createApprovalClient({
        baseUrl: config.serverBaseUrl,
        bearerToken: config.bearerToken,
        allowInsecureDevHttp: effectiveAllowDevHttp,
      });
    } catch {
      return null;
    }
  }, [configured, config.serverBaseUrl, config.bearerToken, effectiveAllowDevHttp]);

  const fetchApprovals = useCallback(
    async (manual = false) => {
      if (!client) {
        return;
      }
      const seq = ++fetchSeqRef.current;
      if (manual) {
        setRefreshing(true);
      }
      try {
        const response = await client.listApprovals({ limit: 100 });
        if (seq !== fetchSeqRef.current) {
          return;
        }
        setRecords(response.items);
        setNowMs(Date.now());
        if (manual) {
          setBanner(null);
        }
      } catch (err) {
        if (seq !== fetchSeqRef.current) {
          return;
        }
        const message =
          err instanceof ApprovalApiError
            ? err.message
            : "승인 목록을 불러오지 못했습니다.";
        setBanner({ kind: "error", text: message });
      } finally {
        if (manual) {
          setRefreshing(false);
        }
      }
    },
    [client],
  );

  const fetchApprovalsRef = useRef(fetchApprovals);
  useEffect(() => {
    fetchApprovalsRef.current = fetchApprovals;
  }, [fetchApprovals]);

  // Initial config boot + Android notification channel setup.
  useEffect(() => {
    let mounted = true;
    void configureAndroidNotificationChannels().catch(() => {
      // Non-fatal on unsupported platforms.
    });
    void loadAppConfig()
      .then((loaded) => {
        if (!mounted) {
          return;
        }
        setConfig(loaded);
        if (!loaded.serverBaseUrl || !loaded.bearerToken) {
          setActiveTab("settings");
        }
      })
      .finally(() => {
        if (mounted) {
          setBooting(false);
        }
      });
    return () => {
      mounted = false;
    };
  }, []);

  // Push notification tap routing — mount once and read latest fetchApprovals from ref.
  useEffect(() => {
    return subscribeToNotificationTaps((target) => {
      setFocusedApprovalId(target.approvalId);
      setActiveTab(target.type === "approval_notice" ? "history" : "pending");
      void fetchApprovalsRef.current(false);
    });
  }, []);

  // Foreground polling + immediate refresh on AppState active.
  useEffect(() => {
    if (!client) {
      return;
    }
    void fetchApprovals(false);

    const interval = setInterval(() => {
      if (appStateRef.current === "active") {
        void fetchApprovals(false);
      }
    }, FOREGROUND_POLL_MS);

    const subscription = AppState.addEventListener("change", (nextState) => {
      const wasBackground = appStateRef.current !== "active";
      appStateRef.current = nextState;
      if (wasBackground && nextState === "active") {
        void fetchApprovals(false);
      }
    });

    return () => {
      clearInterval(interval);
      subscription.remove();
    };
  }, [client, fetchApprovals]);

  const pendingItems = useMemo(
    () =>
      records
        .filter((record) => isRecordPending(record, nowMs))
        .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at)),
    [records, nowMs],
  );

  const pendingItemsRef = useRef<ApprovalRecord[]>(pendingItems);
  pendingItemsRef.current = pendingItems;
  const hasPending = pendingItems.length > 0;

  // Stable 1-second live countdown tick while pending approvals exist.
  useEffect(() => {
    if (!hasPending) {
      return;
    }
    const timer = setInterval(() => {
      const nextNow = Date.now();
      setNowMs(nextNow);
      const justExpired = pendingItemsRef.current.some(
        (item) => getRemainingSeconds(item.expires_at, nextNow) === 0,
      );
      if (justExpired) {
        void fetchApprovalsRef.current(false);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [hasPending]);

  const handleDecide = useCallback(
    async (record: ApprovalRecord, decision: ApprovalDecision) => {
      if (!client) {
        setActiveTab("settings");
        return;
      }

      // Synchronous double-tap / multi-button race guard.
      if (inFlightDecisionsRef.current.has(record.id)) {
        return;
      }
      inFlightDecisionsRef.current.add(record.id);

      setPendingDecisions((prev) => ({ ...prev, [record.id]: decision }));
      setBanner(null);

      try {
        const gate = await authorizeDecision({
          decision,
          biometricRequired: config.biometricRequired,
          itemName: record.item_name,
        });
        if (!gate.allowed) {
          setBanner({ kind: "error", text: gate.message });
          return;
        }

        const updated = await client.decideApproval(record.id, decision, "mobile_app");
        fetchSeqRef.current += 1;
        setRecords((prev) => applyApprovalUpdate(prev, updated));
        if (focusedApprovalId === record.id) {
          setFocusedApprovalId(null);
        }

        const label =
          decision === "approved_once"
            ? "1회 허용"
            : decision === "approved_10m"
              ? "10분 허용"
              : "거부";
        setBanner({ kind: "info", text: `${record.item_name}: ${label} 처리되었습니다.` });
      } catch (err) {
        if (err instanceof ApprovalApiError) {
          if (err.code === "ALREADY_DECIDED" || err.code === "EXPIRED") {
            if (err.approval) {
              fetchSeqRef.current += 1;
              setRecords((prev) => applyApprovalUpdate(prev, err.approval!));
            } else {
              void fetchApprovalsRef.current(false);
            }
            if (focusedApprovalId === record.id) {
              setFocusedApprovalId(null);
            }
          }
          setBanner({ kind: "error", text: err.message });
        } else {
          setBanner({ kind: "error", text: "승인 결정 전송 중 오류가 발생했습니다." });
        }
      } finally {
        inFlightDecisionsRef.current.delete(record.id);
        setPendingDecisions((prev) => {
          const next = { ...prev };
          delete next[record.id];
          return next;
        });
      }
    },
    [client, config.biometricRequired, focusedApprovalId],
  );

  const handleSaveConfig = useCallback(async (next: AppConfig) => {
    const sanitized: AppConfig = {
      ...next,
      allowInsecureDevHttp: resolveAllowInsecureDevHttp(next.allowInsecureDevHttp),
    };
    await saveAppConfig(sanitized);
    setConfig(sanitized);
  }, []);

  const handleUpdateDeviceId = useCallback(async (deviceId: string | null) => {
    await saveRegisteredDeviceId(deviceId);
    setConfig((prev) => ({ ...prev, registeredDeviceId: deviceId }));
  }, []);

  const handleToggleBiometric = useCallback(
    async (required: boolean): Promise<{ updated: boolean; message?: string }> => {
      if (config.biometricRequired && !required) {
        const gate = await authorizeDisableBiometricLock();
        if (!gate.allowed) {
          return { updated: false, message: gate.message };
        }
      }
      await saveBiometricRequired(required);
      setConfig((prev) => ({ ...prev, biometricRequired: required }));
      return { updated: true };
    },
    [config.biometricRequired],
  );

  if (booting) {
    return (
      <SafeAreaView style={[styles.safe, styles.centered, { backgroundColor: palette.bg }]}>
        <ActivityIndicator size="large" color={palette.primary} />
      </SafeAreaView>
    );
  }

  const title =
    activeTab === "pending"
      ? "Pending Approvals"
      : activeTab === "history"
        ? "History & Audit"
        : "Settings";

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: palette.bg }]} edges={["top", "bottom"]}>
      <StatusBar style={colorScheme === "dark" ? "light" : "dark"} />

      <View
        style={[
          styles.header,
          { backgroundColor: palette.surface, borderBottomColor: palette.border },
        ]}
      >
        <Text style={[styles.headerTitle, { color: palette.text }]}>{title}</Text>
        {activeTab === "pending" && pendingItems.length > 0 ? (
          <View style={[styles.countPill, { backgroundColor: palette.warnBg }]}>
            <Text style={[styles.countPillText, { color: palette.warnText }]}>
              {pendingItems.length}건 대기
            </Text>
          </View>
        ) : null}
      </View>

      <View style={styles.body}>
        {activeTab === "pending" ? (
          <PendingScreen
            configured={Boolean(client)}
            items={pendingItems}
            nowMs={nowMs}
            refreshing={refreshing}
            palette={palette}
            focusedApprovalId={focusedApprovalId}
            pendingDecisions={pendingDecisions}
            banner={banner}
            onDismissBanner={() => setBanner(null)}
            onRefresh={() => void fetchApprovals(true)}
            onDecide={(record, decision) => void handleDecide(record, decision)}
            onOpenSettings={() => setActiveTab("settings")}
          />
        ) : activeTab === "history" ? (
          <HistoryScreen
            configured={Boolean(client)}
            records={records}
            nowMs={nowMs}
            refreshing={refreshing}
            palette={palette}
            focusedApprovalId={focusedApprovalId}
            onRefresh={() => void fetchApprovals(true)}
          />
        ) : (
          <SettingsScreen
            config={config}
            palette={palette}
            onSaveConfig={handleSaveConfig}
            onUpdateDeviceId={handleUpdateDeviceId}
            onToggleBiometric={handleToggleBiometric}
          />
        )}
      </View>

      <View
        style={[
          styles.tabBar,
          { backgroundColor: palette.surface, borderTopColor: palette.border },
        ]}
      >
        <TabButton
          label="Pending"
          badgeCount={pendingItems.length}
          selected={activeTab === "pending"}
          palette={palette}
          onPress={() => setActiveTab("pending")}
        />
        <TabButton
          label="History"
          badgeCount={0}
          selected={activeTab === "history"}
          palette={palette}
          onPress={() => setActiveTab("history")}
        />
        <TabButton
          label="Settings"
          badgeCount={0}
          selected={activeTab === "settings"}
          palette={palette}
          onPress={() => setActiveTab("settings")}
        />
      </View>
    </SafeAreaView>
  );
}

function TabButton({
  label,
  badgeCount,
  selected,
  palette,
  onPress,
}: {
  label: string;
  badgeCount: number;
  selected: boolean;
  palette: ReturnType<typeof getPalette>;
  onPress: () => void;
}): React.JSX.Element {
  return (
    <Pressable
      accessibilityRole="tab"
      accessibilityState={{ selected }}
      onPress={onPress}
      style={styles.tabButton}
    >
      <View style={styles.tabLabelWrap}>
        <Text
          style={[
            styles.tabLabel,
            {
              color: selected ? palette.text : palette.muted,
              fontWeight: selected ? "700" : "500",
            },
          ]}
        >
          {label}
        </Text>
        {badgeCount > 0 ? (
          <View style={[styles.tabBadge, { backgroundColor: palette.accent }]}>
            <Text style={[styles.tabBadgeText, { color: palette.accentText }]}>
              {badgeCount > 99 ? "99+" : String(badgeCount)}
            </Text>
          </View>
        ) : null}
      </View>
      <View
        style={[
          styles.tabIndicator,
          { backgroundColor: selected ? palette.primary : "transparent" },
        ]}
      />
    </Pressable>
  );
}

const styles = StyleSheet.create({
  safe: {
    flex: 1,
  },
  centered: {
    alignItems: "center",
    justifyContent: "center",
  },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  headerTitle: {
    fontSize: 19,
    fontWeight: "700",
  },
  countPill: {
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
  },
  countPillText: {
    fontSize: 12,
    fontWeight: "700",
  },
  body: {
    flex: 1,
  },
  tabBar: {
    flexDirection: "row",
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  tabButton: {
    flex: 1,
    alignItems: "center",
    paddingTop: 10,
    paddingBottom: 8,
  },
  tabLabelWrap: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  tabLabel: {
    fontSize: 13,
  },
  tabBadge: {
    minWidth: 18,
    height: 18,
    borderRadius: 9,
    paddingHorizontal: 5,
    alignItems: "center",
    justifyContent: "center",
  },
  tabBadgeText: {
    fontSize: 11,
    fontWeight: "700",
  },
  tabIndicator: {
    marginTop: 6,
    width: 28,
    height: 3,
    borderRadius: 999,
  },
});
