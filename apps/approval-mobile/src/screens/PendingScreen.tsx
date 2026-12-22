import React, { useEffect, useRef } from "react";
import {
  FlatList,
  Pressable,
  RefreshControl,
  StyleSheet,
  Text,
  View,
} from "react-native";

import { ApprovalCard } from "../components/ApprovalCard";
import { AppPalette } from "../theme/colors";
import { ApprovalDecision, ApprovalRecord } from "../types/approval";

interface PendingScreenProps {
  configured: boolean;
  items: ApprovalRecord[];
  nowMs: number;
  refreshing: boolean;
  palette: AppPalette;
  focusedApprovalId: string | null;
  pendingDecisions: Record<string, ApprovalDecision | undefined>;
  banner: { kind: "info" | "error"; text: string } | null;
  onDismissBanner: () => void;
  onRefresh: () => void;
  onDecide: (record: ApprovalRecord, decision: ApprovalDecision) => void;
  onOpenSettings: () => void;
}

export function PendingScreen({
  configured,
  items,
  nowMs,
  refreshing,
  palette,
  focusedApprovalId,
  pendingDecisions,
  banner,
  onDismissBanner,
  onRefresh,
  onDecide,
  onOpenSettings,
}: PendingScreenProps): React.JSX.Element {
  const listRef = useRef<FlatList<ApprovalRecord>>(null);

  useEffect(() => {
    if (!focusedApprovalId) {
      return;
    }
    const index = items.findIndex((item) => item.id === focusedApprovalId);
    if (index >= 0) {
      listRef.current?.scrollToIndex({ index, animated: true, viewPosition: 0.2 });
    }
  }, [focusedApprovalId, items]);

  if (!configured) {
    return (
      <View style={styles.emptyContainer}>
        <Text style={[styles.emptyTitle, { color: palette.text }]}>
          Relay 서버 설정이 필요합니다
        </Text>
        <Text style={[styles.emptySubtitle, { color: palette.muted }]}>
          설정 탭에서 KnowGate Relay URL과 Bearer 토큰을 저장하면 대기 중인 승인 요청이 표시됩니다.
        </Text>
        <Pressable
          accessibilityRole="button"
          onPress={onOpenSettings}
          style={[styles.ctaButton, { backgroundColor: palette.primary }]}
        >
          <Text style={[styles.ctaText, { color: palette.primaryText }]}>설정으로 이동</Text>
        </Pressable>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      {banner ? (
        <Pressable
          onPress={onDismissBanner}
          style={[
            styles.banner,
            {
              backgroundColor: banner.kind === "error" ? palette.dangerBg : palette.okBg,
              borderColor: banner.kind === "error" ? palette.dangerBorder : palette.border,
            },
          ]}
        >
          <Text
            style={[
              styles.bannerText,
              { color: banner.kind === "error" ? palette.dangerText : palette.okText },
            ]}
          >
            {banner.text}
          </Text>
        </Pressable>
      ) : null}

      <FlatList
        ref={listRef}
        data={items}
        keyExtractor={(item) => item.id}
        contentContainerStyle={
          items.length === 0 ? styles.emptyListContent : styles.listContent
        }
        onScrollToIndexFailed={() => {
          // Safe fallback if list layout has not measured off-screen rows yet.
        }}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={onRefresh}
            tintColor={palette.muted}
          />
        }
        renderItem={({ item }) => (
          <ApprovalCard
            record={item}
            nowMs={nowMs}
            palette={palette}
            isFocused={item.id === focusedApprovalId}
            pendingDecision={pendingDecisions[item.id] ?? null}
            onDecide={onDecide}
          />
        )}
        ListEmptyComponent={
          <View style={styles.emptyContainer}>
            <Text style={[styles.emptyTitle, { color: palette.text }]}>
              대기 중인 승인 요청이 없습니다
            </Text>
            <Text style={[styles.emptySubtitle, { color: palette.muted }]}>
              새 요청이 들어오면 자동으로 갱신됩니다. 아래로 당겨 즉시 새로고침할 수 있습니다.
            </Text>
          </View>
        }
      />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
  },
  listContent: {
    padding: 16,
  },
  emptyListContent: {
    flexGrow: 1,
    justifyContent: "center",
    padding: 24,
  },
  emptyContainer: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 28,
  },
  emptyTitle: {
    fontSize: 17,
    fontWeight: "700",
    marginBottom: 8,
    textAlign: "center",
  },
  emptySubtitle: {
    fontSize: 14,
    lineHeight: 20,
    textAlign: "center",
    marginBottom: 20,
  },
  ctaButton: {
    paddingHorizontal: 20,
    paddingVertical: 12,
    borderRadius: 10,
  },
  ctaText: {
    fontSize: 14,
    fontWeight: "700",
  },
  banner: {
    marginHorizontal: 16,
    marginTop: 12,
    paddingHorizontal: 14,
    paddingVertical: 10,
    borderRadius: 10,
    borderWidth: 1,
  },
  bannerText: {
    fontSize: 13,
    fontWeight: "600",
  },
});
