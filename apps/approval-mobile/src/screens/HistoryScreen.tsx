import React, { useMemo, useState } from "react";
import {
  FlatList,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from "react-native";

import { HistoryRow } from "../components/HistoryRow";
import { AppPalette } from "../theme/colors";
import { ApprovalRecord, HistoryFilter } from "../types/approval";
import { filterHistoryRecords } from "../utils/countdown";

interface HistoryScreenProps {
  configured: boolean;
  records: ApprovalRecord[];
  nowMs: number;
  refreshing: boolean;
  palette: AppPalette;
  focusedApprovalId: string | null;
  onRefresh: () => void;
}

const FILTERS: { id: HistoryFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "approved", label: "Approved" },
  { id: "denied", label: "Denied" },
  { id: "expired", label: "Expired" },
  { id: "notice", label: "Notice" },
];

export function HistoryScreen({
  configured,
  records,
  nowMs,
  refreshing,
  palette,
  focusedApprovalId,
  onRefresh,
}: HistoryScreenProps): React.JSX.Element {
  const [filter, setFilter] = useState<HistoryFilter>("all");

  const filtered = useMemo(
    () => filterHistoryRecords(records, filter, nowMs),
    [records, filter, nowMs],
  );

  if (!configured) {
    return (
      <View style={styles.emptyContainer}>
        <Text style={[styles.emptyText, { color: palette.muted }]}>
          설정 탭에서 Relay 서버와 토큰을 먼저 연결하세요.
        </Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <View style={[styles.filterBar, { borderBottomColor: palette.border }]}>
        <ScrollView
          horizontal
          showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.filterContent}
        >
          {FILTERS.map((chip) => {
            const selected = chip.id === filter;
            return (
              <Pressable
                key={chip.id}
                accessibilityRole="button"
                accessibilityState={{ selected }}
                onPress={() => setFilter(chip.id)}
                style={[
                  styles.chip,
                  {
                    backgroundColor: selected ? palette.primary : palette.surface,
                    borderColor: selected ? palette.primary : palette.border,
                  },
                ]}
              >
                <Text
                  style={[
                    styles.chipText,
                    { color: selected ? palette.primaryText : palette.muted },
                  ]}
                >
                  {chip.label}
                </Text>
              </Pressable>
            );
          })}
        </ScrollView>
      </View>

      <FlatList
        data={filtered}
        keyExtractor={(item) => item.id}
        contentContainerStyle={filtered.length === 0 ? styles.emptyList : undefined}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={onRefresh}
            tintColor={palette.muted}
          />
        }
        renderItem={({ item }) => (
          <HistoryRow
            record={item}
            nowMs={nowMs}
            palette={palette}
            isFocused={item.id === focusedApprovalId}
          />
        )}
        ListEmptyComponent={
          <View style={styles.emptyContainer}>
            <Text style={[styles.emptyText, { color: palette.muted }]}>
              표시할 승인·감사 이력이 없습니다.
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
  filterBar: {
    borderBottomWidth: StyleSheet.hairlineWidth,
    paddingVertical: 10,
  },
  filterContent: {
    paddingHorizontal: 16,
    gap: 8,
  },
  chip: {
    paddingHorizontal: 13,
    paddingVertical: 6,
    borderRadius: 999,
    borderWidth: 1,
  },
  chipText: {
    fontSize: 13,
    fontWeight: "600",
  },
  emptyList: {
    flexGrow: 1,
    justifyContent: "center",
  },
  emptyContainer: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    padding: 28,
  },
  emptyText: {
    fontSize: 14,
    textAlign: "center",
  },
});
