import React from "react";
import { StyleSheet, Text, View } from "react-native";

import { AppPalette } from "../theme/colors";
import { ApprovalRecord } from "../types/approval";
import { formatTimestamp, getEffectiveStatus, getStatusLabel } from "../utils/countdown";

interface HistoryRowProps {
  record: ApprovalRecord;
  nowMs: number;
  palette: AppPalette;
  isFocused: boolean;
}

export function HistoryRow({
  record,
  nowMs,
  palette,
  isFocused,
}: HistoryRowProps): React.JSX.Element {
  const status = getEffectiveStatus(record, nowMs);
  const label = getStatusLabel(status);

  let badgeBg = palette.surfaceMuted;
  let badgeText = palette.muted;
  if (status === "approved_once" || status === "approved_10m" || status === "auto_notified") {
    badgeBg = palette.okBg;
    badgeText = palette.okText;
  } else if (status === "denied" || status === "expired") {
    badgeBg = palette.dangerBg;
    badgeText = palette.dangerText;
  }

  return (
    <View
      style={[
        styles.row,
        {
          borderBottomColor: palette.border,
          backgroundColor: isFocused ? palette.surfaceMuted : palette.surface,
        },
      ]}
    >
      <View style={styles.header}>
        <Text style={[styles.itemName, { color: palette.text }]} numberOfLines={1}>
          {record.item_name}
        </Text>
        <View style={[styles.statusBadge, { backgroundColor: badgeBg }]}>
          <Text style={[styles.statusText, { color: badgeText }]}>{label}</Text>
        </View>
      </View>

      <Text style={[styles.targetLine, { color: palette.muted }]} numberOfLines={1}>
        {record.mode.toUpperCase()} · {record.requester} → {record.target}
      </Text>

      {record.reason.trim().length > 0 ? (
        <Text style={[styles.reason, { color: palette.text }]} numberOfLines={2}>
          {record.reason}
        </Text>
      ) : null}

      <View style={styles.footer}>
        <Text style={[styles.meta, { color: palette.muted }]}>
          {formatTimestamp(record.decided_at ?? record.created_at)}
        </Text>
        {record.decided_by_channel ? (
          <Text style={[styles.meta, { color: palette.muted }]}>{record.decided_by_channel}</Text>
        ) : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  row: {
    paddingHorizontal: 16,
    paddingVertical: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 10,
    marginBottom: 4,
  },
  itemName: {
    flex: 1,
    fontSize: 15,
    fontWeight: "700",
  },
  statusBadge: {
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 999,
  },
  statusText: {
    fontSize: 11,
    fontWeight: "700",
  },
  targetLine: {
    fontSize: 13,
    marginBottom: 4,
  },
  reason: {
    fontSize: 13,
    marginBottom: 6,
  },
  footer: {
    flexDirection: "row",
    justifyContent: "space-between",
  },
  meta: {
    fontSize: 12,
    fontVariant: ["tabular-nums"],
  },
});
