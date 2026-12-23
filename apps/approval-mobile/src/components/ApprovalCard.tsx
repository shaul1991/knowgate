import React from "react";
import { ActivityIndicator, Pressable, StyleSheet, Text, View } from "react-native";

import { AppPalette } from "../theme/colors";
import { ApprovalDecision, ApprovalRecord } from "../types/approval";
import { formatCountdown, getRemainingSeconds } from "../utils/countdown";

interface ApprovalCardProps {
  record: ApprovalRecord;
  nowMs: number;
  palette: AppPalette;
  isFocused: boolean;
  pendingDecision: ApprovalDecision | null;
  onDecide: (record: ApprovalRecord, decision: ApprovalDecision) => void;
}

export function ApprovalCard({
  record,
  nowMs,
  palette,
  isFocused,
  pendingDecision,
  onDecide,
}: ApprovalCardProps): React.JSX.Element {
  const remaining = getRemainingSeconds(record.expires_at, nowMs);
  const urgent = remaining <= 20;
  const busy = pendingDecision !== null;
  const disabled = busy || remaining === 0;

  const isBrowser = record.mode === "browser";
  const modeBg = isBrowser ? palette.browserBg : palette.cliBg;
  const modeText = isBrowser ? palette.browserText : palette.cliText;

  return (
    <View
      style={[
        styles.card,
        {
          backgroundColor: palette.surface,
          borderColor: isFocused ? palette.focusBorder : palette.border,
          borderWidth: isFocused ? 2 : 1,
        },
      ]}
    >
      <View style={styles.topRow}>
        <View style={[styles.modeBadge, { backgroundColor: modeBg }]}>
          <Text style={[styles.modeBadgeText, { color: modeText }]}>
            {isBrowser ? "BROWSER" : "CLI"}
          </Text>
        </View>
        <View
          style={[
            styles.countdownBadge,
            { backgroundColor: urgent ? palette.dangerBg : palette.warnBg },
          ]}
        >
          <Text
            style={[
              styles.countdownText,
              { color: urgent ? palette.dangerText : palette.warnText },
            ]}
          >
            {formatCountdown(remaining)}
          </Text>
        </View>
      </View>

      <Text style={[styles.itemName, { color: palette.text }]}>{record.item_name}</Text>

      <View style={styles.metaTable}>
        <MetaRow label="대상" value={record.target} palette={palette} />
        <MetaRow label="요청자" value={record.requester} palette={palette} />
        {record.reason.trim().length > 0 ? (
          <MetaRow label="사유" value={record.reason} palette={palette} />
        ) : null}
      </View>

      <View style={styles.actions}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={`1회 허용: ${record.item_name}`}
          disabled={disabled}
          onPress={() => onDecide(record, "approved_once")}
          style={({ pressed }) => [
            styles.button,
            {
              backgroundColor: palette.primary,
              opacity: disabled ? 0.5 : pressed ? 0.85 : 1,
            },
          ]}
        >
          {pendingDecision === "approved_once" ? (
            <ActivityIndicator size="small" color={palette.primaryText} />
          ) : (
            <Text style={[styles.buttonText, { color: palette.primaryText }]}>1회 허용</Text>
          )}
        </Pressable>

        {record.allow_10m !== false && (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={`10분 허용: ${record.item_name}`}
            disabled={disabled}
            onPress={() => onDecide(record, "approved_10m")}
            style={({ pressed }) => [
              styles.button,
              {
                backgroundColor: palette.accent,
                opacity: disabled ? 0.5 : pressed ? 0.85 : 1,
              },
            ]}
          >
            {pendingDecision === "approved_10m" ? (
              <ActivityIndicator size="small" color={palette.accentText} />
            ) : (
              <Text style={[styles.buttonText, { color: palette.accentText }]}>10분 허용</Text>
            )}
          </Pressable>
        )}

        <Pressable
          accessibilityRole="button"
          accessibilityLabel={`거부: ${record.item_name}`}
          disabled={disabled}
          onPress={() => onDecide(record, "denied")}
          style={({ pressed }) => [
            styles.button,
            styles.denyButton,
            {
              backgroundColor: palette.dangerBg,
              borderColor: palette.dangerBorder,
              opacity: disabled ? 0.5 : pressed ? 0.85 : 1,
            },
          ]}
        >
          {pendingDecision === "denied" ? (
            <ActivityIndicator size="small" color={palette.dangerText} />
          ) : (
            <Text style={[styles.buttonText, { color: palette.dangerText }]}>거부</Text>
          )}
        </Pressable>
      </View>
    </View>
  );
}

function MetaRow({
  label,
  value,
  palette,
}: {
  label: string;
  value: string;
  palette: AppPalette;
}): React.JSX.Element {
  return (
    <View style={styles.metaRow}>
      <Text style={[styles.metaLabel, { color: palette.muted }]}>{label}</Text>
      <Text style={[styles.metaValue, { color: palette.text }]} numberOfLines={3}>
        {value}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    borderRadius: 14,
    padding: 16,
    marginBottom: 12,
  },
  topRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    marginBottom: 10,
  },
  modeBadge: {
    paddingHorizontal: 9,
    paddingVertical: 3,
    borderRadius: 6,
  },
  modeBadgeText: {
    fontSize: 11,
    fontWeight: "700",
    letterSpacing: 0.5,
  },
  countdownBadge: {
    paddingHorizontal: 10,
    paddingVertical: 3,
    borderRadius: 999,
  },
  countdownText: {
    fontSize: 12,
    fontWeight: "700",
    fontVariant: ["tabular-nums"],
  },
  itemName: {
    fontSize: 18,
    fontWeight: "700",
    marginBottom: 12,
  },
  metaTable: {
    gap: 6,
    marginBottom: 16,
  },
  metaRow: {
    flexDirection: "row",
    gap: 10,
  },
  metaLabel: {
    width: 48,
    fontSize: 13,
    fontWeight: "500",
  },
  metaValue: {
    flex: 1,
    fontSize: 13,
    fontWeight: "600",
  },
  actions: {
    flexDirection: "row",
    gap: 8,
  },
  button: {
    flex: 1,
    minHeight: 46,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 8,
  },
  denyButton: {
    borderWidth: 1,
  },
  buttonText: {
    fontSize: 14,
    fontWeight: "700",
  },
});
