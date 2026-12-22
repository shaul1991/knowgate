import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  AppState,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from "react-native";

import {
  ApprovalApiError,
  createApprovalClient,
  resolveAllowInsecureDevHttp,
  validateRelayBaseUrl,
} from "../api/approvalClient";
import { registerDeviceForPush, unregisterDeviceForPush } from "../notifications/pushService";
import { getBiometricAvailability } from "../security/biometricGate";
import { AppConfig } from "../storage/secureConfig";
import { AppPalette } from "../theme/colors";

interface SettingsScreenProps {
  config: AppConfig;
  palette: AppPalette;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onUpdateDeviceId: (deviceId: string | null) => Promise<void>;
  onToggleBiometric: (required: boolean) => Promise<{ updated: boolean; message?: string }>;
}

interface StatusMessage {
  kind: "ok" | "error";
  text: string;
}

export function SettingsScreen({
  config,
  palette,
  onSaveConfig,
  onUpdateDeviceId,
  onToggleBiometric,
}: SettingsScreenProps): React.JSX.Element {
  const [serverUrl, setServerUrl] = useState(config.serverBaseUrl);
  const [bearerToken, setBearerToken] = useState(config.bearerToken);
  const [allowDevHttp, setAllowDevHttp] = useState(() =>
    resolveAllowInsecureDevHttp(config.allowInsecureDevHttp),
  );
  const [showToken, setShowToken] = useState(false);

  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [pushBusy, setPushBusy] = useState(false);
  const [biometricBusy, setBiometricBusy] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState<StatusMessage | null>(null);
  const [pushStatus, setPushStatus] = useState<StatusMessage | null>(null);
  const [biometricFeedback, setBiometricFeedback] = useState<StatusMessage | null>(null);
  const [biometricStatusText, setBiometricStatusText] = useState<string>("확인 중...");

  const effectiveAllowDevHttp = resolveAllowInsecureDevHttp(allowDevHttp);
  const formBusy = saving || testing || pushBusy;

  useEffect(() => {
    setServerUrl(config.serverBaseUrl);
    setBearerToken(config.bearerToken);
    setAllowDevHttp(resolveAllowInsecureDevHttp(config.allowInsecureDevHttp));
  }, [config.serverBaseUrl, config.bearerToken, config.allowInsecureDevHttp]);

  // Re-mask Bearer token whenever app leaves active foreground (prevents OS switcher snapshots).
  useEffect(() => {
    const subscription = AppState.addEventListener("change", (nextState) => {
      if (nextState !== "active") {
        setShowToken(false);
      }
    });
    return () => subscription.remove();
  }, []);

  useEffect(() => {
    let mounted = true;
    void getBiometricAvailability()
      .then((info) => {
        if (!mounted) {
          return;
        }
        if (info.available) {
          setBiometricStatusText("기기에 생체인증이 등록되어 있습니다.");
        } else if (info.hasHardware) {
          setBiometricStatusText("생체인증 하드웨어는 있으나 등록되지 않았습니다.");
        } else {
          setBiometricStatusText("이 기기에서는 생체인증을 사용할 수 없습니다.");
        }
      })
      .catch(() => {
        if (mounted) {
          setBiometricStatusText("생체인증 상태를 확인하지 못했습니다.");
        }
      });
    return () => {
      mounted = false;
    };
  }, []);

  const urlCheck =
    serverUrl.trim().length > 0
      ? validateRelayBaseUrl(serverUrl, { allowInsecureDevHttp: effectiveAllowDevHttp })
      : null;

  async function handleSave(): Promise<AppConfig | null> {
    const safeAllowDevHttp = resolveAllowInsecureDevHttp(allowDevHttp);
    const check = validateRelayBaseUrl(serverUrl, { allowInsecureDevHttp: safeAllowDevHttp });
    if (!check.ok) {
      setConnectionStatus({ kind: "error", text: check.error });
      return null;
    }
    const trimmedToken = bearerToken.trim();
    if (!trimmedToken) {
      setConnectionStatus({ kind: "error", text: "Bearer 토큰을 입력하세요." });
      return null;
    }

    setSaving(true);
    setConnectionStatus(null);
    try {
      const serverChanged = config.serverBaseUrl !== check.normalizedUrl;
      const next: AppConfig = {
        ...config,
        serverBaseUrl: check.normalizedUrl,
        bearerToken: trimmedToken,
        allowInsecureDevHttp: safeAllowDevHttp,
        registeredDeviceId: serverChanged ? null : config.registeredDeviceId,
      };
      await onSaveConfig(next);
      setServerUrl(check.normalizedUrl);
      setConnectionStatus({ kind: "ok", text: "설정이 SecureStore에 안전하게 저장되었습니다." });
      return next;
    } catch {
      setConnectionStatus({ kind: "error", text: "설정 저장 중 오류가 발생했습니다." });
      return null;
    } finally {
      setSaving(false);
    }
  }

  async function handleTestConnection(): Promise<void> {
    const safeAllowDevHttp = resolveAllowInsecureDevHttp(allowDevHttp);
    const check = validateRelayBaseUrl(serverUrl, { allowInsecureDevHttp: safeAllowDevHttp });
    if (!check.ok) {
      setConnectionStatus({ kind: "error", text: check.error });
      return;
    }
    const trimmedToken = bearerToken.trim();
    if (!trimmedToken) {
      setConnectionStatus({ kind: "error", text: "Bearer 토큰을 입력하세요." });
      return;
    }

    setTesting(true);
    setConnectionStatus(null);
    try {
      const client = createApprovalClient({
        baseUrl: check.normalizedUrl,
        bearerToken: trimmedToken,
        allowInsecureDevHttp: safeAllowDevHttp,
      });
      const result = await client.testConnection();
      setConnectionStatus({
        kind: "ok",
        text: `연결 성공 (대기 중인 요청 ${result.pendingCount}건).`,
      });
    } catch (err) {
      const message =
        err instanceof ApprovalApiError ? err.message : "연결 테스트에 실패했습니다.";
      setConnectionStatus({ kind: "error", text: message });
    } finally {
      setTesting(false);
    }
  }

  async function handleRegisterPush(): Promise<void> {
    const saved = await handleSave();
    if (!saved) {
      return;
    }

    setPushBusy(true);
    setPushStatus(null);
    try {
      const client = createApprovalClient({
        baseUrl: saved.serverBaseUrl,
        bearerToken: saved.bearerToken,
        allowInsecureDevHttp: resolveAllowInsecureDevHttp(saved.allowInsecureDevHttp),
      });
      const device = await registerDeviceForPush(client);
      await onUpdateDeviceId(device.id);
      setPushStatus({
        kind: "ok",
        text: `디바이스 등록 완료 (${device.platform.toUpperCase()} · ${device.token_preview}).`,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Push 등록에 실패했습니다.";
      setPushStatus({ kind: "error", text: message });
    } finally {
      setPushBusy(false);
    }
  }

  async function handleUnregisterPush(): Promise<void> {
    if (!config.registeredDeviceId) {
      return;
    }

    setPushBusy(true);
    setPushStatus(null);
    try {
      const client = createApprovalClient({
        baseUrl: config.serverBaseUrl,
        bearerToken: config.bearerToken,
        allowInsecureDevHttp: resolveAllowInsecureDevHttp(config.allowInsecureDevHttp),
      });
      await unregisterDeviceForPush(client, config.registeredDeviceId);
      await onUpdateDeviceId(null);
      setPushStatus({ kind: "ok", text: "Push 디바이스 등록이 해제되었습니다." });
    } catch (err) {
      if (err instanceof ApprovalApiError && err.status === 404) {
        await onUpdateDeviceId(null);
        setPushStatus({
          kind: "ok",
          text: "서버에 등록 기록이 없어 로컬 디바이스 상태를 초기화했습니다.",
        });
      } else {
        const message = err instanceof Error ? err.message : "Push 해제에 실패했습니다.";
        setPushStatus({ kind: "error", text: message });
      }
    } finally {
      setPushBusy(false);
    }
  }

  async function handleBiometricSwitchChange(nextValue: boolean): Promise<void> {
    if (biometricBusy) {
      return;
    }
    setBiometricBusy(true);
    setBiometricFeedback(null);
    try {
      const result = await onToggleBiometric(nextValue);
      if (!result.updated && result.message) {
        setBiometricFeedback({ kind: "error", text: result.message });
      }
    } catch {
      setBiometricFeedback({
        kind: "error",
        text: "생체인증 설정 변경 중 오류가 발생했습니다.",
      });
    } finally {
      setBiometricBusy(false);
    }
  }

  return (
    <KeyboardAvoidingView
      style={styles.flex}
      behavior={Platform.OS === "ios" ? "padding" : undefined}
    >
      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        <View style={[styles.section, { backgroundColor: palette.surface, borderColor: palette.border }]}>
          <Text style={[styles.sectionTitle, { color: palette.text }]}>Relay 서버 연결</Text>

          <Text style={[styles.label, { color: palette.muted }]}>Relay Server URL</Text>
          <TextInput
            value={serverUrl}
            onChangeText={setServerUrl}
            placeholder="https://knowgate.example.com"
            placeholderTextColor={palette.muted}
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType="url"
            textContentType="URL"
            style={[
              styles.input,
              {
                color: palette.text,
                backgroundColor: palette.surfaceMuted,
                borderColor: urlCheck && !urlCheck.ok ? palette.dangerBorder : palette.border,
              },
            ]}
          />
          {urlCheck && !urlCheck.ok ? (
            <Text style={[styles.helperError, { color: palette.dangerText }]}>{urlCheck.error}</Text>
          ) : null}

          <View style={styles.tokenLabelRow}>
            <Text style={[styles.label, { color: palette.muted }]}>Bearer Token</Text>
            <Pressable onPress={() => setShowToken((prev) => !prev)}>
              <Text style={[styles.inlineAction, { color: palette.accent }]}>
                {showToken ? "숨기기" : "표시"}
              </Text>
            </Pressable>
          </View>
          <TextInput
            value={bearerToken}
            onChangeText={setBearerToken}
            placeholder="KNOWGATE_API_TOKEN"
            placeholderTextColor={palette.muted}
            secureTextEntry={!showToken}
            autoCapitalize="none"
            autoCorrect={false}
            autoComplete="off"
            textContentType="none"
            spellCheck={false}
            style={[
              styles.input,
              {
                color: palette.text,
                backgroundColor: palette.surfaceMuted,
                borderColor: palette.border,
              },
            ]}
          />
          <Text style={[styles.helper, { color: palette.muted }]}>
            토큰은 expo-secure-store(iOS Keychain / Android Keystore)에만 암호화 저장됩니다.
          </Text>

          {__DEV__ ? (
            <View style={styles.switchRow}>
              <View style={styles.switchTextWrap}>
                <Text style={[styles.switchLabel, { color: palette.text }]}>
                  로컬 개발 HTTP 허용 (Dev only)
                </Text>
                <Text style={[styles.helper, { color: palette.muted }]}>
                  localhost / 사설 LAN(10.x, 172.16-31.x, 192.168.x)만 허용. 외부 호스트는 항상 차단.
                </Text>
              </View>
              <Switch value={effectiveAllowDevHttp} onValueChange={setAllowDevHttp} />
            </View>
          ) : null}

          <View style={styles.buttonRow}>
            <Pressable
              accessibilityRole="button"
              disabled={formBusy}
              onPress={() => void handleSave()}
              style={[
                styles.button,
                { backgroundColor: palette.primary, opacity: formBusy ? 0.6 : 1 },
              ]}
            >
              {saving ? (
                <ActivityIndicator size="small" color={palette.primaryText} />
              ) : (
                <Text style={[styles.buttonText, { color: palette.primaryText }]}>저장</Text>
              )}
            </Pressable>

            <Pressable
              accessibilityRole="button"
              disabled={formBusy}
              onPress={() => void handleTestConnection()}
              style={[
                styles.button,
                styles.outlineButton,
                { borderColor: palette.border, opacity: formBusy ? 0.6 : 1 },
              ]}
            >
              {testing ? (
                <ActivityIndicator size="small" color={palette.text} />
              ) : (
                <Text style={[styles.buttonText, { color: palette.text }]}>연결 테스트</Text>
              )}
            </Pressable>
          </View>

          {connectionStatus ? (
            <Text
              style={[
                styles.statusText,
                { color: connectionStatus.kind === "ok" ? palette.okText : palette.dangerText },
              ]}
            >
              {connectionStatus.text}
            </Text>
          ) : null}
        </View>

        <View style={[styles.section, { backgroundColor: palette.surface, borderColor: palette.border }]}>
          <Text style={[styles.sectionTitle, { color: palette.text }]}>Push 알림 디바이스</Text>
          <Text style={[styles.helper, { color: palette.muted }]}>
            {config.registeredDeviceId
              ? `등록됨 · ID: ${config.registeredDeviceId}`
              : "미등록 · EAS Build 기기에서 등록하면 승인 요청 푸시를 받을 수 있습니다."}
          </Text>

          <View style={styles.buttonRow}>
            <Pressable
              accessibilityRole="button"
              disabled={formBusy}
              onPress={() => void handleRegisterPush()}
              style={[
                styles.button,
                { backgroundColor: palette.accent, opacity: formBusy ? 0.6 : 1 },
              ]}
            >
              {pushBusy ? (
                <ActivityIndicator size="small" color={palette.accentText} />
              ) : (
                <Text style={[styles.buttonText, { color: palette.accentText }]}>
                  {config.registeredDeviceId ? "Push 재등록" : "Push 등록"}
                </Text>
              )}
            </Pressable>

            {config.registeredDeviceId ? (
              <Pressable
                accessibilityRole="button"
                disabled={formBusy}
                onPress={() => void handleUnregisterPush()}
                style={[
                  styles.button,
                  styles.outlineButton,
                  {
                    backgroundColor: palette.dangerBg,
                    borderColor: palette.dangerBorder,
                    opacity: formBusy ? 0.6 : 1,
                  },
                ]}
              >
                <Text style={[styles.buttonText, { color: palette.dangerText }]}>등록 해제</Text>
              </Pressable>
            ) : null}
          </View>

          {pushStatus ? (
            <Text
              style={[
                styles.statusText,
                { color: pushStatus.kind === "ok" ? palette.okText : palette.dangerText },
              ]}
            >
              {pushStatus.text}
            </Text>
          ) : null}
        </View>

        <View style={[styles.section, { backgroundColor: palette.surface, borderColor: palette.border }]}>
          <Text style={[styles.sectionTitle, { color: palette.text }]}>보안</Text>
          <View style={styles.switchRow}>
            <View style={styles.switchTextWrap}>
              <Text style={[styles.switchLabel, { color: palette.text }]}>
                생체인증 승인 잠금
              </Text>
              <Text style={[styles.helper, { color: palette.muted }]}>
                1회 허용 · 10분 허용 전 Face ID / Touch ID / 기기 암호 인증을 요구합니다. 거부는 즉시 실행됩니다.
              </Text>
              <Text style={[styles.helper, { color: palette.muted, marginTop: 4 }]}>
                {biometricStatusText}
              </Text>
            </View>
            <Switch
              disabled={biometricBusy}
              value={config.biometricRequired}
              onValueChange={(value) => void handleBiometricSwitchChange(value)}
            />
          </View>

          {biometricFeedback ? (
            <Text
              style={[
                styles.statusText,
                {
                  color:
                    biometricFeedback.kind === "ok" ? palette.okText : palette.dangerText,
                },
              ]}
            >
              {biometricFeedback.text}
            </Text>
          ) : null}
        </View>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  flex: {
    flex: 1,
  },
  content: {
    padding: 16,
    gap: 14,
  },
  section: {
    borderRadius: 14,
    borderWidth: 1,
    padding: 16,
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: "700",
    marginBottom: 12,
  },
  label: {
    fontSize: 13,
    fontWeight: "600",
    marginBottom: 6,
  },
  tokenLabelRow: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    marginTop: 12,
  },
  inlineAction: {
    fontSize: 13,
    fontWeight: "600",
    marginBottom: 6,
  },
  input: {
    borderWidth: 1,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  helper: {
    fontSize: 12,
    lineHeight: 17,
    marginTop: 6,
  },
  helperError: {
    fontSize: 12,
    fontWeight: "600",
    marginTop: 6,
  },
  switchRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 12,
    marginTop: 12,
  },
  switchTextWrap: {
    flex: 1,
  },
  switchLabel: {
    fontSize: 14,
    fontWeight: "600",
  },
  buttonRow: {
    flexDirection: "row",
    gap: 10,
    marginTop: 14,
  },
  button: {
    flex: 1,
    minHeight: 44,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 12,
  },
  outlineButton: {
    borderWidth: 1,
  },
  buttonText: {
    fontSize: 14,
    fontWeight: "700",
  },
  statusText: {
    fontSize: 13,
    fontWeight: "600",
    marginTop: 12,
    lineHeight: 18,
  },
});
