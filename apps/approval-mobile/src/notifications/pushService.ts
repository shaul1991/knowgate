import Constants from "expo-constants";
import * as Device from "expo-device";
import * as Notifications from "expo-notifications";
import { Platform } from "react-native";

import { ApprovalClient } from "../api/approvalClient";
import { ApprovalDeviceRecord, DevicePlatform } from "../types/approval";

export const APPROVAL_ANDROID_CHANNEL_ID = "approval_requests";

export interface PushNotificationTarget {
  approvalId: string;
  type: "approval_request" | "approval_notice";
}

export function configureForegroundNotifications(): void {
  Notifications.setNotificationHandler({
    handleNotification: async () => ({
      shouldShowBanner: true,
      shouldShowList: true,
      shouldPlaySound: true,
      shouldSetBadge: true,
    }),
  });
}

export async function configureAndroidNotificationChannels(): Promise<void> {
  if (Platform.OS !== "android") {
    return;
  }

  const highPriorityConfig: Notifications.NotificationChannelInput = {
    name: "Credential Approval Requests",
    importance: Notifications.AndroidImportance.MAX,
    vibrationPattern: [0, 250, 150, 250],
    sound: "default",
    lockscreenVisibility: Notifications.AndroidNotificationVisibility.PUBLIC,
    bypassDnd: false,
  };

  await Notifications.setNotificationChannelAsync(APPROVAL_ANDROID_CHANNEL_ID, highPriorityConfig);
  await Notifications.setNotificationChannelAsync("default", {
    ...highPriorityConfig,
    name: "KnowGate Approvals",
  });
}

export function resolveEasProjectId(): string | undefined {
  const easConfigId = Constants.easConfig?.projectId;
  if (typeof easConfigId === "string" && easConfigId.trim().length > 0) {
    return easConfigId.trim();
  }
  const extra = Constants.expoConfig?.extra as
    | { eas?: { projectId?: unknown } }
    | null
    | undefined;
  const extraProjectId = extra?.eas?.projectId;
  if (typeof extraProjectId === "string" && extraProjectId.trim().length > 0) {
    return extraProjectId.trim();
  }
  return undefined;
}

export function extractNotificationTarget(
  data: Record<string, unknown> | null | undefined,
): PushNotificationTarget | null {
  if (!data) {
    return null;
  }

  const rawId =
    typeof data.approval_id === "string"
      ? data.approval_id
      : typeof data.request_id === "string"
        ? data.request_id
        : "";
  const approvalId = rawId.trim();
  if (!approvalId) {
    return null;
  }

  const type = data.type === "approval_notice" ? "approval_notice" : "approval_request";
  return { approvalId, type };
}

export async function registerDeviceForPush(
  client: ApprovalClient,
): Promise<ApprovalDeviceRecord> {
  if (!Device.isDevice) {
    throw new Error(
      "실제 iOS/Android 기기에서만 Expo Push 알림을 등록할 수 있습니다 (시뮬레이터/에뮬레이터 불가).",
    );
  }

  if (Platform.OS !== "ios" && Platform.OS !== "android") {
    throw new Error("Push 알림 등록은 iOS 및 Android에서만 지원됩니다.");
  }

  await configureAndroidNotificationChannels();

  const existingPermissions = await Notifications.getPermissionsAsync();
  let status = existingPermissions.status;
  if (status !== "granted") {
    const requested = await Notifications.requestPermissionsAsync();
    status = requested.status;
  }
  if (status !== "granted") {
    throw new Error("알림 권한이 허용되지 않았습니다. 기기 설정에서 알림 권한을 허용하세요.");
  }

  const projectId = resolveEasProjectId();
  const tokenResult = await Notifications.getExpoPushTokenAsync(
    projectId ? { projectId } : undefined,
  );
  const expoPushToken = tokenResult.data?.trim();
  if (!expoPushToken) {
    throw new Error("Expo Push 토큰을 발급받지 못했습니다. EAS Build 설정을 확인하세요.");
  }

  const platform: DevicePlatform = Platform.OS;
  const deviceName = (Device.deviceName ?? Device.modelName ?? `${platform.toUpperCase()} Device`)
    .trim()
    .slice(0, 120);

  return client.registerDevice({
    platform,
    expo_push_token: expoPushToken,
    device_name: deviceName,
    enabled: true,
  });
}

export async function unregisterDeviceForPush(
  client: ApprovalClient,
  deviceId: string,
): Promise<void> {
  await client.deleteDevice(deviceId);
}

export function subscribeToNotificationTaps(
  onTarget: (target: PushNotificationTarget) => void,
): () => void {
  let active = true;

  void Notifications.getLastNotificationResponseAsync()
    .then((response) => {
      if (!active || !response) {
        return;
      }
      const data = response.notification.request.content.data as
        | Record<string, unknown>
        | undefined;
      const target = extractNotificationTarget(data);
      if (target) {
        onTarget(target);
      }
    })
    .catch(() => {
      // Non-fatal if OS has no cached launch notification.
    });

  const subscription = Notifications.addNotificationResponseReceivedListener((response) => {
    const data = response.notification.request.content.data as
      | Record<string, unknown>
      | undefined;
    const target = extractNotificationTarget(data);
    if (target) {
      onTarget(target);
    }
  });

  return () => {
    active = false;
    subscription.remove();
  };
}
