import { beforeEach, describe, expect, it, vi } from "vitest";

const { deviceMock, notificationsMock } = vi.hoisted(() => ({
  deviceMock: {
    isDevice: true,
    deviceName: "Owner Phone",
    modelName: "Phone Model",
  },
  notificationsMock: {
    AndroidImportance: { MAX: 5 },
    AndroidNotificationVisibility: { PUBLIC: 1 },
    setNotificationHandler: vi.fn(),
    setNotificationChannelAsync: vi.fn(),
    getPermissionsAsync: vi.fn(),
    requestPermissionsAsync: vi.fn(),
    getExpoPushTokenAsync: vi.fn(),
    getLastNotificationResponse: vi.fn(),
    getLastNotificationResponseAsync: vi.fn(),
    addNotificationResponseReceivedListener: vi.fn(),
  },
}));

vi.mock("expo-constants", () => ({
  default: {
    easConfig: { projectId: "00000000-0000-0000-0000-000000000000" },
    expoConfig: undefined,
  },
}));
vi.mock("expo-device", () => deviceMock);
vi.mock("expo-notifications", () => notificationsMock);
vi.mock("react-native", () => ({
  Platform: { OS: "ios" },
}));

import { ApprovalClient } from "../api/approvalClient";
import {
  extractNotificationTarget,
  registerDeviceForPush,
  resetHandledNotificationIds,
  subscribeToNotificationTaps,
  unregisterDeviceForPush,
} from "../notifications/pushService";

describe("pushService", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetHandledNotificationIds();
    deviceMock.isDevice = true;
    notificationsMock.getLastNotificationResponse.mockReturnValue(null);
    notificationsMock.addNotificationResponseReceivedListener.mockReturnValue({
      remove: vi.fn(),
    });
  });

  it("extracts server approval_id and type from Expo push payload", () => {
    expect(
      extractNotificationTarget({
        type: "approval_request",
        approval_id: "550e8400-e29b-41d4-a716-446655440000",
        item_name: "github-deploy-bot",
      }),
    ).toEqual({
      approvalId: "550e8400-e29b-41d4-a716-446655440000",
      type: "approval_request",
    });

    expect(
      extractNotificationTarget({
        type: "approval_notice",
        approval_id: "550e8400-e29b-41d4-a716-446655440001",
      }),
    ).toEqual({
      approvalId: "550e8400-e29b-41d4-a716-446655440001",
      type: "approval_notice",
    });
  });

  it("supports request_id fallback and ignores empty payloads", () => {
    expect(extractNotificationTarget({ request_id: "req-999" })).toEqual({
      approvalId: "req-999",
      type: "approval_request",
    });

    expect(extractNotificationTarget(null)).toBeNull();
    expect(extractNotificationTarget({})).toBeNull();
    expect(extractNotificationTarget({ approval_id: "   " })).toBeNull();
  });

  it("deduplicates notification taps by request identifier across re-subscriptions and live events", () => {
    const listeners: Array<(response: unknown) => void> = [];
    notificationsMock.addNotificationResponseReceivedListener.mockImplementation(
      (cb: (response: unknown) => void) => {
        listeners.push(cb);
        return { remove: vi.fn() };
      },
    );

    const launchResponse = {
      notification: {
        request: {
          identifier: "notif-id-1",
          content: {
            data: {
              type: "approval_request",
              approval_id: "550e8400-e29b-41d4-a716-446655440000",
            },
          },
        },
      },
    };
    notificationsMock.getLastNotificationResponse.mockReturnValue(launchResponse);

    const onTarget = vi.fn();
    const unsub1 = subscribeToNotificationTaps(onTarget);
    expect(onTarget).toHaveBeenCalledTimes(1);
    expect(onTarget).toHaveBeenCalledWith({
      approvalId: "550e8400-e29b-41d4-a716-446655440000",
      type: "approval_request",
    });
    expect(notificationsMock.getLastNotificationResponse).toHaveBeenCalledTimes(1);
    expect(notificationsMock.getLastNotificationResponseAsync).not.toHaveBeenCalled();

    // Replaying the same identifier via live listener or re-subscription must be ignored.
    listeners[0]?.(launchResponse);
    unsub1();
    const unsub2 = subscribeToNotificationTaps(onTarget);
    expect(onTarget).toHaveBeenCalledTimes(1);

    // Distinct identifier is still processed.
    listeners[1]?.({
      notification: {
        request: {
          identifier: "notif-id-2",
          content: {
            data: {
              type: "approval_notice",
              approval_id: "550e8400-e29b-41d4-a716-446655440001",
            },
          },
        },
      },
    });
    expect(onTarget).toHaveBeenCalledTimes(2);
    expect(onTarget).toHaveBeenLastCalledWith({
      approvalId: "550e8400-e29b-41d4-a716-446655440001",
      type: "approval_notice",
    });
    unsub2();
  });

  it("rejects push registration on simulators/emulators", async () => {
    deviceMock.isDevice = false;
    const client = { registerDevice: vi.fn() } as unknown as ApprovalClient;

    await expect(registerDeviceForPush(client)).rejects.toThrow("실제 iOS/Android 기기");
    expect(client.registerDevice).not.toHaveBeenCalled();
  });

  it("requests permission, fetches Expo push token, and registers/unregisters with relay", async () => {
    notificationsMock.getPermissionsAsync.mockResolvedValue({ status: "undetermined" });
    notificationsMock.requestPermissionsAsync.mockResolvedValue({ status: "granted" });
    notificationsMock.getExpoPushTokenAsync.mockResolvedValue({
      data: "ExponentPushToken[abcdefghijklmnop1234]",
    });

    const registerDevice = vi.fn().mockResolvedValue({
      id: "dev-uuid-1",
      platform: "ios",
      device_name: "Owner Phone",
      enabled: true,
      token_preview: "ExponentPushToken[...1234]",
      created_at: "2026-12-23T00:00:00+00:00",
      updated_at: "2026-12-23T00:00:00+00:00",
    });
    const deleteDevice = vi.fn().mockResolvedValue({ deleted: true, id: "dev-uuid-1" });
    const client = { registerDevice, deleteDevice } as unknown as ApprovalClient;

    const registered = await registerDeviceForPush(client);
    expect(registered.id).toBe("dev-uuid-1");
    expect(notificationsMock.getExpoPushTokenAsync).toHaveBeenCalledWith({
      projectId: "00000000-0000-0000-0000-000000000000",
    });
    expect(registerDevice).toHaveBeenCalledWith({
      platform: "ios",
      expo_push_token: "ExponentPushToken[abcdefghijklmnop1234]",
      device_name: "Owner Phone",
      enabled: true,
    });

    await unregisterDeviceForPush(client, "dev-uuid-1");
    expect(deleteDevice).toHaveBeenCalledWith("dev-uuid-1");
  });
});
