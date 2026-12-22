import { describe, expect, it, vi } from "vitest";

vi.mock("expo-secure-store", () => ({
  WHEN_UNLOCKED_THIS_DEVICE_ONLY: 2,
  getItemAsync: vi.fn(),
  setItemAsync: vi.fn(),
  deleteItemAsync: vi.fn(),
}));

import {
  clearBearerToken,
  loadAppConfig,
  saveAppConfig,
  SecureStoreAdapter,
} from "../storage/secureConfig";

function createMemoryStore(): {
  adapter: SecureStoreAdapter;
  data: Map<string, string>;
  optionsLog: Map<string, unknown>;
} {
  const data = new Map<string, string>();
  const optionsLog = new Map<string, unknown>();
  const adapter: SecureStoreAdapter = {
    async getItemAsync(key) {
      return data.get(key) ?? null;
    },
    async setItemAsync(key, value, options) {
      data.set(key, value);
      if (options) {
        optionsLog.set(key, options);
      }
    },
    async deleteItemAsync(key) {
      data.delete(key);
    },
  };
  return { adapter, data, optionsLog };
}

describe("secureConfig", () => {
  it("defaults biometricRequired to true and allowInsecureDevHttp to false", async () => {
    const { adapter } = createMemoryStore();
    const config = await loadAppConfig(adapter);

    expect(config).toEqual({
      serverBaseUrl: "",
      bearerToken: "",
      registeredDeviceId: null,
      biometricRequired: true,
      allowInsecureDevHttp: false,
    });
  });

  it("saves and reloads config securely with device-only keychain accessibility for token", async () => {
    const { adapter, optionsLog } = createMemoryStore();

    await saveAppConfig(
      {
        serverBaseUrl: "https://knowgate.example.com",
        bearerToken: "kg_test_bearer_token",
        registeredDeviceId: "dev-123",
        biometricRequired: false,
        allowInsecureDevHttp: true,
      },
      adapter,
    );

    expect(optionsLog.get("knowgate.approval.bearer_token")).toEqual({
      keychainAccessible: 2,
    });

    const loaded = await loadAppConfig(adapter);
    expect(loaded).toEqual({
      serverBaseUrl: "https://knowgate.example.com",
      bearerToken: "kg_test_bearer_token",
      registeredDeviceId: "dev-123",
      biometricRequired: false,
      allowInsecureDevHttp: true,
    });

    await clearBearerToken(adapter);
    const afterClear = await loadAppConfig(adapter);
    expect(afterClear.bearerToken).toBe("");
  });
});
