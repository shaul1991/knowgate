import * as SecureStore from "expo-secure-store";

export interface AppConfig {
  serverBaseUrl: string;
  bearerToken: string;
  registeredDeviceId: string | null;
  biometricRequired: boolean;
  allowInsecureDevHttp: boolean;
}

export interface SecureStoreAdapter {
  getItemAsync(key: string): Promise<string | null>;
  setItemAsync(key: string, value: string, options?: SecureStore.SecureStoreOptions): Promise<void>;
  deleteItemAsync(key: string): Promise<void>;
}

const KEYS = {
  SERVER_BASE_URL: "knowgate.approval.server_base_url",
  BEARER_TOKEN: "knowgate.approval.bearer_token",
  REGISTERED_DEVICE_ID: "knowgate.approval.registered_device_id",
  BIOMETRIC_REQUIRED: "knowgate.approval.biometric_required",
  ALLOW_INSECURE_DEV_HTTP: "knowgate.approval.allow_insecure_dev_http",
} as const;

const TOKEN_STORE_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

const defaultAdapter: SecureStoreAdapter = {
  getItemAsync: (key) => SecureStore.getItemAsync(key),
  setItemAsync: (key, value, options) => SecureStore.setItemAsync(key, value, options),
  deleteItemAsync: (key) => SecureStore.deleteItemAsync(key),
};

export const DEFAULT_APP_CONFIG: AppConfig = {
  serverBaseUrl: "",
  bearerToken: "",
  registeredDeviceId: null,
  biometricRequired: true,
  allowInsecureDevHttp: false,
};

async function setOrDelete(
  store: SecureStoreAdapter,
  key: string,
  value: string | null,
  options?: SecureStore.SecureStoreOptions,
): Promise<void> {
  if (value === null || value.length === 0) {
    await store.deleteItemAsync(key);
    return;
  }
  await store.setItemAsync(key, value, options);
}

export async function loadAppConfig(
  store: SecureStoreAdapter = defaultAdapter,
): Promise<AppConfig> {
  const [serverBaseUrl, bearerToken, registeredDeviceId, biometricRaw, devHttpRaw] =
    await Promise.all([
      store.getItemAsync(KEYS.SERVER_BASE_URL),
      store.getItemAsync(KEYS.BEARER_TOKEN),
      store.getItemAsync(KEYS.REGISTERED_DEVICE_ID),
      store.getItemAsync(KEYS.BIOMETRIC_REQUIRED),
      store.getItemAsync(KEYS.ALLOW_INSECURE_DEV_HTTP),
    ]);

  return {
    serverBaseUrl: (serverBaseUrl ?? "").trim(),
    bearerToken: (bearerToken ?? "").trim(),
    registeredDeviceId: registeredDeviceId?.trim() || null,
    // Fail-safe default: biometric lock stays ON unless explicitly saved as "false".
    biometricRequired: biometricRaw === "false" ? false : true,
    allowInsecureDevHttp: devHttpRaw === "true",
  };
}

export async function saveAppConfig(
  config: AppConfig,
  store: SecureStoreAdapter = defaultAdapter,
): Promise<void> {
  await Promise.all([
    setOrDelete(store, KEYS.SERVER_BASE_URL, config.serverBaseUrl.trim()),
    setOrDelete(store, KEYS.BEARER_TOKEN, config.bearerToken.trim(), TOKEN_STORE_OPTIONS),
    setOrDelete(store, KEYS.REGISTERED_DEVICE_ID, config.registeredDeviceId?.trim() || null),
    store.setItemAsync(KEYS.BIOMETRIC_REQUIRED, config.biometricRequired ? "true" : "false"),
    store.setItemAsync(
      KEYS.ALLOW_INSECURE_DEV_HTTP,
      config.allowInsecureDevHttp ? "true" : "false",
    ),
  ]);
}

export async function saveRegisteredDeviceId(
  deviceId: string | null,
  store: SecureStoreAdapter = defaultAdapter,
): Promise<void> {
  await setOrDelete(store, KEYS.REGISTERED_DEVICE_ID, deviceId?.trim() || null);
}

export async function saveBiometricRequired(
  required: boolean,
  store: SecureStoreAdapter = defaultAdapter,
): Promise<void> {
  await store.setItemAsync(KEYS.BIOMETRIC_REQUIRED, required ? "true" : "false");
}

export async function clearBearerToken(
  store: SecureStoreAdapter = defaultAdapter,
): Promise<void> {
  await store.deleteItemAsync(KEYS.BEARER_TOKEN);
}
