import { describe, expect, it, vi } from "vitest";

vi.mock("expo-local-authentication", () => ({
  hasHardwareAsync: vi.fn(),
  isEnrolledAsync: vi.fn(),
  authenticateAsync: vi.fn(),
}));

import { authorizeDecision, LocalAuthAdapter } from "../security/biometricGate";

function createAdapter(overrides: Partial<LocalAuthAdapter> = {}): LocalAuthAdapter {
  return {
    hasHardwareAsync: vi.fn().mockResolvedValue(true),
    isEnrolledAsync: vi.fn().mockResolvedValue(true),
    authenticateAsync: vi.fn().mockResolvedValue({ success: true }),
    ...overrides,
  };
}

describe("authorizeDecision", () => {
  it("skips biometric auth for denied decisions even when biometricRequired is true", async () => {
    const adapter = createAdapter();
    const result = await authorizeDecision(
      { decision: "denied", biometricRequired: true, itemName: "github-deploy-bot" },
      adapter,
    );

    expect(result).toEqual({ allowed: true, skipped: true });
    expect(adapter.hasHardwareAsync).not.toHaveBeenCalled();
    expect(adapter.authenticateAsync).not.toHaveBeenCalled();
  });

  it("allows approved_once and approved_10m when biometric succeeds with device fallback enabled", async () => {
    const adapter = createAdapter();

    const once = await authorizeDecision(
      { decision: "approved_once", biometricRequired: true, itemName: "github-deploy-bot" },
      adapter,
    );
    expect(once).toEqual({ allowed: true, skipped: false });

    const tenm = await authorizeDecision(
      { decision: "approved_10m", biometricRequired: true, itemName: "aws-cli" },
      adapter,
    );
    expect(tenm).toEqual({ allowed: true, skipped: false });

    expect(adapter.authenticateAsync).toHaveBeenCalledTimes(2);
    expect(adapter.authenticateAsync).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        disableDeviceFallback: false,
      }),
    );
  });

  it("blocks approved_once and approved_10m when biometric is cancelled or fails", async () => {
    const cancelAdapter = createAdapter({
      authenticateAsync: vi.fn().mockResolvedValue({ success: false, error: "user_cancel" }),
    });

    const cancelled = await authorizeDecision(
      { decision: "approved_once", biometricRequired: true, itemName: "prod-db" },
      cancelAdapter,
    );
    expect(cancelled.allowed).toBe(false);
    if (!cancelled.allowed) {
      expect(cancelled.reason).toBe("user_cancel");
    }

    const failedAdapter = createAdapter({
      authenticateAsync: vi
        .fn()
        .mockResolvedValue({ success: false, error: "authentication_failed" }),
    });

    const failed = await authorizeDecision(
      { decision: "approved_10m", biometricRequired: true, itemName: "prod-db" },
      failedAdapter,
    );
    expect(failed.allowed).toBe(false);
    if (!failed.allowed) {
      expect(failed.reason).toBe("authentication_failed");
    }
  });

  it("fails closed when biometricRequired is true but device has no enrolled biometrics", async () => {
    const adapter = createAdapter({
      hasHardwareAsync: vi.fn().mockResolvedValue(true),
      isEnrolledAsync: vi.fn().mockResolvedValue(false),
    });

    const result = await authorizeDecision(
      { decision: "approved_once", biometricRequired: true, itemName: "prod-db" },
      adapter,
    );

    expect(result.allowed).toBe(false);
    if (!result.allowed) {
      expect(result.reason).toBe("biometric_unavailable");
    }
    expect(adapter.authenticateAsync).not.toHaveBeenCalled();
  });

  it("skips biometric auth when biometricRequired is explicitly false", async () => {
    const adapter = createAdapter();
    const result = await authorizeDecision(
      { decision: "approved_once", biometricRequired: false, itemName: "staging" },
      adapter,
    );

    expect(result).toEqual({ allowed: true, skipped: true });
    expect(adapter.authenticateAsync).not.toHaveBeenCalled();
  });
});
