import * as LocalAuthentication from "expo-local-authentication";

import { ApprovalDecision } from "../types/approval";

export interface LocalAuthAdapter {
  hasHardwareAsync(): Promise<boolean>;
  isEnrolledAsync(): Promise<boolean>;
  authenticateAsync(
    options?: LocalAuthentication.LocalAuthenticationOptions,
  ): Promise<LocalAuthentication.LocalAuthenticationResult>;
}

export interface BiometricGateRequest {
  decision: ApprovalDecision;
  biometricRequired: boolean;
  itemName?: string;
}

export type BiometricGateResult =
  | { allowed: true; skipped: boolean }
  | { allowed: false; skipped: false; reason: string; message: string };

const defaultLocalAuth: LocalAuthAdapter = {
  hasHardwareAsync: () => LocalAuthentication.hasHardwareAsync(),
  isEnrolledAsync: () => LocalAuthentication.isEnrolledAsync(),
  authenticateAsync: (options) => LocalAuthentication.authenticateAsync(options),
};

export function requiresBiometricForDecision(decision: ApprovalDecision): boolean {
  // Fail closed: every non-deny decision requires biometric confirmation when locked.
  return decision !== "denied";
}

function buildPromptMessage(decision: ApprovalDecision, itemName?: string): string {
  const scopeLabel = decision === "approved_10m" ? "10분 허용" : "1회 허용";
  const safeItem = itemName?.trim();
  return safeItem ? `${scopeLabel}: ${safeItem}` : `자격 증명 ${scopeLabel} 승인`;
}

function isCancelledReason(reason: string): boolean {
  return reason === "user_cancel" || reason === "system_cancel" || reason === "app_cancel";
}

export async function authorizeDecision(
  request: BiometricGateRequest,
  adapter: LocalAuthAdapter = defaultLocalAuth,
): Promise<BiometricGateResult> {
  // Denying an approval request executes immediately without biometric friction.
  if (!requiresBiometricForDecision(request.decision)) {
    return { allowed: true, skipped: true };
  }

  if (!request.biometricRequired) {
    return { allowed: true, skipped: true };
  }

  try {
    const hasHardware = await adapter.hasHardwareAsync();
    const isEnrolled = hasHardware ? await adapter.isEnrolledAsync() : false;

    if (!hasHardware || !isEnrolled) {
      return {
        allowed: false,
        skipped: false,
        reason: "biometric_unavailable",
        message:
          "기기에 생체인증이 설정되어 있지 않습니다. 기기 설정에서 생체인증을 등록하거나 설정 탭에서 생체인증 잠금을 해제하세요.",
      };
    }

    const result = await adapter.authenticateAsync({
      promptMessage: buildPromptMessage(request.decision, request.itemName),
      cancelLabel: "취소",
      disableDeviceFallback: false,
    });

    if (result.success) {
      return { allowed: true, skipped: false };
    }

    const reason = result.error || "authentication_failed";
    return {
      allowed: false,
      skipped: false,
      reason,
      message: isCancelledReason(reason)
        ? "생체인증이 취소되어 승인이 전송되지 않았습니다."
        : "생체인증에 실패했습니다. 다시 시도하세요.",
    };
  } catch {
    return {
      allowed: false,
      skipped: false,
      reason: "biometric_error",
      message: "생체인증 확인 중 오류가 발생했습니다. 다시 시도하세요.",
    };
  }
}

export async function authorizeDisableBiometricLock(
  adapter: LocalAuthAdapter = defaultLocalAuth,
): Promise<BiometricGateResult> {
  try {
    const hasHardware = await adapter.hasHardwareAsync();
    const isEnrolled = hasHardware ? await adapter.isEnrolledAsync() : false;

    // Allow disabling when biometrics are unavailable/unenrolled so users are not locked out.
    if (!hasHardware || !isEnrolled) {
      return { allowed: true, skipped: true };
    }

    const result = await adapter.authenticateAsync({
      promptMessage: "생체인증 잠금을 해제하려면 인증하세요",
      cancelLabel: "취소",
      disableDeviceFallback: false,
    });

    if (result.success) {
      return { allowed: true, skipped: false };
    }

    const reason = result.error || "authentication_failed";
    return {
      allowed: false,
      skipped: false,
      reason,
      message: isCancelledReason(reason)
        ? "생체인증이 취소되어 잠금이 유지됩니다."
        : "생체인증에 실패하여 잠금이 유지됩니다.",
    };
  } catch {
    return {
      allowed: false,
      skipped: false,
      reason: "biometric_error",
      message: "생체인증 확인 중 오류가 발생하여 잠금이 유지됩니다.",
    };
  }
}

export async function getBiometricAvailability(
  adapter: LocalAuthAdapter = defaultLocalAuth,
): Promise<{ available: boolean; hasHardware: boolean; isEnrolled: boolean }> {
  try {
    const hasHardware = await adapter.hasHardwareAsync();
    const isEnrolled = hasHardware ? await adapter.isEnrolledAsync() : false;
    return {
      available: hasHardware && isEnrolled,
      hasHardware,
      isEnrolled,
    };
  } catch {
    return {
      available: false,
      hasHardware: false,
      isEnrolled: false,
    };
  }
}
