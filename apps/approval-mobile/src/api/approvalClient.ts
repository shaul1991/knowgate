import {
  ApprovalDecidePayload,
  ApprovalDecision,
  ApprovalDeviceDeleteResponse,
  ApprovalDeviceListResponse,
  ApprovalDeviceRecord,
  ApprovalDeviceRegisterPayload,
  ApprovalListResponse,
  ApprovalRecord,
  ApprovalStatus,
  DecisionChannel,
} from "../types/approval";
import { resolveAllowInsecureDevHttp, validateRelayBaseUrl } from "./urlValidation";

export {
  resolveAllowInsecureDevHttp,
  validateRelayBaseUrl,
  type UrlValidationOptions,
  type UrlValidationResult,
} from "./urlValidation";

export type ApprovalApiErrorCode =
  | "INVALID_URL"
  | "MISSING_TOKEN"
  | "AUTH_ERROR"
  | "RELAY_DISABLED_OR_NOT_FOUND"
  | "ALREADY_DECIDED"
  | "EXPIRED"
  | "VALIDATION_ERROR"
  | "SERVER_ERROR"
  | "NETWORK_ERROR";

export function scrubSecretsFromText(text: string, bearerToken: string): string {
  let sanitized = text;
  const trimmedToken = bearerToken.trim();
  if (trimmedToken.length > 0) {
    sanitized = sanitized.split(trimmedToken).join("[REDACTED]");
  }
  sanitized = sanitized.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
  return sanitized;
}

export class ApprovalApiError extends Error {
  readonly code: ApprovalApiErrorCode;
  readonly status?: number;
  readonly approval?: ApprovalRecord;

  constructor(params: {
    code: ApprovalApiErrorCode;
    message: string;
    status?: number;
    approval?: ApprovalRecord;
  }) {
    super(params.message);
    this.name = "ApprovalApiError";
    this.code = params.code;
    this.status = params.status;
    this.approval = params.approval;
  }
}

export interface ApprovalClientConfig {
  baseUrl: string;
  bearerToken: string;
  allowInsecureDevHttp?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface ApprovalListParams {
  status?: ApprovalStatus;
  limit?: number;
}

export interface ApprovalClient {
  listApprovals(params?: ApprovalListParams): Promise<ApprovalListResponse>;
  decideApproval(
    approvalId: string,
    decision: ApprovalDecision,
    channel?: DecisionChannel,
  ): Promise<ApprovalRecord>;
  registerDevice(payload: ApprovalDeviceRegisterPayload): Promise<ApprovalDeviceRecord>;
  listDevices(): Promise<ApprovalDeviceListResponse>;
  deleteDevice(deviceId: string): Promise<ApprovalDeviceDeleteResponse>;
  testConnection(): Promise<{ ok: true; pendingCount: number }>;
}

const DEFAULT_TIMEOUT_MS = 15_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isApprovalRecord(value: unknown): value is ApprovalRecord {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.status === "string" &&
    typeof value.item_name === "string"
  );
}

function isApprovalDeviceRecord(value: unknown): value is ApprovalDeviceRecord {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    (value.platform === "ios" || value.platform === "android")
  );
}

function extractApproval(body: unknown): ApprovalRecord | undefined {
  if (!isRecord(body)) {
    return undefined;
  }
  return isApprovalRecord(body.approval) ? body.approval : undefined;
}

function extractDetail(body: unknown, bearerToken: string): string | undefined {
  if (!isRecord(body) || typeof body.detail !== "string") {
    return undefined;
  }
  const cleaned = scrubSecretsFromText(body.detail.trim(), bearerToken);
  return cleaned.length > 0 ? cleaned : undefined;
}

function mapHttpError(status: number, body: unknown, bearerToken: string): ApprovalApiError {
  const detail = extractDetail(body, bearerToken);
  const approval = extractApproval(body);

  if (status === 401 || status === 403) {
    return new ApprovalApiError({
      code: "AUTH_ERROR",
      status,
      message:
        status === 401
          ? "인증에 실패했습니다 (401). Bearer 토큰을 확인하세요."
          : "승인 API 접근 권한이 없습니다 (403).",
    });
  }

  if (status === 404) {
    return new ApprovalApiError({
      code: "RELAY_DISABLED_OR_NOT_FOUND",
      status,
      message: detail
        ? `리소스를 찾을 수 없거나 Approval Relay가 비활성화되었습니다 (404): ${detail}`
        : "Approval Relay가 비활성화되었거나 대상을 찾을 수 없습니다 (404).",
    });
  }

  if (status === 409) {
    return new ApprovalApiError({
      code: "ALREADY_DECIDED",
      status,
      approval,
      message: "이미 처리된 승인 요청입니다 (409).",
    });
  }

  if (status === 410) {
    return new ApprovalApiError({
      code: "EXPIRED",
      status,
      approval,
      message: "만료된 승인 요청입니다 (410).",
    });
  }

  if (status === 400 || status === 422) {
    return new ApprovalApiError({
      code: "VALIDATION_ERROR",
      status,
      message: detail
        ? `요청 형식이 올바르지 않습니다 (${status}): ${detail}`
        : `요청 형식이 올바르지 않습니다 (${status}).`,
    });
  }

  return new ApprovalApiError({
    code: "SERVER_ERROR",
    status,
    message: `서버 오류가 발생했습니다 (HTTP ${status}).`,
  });
}

function invalidResponseError(status: number, reason: string): ApprovalApiError {
  return new ApprovalApiError({
    code: "SERVER_ERROR",
    status,
    message: `Relay 서버 응답 형식이 올바르지 않습니다 (${reason}). Relay URL을 확인하세요.`,
  });
}

export function createApprovalClient(config: ApprovalClientConfig): ApprovalClient {
  const urlCheck = validateRelayBaseUrl(config.baseUrl, {
    allowInsecureDevHttp: resolveAllowInsecureDevHttp(Boolean(config.allowInsecureDevHttp)),
  });
  if (!urlCheck.ok) {
    throw new ApprovalApiError({
      code: "INVALID_URL",
      message: urlCheck.error,
    });
  }

  const token = config.bearerToken.trim();
  if (!token) {
    throw new ApprovalApiError({
      code: "MISSING_TOKEN",
      message: "Bearer 토큰이 설정되지 않았습니다.",
    });
  }

  const baseUrl = urlCheck.normalizedUrl;
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchFn = config.fetchImpl ?? globalThis.fetch;

  async function requestJson(
    path: string,
    init: { method: "GET" | "POST" | "DELETE"; body?: unknown },
  ): Promise<{ status: number; data: unknown }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    const headers: Record<string, string> = {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    };
    let serializedBody: string | undefined;
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(init.body);
    }

    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        method: init.method,
        headers,
        body: serializedBody,
        signal: controller.signal,
      });
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : "Network request failed";
      const safeDetail = scrubSecretsFromText(rawMessage, token);
      const isAbort = err instanceof Error && err.name === "AbortError";
      throw new ApprovalApiError({
        code: "NETWORK_ERROR",
        message: isAbort
          ? "서버 응답 시간이 초과되었습니다. 네트워크 연결을 확인하세요."
          : `네트워크 오류가 발생했습니다: ${safeDetail}`,
      });
    } finally {
      clearTimeout(timer);
    }

    const rawText = await response.text();
    let parsedBody: unknown = null;
    let jsonValid = false;
    if (rawText.trim().length > 0) {
      try {
        parsedBody = JSON.parse(rawText);
        jsonValid = true;
      } catch {
        parsedBody = null;
        jsonValid = false;
      }
    }

    if (!response.ok) {
      throw mapHttpError(response.status, parsedBody, token);
    }

    if (!jsonValid) {
      throw invalidResponseError(response.status, "JSON 파싱 실패");
    }

    return { status: response.status, data: parsedBody };
  }

  return {
    async listApprovals(params?: ApprovalListParams): Promise<ApprovalListResponse> {
      const search = new URLSearchParams();
      if (params?.status) {
        search.set("status", params.status);
      }
      if (params?.limit !== undefined) {
        const clamped = Math.max(1, Math.min(200, Math.floor(params.limit)));
        search.set("limit", String(clamped));
      }
      const query = search.toString();
      const path = query ? `/approvals?${query}` : "/approvals";
      const { status, data } = await requestJson(path, { method: "GET" });
      if (!isRecord(data) || !Array.isArray(data.items) || typeof data.count !== "number") {
        throw invalidResponseError(status, "승인 목록 스키마 불일치");
      }
      return data as unknown as ApprovalListResponse;
    },

    async decideApproval(
      approvalId: string,
      decision: ApprovalDecision,
      channel: DecisionChannel = "mobile_app",
    ): Promise<ApprovalRecord> {
      const trimmedId = approvalId.trim();
      if (!trimmedId) {
        throw new ApprovalApiError({
          code: "VALIDATION_ERROR",
          message: "승인 요청 ID가 비어 있습니다.",
        });
      }
      const payload: ApprovalDecidePayload = { decision, channel };
      const { status, data } = await requestJson(
        `/approvals/${encodeURIComponent(trimmedId)}/decide`,
        {
          method: "POST",
          body: payload,
        },
      );
      if (!isApprovalRecord(data)) {
        throw invalidResponseError(status, "승인 결정 응답 스키마 불일치");
      }
      return data;
    },

    async registerDevice(payload: ApprovalDeviceRegisterPayload): Promise<ApprovalDeviceRecord> {
      const body: ApprovalDeviceRegisterPayload = {
        platform: payload.platform,
        expo_push_token: payload.expo_push_token.trim(),
        device_name: payload.device_name?.trim() ?? "",
        enabled: payload.enabled ?? true,
      };
      const { status, data } = await requestJson("/approvals/devices", {
        method: "POST",
        body,
      });
      if (!isApprovalDeviceRecord(data)) {
        throw invalidResponseError(status, "디바이스 등록 응답 스키마 불일치");
      }
      return data;
    },

    async listDevices(): Promise<ApprovalDeviceListResponse> {
      const { status, data } = await requestJson("/approvals/devices", { method: "GET" });
      if (!isRecord(data) || !Array.isArray(data.devices) || typeof data.count !== "number") {
        throw invalidResponseError(status, "디바이스 목록 스키마 불일치");
      }
      return data as unknown as ApprovalDeviceListResponse;
    },

    async deleteDevice(deviceId: string): Promise<ApprovalDeviceDeleteResponse> {
      const trimmedId = deviceId.trim();
      if (!trimmedId) {
        throw new ApprovalApiError({
          code: "VALIDATION_ERROR",
          message: "디바이스 ID가 비어 있습니다.",
        });
      }
      const { status, data } = await requestJson(
        `/approvals/devices/${encodeURIComponent(trimmedId)}`,
        { method: "DELETE" },
      );
      if (!isRecord(data) || typeof data.deleted !== "boolean" || typeof data.id !== "string") {
        throw invalidResponseError(status, "디바이스 삭제 응답 스키마 불일치");
      }
      return data as unknown as ApprovalDeviceDeleteResponse;
    },

    async testConnection(): Promise<{ ok: true; pendingCount: number }> {
      const res = await this.listApprovals({ status: "pending", limit: 50 });
      return { ok: true, pendingCount: res.count };
    },
  };
}
