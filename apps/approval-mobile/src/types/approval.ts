export type ApprovalMode = "browser" | "cli";

export type ApprovalStatus =
  | "pending"
  | "approved_once"
  | "approved_10m"
  | "denied"
  | "expired"
  | "auto_notified";

export type ApprovalDecision = "approved_once" | "approved_10m" | "denied";

export type DecisionScope = "once" | "10m" | "deny" | "auto";

export type DevicePlatform = "ios" | "android";

export type DecisionChannel = "api" | "expo_push" | "mobile_app";

export interface ApprovalRecord {
  allow_10m?: boolean;
  id: string;
  item_name: string;
  requester: string;
  target: string;
  mode: ApprovalMode;
  reason: string;
  ttl_seconds: number;
  status: ApprovalStatus;
  approved: boolean;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by_channel: string | null;
  decision_scope: DecisionScope | null;
  grant_expires_at: string | null;
}

export interface ApprovalListResponse {
  items: ApprovalRecord[];
  count: number;
}

export interface ApprovalDecidePayload {
  decision: ApprovalDecision;
  channel?: DecisionChannel;
}

export interface ApprovalDeviceRegisterPayload {
  platform: DevicePlatform;
  expo_push_token: string;
  device_name?: string;
  enabled?: boolean;
}

export interface ApprovalDeviceRecord {
  id: string;
  platform: DevicePlatform;
  device_name: string;
  enabled: boolean;
  token_preview: string;
  created_at: string;
  updated_at: string;
}

export interface ApprovalDeviceListResponse {
  devices: ApprovalDeviceRecord[];
  count: number;
}

export interface ApprovalDeviceDeleteResponse {
  deleted: boolean;
  id: string;
}

export type HistoryFilter = "all" | "approved" | "denied" | "expired" | "notice";
