import { describe, expect, it, vi } from "vitest";

import { ApprovalApiError, createApprovalClient } from "../api/approvalClient";
import { ApprovalRecord } from "../types/approval";

const SAMPLE_RECORD: ApprovalRecord = {
  id: "550e8400-e29b-41d4-a716-446655440000",
  item_name: "github-deploy-bot",
  requester: "mac-agent",
  target: "github.com",
  mode: "browser",
  reason: "PR review login",
  ttl_seconds: 120,
  status: "pending",
  approved: false,
  created_at: "2026-12-23T00:00:00+00:00",
  expires_at: "2026-12-23T00:02:00+00:00",
  decided_at: null,
  decided_by_channel: null,
  decision_scope: null,
  grant_expires_at: null,
};

function mockJsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("createApprovalClient", () => {
  it("fails fast on invalid URL or missing token", () => {
    expect(() =>
      createApprovalClient({
        baseUrl: "http://knowgate.example.com",
        bearerToken: "kg_test_token_123456",
      }),
    ).toThrow(ApprovalApiError);

    expect(() =>
      createApprovalClient({
        baseUrl: "https://knowgate.example.com",
        bearerToken: "   ",
      }),
    ).toThrow(ApprovalApiError);
  });

  it("calls GET /approvals with Bearer header and query params", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse(200, { items: [{ ...SAMPLE_RECORD, allow_10m: false }], count: 1 }),
    );

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com/",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    const res = await client.listApprovals({ status: "pending", limit: 25 });
    expect(res.count).toBe(1);
    expect(res.items[0]?.allow_10m).toBe(false);
    expect(res.items[0]?.id).toBe(SAMPLE_RECORD.id);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://knowgate.example.com/approvals?status=pending&limit=25");
    expect(init?.method).toBe("GET");
    expect((init?.headers as Record<string, string>).Authorization).toBe(
      "Bearer kg_secret_token_999",
    );
  });

  it("calls POST /approvals/{id}/decide with exact server JSON contract", async () => {
    const decidedRecord: ApprovalRecord = {
      ...SAMPLE_RECORD,
      status: "approved_10m",
      approved: true,
      decided_at: "2026-12-23T00:00:15+00:00",
      decided_by_channel: "mobile_app",
      decision_scope: "10m",
      grant_expires_at: "2026-12-23T00:10:15+00:00",
    };

    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(mockJsonResponse(200, decidedRecord));

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    const result = await client.decideApproval(SAMPLE_RECORD.id, "approved_10m");
    expect(result.status).toBe("approved_10m");
    expect(result.approved).toBe(true);

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`https://knowgate.example.com/approvals/${SAMPLE_RECORD.id}/decide`);
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(JSON.parse(String(init?.body))).toEqual({
      decision: "approved_10m",
      channel: "mobile_app",
    });
  });

  it("calls POST /approvals/devices and DELETE /approvals/devices/{id}", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse(201, {
          id: "dev-uuid-1",
          platform: "ios",
          device_name: "Owner Phone",
          enabled: true,
          token_preview: "ExponentPushToken[...1234]",
          created_at: "2026-12-23T00:00:00+00:00",
          updated_at: "2026-12-23T00:00:00+00:00",
        }),
      )
      .mockResolvedValueOnce(mockJsonResponse(200, { deleted: true, id: "dev-uuid-1" }));

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    const device = await client.registerDevice({
      platform: "ios",
      expo_push_token: "ExponentPushToken[abcdefghijklmnop1234]",
      device_name: "Owner Phone",
      enabled: true,
    });
    expect(device.id).toBe("dev-uuid-1");

    const [regUrl, regInit] = fetchMock.mock.calls[0]!;
    expect(regUrl).toBe("https://knowgate.example.com/approvals/devices");
    expect(regInit?.method).toBe("POST");
    expect(JSON.parse(String(regInit?.body))).toEqual({
      platform: "ios",
      expo_push_token: "ExponentPushToken[abcdefghijklmnop1234]",
      device_name: "Owner Phone",
      enabled: true,
    });

    const delRes = await client.deleteDevice("dev-uuid-1");
    expect(delRes).toEqual({ deleted: true, id: "dev-uuid-1" });
    const [delUrl, delInit] = fetchMock.mock.calls[1]!;
    expect(delUrl).toBe("https://knowgate.example.com/approvals/devices/dev-uuid-1");
    expect(delInit?.method).toBe("DELETE");
  });

  it("maps 401, 404, 409, and 410 responses to typed ApprovalApiError with approval payload", async () => {
    const alreadyDecided: ApprovalRecord = {
      ...SAMPLE_RECORD,
      status: "denied",
      approved: false,
      decided_at: "2026-12-23T00:00:10+00:00",
    };
    const expiredRecord: ApprovalRecord = {
      ...SAMPLE_RECORD,
      status: "expired",
      approved: false,
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(mockJsonResponse(401, { detail: "Unauthorized" }))
      .mockResolvedValueOnce(mockJsonResponse(404, { detail: "Not Found" }))
      .mockResolvedValueOnce(
        mockJsonResponse(409, {
          detail: "Approval request already decided",
          approval: alreadyDecided,
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse(410, {
          detail: "Approval request expired",
          approval: expiredRecord,
        }),
      );

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    await expect(client.listApprovals()).rejects.toMatchObject({
      code: "AUTH_ERROR",
      status: 401,
    });

    await expect(client.listApprovals()).rejects.toMatchObject({
      code: "RELAY_DISABLED_OR_NOT_FOUND",
      status: 404,
    });

    await expect(client.decideApproval(SAMPLE_RECORD.id, "approved_once")).rejects.toMatchObject({
      code: "ALREADY_DECIDED",
      status: 409,
      approval: alreadyDecided,
    });

    await expect(client.decideApproval(SAMPLE_RECORD.id, "approved_once")).rejects.toMatchObject({
      code: "EXPIRED",
      status: 410,
      approval: expiredRecord,
    });
  });

  it("rejects non-JSON HTTP 200 HTML and malformed JSON payloads", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response("<!doctype html><html><body>Captive Portal Login</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        }),
      )
      .mockResolvedValueOnce(new Response("", { status: 200 }))
      .mockResolvedValueOnce(mockJsonResponse(200, {}))
      .mockResolvedValueOnce(mockJsonResponse(200, { unexpected: true }))
      .mockResolvedValueOnce(mockJsonResponse(201, { ok: true }));

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    await expect(client.listApprovals()).rejects.toMatchObject({
      code: "SERVER_ERROR",
      status: 200,
    });
    await expect(client.listApprovals()).rejects.toMatchObject({
      code: "SERVER_ERROR",
      status: 200,
    });
    await expect(client.testConnection()).rejects.toMatchObject({
      code: "SERVER_ERROR",
      status: 200,
    });
    await expect(client.decideApproval(SAMPLE_RECORD.id, "approved_once")).rejects.toMatchObject({
      code: "SERVER_ERROR",
      status: 200,
    });
    await expect(
      client.registerDevice({
        platform: "ios",
        expo_push_token: "ExponentPushToken[abcdefghijklmnop1234]",
      }),
    ).rejects.toMatchObject({
      code: "SERVER_ERROR",
      status: 201,
    });
  });

  it("reports accurate pending count in testConnection without capping at 1", async () => {
    const items = [
      SAMPLE_RECORD,
      { ...SAMPLE_RECORD, id: "550e8400-e29b-41d4-a716-446655440001" },
      { ...SAMPLE_RECORD, id: "550e8400-e29b-41d4-a716-446655440002" },
    ];
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      mockJsonResponse(200, { items, count: 3 }),
    );

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: "kg_secret_token_999",
      fetchImpl: fetchMock,
    });

    const result = await client.testConnection();
    expect(result).toEqual({ ok: true, pendingCount: 3 });
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://knowgate.example.com/approvals?status=pending&limit=50",
    );
  });

  it("never leaks Bearer token in HTTP or network error messages", async () => {
    const secretToken = "kg_super_secret_token_do_not_leak_42";

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        mockJsonResponse(422, {
          detail: `Rejected header Authorization: Bearer ${secretToken}`,
        }),
      )
      .mockRejectedValueOnce(new Error(`Connection failed with token ${secretToken}`));

    const client = createApprovalClient({
      baseUrl: "https://knowgate.example.com",
      bearerToken: secretToken,
      fetchImpl: fetchMock,
    });

    try {
      await client.listApprovals();
      expect.fail("Expected HTTP error");
    } catch (err) {
      expect(err).toBeInstanceOf(ApprovalApiError);
      expect((err as ApprovalApiError).message).not.toContain(secretToken);
      expect((err as ApprovalApiError).message).toContain("[REDACTED]");
    }

    try {
      await client.listApprovals();
      expect.fail("Expected network error");
    } catch (err) {
      expect(err).toBeInstanceOf(ApprovalApiError);
      expect((err as ApprovalApiError).code).toBe("NETWORK_ERROR");
      expect((err as ApprovalApiError).message).not.toContain(secretToken);
      expect((err as ApprovalApiError).message).toContain("[REDACTED]");
    }
  });
});
