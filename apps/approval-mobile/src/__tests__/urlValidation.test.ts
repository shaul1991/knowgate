import { afterEach, describe, expect, it, vi } from "vitest";

import { ApprovalApiError, createApprovalClient } from "../api/approvalClient";
import { resolveAllowInsecureDevHttp, validateRelayBaseUrl } from "../api/urlValidation";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("validateRelayBaseUrl", () => {
  it("accepts valid https URLs and strips trailing slashes", () => {
    expect(validateRelayBaseUrl("https://knowgate.example.com/")).toEqual({
      ok: true,
      normalizedUrl: "https://knowgate.example.com",
    });

    expect(validateRelayBaseUrl("  https://relay.example.com/api///  ")).toEqual({
      ok: true,
      normalizedUrl: "https://relay.example.com/api",
    });
  });

  it("rejects plaintext http for external hosts even when dev HTTP is opted in", () => {
    const defaultResult = validateRelayBaseUrl("http://knowgate.example.com");
    expect(defaultResult.ok).toBe(false);

    const optedInResult = validateRelayBaseUrl("http://knowgate.example.com", {
      allowInsecureDevHttp: true,
    });
    expect(optedInResult.ok).toBe(false);

    // Public IP outside RFC1918 172.16.0.0/12 must also be rejected.
    const publicIpResult = validateRelayBaseUrl("http://172.32.0.1:8000", {
      allowInsecureDevHttp: true,
    });
    expect(publicIpResult.ok).toBe(false);
  });

  it("rejects http loopback/LAN by default and allows only when explicitly opted in", () => {
    const devUrls = [
      "http://localhost:8000/",
      "http://127.0.0.1:8000",
      "http://[::1]:8000",
      "http://192.168.1.42:8000",
      "http://10.0.0.5:8000",
      "http://172.16.0.10:8000",
      "http://macbook.local:8000",
    ];

    for (const url of devUrls) {
      expect(validateRelayBaseUrl(url).ok).toBe(false);
      const allowed = validateRelayBaseUrl(url, { allowInsecureDevHttp: true });
      expect(allowed.ok).toBe(true);
    }
  });

  it("rejects credentials, query strings, fragments, and non-http schemes", () => {
    expect(validateRelayBaseUrl("https://user:secret@knowgate.example.com").ok).toBe(false);
    expect(validateRelayBaseUrl("https://knowgate.example.com?token=abc").ok).toBe(false);
    expect(validateRelayBaseUrl("https://knowgate.example.com#frag").ok).toBe(false);
    expect(validateRelayBaseUrl("ftp://knowgate.example.com").ok).toBe(false);
    expect(validateRelayBaseUrl("javascript:alert(1)").ok).toBe(false);
    expect(validateRelayBaseUrl("").ok).toBe(false);
  });

  it("blocks persisted allowInsecureDevHttp in release mode (__DEV__ === false)", () => {
    expect(resolveAllowInsecureDevHttp(true, false)).toBe(false);
    expect(resolveAllowInsecureDevHttp(true, true)).toBe(true);
    expect(resolveAllowInsecureDevHttp(false, true)).toBe(false);

    vi.stubGlobal("__DEV__", false);
    expect(() =>
      createApprovalClient({
        baseUrl: "http://192.168.1.42:8000",
        bearerToken: "kg_test_token_123456",
        allowInsecureDevHttp: true,
      }),
    ).toThrow(ApprovalApiError);

    vi.stubGlobal("__DEV__", true);
    expect(() =>
      createApprovalClient({
        baseUrl: "http://192.168.1.42:8000",
        bearerToken: "kg_test_token_123456",
        allowInsecureDevHttp: true,
      }),
    ).not.toThrow();
  });
});
