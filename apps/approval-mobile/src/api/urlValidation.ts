export interface UrlValidationOptions {
  /**
   * Allow plaintext `http://` ONLY for loopback or private LAN hosts during local development.
   * External hosts are ALWAYS rejected over `http://` regardless of this flag.
   */
  allowInsecureDevHttp?: boolean;
}

export type UrlValidationResult =
  | { ok: true; normalizedUrl: string }
  | { ok: false; error: string };

/**
 * Runtime gate for plaintext dev HTTP. Release builds (`__DEV__ === false`)
 * always force this to `false` even if a debug build persisted `true`.
 */
export function resolveAllowInsecureDevHttp(
  persistedAllowDevHttp: boolean,
  isDev: boolean = typeof __DEV__ !== "undefined" && __DEV__,
): boolean {
  return Boolean(isDev && persistedAllowDevHttp);
}

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isPrivateOrLoopbackHost(rawHostname: string): boolean {
  const host = rawHostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1" || host.endsWith(".local")) {
    return true;
  }

  const ipv4Match = IPV4_REGEX.exec(host);
  if (!ipv4Match) {
    return false;
  }

  const octets = ipv4Match.slice(1).map((part) => Number.parseInt(part, 10));
  if (octets.some((octet) => Number.isNaN(octet) || octet < 0 || octet > 255)) {
    return false;
  }

  const [a, b] = octets;
  if (a === undefined || b === undefined) {
    return false;
  }

  // 127.0.0.0/8 loopback
  if (a === 127) {
    return true;
  }
  // 10.0.0.0/8 RFC 1918
  if (a === 10) {
    return true;
  }
  // 172.16.0.0/12 RFC 1918
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  // 192.168.0.0/16 RFC 1918
  if (a === 192 && b === 168) {
    return true;
  }
  return false;
}

export function validateRelayBaseUrl(
  rawUrl: string,
  options: UrlValidationOptions = {},
): UrlValidationResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "Relay Server URL을 입력하세요." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      error: "올바른 URL 형식이 아닙니다. 예: https://knowgate.example.com",
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      error: "URL에 사용자명이나 비밀번호를 포함할 수 없습니다.",
    };
  }

  if (parsed.search || parsed.hash) {
    return {
      ok: false,
      error: "Relay Server URL에 쿼리 문자열이나 프래그먼트를 포함할 수 없습니다.",
    };
  }

  if (parsed.protocol === "https:") {
    // Allowed for all valid hostnames.
  } else if (parsed.protocol === "http:") {
    const allowDev = options.allowInsecureDevHttp === true;
    if (!allowDev) {
      return {
        ok: false,
        error: "보안을 위해 https:// URL만 허용됩니다.",
      };
    }
    if (!isPrivateOrLoopbackHost(parsed.hostname)) {
      return {
        ok: false,
        error: "외부 호스트는 http://를 사용할 수 없습니다. https://를 사용하세요.",
      };
    }
  } else {
    return {
      ok: false,
      error: "https:// 프로토콜만 지원합니다.",
    };
  }

  if (!parsed.hostname) {
    return { ok: false, error: "호스트명이 비어 있습니다." };
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  const normalizedUrl = `${parsed.origin}${normalizedPath}`;
  return { ok: true, normalizedUrl };
}
