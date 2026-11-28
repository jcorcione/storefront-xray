// ============================================================
// ssrf.ts – URL sanitizer, SSRF guard & ad telemetry parser
// ============================================================

import type { SanitizedUrl } from "./types.js";

// ---- Private / reserved IP ranges (CIDR-based check) ----
const PRIVATE_RANGES: Array<{ base: number; mask: number }> = [
  // 0.0.0.0/8
  { base: 0x00000000, mask: 0xff000000 },
  // 10.0.0.0/8
  { base: 0x0a000000, mask: 0xff000000 },
  // 100.64.0.0/10 (Carrier-grade NAT)
  { base: 0x64400000, mask: 0xffc00000 },
  // 127.0.0.0/8 (loopback)
  { base: 0x7f000000, mask: 0xff000000 },
  // 169.254.0.0/16 (link-local / AWS metadata)
  { base: 0xa9fe0000, mask: 0xffff0000 },
  // 172.16.0.0/12
  { base: 0xac100000, mask: 0xfff00000 },
  // 192.0.0.0/24
  { base: 0xc0000000, mask: 0xffffff00 },
  // 192.168.0.0/16
  { base: 0xc0a80000, mask: 0xffff0000 },
  // 198.18.0.0/15 (benchmark testing)
  { base: 0xc6120000, mask: 0xfffe0000 },
  // 198.51.100.0/24 (documentation)
  { base: 0xc6336400, mask: 0xffffff00 },
  // 203.0.113.0/24 (documentation)
  { base: 0xcb007100, mask: 0xffffff00 },
  // 224.0.0.0/4 (multicast)
  { base: 0xe0000000, mask: 0xf0000000 },
  // 240.0.0.0/4 (reserved)
  { base: 0xf0000000, mask: 0xf0000000 },
  // 255.255.255.255/32
  { base: 0xffffffff, mask: 0xffffffff },
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = parseInt(p, 10);
    if (isNaN(v) || v < 0 || v > 255) return null;
    n = (n << 8) | v;
  }
  return n >>> 0;
}

function isPrivateIp(hostname: string): boolean {
  const n = ipv4ToInt(hostname);
  if (n === null) return false;
  return PRIVATE_RANGES.some((r) => (n & r.mask) >>> 0 === r.base >>> 0);
}

// Raw IPv4 pattern
const RAW_IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
// Raw IPv6 pattern (bracketed or plain)
const RAW_IPV6 = /^\[.*\]$|^[0-9a-fA-F:]+$/;

// Blocked hostname suffixes / exact matches
const BLOCKED_HOSTNAME_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localdomain$/i,
  /^0\.0\.0\.0$/,
];

// ---- Two-part public suffixes (must come before generic TLD extraction) ----
const TWO_PART_SUFFIXES = [
  "co.uk",
  "co.nz",
  "co.jp",
  "co.in",
  "co.za",
  "co.kr",
  "com.au",
  "com.br",
  "com.mx",
  "com.ar",
  "com.co",
  "com.sg",
  "com.hk",
  "com.tw",
  "net.au",
  "org.uk",
  "me.uk",
  "org.au",
  "gov.uk",
  "ac.uk",
  "ltd.uk",
];

export function extractApex(hostname: string): string {
  const h = hostname.toLowerCase().replace(/^www\./, "");
  for (const suffix of TWO_PART_SUFFIXES) {
    if (h.endsWith("." + suffix)) {
      const without = h.slice(0, h.length - suffix.length - 1);
      const parts = without.split(".");
      return parts[parts.length - 1] + "." + suffix;
    }
  }
  const parts = h.split(".");
  if (parts.length >= 2) return parts.slice(-2).join(".");
  return h;
}

// Auto-generated burner social handle pattern: /@user[a-z0-9]{6,}/i
const BURNER_HANDLE_RE = /@user[a-z0-9]{6,}/i;

// Ad telemetry param names
const AD_CLICK_ID_PARAMS = ["ttclid", "fbclid"];
const AD_UTM_PAID = /utm_medium=paid/i;

// UTM & click-ID params to strip from clean URL
const STRIP_PARAMS = [
  "ttclid",
  "fbclid",
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "gclid",
  "msclkid",
  "dclid",
  "twclid",
  "li_fat_id",
];

export function sanitizeUrl(
  rawUrl: string,
  adUrl?: string
): SanitizedUrl {
  // 1. Parse URL
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid URL: could not parse");
  }

  // 2. Protocol check
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Invalid URL: protocol '${parsed.protocol}' is not allowed`
    );
  }

  const hostname = parsed.hostname.toLowerCase();

  // 3. Blocked hostname patterns (localhost, .local, .internal)
  for (const pat of BLOCKED_HOSTNAME_PATTERNS) {
    if (pat.test(hostname)) {
      throw new Error(`Invalid URL: hostname '${hostname}' is blocked`);
    }
  }

  // 4. Raw IPv4 literal
  if (RAW_IPV4.test(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new Error(
        `Invalid URL: private/reserved IP address '${hostname}' is blocked`
      );
    }
    // Also block raw public IPs to prevent SSRF via IP literals
    throw new Error(
      `Invalid URL: raw IP address literals are not allowed`
    );
  }

  // 5. Raw IPv6 literal
  if (RAW_IPV6.test(hostname)) {
    throw new Error(
      `Invalid URL: raw IPv6 address literals are not allowed`
    );
  }

  // 6. Inspect params BEFORE stripping
  const params = parsed.searchParams;
  const rawSearch = parsed.search;

  const hasPaidAdTelemetry =
    AD_CLICK_ID_PARAMS.some((p) => params.has(p)) ||
    AD_UTM_PAID.test(rawSearch);

  // 7. Burner social handle in adUrl
  const burnerSocialHandle = adUrl
    ? BURNER_HANDLE_RE.test(adUrl)
    : false;

  // 8. Strip ad/tracking params
  for (const p of STRIP_PARAMS) {
    params.delete(p);
  }
  parsed.search = params.toString() ? "?" + params.toString() : "";

  // 9. Extract apex
  const apex = extractApex(hostname);

  return {
    cleanUrl: parsed.toString(),
    apex,
    hasPaidAdTelemetry,
    burnerSocialHandle,
  };
}
