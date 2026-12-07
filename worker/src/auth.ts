// ============================================================
// auth.ts – $0-baseline API auth (RapidAPI + API keys) & edge rate limiting
// ============================================================

export interface AuthEnv {
  RAPIDAPI_PROXY_SECRET?: string;
  API_KEYS?: string;
  PUBLIC_RATE_LIMIT?: string;
}

export type AuthTier = "rapidapi" | "api_key" | "public";

export interface AuthResult {
  tier: AuthTier;
  bypassRateLimit: boolean;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfter: number;
}

const DEFAULT_PUBLIC_LIMIT = 20;
const WINDOW_SECONDS = 900; // 15-minute sliding bucket

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  const maxLen = Math.max(bufA.length, bufB.length);
  let diff = bufA.length ^ bufB.length;
  for (let i = 0; i < maxLen; i++) {
    const byteA = i < bufA.length ? bufA[i] : 0;
    const byteB = i < bufB.length ? bufB[i] : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

/**
 * Authenticates incoming API requests using zero-cost Cloudflare Worker secrets:
 * 1. RapidAPI proxy secret (`X-RapidAPI-Proxy-Secret`)
 * 2. Comma-separated direct API keys (`X-API-Key`)
 * 3. Unauthenticated public browser/OSS traffic (subject to edge rate limit)
 */
export function authenticateRequest(request: Request, env: AuthEnv): AuthResult {
  const rapidSecret = env.RAPIDAPI_PROXY_SECRET?.trim();
  if (rapidSecret) {
    const incomingSecret = request.headers.get("X-RapidAPI-Proxy-Secret")?.trim();
    if (incomingSecret && constantTimeEqual(incomingSecret, rapidSecret)) {
      return { tier: "rapidapi", bypassRateLimit: true };
    }
  }

  const configuredKeys = (env.API_KEYS ?? "")
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean);
  if (configuredKeys.length > 0) {
    const incomingKey = request.headers.get("X-API-Key")?.trim();
    if (incomingKey && configuredKeys.some((k) => constantTimeEqual(incomingKey, k))) {
      return { tier: "api_key", bypassRateLimit: true };
    }
  }

  return { tier: "public", bypassRateLimit: false };
}

async function hashIpForBucket(ip: string, bucket: number): Promise<string> {
  const data = new TextEncoder().encode(`${bucket}:${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Enforces a per-IP rate limit via Cloudflare Edge Cache (`caches.default`)
 * without storing raw IP addresses or requiring paid KV/Durable Objects.
 */
export async function checkPublicRateLimit(
  request: Request,
  cache: Cache,
  maxRequests = DEFAULT_PUBLIC_LIMIT,
  nowMs = Date.now()
): Promise<RateLimitResult> {
  const limit = Number.isFinite(maxRequests) && maxRequests > 0
    ? Math.floor(maxRequests)
    : DEFAULT_PUBLIC_LIMIT;

  const nowSec = Math.floor(nowMs / 1000);
  const bucket = Math.floor(nowSec / WINDOW_SECONDS);
  const retryAfter = Math.max(1, (bucket + 1) * WINDOW_SECONDS - nowSec);

  const clientIp =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "anonymous";

  const ipHash = await hashIpForBucket(clientIp, bucket);
  const key = new Request(
    `https://storefront-xray-ratelimit.internal/${bucket}/${ipHash}`
  );

  let currentCount = 0;
  const existing = await cache.match(key);
  if (existing) {
    const parsed = parseInt(await existing.text(), 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      currentCount = parsed;
    }
  }

  if (currentCount >= limit) {
    return {
      allowed: false,
      limit,
      remaining: 0,
      retryAfter,
    };
  }

  const nextCount = currentCount + 1;
  await cache.put(
    key,
    new Response(String(nextCount), {
      headers: {
        "Content-Type": "text/plain",
        "Cache-Control": `public, max-age=${WINDOW_SECONDS}`,
      },
    })
  );

  return {
    allowed: true,
    limit,
    remaining: Math.max(0, limit - nextCount),
    retryAfter,
  };
}
