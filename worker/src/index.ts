// ============================================================
// index.ts – HTTP router, CORS, input validation, cache wrapper
// ============================================================

import { sanitizeUrl } from "./ssrf.js";
import { checkDns } from "./checks/dns.js";
import { checkRdap } from "./checks/rdap.js";
import { checkHttpProbe } from "./checks/httpProbe.js";
import { checkMaildrop } from "./checks/maildrop.js";
import { computeScore } from "./scoring.js";
import type {
  AnalyzeRequest,
  AnalyzeResponse,
  DnsResult,
  RdapResult,
  HttpProbeResult,
  MaildropResult,
} from "./types.js";

export interface Env {
  ALLOWED_ORIGINS: string;
}

const VERSION = "1.0.0";
const CACHE_TTL = 3600; // seconds

function corsHeaders(origin: string | null, allowedOrigins: string): Record<string, string> {
  const allowed =
    allowedOrigins === "*"
      ? "*"
      : allowedOrigins.split(",").map((s) => s.trim());

  let acao: string;
  if (allowed === "*") {
    acao = "*";
  } else if (origin && (allowed as string[]).includes(origin)) {
    acao = origin;
  } else {
    acao = (allowed as string[])[0] ?? "*";
  }

  return {
    "Access-Control-Allow-Origin": acao,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
}

function jsonResponse(
  data: unknown,
  status: number,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...extraHeaders,
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get("origin");
    const cors = corsHeaders(origin, env.ALLOWED_ORIGINS ?? "*");

    // ── Preflight ──────────────────────────────────────────────
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    // ── Health ─────────────────────────────────────────────────
    if (url.pathname === "/api/health" && request.method === "GET") {
      return jsonResponse({ status: "ok", version: VERSION }, 200, cors);
    }

    // ── Analyze ────────────────────────────────────────────────
    if (url.pathname === "/api/analyze" && request.method === "POST") {
      return handleAnalyze(request, env, cors);
    }

    return jsonResponse({ error: "Not found" }, 404, cors);
  },
};

async function handleAnalyze(
  request: Request,
  _env: Env,
  cors: Record<string, string>
): Promise<Response> {
  // 1. Parse body
  let body: AnalyzeRequest;
  try {
    body = (await request.json()) as AnalyzeRequest;
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400, cors);
  }

  if (!body.url || typeof body.url !== "string") {
    return jsonResponse({ error: "Missing required field: url" }, 400, cors);
  }

  // 2. SSRF guard & URL sanitization
  let sanitized: ReturnType<typeof sanitizeUrl>;
  try {
    sanitized = sanitizeUrl(body.url, body.adUrl);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : "Invalid URL";
    return jsonResponse({ error: msg }, 400, cors);
  }

  const { apex, cleanUrl, hasPaidAdTelemetry, burnerSocialHandle } = sanitized;

  // 3. Check cache
  const cacheKey = new Request(
    `https://storefront-xray-cache.internal/domain/${apex}`
  );
  const cache = caches.default;
  const cached = await cache.match(cacheKey);
  if (cached) {
    const cachedData = await cached.json() as AnalyzeResponse;
    return jsonResponse(cachedData, 200, {
      ...cors,
      "X-Cache": "HIT",
      "Cache-Control": `public, max-age=${CACHE_TTL}`,
    });
  }

  // 4. Run all passive checks in parallel
  const [dnsSettled, rdapSettled, httpSettled] = await Promise.allSettled([
    checkDns(apex),
    checkRdap(apex),
    checkHttpProbe(cleanUrl),
  ]);

  const dns: DnsResult | null =
    dnsSettled.status === "fulfilled" ? dnsSettled.value : null;
  const rdap: RdapResult | null =
    rdapSettled.status === "fulfilled" ? rdapSettled.value : null;
  const http: HttpProbeResult | null =
    httpSettled.status === "fulfilled" ? httpSettled.value : null;

  // 5. Mail-drop check (uses extracted legal text from http probe)
  const maildrop: MaildropResult = checkMaildrop(http?.extractedLegalText ?? []);

  // 6. Score
  const score = computeScore({
    dns,
    rdap,
    http,
    maildrop,
    hasPaidAdTelemetry,
    burnerSocialHandle,
  });

  // 7. Build response (do NOT include raw user IP or submitted URL path)
  const responseData: AnalyzeResponse = {
    apex,
    cleanUrl,
    score,
    dns,
    rdap,
    http,
    maildrop,
    meta: {
      hasPaidAdTelemetry,
      burnerSocialHandle,
      cachedAt: new Date().toISOString(),
      version: VERSION,
    },
  };

  // 8. Store in cache
  const responseToCache = new Response(JSON.stringify(responseData), {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": `public, max-age=${CACHE_TTL}`,
    },
  });
  await cache.put(cacheKey, responseToCache);

  return jsonResponse(responseData, 200, {
    ...cors,
    "X-Cache": "MISS",
    "Cache-Control": `public, max-age=${CACHE_TTL}`,
  });
}
