// ============================================================
// test/auth.test.ts – Auth tiers & edge cache rate-limit tests
// ============================================================

import { describe, it, expect } from "vitest";
import { authenticateRequest, checkPublicRateLimit } from "../src/auth.js";

function createMockCache(): Cache {
  const store = new Map<string, Response>();
  return {
    async match(request: RequestInfo | URL): Promise<Response | undefined> {
      const key = typeof request === "string" ? request : request instanceof URL ? request.toString() : request.url;
      const hit = store.get(key);
      return hit ? hit.clone() : undefined;
    },
    async put(request: RequestInfo | URL, response: Response): Promise<void> {
      const key = typeof request === "string" ? request : request instanceof URL ? request.toString() : request.url;
      store.set(key, response.clone());
    },
    async delete(request: RequestInfo | URL): Promise<boolean> {
      const key = typeof request === "string" ? request : request instanceof URL ? request.toString() : request.url;
      return store.delete(key);
    },
  } as Cache;
}

describe("authenticateRequest", () => {
  it("authenticates matching RapidAPI proxy secret", () => {
    const req = new Request("https://example.com/api/analyze", {
      headers: { "X-RapidAPI-Proxy-Secret": "secret-123" },
    });
    const res = authenticateRequest(req, { RAPIDAPI_PROXY_SECRET: "secret-123" });
    expect(res).toEqual({ tier: "rapidapi", bypassRateLimit: true });
  });

  it("rejects mismatched RapidAPI secret and falls back to public", () => {
    const req = new Request("https://example.com/api/analyze", {
      headers: { "X-RapidAPI-Proxy-Secret": "wrong-secret" },
    });
    const res = authenticateRequest(req, { RAPIDAPI_PROXY_SECRET: "secret-123" });
    expect(res).toEqual({ tier: "public", bypassRateLimit: false });
  });

  it("authenticates valid comma-separated X-API-Key", () => {
    const req = new Request("https://example.com/api/analyze", {
      headers: { "X-API-Key": "sxr_key_beta" },
    });
    const res = authenticateRequest(req, { API_KEYS: "sxr_key_alpha, sxr_key_beta" });
    expect(res).toEqual({ tier: "api_key", bypassRateLimit: true });
  });

  it("falls back to public tier when no secrets or headers are provided", () => {
    const req = new Request("https://example.com/api/analyze");
    const res = authenticateRequest(req, {});
    expect(res).toEqual({ tier: "public", bypassRateLimit: false });
  });
});

describe("checkPublicRateLimit", () => {
  it("allows up to maxRequests and blocks the next request in the same bucket", async () => {
    const cache = createMockCache();
    const fixedNow = 1_765_120_000_000;
    const req = new Request("https://example.com/api/analyze", {
      headers: { "CF-Connecting-IP": "203.0.113.42" },
    });

    const r1 = await checkPublicRateLimit(req, cache, 2, fixedNow);
    expect(r1.allowed).toBe(true);
    expect(r1.remaining).toBe(1);

    const r2 = await checkPublicRateLimit(req, cache, 2, fixedNow);
    expect(r2.allowed).toBe(true);
    expect(r2.remaining).toBe(0);

    const r3 = await checkPublicRateLimit(req, cache, 2, fixedNow);
    expect(r3.allowed).toBe(false);
    expect(r3.remaining).toBe(0);
    expect(r3.retryAfter).toBeGreaterThan(0);
  });

  it("isolates limits across different IPs and resets on new time bucket", async () => {
    const cache = createMockCache();
    const fixedNow = 1_765_120_000_000;

    const reqA = new Request("https://example.com/api/analyze", {
      headers: { "CF-Connecting-IP": "198.51.100.10" },
    });
    const reqB = new Request("https://example.com/api/analyze", {
      headers: { "CF-Connecting-IP": "198.51.100.11" },
    });

    const a1 = await checkPublicRateLimit(reqA, cache, 1, fixedNow);
    const a2 = await checkPublicRateLimit(reqA, cache, 1, fixedNow);
    const b1 = await checkPublicRateLimit(reqB, cache, 1, fixedNow);
    const aNextBucket = await checkPublicRateLimit(reqA, cache, 1, fixedNow + 900_000);

    expect(a1.allowed).toBe(true);
    expect(a2.allowed).toBe(false);
    expect(b1.allowed).toBe(true);
    expect(aNextBucket.allowed).toBe(true);
  });
});
