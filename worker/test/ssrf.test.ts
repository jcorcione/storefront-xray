// ============================================================
// test/ssrf.test.ts – SSRF guard & URL sanitizer tests
// ============================================================

import { describe, it, expect } from "vitest";
import { sanitizeUrl, extractApex } from "../src/ssrf.js";

describe("extractApex", () => {
  it("extracts simple apex", () => {
    expect(extractApex("shop.example.com")).toBe("example.com");
  });

  it("strips www", () => {
    expect(extractApex("www.example.com")).toBe("example.com");
  });

  it("handles co.uk two-part suffix", () => {
    expect(extractApex("shop.example.co.uk")).toBe("example.co.uk");
  });

  it("handles com.au two-part suffix", () => {
    expect(extractApex("store.mysite.com.au")).toBe("mysite.com.au");
  });

  it("handles co.nz two-part suffix", () => {
    expect(extractApex("sub.brand.co.nz")).toBe("brand.co.nz");
  });

  it("handles com.br two-part suffix", () => {
    expect(extractApex("loja.empresa.com.br")).toBe("empresa.com.br");
  });

  it("returns domain unchanged when already apex", () => {
    expect(extractApex("example.com")).toBe("example.com");
  });
});

describe("sanitizeUrl – SSRF blocking", () => {
  it("blocks localhost", () => {
    expect(() => sanitizeUrl("http://localhost/")).toThrow(/blocked/i);
  });

  it("blocks .local hostnames", () => {
    expect(() => sanitizeUrl("http://myhost.local/")).toThrow(/blocked/i);
  });

  it("blocks .internal hostnames", () => {
    expect(() => sanitizeUrl("http://metadata.internal/latest/")).toThrow(/blocked/i);
  });

  it("blocks raw private IPv4 (10.x)", () => {
    expect(() => sanitizeUrl("http://10.0.0.1/")).toThrow(/IP/i);
  });

  it("blocks raw private IPv4 (192.168.x)", () => {
    expect(() => sanitizeUrl("http://192.168.1.1/")).toThrow(/IP/i);
  });

  it("blocks raw private IPv4 (172.16.x)", () => {
    expect(() => sanitizeUrl("http://172.16.5.4/")).toThrow(/IP/i);
  });

  it("blocks loopback IP 127.0.0.1", () => {
    expect(() => sanitizeUrl("http://127.0.0.1/")).toThrow(/IP/i);
  });

  it("blocks link-local 169.254.x (AWS metadata)", () => {
    expect(() => sanitizeUrl("http://169.254.169.254/latest/")).toThrow(/IP/i);
  });

  it("blocks file: protocol", () => {
    expect(() => sanitizeUrl("file:///etc/passwd")).toThrow(/protocol/i);
  });

  it("blocks ftp: protocol", () => {
    expect(() => sanitizeUrl("ftp://example.com/file")).toThrow(/protocol/i);
  });

  it("blocks data: protocol", () => {
    expect(() => sanitizeUrl("data:text/html,<h1>hi</h1>")).toThrow(/protocol/i);
  });

  it("allows valid https URL", () => {
    const result = sanitizeUrl("https://example.com/product?color=red");
    expect(result.cleanUrl).toContain("example.com");
    expect(result.apex).toBe("example.com");
  });

  it("allows valid http URL", () => {
    const result = sanitizeUrl("http://shop.example.com/");
    expect(result.apex).toBe("example.com");
  });
});

describe("sanitizeUrl – ad telemetry detection", () => {
  it("detects ttclid as paid ad telemetry", () => {
    const r = sanitizeUrl("https://example.com/?ttclid=abc123XYZ");
    expect(r.hasPaidAdTelemetry).toBe(true);
  });

  it("detects fbclid as paid ad telemetry", () => {
    const r = sanitizeUrl("https://example.com/?fbclid=IwAR123abc");
    expect(r.hasPaidAdTelemetry).toBe(true);
  });

  it("detects utm_medium=paid as paid ad telemetry", () => {
    const r = sanitizeUrl("https://example.com/?utm_medium=paid&utm_source=tiktok");
    expect(r.hasPaidAdTelemetry).toBe(true);
  });

  it("does not flag organic utm_medium", () => {
    const r = sanitizeUrl("https://example.com/?utm_medium=organic");
    expect(r.hasPaidAdTelemetry).toBe(false);
  });

  it("strips ttclid from clean URL", () => {
    const r = sanitizeUrl("https://example.com/?product=shoes&ttclid=abc123");
    expect(r.cleanUrl).not.toContain("ttclid");
    expect(r.cleanUrl).toContain("product=shoes");
  });

  it("strips all utm_ params from clean URL", () => {
    const r = sanitizeUrl(
      "https://example.com/?id=5&utm_source=tiktok&utm_medium=paid&utm_campaign=summer"
    );
    expect(r.cleanUrl).not.toContain("utm_");
    expect(r.cleanUrl).toContain("id=5");
  });
});

describe("sanitizeUrl – burner social handle detection", () => {
  it("detects auto-generated TikTok handle", () => {
    const r = sanitizeUrl(
      "https://example.com/",
      "https://www.tiktok.com/@user84545f909331/video/123"
    );
    expect(r.burnerSocialHandle).toBe(true);
  });

  it("does not flag normal brand handle", () => {
    const r = sanitizeUrl(
      "https://example.com/",
      "https://www.tiktok.com/@nike/video/123"
    );
    expect(r.burnerSocialHandle).toBe(false);
  });

  it("detects mixed-case user handle pattern", () => {
    const r = sanitizeUrl(
      "https://example.com/",
      "https://www.tiktok.com/@User9a3b7c8d12ef/video/999"
    );
    expect(r.burnerSocialHandle).toBe(true);
  });

  it("returns false when no adUrl provided", () => {
    const r = sanitizeUrl("https://example.com/");
    expect(r.burnerSocialHandle).toBe(false);
  });
});
