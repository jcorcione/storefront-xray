// ============================================================
// types.ts – Shared TypeScript types for Storefront X-Ray
// ============================================================

export interface AnalyzeRequest {
  url: string;
  adUrl?: string;
}

export interface SanitizedUrl {
  cleanUrl: string;
  apex: string;
  hasPaidAdTelemetry: boolean;
  burnerSocialHandle: boolean;
}

// ---- DNS ----
export interface DnsResult {
  ipv4s: string[];
  lowestTtl: number | null;
  lowTtl: boolean;
  paasProvider: string | null; // "render" | "vercel" | "netlify" | "shopify" | null
  hasMx: boolean;
  hasSpf: boolean;
  hasDmarc: boolean;
  hasWww: boolean;
  wwwNxdomain: boolean;
  nameservers: string[];
}

// ---- RDAP ----
export interface RdapResult {
  available: boolean; // true only on definitive RDAP success
  domainAgeDays: number | null;
  registrationTermDays: number | null;
  registrar: string | null;
  registrationDate: string | null;
  expirationDate: string | null;
  nameservers: string[];
}

// ---- HTTP Probe ----
export interface HttpProbeResult {
  status: number | null;
  finalUrl: string | null;
  server: string | null;
  cfRay: string | null;
  isNativeShopify: boolean;
  spoofedShopifyBadges: boolean;
  hasAdDisclaimerBoilerplate: boolean;
  extractedLegalText: string[];
}

// ---- Mail-Drop ----
export interface MaildropResult {
  matched: boolean;
  matchedLabel: string | null;
  matchedAddress: string | null;
}

// ---- Scoring ----
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Category = "domain" | "infrastructure" | "storefront" | "entity";

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  points: number;
  title: string;
  detail: string;
}

export type RiskTier =
  | "LOW_RISK"
  | "CAUTION"
  | "HIGH_RISK"
  | "CRITICAL_RISK";

export interface ScoreResult {
  score: number;
  tier: RiskTier;
  tierLabel: string;
  findings: Finding[];
}

// ---- Full API Response ----
export interface AnalyzeResponse {
  apex: string;
  cleanUrl: string;
  score: ScoreResult;
  dns: DnsResult | null;
  rdap: RdapResult | null;
  http: HttpProbeResult | null;
  maildrop: MaildropResult | null;
  meta: {
    hasPaidAdTelemetry: boolean;
    burnerSocialHandle: boolean;
    cachedAt: string;
    version: string;
  };
}
