# Storefront X-Ray — Phase 2 & 3 Roadmap

**Infrastructure Baseline:** `$0/month` (GitHub Pages static frontend + Cloudflare Workers Free Tier + Edge Cache API).  
**Live Frontend:** `https://jcorcione.github.io/storefront-xray/`  
**Live Worker API:** `https://storefront-xray.gigawerx.workers.dev`

---

## Phase 1 — Core Passive Scanner (Completed)
- **Worker Engine (`worker/src/`):**
  - SSRF sanitizer (`ssrf.ts`) blocking private/local IPs and extracting `ttclid`/`fbclid` + auto-generated burner social handles.
  - Parallel passive checks: Cloudflare DoH (`dns.ts`: A, MX, TXT/SPF, DMARC, `www` NXDOMAIN, NS, low-TTL PaaS detection), authoritative RDAP (`rdap.ts`: Verisign `.com`/`.net` + `rdap.org` fallback), HTTP header/HTML scan (`httpProbe.ts`: native Shopify vs. spoofed CDN badges, ad-disclaimer boilerplate, legal text extraction), and mail-drop matcher (`maildrop.ts` against `data/maildrop-addresses.json`).
  - Domain-level 3,600 s edge caching (`caches.default`) with zero user-IP persistence.
- **Static Frontend (`web/`):** Dark-mode scanner UI, `?url=` auto-scan query support, shareable plain-text report export, and raw JSON telemetry drawer.

---

## Phase 2 — Scoring Calibration, $0 Organic Engine & Monetization (Implemented)
1. **Scoring Weight Calibration (`worker/src/scoring.ts` & `worker/test/scoring.test.ts`):**
   - Fixed non-monotonic domain-age and term weights (`<30d: +30`, `<90d: +25`, `<270d: +15`; short-term `<90d: +10`, 1-year `<365d: +5`).
   - Added missing `nameservers: []` fixture fields in `scoring.test.ts` so TypeScript strict checking passes cleanly.
2. **$0-Baseline API Auth & Edge Rate Limiting (`worker/src/auth.ts`, `worker/src/index.ts`, `openapi.json`):**
   - Added `authenticateRequest()` supporting `X-RapidAPI-Proxy-Secret` (`RAPIDAPI_PROXY_SECRET`) and comma-separated `X-API-Key` (`API_KEYS`) secrets via constant-time comparison.
   - Added `checkPublicRateLimit()` using SHA-256 hashed IPs + 15-minute buckets in `caches.default` (20 req / 15 min free public cap; bypassed for authenticated RapidAPI/API-key callers; zero raw IP storage).
   - Added `openapi.json` (OpenAPI 3.0.3) for 1-click RapidAPI listing import.
3. **$0 Organic Traffic Engine (`web/guides/`, `web/index.html`, `web/sitemap.xml`):**
   - Created 4 high-intent static SEO landing pages (`tiktok-shop-scam-checker.html`, `facebook-ad-store-scam-checker.html`, `shopify-scam-store-checker.html`, `check-website-legit.html`) with `FAQPage` JSON-LD, canonical tags, and inline quick-scan forms.
   - Added `WebApplication` JSON-LD and scam-check guide cards to `web/index.html`; updated `web/sitemap.xml` with all 6 URLs.
   - Added ready-to-paste WordPress cross-link/embed snippets in `docs/blog-crosslink-snippets.html` for `https://tooledout.com`.
4. **Amazon Associates Phase 2 Integration (`web/config.js`, `web/app.js`, `web/styles.css`):**
   - When `score >= 50`, `renderSafeCallout()` extracts product keywords from the scanned URL slug and renders a featured Amazon verified search card (`tag=primepicks00d-20`, `rel="noopener noreferrer sponsored"`) with required FTC/Amazon commission disclosure.

---

## Phase 3 — Distribution & Revenue Activation (Next Operator Actions)
1. **Deploy Worker Secrets & Code:**
   - Set `RAPIDAPI_PROXY_SECRET` and `API_KEYS` with `npx wrangler secret put`, then run `npx wrangler deploy`.
2. **Publish RapidAPI Listing:**
   - Import `openapi.json` in RapidAPI Studio, point base URL to `https://storefront-xray.gigawerx.workers.dev`, and set Free (`100 req/mo`), Pro (`$9/mo`), and Ultra (`$29/mo`) tiers.
3. **Google Search Console Indexing:**
   - Verify `https://jcorcione.github.io/storefront-xray/` in GSC and submit `https://jcorcione.github.io/storefront-xray/sitemap.xml`.
4. **Ecosystem Cross-Linking:**
   - Paste snippets from `docs/blog-crosslink-snippets.html` into high-traffic tool, deal, and buyer-guide posts on `https://tooledout.com`.
5. **Self-Serve Key Provisioning (Optional Once Revenue > $0):**
   - Upgrade from `API_KEYS` secret list to Cloudflare Workers KV + Stripe Payment Links webhook only after RapidAPI/direct demand justifies it.
