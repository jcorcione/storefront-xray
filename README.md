# Storefront X-Ray 🔍

**Zero-cost passive risk scanner for social-ad storefronts.**

Paste any TikTok or Facebook ad product URL. Storefront X-Ray runs parallel passive DNS, RDAP registration, and HTTP header checks to surface burner-store risk signals — no login, no paid APIs, no tracking.

---

## Quick Start (Local Dev)

### Prerequisites
- Node.js 18+
- npm 9+

### 1. Install Worker dependencies

```bash
cd worker
npm install
```

### 2. Start the Cloudflare Worker locally

```bash
cd worker
npx wrangler dev
# → Worker available at http://localhost:8787
```

### 3. Serve the frontend locally

Open `web/index.html` directly in a browser **or** run a simple static server:

```bash
# From repo root
npx serve web
# → Frontend at http://localhost:3000
```

> **Important:** Edit `web/config.js` and set `API_BASE_URL` to `"http://localhost:8787"` for local development.

### 4. Run unit tests

```bash
cd worker
npm test
```

---

## Running Tests

```bash
cd worker
npm test          # single run (Vitest)
npm run test:watch # watch mode
```

All three test suites must pass:
- `ssrf.test.ts` — URL sanitizer, SSRF blocks, ad telemetry, burner handle detection
- `maildrop.test.ts` — Address normalization & registered-agent matching
- `scoring.test.ts` — Scoring weights, tier classification, burner-store fixture (CRITICAL_RISK)

---

## Cloudflare Deploy

### 1. Authenticate Wrangler

```bash
npx wrangler login
```

### 2. Dry-run (compile & bundle check — no deploy)

```bash
cd worker
npm run deploy:dry
```

### 3. Deploy to Cloudflare Workers Free Tier

```bash
cd worker
npx wrangler deploy
# → Deployed to https://storefront-xray.<your-subdomain>.workers.dev
```

### 4. Lock CORS to your GitHub Pages origin (before production)

Edit `worker/wrangler.jsonc`:

```jsonc
"vars": {
  "ALLOWED_ORIGINS": "https://YOUR-USERNAME.github.io"
}
```

Then redeploy.

### 5. Update frontend API URL

Edit `web/config.js`:

```js
API_BASE_URL: "https://storefront-xray.YOUR-SUBDOMAIN.workers.dev",
```

---

## GitHub Pages Deploy

The included workflow (`.github/workflows/deploy-pages.yml`) automatically deploys the `web/` directory to GitHub Pages on every push to `main`.

**Setup steps:**
1. Push this repo to GitHub.
2. Go to **Settings → Pages → Source** and select **GitHub Actions**.
3. Push to `main` — the workflow deploys `web/` automatically.

---

## Architecture

```
storefront-xray/
├── worker/           # Cloudflare Worker (TypeScript, Wrangler v4)
│   ├── src/
│   │   ├── index.ts         # HTTP router, CORS, cache wrapper
│   │   ├── types.ts         # Shared TypeScript types
│   │   ├── ssrf.ts          # URL sanitizer & SSRF guard
│   │   ├── scoring.ts       # Deterministic 0-100 risk engine
│   │   └── checks/
│   │       ├── dns.ts       # Cloudflare DoH (A, MX, TXT, DMARC, NS, www)
│   │       ├── rdap.ts      # Authoritative RDAP (Verisign .com/.net + rdap.org fallback)
│   │       ├── httpProbe.ts # HTTP headers & HTML passive scan
│   │       └── maildrop.ts  # Mail-drop address matcher
│   └── test/
│       ├── ssrf.test.ts
│       ├── maildrop.test.ts
│       └── scoring.test.ts
├── data/
│   └── maildrop-addresses.json  # 12 known mail-drop / registered-agent hubs
└── web/              # Static frontend (GitHub Pages)
    ├── index.html
    ├── privacy.html
    ├── styles.css
    ├── config.js     # API_BASE_URL toggle
    └── app.js
```

## Scoring Reference

| Signal | Category | Severity | Points |
|---|---|---|---|
| Domain < 30 days old | domain | critical | +30 |
| Domain 30–90 days old | domain | high | +15 |
| Domain 90–270 days old | domain | medium | +20 |
| 1-year term + age < 90 days | domain | medium | +5 |
| 1-year registration term (≤ 370 days, non-mature) | domain | low | +10 |
| RDAP registration data unavailable | domain | low | +10 |
| No MX records | infrastructure | critical | +20 |
| Missing SPF + DMARC | infrastructure | medium | +10 |
| www returns NXDOMAIN | infrastructure | medium | +10 |
| Low TTL on Render/Vercel/Netlify IP | infrastructure | low | +5 |
| HiChina / Alibaba Cloud registrar or NS | infrastructure | high | +25 |
| Hotlinked Shopify CDN on non-Shopify host | storefront | critical | +25 |
| Paid-ad disclaimer boilerplate | storefront | medium | +10 |
| Missing legal identity on native Shopify | storefront | medium | +15 |
| Known mail-drop / registered-agent address | entity | high | +20 |
| Paid-ad click-ID in URL (ttclid/fbclid) | entity | low | +5 |
| Auto-generated burner social handle | entity | high | +15 |
| Compound dropship ad-funnel pattern | entity | high | +15 |

**Risk Tiers:** `0–24` LOW_RISK · `25–49` CAUTION · `50–74` HIGH_RISK · `75–100` CRITICAL_RISK

## Privacy & Security

- **No stored data:** User IPs and submitted URLs are never persisted.
- **SSRF protection:** Rejects private IPs, localhost, `.local`, `.internal`, raw IPv4/IPv6.
- **Cache:** Domain-level (not user-level) cache for 3,600 s via `caches.default`.
- **Timeout:** All outbound requests use `AbortSignal.timeout(4000)`.
- **Body limit:** HTML reads capped at 1.5 MB.
- **Zero-cost:** Runs entirely on Cloudflare Workers Free Tier. No paid APIs, no database.

## License

MIT
