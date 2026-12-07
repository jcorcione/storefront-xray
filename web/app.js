// ============================================================
// app.js – Storefront X-Ray frontend logic
// ============================================================
// Depends on config.js (must be loaded first).

(function () {
  "use strict";

  // ---- DOM Refs ----
  const scanForm = document.getElementById("scan-form");
  const urlInput = document.getElementById("url-input");
  const adUrlInput = document.getElementById("ad-url-input");
  const btnScan = document.getElementById("btn-scan");
  const loadingStatus = document.getElementById("loading-status");
  const loadingText = document.getElementById("loading-text");
  const errorBanner = document.getElementById("error-banner");

  const resultsPanel = document.getElementById("results-panel");
  const scoreCard = document.getElementById("score-card");
  const scoreNumber = document.getElementById("score-number");
  const scoreBar = document.getElementById("score-bar");
  const verdictBanner = document.getElementById("verdict-banner");
  const scoreMeta = document.getElementById("score-meta");

  const findingsByCategory = document.getElementById("findings-by-category");
  const safeCallout = document.getElementById("safe-callout");
  const safeRetailersGrid = document.getElementById("safe-retailers-grid");

  const telemetryToggle = document.getElementById("telemetry-toggle");
  const telemetryBody = document.getElementById("telemetry-body");
  const telemetryPre = document.getElementById("telemetry-pre");

  const btnCopy = document.getElementById("btn-copy");
  const btnNewScan = document.getElementById("btn-new-scan");

  const optionalToggle = document.getElementById("optional-toggle");
  const optionalFields = document.getElementById("optional-fields");

  // ---- State ----
  let lastResult = null;

  // ---- Optional toggle ----
  optionalToggle.addEventListener("click", () => {
    const open = optionalFields.classList.toggle("open");
    optionalToggle.classList.toggle("open", open);
    optionalToggle.setAttribute("aria-expanded", String(open));
  });

  // ---- Telemetry toggle ----
  telemetryToggle.addEventListener("click", () => {
    const open = telemetryBody.classList.toggle("open");
    telemetryToggle.classList.toggle("open", open);
    telemetryToggle.setAttribute("aria-expanded", String(open));
  });

  // ---- Tier helpers ----
  const TIER_COLORS = {
    LOW_RISK: "var(--tier-low)",
    CAUTION: "var(--tier-caution)",
    HIGH_RISK: "var(--tier-high)",
    CRITICAL_RISK: "var(--tier-critical)",
  };

  const CATEGORY_LABELS = {
    domain: "🗓️ Domain",
    infrastructure: "🌐 Infrastructure",
    storefront: "🛒 Storefront",
    entity: "🏢 Corporate & Ad Signals",
  };

  const CATEGORY_ORDER = ["domain", "infrastructure", "storefront", "entity"];

  function tierColor(tier) {
    return TIER_COLORS[tier] || "var(--accent)";
  }

  // ---- Set loading state ----
  function setLoading(isLoading, message) {
    btnScan.disabled = isLoading;
    loadingStatus.classList.toggle("visible", isLoading);
    if (message) loadingText.textContent = message;
  }

  // ---- Show error ----
  function showError(msg) {
    errorBanner.textContent = msg;
    errorBanner.classList.add("visible");
  }

  function clearError() {
    errorBanner.textContent = "";
    errorBanner.classList.remove("visible");
  }

  // ---- Animate score number ----
  function animateNumber(el, target, duration = 600) {
    const start = performance.now();
    const from = 0;
    function step(now) {
      const elapsed = now - start;
      const progress = Math.min(elapsed / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
      el.textContent = Math.round(from + (target - from) * eased);
      if (progress < 1) requestAnimationFrame(step);
      else el.textContent = target;
    }
    requestAnimationFrame(step);
  }

  // ---- Render score card ----
  function renderScore(data) {
    const { score, tier, tierLabel } = data.score;
    const color = tierColor(tier);

    scoreCard.style.setProperty("--tier-color", color);
    scoreNumber.style.color = color;

    animateNumber(scoreNumber, score);
    setTimeout(() => {
      scoreBar.style.width = score + "%";
    }, 50);
    scoreBar.style.background = color;

    verdictBanner.textContent = tierLabel;
    verdictBanner.style.color = color;
    verdictBanner.style.borderColor = color;

    const cacheHit = data.meta?.cachedAt ? `Cached at ${new Date(data.meta.cachedAt).toLocaleTimeString()}` : "";
    scoreMeta.textContent = `Domain: ${data.apex} ${cacheHit ? "· " + cacheHit : ""}`;
  }

  // ---- Render findings ----
  function renderFindings(data) {
    findingsByCategory.innerHTML = "";

    const findings = data.score.findings || [];
    if (findings.length === 0) {
      const card = document.createElement("div");
      card.className = "findings-card";
      card.innerHTML = `
        <div class="findings-card-header">Evidence Breakdown</div>
        <div class="no-findings">
          <span class="no-findings-icon">✅</span>
          No risk signals detected. All passive checks passed.
        </div>
      `;
      findingsByCategory.appendChild(card);
      return;
    }

    // Group by category
    const groups = {};
    for (const f of findings) {
      if (!groups[f.category]) groups[f.category] = [];
      groups[f.category].push(f);
    }

    for (const cat of CATEGORY_ORDER) {
      if (!groups[cat]) continue;
      const card = document.createElement("div");
      card.className = "findings-card";
      card.innerHTML = `<div class="findings-card-header">${CATEGORY_LABELS[cat] || cat}</div>`;
      for (const f of groups[cat]) {
        const item = document.createElement("div");
        item.className = "finding-item";
        item.innerHTML = `
          <div class="sev-pill sev-${f.severity}">${f.severity}</div>
          <div class="finding-body">
            <div class="finding-title">${escHtml(f.title)}</div>
            <div class="finding-detail">${escHtml(f.detail)}</div>
          </div>
          <div class="finding-points">+${f.points}</div>
        `;
        card.appendChild(item);
      }
      findingsByCategory.appendChild(card);
    }
  }

  // ---- Product keyword extractor for verified Amazon search ----
  function extractProductQuery(rawUrl) {
    if (!rawUrl) return "";
    try {
      const parsed = new URL(rawUrl);
      const segments = parsed.pathname
        .split("/")
        .map((s) => s.trim())
        .filter(Boolean);
      const genericSlugs = new Set([
        "products",
        "product",
        "collections",
        "collection",
        "pages",
        "shop",
        "store",
        "item",
        "items",
        "p",
        "dp",
        "en",
        "us",
      ]);
      const candidate = [...segments]
        .reverse()
        .find((seg) => !genericSlugs.has(seg.toLowerCase()) && !/^\d+$/.test(seg));
      if (!candidate) return "";
      const cleaned = decodeURIComponent(candidate)
        .replace(/\.(html?|php|aspx?)$/i, "")
        .replace(/[-_]+/g, " ")
        .replace(/[^a-zA-Z0-9\s]/g, " ")
        .replace(/\s+/g, " ")
        .trim();
      return cleaned.length >= 3 ? cleaned.slice(0, 64) : "";
    } catch {
      return "";
    }
  }

  // ---- Render safe retailers & Amazon Associates card ----
  function renderSafeCallout(score, cleanUrl) {
    if (score >= 50) {
      safeRetailersGrid.innerHTML = "";
      const tag = (typeof CONFIG !== "undefined" && CONFIG.AMAZON_ASSOCIATES_TAG) || "primepicks00d-20";
      const disclosure =
        (typeof CONFIG !== "undefined" && CONFIG.AMAZON_DISCLOSURE) ||
        "As an Amazon Associate, we earn from qualifying purchases.";
      const productQuery = extractProductQuery(cleanUrl || urlInput.value.trim());

      const amazonUrl = productQuery
        ? `https://www.amazon.com/s?k=${encodeURIComponent(productQuery)}&tag=${encodeURIComponent(tag)}`
        : `https://www.amazon.com/?tag=${encodeURIComponent(tag)}`;

      const amazonCard = document.createElement("a");
      amazonCard.className = "safe-amazon-card";
      amazonCard.href = amazonUrl;
      amazonCard.target = "_blank";
      amazonCard.rel = "noopener noreferrer sponsored";
      amazonCard.innerHTML = `
        <div class="safe-amazon-top">
          <span class="safe-amazon-badge">Verified Alternative</span>
          <span class="safe-amazon-cta">Check on Amazon →</span>
        </div>
        <div class="safe-amazon-title">${
          productQuery
            ? `Search "${escHtml(productQuery)}" on Amazon`
            : "Find verified sellers on Amazon"
        }</div>
        <div class="safe-amazon-note">A-to-z Guarantee, verified seller reviews &amp; real return policy</div>
      `;
      safeRetailersGrid.appendChild(amazonCard);

      const retailers = (typeof CONFIG !== "undefined" && CONFIG.SAFE_RETAILERS) || [];
      for (const r of retailers) {
        const link = document.createElement("a");
        link.className = "safe-retailer-link";
        link.href = r.url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.innerHTML = `
          <span class="safe-retailer-name">${escHtml(r.name)}</span>
          <span class="safe-retailer-note">${escHtml(r.note)}</span>
        `;
        safeRetailersGrid.appendChild(link);
      }

      let disclosureEl = document.getElementById("safe-disclosure");
      if (!disclosureEl) {
        disclosureEl = document.createElement("p");
        disclosureEl.id = "safe-disclosure";
        disclosureEl.className = "safe-disclosure";
        safeCallout.appendChild(disclosureEl);
      }
      disclosureEl.textContent = disclosure;

      safeCallout.classList.add("visible");
    } else {
      safeCallout.classList.remove("visible");
    }
  }

  // ---- Render full results ----
  function renderResults(data) {
    renderScore(data);
    renderFindings(data);
    renderSafeCallout(data.score.score, data.cleanUrl);

    // Telemetry JSON
    telemetryPre.textContent = JSON.stringify(data, null, 2);

    // Show results panel with animation
    resultsPanel.style.display = "block";
    requestAnimationFrame(() => {
      resultsPanel.classList.add("visible");
    });

    // Smooth scroll to results
    setTimeout(() => {
      resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 100);

    lastResult = data;
  }

  // ---- Copy report to clipboard ----
  btnCopy.addEventListener("click", () => {
    if (!lastResult) return;
    const text = buildPlainTextReport(lastResult);
    navigator.clipboard.writeText(text).then(() => {
      const orig = btnCopy.textContent;
      btnCopy.textContent = "✅ Copied!";
      setTimeout(() => { btnCopy.textContent = orig; }, 2000);
    }).catch(() => {
      // Fallback: show text in a prompt
      window.prompt("Copy this report:", text);
    });
  });

  // ---- New scan ----
  btnNewScan.addEventListener("click", () => {
    resultsPanel.classList.remove("visible");
    setTimeout(() => {
      resultsPanel.style.display = "none";
      findingsByCategory.innerHTML = "";
      scoreNumber.textContent = "—";
      scoreBar.style.width = "0%";
      verdictBanner.textContent = "—";
      scoreMeta.textContent = "";
      telemetryBody.classList.remove("open");
      telemetryToggle.classList.remove("open");
      telemetryPre.textContent = "";
      safeCallout.classList.remove("visible");
    }, 350);
    urlInput.value = "";
    adUrlInput.value = "";
    if (window.location.search) {
      history.replaceState(null, "", window.location.pathname);
    }
    urlInput.focus();
  });

  // ---- Form submit ----
  scanForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    await runScan();
  });

  async function runScan() {
    clearError();

    const url = urlInput.value.trim();
    const adUrl = adUrlInput.value.trim();

    if (!url) {
      showError("Please enter a storefront URL to scan.");
      urlInput.focus();
      return;
    }

    // Basic client-side URL validation
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad protocol");
      }
    } catch {
      showError("Please enter a valid http:// or https:// URL.");
      urlInput.focus();
      return;
    }

    // Update URL bar for shareable link
    try {
      const shareParams = new URLSearchParams();
      shareParams.set("url", url);
      if (adUrl) shareParams.set("adUrl", adUrl);
      history.replaceState(null, "", `${window.location.pathname}?${shareParams.toString()}`);
    } catch {
      // Ignore history errors in restricted contexts
    }

    setLoading(true, "Running passive DNS, RDAP & header checks…");

    // Hide previous results
    resultsPanel.classList.remove("visible");
    setTimeout(() => {
      if (!resultsPanel.classList.contains("visible")) {
        resultsPanel.style.display = "none";
      }
    }, 350);

    const baseUrl =
      (typeof CONFIG !== "undefined" && CONFIG.API_BASE_URL) ||
      "http://localhost:8787";

    try {
      const payload = { url };
      if (adUrl) payload.adUrl = adUrl;

      const resp = await fetch(`${baseUrl}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({ error: "Unknown error" }));
        throw new Error(err.error || `HTTP ${resp.status}`);
      }

      const data = await resp.json();
      setLoading(false);
      renderResults(data);
    } catch (err) {
      setLoading(false);
      if (err.name === "TypeError" && err.message.includes("fetch")) {
        showError(
          "Cannot reach the scanner API. For local dev: start the Worker with `npx wrangler dev` and ensure config.js points to localhost:8787."
        );
      } else {
        showError(`Scan failed: ${err.message}`);
      }
    }
  }

  // ---- Auto-scan from ?url= query parameter ----
  (function initFromQuery() {
    const params = new URLSearchParams(window.location.search);
    const qUrl = params.get("url");
    const qAdUrl = params.get("adUrl");
    if (qUrl) {
      urlInput.value = qUrl;
      if (qAdUrl) {
        adUrlInput.value = qAdUrl;
        optionalFields.classList.add("open");
        optionalToggle.classList.add("open");
        optionalToggle.setAttribute("aria-expanded", "true");
      }
      runScan();
    }
  })();

  // ---- Helpers ----
  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function buildPlainTextReport(data) {
    const lines = [];
    lines.push("═══════════════════════════════════════");
    lines.push("  STOREFRONT X-RAY — RISK REPORT");
    lines.push("═══════════════════════════════════════");
    lines.push(`Domain:   ${data.apex}`);
    lines.push(`Score:    ${data.score.score} / 100`);
    lines.push(`Verdict:  ${data.score.tierLabel}`);
    lines.push(`Scanned:  ${data.meta?.cachedAt || new Date().toISOString()}`);
    lines.push("");

    if (data.score.findings.length === 0) {
      lines.push("✅ No risk signals detected.");
    } else {
      lines.push("── Risk Signals Detected ──────────────");
      for (const f of data.score.findings) {
        lines.push(`[${f.severity.toUpperCase()}] ${f.title} (+${f.points} pts)`);
        lines.push(`  ${f.detail}`);
        lines.push("");
      }
    }

    lines.push("── About This Report ──────────────────");
    lines.push("Storefront X-Ray performs passive checks only.");
    lines.push("Zero stored data. Zero tracking cookies.");
    const shareUrl = `${window.location.origin}${window.location.pathname}?url=${encodeURIComponent(data.cleanUrl || urlInput.value.trim())}`;
    lines.push(`Re-run / Share: ${shareUrl}`);
    lines.push("═══════════════════════════════════════");

    return lines.join("\n");
  }
})();
