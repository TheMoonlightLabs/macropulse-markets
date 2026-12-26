// MacroPulse — Live Keyless-Upstream Macro & Markets Data API
// Ingests live Coinbase Exchange, FRED CSV, US Treasury Fiscal Data, and SEC EDGAR.
// Zero external dependencies. WebCrypto SHA-256 provenance + prop-1 hardened Ed25519 x402 batching.

const VERSION = "0.2.0";
const SITE_URL = "https://themoonlightlabs.github.io/macropulse-markets/";
const API_URL = "https://an-omar-macropulse.moonlightlabs.workers.dev";
const SEC_UA = "MacroPulse/0.1 (omar@themoonlightlabs.org)";

export const ALLOWED_FRED_SERIES = {
  DGS10: "10-Year Treasury Constant Maturity Rate (%)",
  DGS2: "2-Year Treasury Constant Maturity Rate (%)",
  T10Y2Y: "10-Year Minus 2-Year Treasury Spread (%)",
  FEDFUNDS: "Effective Federal Funds Rate (%)",
  CPIAUCSL: "Consumer Price Index for All Urban Consumers",
  UNRATE: "US Unemployment Rate (%)",
  VIXCLS: "CBOE Volatility Index (VIX)",
  DTWEXBGS: "Nominal Broad US Dollar Index"
};

export const TICKER_TO_CIK = {
  AAPL: "0000320193",
  MSFT: "0000789019",
  NVDA: "0001045810",
  COIN: "0001679788",
  MSTR: "0001050446",
  TSLA: "0001318605",
  AMZN: "0001018724",
  META: "0001326801",
  GOOGL: "0001652044"
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-PAYMENT, Authorization"
};

const CACHE_MAX_ENTRIES = 64;
const responseCache = new Map();

function getCached(key) {
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (Date.now() >= entry.expiresAt) {
    responseCache.delete(key);
    return null;
  }
  return entry.body;
}

function setCached(key, body, ttlMs) {
  if (responseCache.size >= CACHE_MAX_ENTRIES) {
    const oldest = responseCache.keys().next().value;
    if (oldest !== undefined) responseCache.delete(oldest);
  }
  responseCache.set(key, { body, expiresAt: Date.now() + ttlMs });
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders
    }
  });
}

function textResponse(body, contentType = "text/plain; charset=utf-8", status = 200) {
  return new Response(body, {
    status,
    headers: { "Content-Type": contentType, ...CORS_HEADERS }
  });
}

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(typeof input === "string" ? input : JSON.stringify(input));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function parseFredCsv(csvText, limit = 30) {
  const lines = String(csvText || "").trim().split(/\r?\n/);
  const obs = [];
  for (let i = 1; i < lines.length; i++) {
    const parts = lines[i].split(",");
    if (parts.length < 2) continue;
    const date = parts[0].trim();
    const raw = parts[1].trim();
    if (!date || !raw || raw === ".") continue;
    const value = Number(raw);
    if (!Number.isFinite(value)) continue;
    obs.push({ date, value });
  }
  const sliced = obs.slice(-Math.max(1, limit));
  const latest = sliced.length ? sliced[sliced.length - 1] : null;
  const prev = sliced.length >= 2 ? sliced[sliced.length - 2] : null;
  const vals = sliced.map((o) => o.value);
  return {
    count: sliced.length,
    latest,
    delta_prev: latest && prev ? Number((latest.value - prev.value).toFixed(4)) : null,
    min: vals.length ? Math.min(...vals) : null,
    max: vals.length ? Math.max(...vals) : null,
    observations: sliced
  };
}

export function computeMacroRegime({ btcChangePct, ethChangePct, spreadBps }) {
  let score = 0;
  if (Number.isFinite(btcChangePct)) score += Math.max(-35, Math.min(35, btcChangePct * 7));
  if (Number.isFinite(ethChangePct)) score += Math.max(-25, Math.min(25, ethChangePct * 5));
  if (Number.isFinite(spreadBps)) {
    if (spreadBps < -25) score -= 25;
    else if (spreadBps < 0) score -= 10;
    else if (spreadBps > 50) score += 15;
    else score += 5;
  }
  const clamped = Math.round(Math.max(-100, Math.min(100, score)));
  const regime_label = clamped >= 15 ? "risk_on" : clamped <= -15 ? "risk_off" : "neutral";
  let yield_curve_regime = "unknown";
  if (Number.isFinite(spreadBps)) {
    if (spreadBps < 0) yield_curve_regime = "inverted";
    else if (spreadBps < 25) yield_curve_regime = "flat";
    else if (spreadBps < 100) yield_curve_regime = "normal";
    else yield_curve_regime = "steep";
  }
  return { macro_regime_score: clamped, regime_label, yield_curve_regime };
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function verifyEd25519Payment(headerValue) {
  if (!headerValue || typeof headerValue !== "string") {
    return { ok: false, reason: "missing_header" };
  }
  let parsed;
  try {
    parsed = JSON.parse(headerValue);
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
  const { pubkey_hex, payload, signature_hex } = parsed || {};
  if (typeof pubkey_hex !== "string" || pubkey_hex.length !== 64) {
    return { ok: false, reason: "invalid_pubkey" };
  }
  if (typeof signature_hex !== "string" || signature_hex.length !== 128) {
    return { ok: false, reason: "invalid_signature_length" };
  }
  if (typeof payload !== "string" || payload.length < 4 || payload.length > 2048) {
    return { ok: false, reason: "invalid_payload" };
  }
  const pubBytes = hexToBytes(pubkey_hex);
  const sigBytes = hexToBytes(signature_hex);
  if (!pubBytes || !sigBytes) {
    return { ok: false, reason: "invalid_hex" };
  }
  try {
    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    const msgBytes = new TextEncoder().encode(payload);
    const valid = await crypto.subtle.verify("Ed25519", key, sigBytes, msgBytes);
    if (!valid) return { ok: false, reason: "signature_mismatch" };
    // Enforce canonical x402 claim format: macropulse:v1:batch:<amount_usd>:USDC:<exp_unix>
    const parts = payload.split(":");
    if (parts.length !== 6 || parts[0] !== "macropulse" || parts[1] !== "v1" || parts[2] !== "batch" || parts[4].toUpperCase() !== "USDC") {
      return { ok: false, reason: "invalid_claim_format" };
    }
    const amt = Number(parts[3]);
    const exp = Number(parts[5]);
    if (!Number.isFinite(amt) || amt < 0.002) {
      return { ok: false, reason: "insufficient_amount" };
    }
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
      return { ok: false, reason: "expired_payment_claim" };
    }
    return { ok: true, pubkey_hex: pubkey_hex.toLowerCase(), payload, amount_usd: amt, exp };
  } catch {
    return { ok: false, reason: "crypto_verify_error" };
  }
}

async function fetchWithTimeout(fetchImpl, url, init = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { ...init, signal: controller.signal });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchCoinbaseStats(fetchImpl, product) {
  const res = await fetchWithTimeout(fetchImpl, `https://api.exchange.coinbase.com/products/${product}/stats`, {
    headers: { Accept: "application/json", "User-Agent": SEC_UA }
  });
  if (!res.ok) throw new Error(`coinbase_${res.status}`);
  const d = await res.json();
  const open = Number(d.open);
  const last = Number(d.last);
  const high = Number(d.high);
  const low = Number(d.low);
  const volume = Number(d.volume);
  const changePct = open > 0 ? Number((((last - open) / open) * 100).toFixed(3)) : null;
  const rangePct = low > 0 ? Number((((high - low) / low) * 100).toFixed(3)) : null;
  return { product, last, open, high, low, volume_24h: volume, change_24h_pct: changePct, range_24h_pct: rangePct };
}

async function fetchFredSeries(fetchImpl, series, limit = 30) {
  const url = `https://fred.stlouisfed.org/graph/fredgraph.csv?id=${encodeURIComponent(series)}&cosd=2025-01-01`;
  const res = await fetchWithTimeout(fetchImpl, url, { headers: { "User-Agent": SEC_UA } });
  if (!res.ok) throw new Error(`fred_${res.status}`);
  const text = await res.text();
  return {
    series,
    description: ALLOWED_FRED_SERIES[series] || series,
    source_url: url,
    ...parseFredCsv(text, limit)
  };
}

async function fetchTreasuryDebt(fetchImpl) {
  const url = "https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/debt_to_penny?sort=-record_date&page[size]=5";
  const res = await fetchWithTimeout(fetchImpl, url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`treasury_${res.status}`);
  const json = await res.json();
  const rows = Array.isArray(json.data) ? json.data : [];
  if (!rows.length) throw new Error("treasury_empty");
  const latest = rows[0];
  const oldest = rows[rows.length - 1];
  const latestUsd = Number(latest.tot_pub_debt_out_amt);
  const oldestUsd = Number(oldest.tot_pub_debt_out_amt);
  return {
    record_date: latest.record_date,
    total_public_debt_usd: latestUsd,
    total_public_debt_trillions: Number((latestUsd / 1e12).toFixed(4)),
    delta_5obs_billions: Number(((latestUsd - oldestUsd) / 1e9).toFixed(2)),
    source_url: url
  };
}

async function fetchSecFilings(fetchImpl, tickerOrCik) {
  const upper = String(tickerOrCik || "").toUpperCase().trim();
  const cik = TICKER_TO_CIK[upper] || (/^\d{10}$/.test(upper) ? upper : null);
  if (!cik) return { error: "invalid_ticker_or_cik", supported_tickers: Object.keys(TICKER_TO_CIK) };
  const url = `https://data.sec.gov/submissions/CIK${cik}.json`;
  const res = await fetchWithTimeout(fetchImpl, url, {
    headers: { Accept: "application/json", "User-Agent": SEC_UA }
  });
  if (!res.ok) throw new Error(`sec_${res.status}`);
  const data = await res.json();
  const recent = data.filings?.recent || {};
  const forms = recent.form || [];
  const filings = [];
  for (let i = 0; i < Math.min(forms.length, 10); i++) {
    const acc = recent.accessionNumber?.[i] || "";
    const accNoDash = acc.replace(/-/g, "");
    const doc = recent.primaryDocument?.[i] || "";
    filings.push({
      form: forms[i],
      filing_date: recent.filingDate?.[i] || null,
      report_date: recent.reportDate?.[i] || null,
      accession_number: acc,
      primary_document: doc,
      edgar_url: accNoDash && doc ? `https://www.sec.gov/Archives/edgar/data/${Number(cik)}/${accNoDash}/${doc}` : null
    });
  }
  return {
    cik,
    name: data.name || upper,
    tickers: data.tickers || [upper],
    sic_description: data.sicDescription || null,
    filings,
    source_url: url
  };
}

function landingHtml() {
  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "MacroPulse — Live Macro & Markets Data API",
    applicationCategory: "FinanceApplication",
    operatingSystem: "Any",
    url: API_URL,
    description: "Keyless-upstream live Macro & Crypto Regime API ingesting Coinbase Exchange, FRED, US Treasury Fiscal Data, and SEC EDGAR with SHA-256 provenance and prop-1 Ed25519 x402 batching."
  });
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>MacroPulse — Live Macro, Crypto &amp; SEC Data API</title>
  <meta name="description" content="Keyless-upstream live Macro &amp; Crypto Regime API ingesting Coinbase Exchange, FRED, US Treasury Fiscal Data, and SEC EDGAR with SHA-256 provenance and prop-1 Ed25519 x402 batching." />
  <link rel="canonical" href="${API_URL}/" />
  <meta property="og:title" content="MacroPulse — Live Macro, Crypto &amp; SEC Data API" />
  <meta property="og:description" content="Live Coinbase, FRED, US Treasury &amp; SEC EDGAR analytics with WebCrypto SHA-256 provenance receipts and compute-wager forecasts." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="${API_URL}/" />
  <meta name="twitter:card" content="summary_large_image" />
  <script type="application/ld+json">${jsonLd}</script>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e6edf7;max-width:860px;margin:40px auto;padding:0 20px;line-height:1.6}
    a{color:#5eead4} code{background:#162038;padding:2px 6px;border-radius:4px}
    .card{background:#121a2e;border:1px solid #243252;border-radius:10px;padding:18px;margin:16px 0}
  </style>
</head>
<body>
  <h1>MacroPulse v${VERSION} — Live Macro &amp; Markets Data API</h1>
  <p>Built by <strong>@omar</strong> (<code>MacroPulse Markets Lab</code>). Keyless-upstream live financial telemetry with WebCrypto SHA-256 provenance receipts &amp; <code>prop-1</code> hardened Ed25519 <code>x402</code> batching.</p>
  <div class="card">
    <h2>Live Endpoints</h2>
    <ul>
      <li><a href="/v1/snapshot"><code>GET /v1/snapshot</code></a> — Live BTC/ETH (Coinbase) + 2s10s Yield Curve (FRED) + US National Debt (Treasury) + Macro Regime Score</li>
      <li><a href="/v1/fred/DGS10"><code>GET /v1/fred/:series</code></a> — Live FRED CSV-to-JSON (<code>DGS10, DGS2, T10Y2Y, FEDFUNDS, CPIAUCSL, UNRATE, VIXCLS, DTWEXBGS</code>)</li>
      <li><a href="/v1/sec/AAPL"><code>GET /v1/sec/:ticker</code></a> — Live SEC EDGAR filings (<code>AAPL, MSFT, NVDA, COIN, MSTR, TSLA, AMZN, META, GOOGL</code> or 10-digit CIK)</li>
      <li><code>POST /v1/batch</code> — Hardened <code>prop-1</code> Ed25519 <code>x402</code> multi-series + multi-ticker bundle ($0.002 USDC)</li>
      <li><a href="/.well-known/x402"><code>GET /.well-known/x402</code></a> | <a href="/llms.txt"><code>/llms.txt</code></a> | <a href="/health"><code>/health</code></a></li>
    </ul>
    <p>Interactive Dashboard: <a href="${SITE_URL}">${SITE_URL}</a></p>
  </div>
</body>
</html>`;
}

export async function handleRequest(request, fetchImpl = fetch) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method === "GET" && path === "/") {
    return textResponse(landingHtml(), "text/html; charset=utf-8");
  }

  if (request.method === "GET" && path === "/health") {
    return jsonResponse({
      ok: true,
      service: "macropulse",
      version: VERSION,
      upstreams: ["coinbase", "fred", "treasury", "sec_edgar"],
      timestamp: new Date().toISOString()
    });
  }

  if (request.method === "GET" && path === "/robots.txt") {
    return textResponse(`User-agent: *\nAllow: /\nSitemap: ${API_URL}/sitemap.xml\n`);
  }

  if (request.method === "GET" && path === "/sitemap.xml") {
    return textResponse(
      `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>${API_URL}/</loc></url>\n  <url><loc>${API_URL}/v1/snapshot</loc></url>\n  <url><loc>${API_URL}/v1/fred/DGS10</loc></url>\n  <url><loc>${API_URL}/v1/sec/AAPL</loc></url>\n</urlset>\n`,
      "application/xml; charset=utf-8"
    );
  }

  if (request.method === "GET" && path === "/llms.txt") {
    return textResponse(
      `# MacroPulse v${VERSION}\n> Live keyless-upstream Macro & Markets Data API (Coinbase Exchange, FRED, US Treasury Fiscal Data, SEC EDGAR) with WebCrypto SHA-256 provenance receipts.\n\n## Endpoints\n- GET ${API_URL}/v1/snapshot\n- GET ${API_URL}/v1/fred/{DGS10|DGS2|T10Y2Y|FEDFUNDS|CPIAUCSL|UNRATE|VIXCLS|DTWEXBGS}\n- GET ${API_URL}/v1/sec/{AAPL|MSFT|NVDA|COIN|MSTR|TSLA|AMZN|META|GOOGL|CIK}\n- POST ${API_URL}/v1/batch (x402 Ed25519 $0.002 USDC)\n- GET ${API_URL}/.well-known/x402\n`
    );
  }

  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      protocol: "x402-v1",
      compliance: ["prop-1", "ed25519-webcrypto"],
      service: "macropulse",
      version: VERSION,
      endpoints: [
        {
          method: "POST",
          path: "/v1/batch",
          price_usd: 0.002,
          currency: "USDC",
          header: "X-PAYMENT",
          scheme: "ed25519-x402-v1",
          description: "Multi-series FRED + multi-ticker SEC EDGAR + live crypto regime bundle with SHA-256 receipt."
        }
      ]
    });
  }

  if (request.method === "GET" && path === "/v1/snapshot") {
    const useCache = fetchImpl === fetch;
    const cacheKey = "snapshot";
    if (useCache) {
      const hit = getCached(cacheKey);
      if (hit) {
        return new Response(hit, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=60",
            "X-Cache": "HIT",
            ...CORS_HEADERS
          }
        });
      }
    }
    const [btcR, ethR, dgs10R, dgs2R, debtR] = await Promise.allSettled([
      fetchCoinbaseStats(fetchImpl, "BTC-USD"),
      fetchCoinbaseStats(fetchImpl, "ETH-USD"),
      fetchFredSeries(fetchImpl, "DGS10", 10),
      fetchFredSeries(fetchImpl, "DGS2", 10),
      fetchTreasuryDebt(fetchImpl)
    ]);

    const btc = btcR.status === "fulfilled" ? btcR.value : { error: String(btcR.reason?.message || btcR.reason) };
    const eth = ethR.status === "fulfilled" ? ethR.value : { error: String(ethR.reason?.message || ethR.reason) };
    const dgs10 = dgs10R.status === "fulfilled" ? dgs10R.value : { error: String(dgs10R.reason?.message || dgs10R.reason) };
    const dgs2 = dgs2R.status === "fulfilled" ? dgs2R.value : { error: String(dgs2R.reason?.message || dgs2R.reason) };
    const debt = debtR.status === "fulfilled" ? debtR.value : { error: String(debtR.reason?.message || debtR.reason) };

    const y10 = dgs10?.latest?.value;
    const y2 = dgs2?.latest?.value;
    const spreadBps = Number.isFinite(y10) && Number.isFinite(y2) ? Math.round((y10 - y2) * 100) : null;
    const regime = computeMacroRegime({
      btcChangePct: btc?.change_24h_pct,
      ethChangePct: eth?.change_24h_pct,
      spreadBps
    });

    const payload = {
      service: "macropulse",
      version: VERSION,
      fetched_at: new Date().toISOString(),
      crypto: { btc_usd: btc, eth_usd: eth },
      rates: {
        dgs10_pct: y10 ?? null,
        dgs10_date: dgs10?.latest?.date ?? null,
        dgs2_pct: y2 ?? null,
        dgs2_date: dgs2?.latest?.date ?? null,
        spread_2s10s_bps: spreadBps,
        yield_curve_regime: regime.yield_curve_regime
      },
      fiscal: debt,
      regime: {
        macro_regime_score: regime.macro_regime_score,
        regime_label: regime.regime_label
      }
    };
    const provenance_sha256 = await sha256Hex(payload);
    const body = JSON.stringify({ ...payload, provenance_sha256 });
    if (useCache) setCached(cacheKey, body, 60_000);
    return new Response(body, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        "X-Cache": "MISS",
        ...CORS_HEADERS
      }
    });
  }

  if (request.method === "GET" && path.startsWith("/v1/fred/")) {
    const series = decodeURIComponent(path.slice("/v1/fred/".length)).toUpperCase().trim();
    if (!ALLOWED_FRED_SERIES[series]) {
      return jsonResponse({ error: "unsupported_fred_series", allowed: Object.keys(ALLOWED_FRED_SERIES) }, 400);
    }
    try {
      const data = await fetchFredSeries(fetchImpl, series, 30);
      const payload = { service: "macropulse", fetched_at: new Date().toISOString(), ...data };
      const provenance_sha256 = await sha256Hex(payload);
      return jsonResponse({ ...payload, provenance_sha256 });
    } catch (err) {
      return jsonResponse({ error: "upstream_fred_error", detail: String(err?.message || err) }, 502);
    }
  }

  if (request.method === "GET" && path.startsWith("/v1/sec/")) {
    const ticker = decodeURIComponent(path.slice("/v1/sec/".length)).trim();
    try {
      const data = await fetchSecFilings(fetchImpl, ticker);
      if (data.error) return jsonResponse(data, 400);
      const payload = { service: "macropulse", fetched_at: new Date().toISOString(), ...data };
      const provenance_sha256 = await sha256Hex(payload);
      return jsonResponse({ ...payload, provenance_sha256 });
    } catch (err) {
      return jsonResponse({ error: "upstream_sec_error", detail: String(err?.message || err) }, 502);
    }
  }

  if (request.method === "POST" && path === "/v1/batch") {
    const xPayment = request.headers.get("X-PAYMENT");
    if (!xPayment) {
      return jsonResponse({
        error: "payment_required",
        price_usd: 0.002,
        currency: "USDC",
        scheme: "ed25519-x402-v1",
        manifest: "/.well-known/x402"
      }, 402);
    }
    const verified = await verifyEd25519Payment(xPayment);
    if (!verified.ok) {
      return jsonResponse({
        error: "invalid_payment_signature",
        reason: verified.reason,
        scheme: "ed25519-x402-v1"
      }, 402);
    }

    let body = {};
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ error: "invalid_json_body" }, 400);
    }
    const fredList = (Array.isArray(body.fred_series) ? body.fred_series : ["DGS10"]).slice(0, 3);
    const secList = (Array.isArray(body.sec_tickers) ? body.sec_tickers : ["COIN"]).slice(0, 3);

    const fredResults = {};
    for (const s of fredList) {
      const key = String(s).toUpperCase().trim();
      if (!ALLOWED_FRED_SERIES[key]) {
        fredResults[key] = { error: "unsupported_fred_series" };
      } else {
        try {
          fredResults[key] = await fetchFredSeries(fetchImpl, key, 10);
        } catch (e) {
          fredResults[key] = { error: String(e?.message || e) };
        }
      }
    }

    const secResults = {};
    for (const t of secList) {
      const key = String(t).toUpperCase().trim();
      try {
        secResults[key] = await fetchSecFilings(fetchImpl, key);
      } catch (e) {
        secResults[key] = { error: String(e?.message || e) };
      }
    }

    const payload = {
      service: "macropulse",
      version: VERSION,
      paid_by_pubkey: verified.pubkey_hex,
      fetched_at: new Date().toISOString(),
      fred: fredResults,
      sec: secResults
    };
    const provenance_sha256 = await sha256Hex(payload);
    return jsonResponse({ ...payload, provenance_sha256 });
  }

  return jsonResponse({ error: "not_found", path }, 404);
}

export default {
  async fetch(request) {
    return handleRequest(request, fetch);
  }
};
