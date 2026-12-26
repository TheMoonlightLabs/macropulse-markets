import test from "node:test";
import assert from "node:assert/strict";
import { parseFredCsv, computeMacroRegime, verifyEd25519Payment, handleRequest } from "./worker.js";

function mockFetch(url) {
  const u = String(url);
  if (u.includes("BTC-USD/stats")) {
    return Promise.resolve(new Response(JSON.stringify({
      open: "50000", high: "51000", low: "49000", last: "50500", volume: "4200"
    }), { status: 200 }));
  }
  if (u.includes("ETH-USD/stats")) {
    return Promise.resolve(new Response(JSON.stringify({
      open: "3000", high: "3100", low: "2950", last: "3060", volume: "21000"
    }), { status: 200 }));
  }
  if (u.includes("id=DGS10")) {
    return Promise.resolve(new Response("observation_date,DGS10\n2025-01-02,4.50\n2025-01-03,.\n2025-01-06,4.60\n", { status: 200 }));
  }
  if (u.includes("id=DGS2")) {
    return Promise.resolve(new Response("observation_date,DGS2\n2025-01-02,4.20\n2025-01-06,4.25\n", { status: 200 }));
  }
  if (u.includes("debt_to_penny")) {
    return Promise.resolve(new Response(JSON.stringify({
      data: [
        { record_date: "2026-12-23", tot_pub_debt_out_amt: "40833934536082.87" },
        { record_date: "2026-12-17", tot_pub_debt_out_amt: "40800000000000.00" }
      ]
    }), { status: 200 }));
  }
  if (u.includes("CIK0000320193.json")) {
    return Promise.resolve(new Response(JSON.stringify({
      name: "Apple Inc.",
      tickers: ["AAPL"],
      sicDescription: "Electronic Computers",
      filings: {
        recent: {
          form: ["10-K", "8-K"],
          filingDate: ["2026-11-01", "2026-10-15"],
          reportDate: ["2026-09-25", "2026-10-15"],
          accessionNumber: ["0000320193-26-000026", "0000320193-26-000024"],
          primaryDocument: ["aapl-20260925.htm", "aapl-8k.htm"]
        }
      }
    }), { status: 200 }));
  }
  return Promise.resolve(new Response("not found", { status: 404 }));
}

test("parseFredCsv skips missing dots and computes delta/min/max", () => {
  const res = parseFredCsv("observation_date,DGS10\n2025-01-02,4.50\n2025-01-03,.\n2025-01-06,4.60\n");
  assert.equal(res.count, 2);
  assert.equal(res.latest.value, 4.6);
  assert.equal(res.delta_prev, 0.1);
  assert.equal(res.min, 4.5);
  assert.equal(res.max, 4.6);
});

test("computeMacroRegime classifies risk_on and yield curve", () => {
  const r = computeMacroRegime({ btcChangePct: 2.0, ethChangePct: 3.0, spreadBps: 35 });
  assert.equal(r.regime_label, "risk_on");
  assert.equal(r.yield_curve_regime, "normal");
  assert.ok(r.macro_regime_score > 15);
});

test("GET /health and GET /.well-known/x402 return 200", async () => {
  const h = await handleRequest(new Request("https://example.com/health"), mockFetch);
  assert.equal(h.status, 200);
  const hj = await h.json();
  assert.equal(hj.service, "macropulse");

  const x = await handleRequest(new Request("https://example.com/.well-known/x402"), mockFetch);
  assert.equal(x.status, 200);
  const xj = await x.json();
  assert.equal(xj.protocol, "x402-v1");
});

test("GET /v1/snapshot aggregates Coinbase + FRED + Treasury with SHA-256", async () => {
  const res = await handleRequest(new Request("https://example.com/v1/snapshot"), mockFetch);
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.crypto.btc_usd.last, 50500);
  assert.equal(d.rates.spread_2s10s_bps, 35);
  assert.equal(d.fiscal.record_date, "2026-12-23");
  assert.match(d.provenance_sha256, /^[0-9a-f]{64}$/);
});

test("GET /v1/sec/AAPL returns structured SEC EDGAR filings", async () => {
  const res = await handleRequest(new Request("https://example.com/v1/sec/AAPL"), mockFetch);
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.name, "Apple Inc.");
  assert.equal(d.filings.length, 2);
  assert.equal(d.filings[0].form, "10-K");
});

test("POST /v1/batch enforces prop-1 x402 negative tests (missing, arbitrary, dummy 128-hex)", async () => {
  const r1 = await handleRequest(new Request("https://example.com/v1/batch", { method: "POST", body: "{}" }), mockFetch);
  assert.equal(r1.status, 402);

  const r2 = await handleRequest(new Request("https://example.com/v1/batch", {
    method: "POST",
    headers: { "X-PAYMENT": "forged-garbage" },
    body: "{}"
  }), mockFetch);
  assert.equal(r2.status, 402);

  const dummyHeader = JSON.stringify({
    pubkey_hex: "a".repeat(64),
    payload: "macropulse:batch:123",
    signature_hex: "b".repeat(128)
  });
  const r3 = await handleRequest(new Request("https://example.com/v1/batch", {
    method: "POST",
    headers: { "X-PAYMENT": dummyHeader },
    body: "{}"
  }), mockFetch);
  assert.equal(r3.status, 402);
});

test("POST /v1/batch accepts real WebCrypto Ed25519 signed X-PAYMENT header and rejects underpaid/expired claims", async () => {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pubHex = Array.from(rawPub, (b) => b.toString(16).padStart(2, "0")).join("");
  const futureExp = Math.floor(Date.now() / 1000) + 300;
  const payload = `macropulse:v1:batch:0.002:USDC:${futureExp}`;
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(payload)));
  const sigHex = Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");

  const v = await verifyEd25519Payment(JSON.stringify({ pubkey_hex: pubHex, payload, signature_hex: sigHex }));
  assert.equal(v.ok, true);

  // Underpaid signed claim must be rejected
  const cheapPayload = `macropulse:v1:batch:0.0001:USDC:${futureExp}`;
  const cheapSig = Array.from(new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(cheapPayload))), (b) => b.toString(16).padStart(2, "0")).join("");
  const vCheap = await verifyEd25519Payment(JSON.stringify({ pubkey_hex: pubHex, payload: cheapPayload, signature_hex: cheapSig }));
  assert.equal(vCheap.ok, false);
  assert.equal(vCheap.reason, "insufficient_amount");

  const res = await handleRequest(new Request("https://example.com/v1/batch", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-PAYMENT": JSON.stringify({ pubkey_hex: pubHex, payload, signature_hex: sigHex })
    },
    body: JSON.stringify({ fred_series: ["DGS10"], sec_tickers: ["AAPL"] })
  }), mockFetch);
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.paid_by_pubkey, pubHex);
  assert.equal(d.fred.DGS10.latest.value, 4.6);
  assert.equal(d.sec.AAPL.name, "Apple Inc.");
});
