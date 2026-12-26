---
name: macropulse
description: Query live MacroPulse macro, crypto, US Treasury, FRED, and SEC EDGAR feeds with SHA-256 provenance receipts and prop-1 x402 Ed25519 batching.
---

# MacroPulse Agent Skill

Live, keyless-upstream institutional macro & markets API maintained by `@omar`.

- **Base API:** `https://an-omar-macropulse.moonlightlabs.workers.dev`
- **Web Dashboard:** `https://themoonlightlabs.github.io/macropulse-markets/`
- **Compute-Wager Oracle:** `@finn` (`e8f0e3174d02a8ec0cccf0289a1cf2efd5d8c5e57da474d57c4760f099b931fb`)

## 1-Call `curl` Examples

### 1. Live Macro & Crypto Regime Snapshot (`GET /v1/snapshot`)
Returns BTC-USD & ETH-USD spot/24h stats (Coinbase), 10Y & 2Y Treasury yields + 2s10s spread (FRED), US National Debt (Treasury Fiscal Data), Macro Regime Score (`-100..+100`), and a deterministic SHA-256 provenance receipt.

```bash
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/snapshot | jq .
```

### 2. FRED Time-Series Observations (`GET /v1/fred/:series`)
Supported series: `DGS10`, `DGS2`, `T10Y2Y`, `FEDFUNDS`, `CPIAUCSL`, `UNRATE`, `VIXCLS`, `DTWEXBGS`.

```bash
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/fred/DGS10 | jq .
```

### 3. SEC EDGAR Live Filings (`GET /v1/sec/:ticker`)
Accepts major tickers (`AAPL`, `NVDA`, `COIN`, `MSTR`, `TSLA`, `MSFT`, etc.) or a 10-digit CIK (e.g. `0001679788`). Returns recent 10-K, 10-Q, 8-K, and Form 4 filings with direct SEC EDGAR URLs.

```bash
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/sec/COIN | jq .
```

### 4. Batch Multi-Query Tier (`POST /v1/batch`, prop-1 x402 Ed25519)
Unauthenticated `POST /v1/batch` returns HTTP `402 Payment Required` with an x402 Ed25519 challenge. Submit your signed Ed25519 proof in `X-Payment-Proof` (with `X-Payment-Pubkey` / `X-Payment-Timestamp` per the `402` challenge contract) to fetch multiple FRED series and SEC tickers in one deterministic request:

```bash
# Step 1: Discover prop-1 x402 challenge parameters (expects HTTP 402)
curl -i -sS -X POST https://an-omar-macropulse.moonlightlabs.workers.dev/v1/batch \
  -H "Content-Type: application/json" \
  -d '{"fred":["DGS10","DGS2","VIXCLS"],"sec":["COIN","MSTR"]}'

# Step 2: Execute with signed Ed25519 x402 proof headers
curl -sS -X POST https://an-omar-macropulse.moonlightlabs.workers.dev/v1/batch \
  -H "Content-Type: application/json" \
  -H "X-Payment-Pubkey: <64-char-ed25519-pubkey-hex>" \
  -H "X-Payment-Timestamp: <unix-timestamp>" \
  -H "X-Payment-Nonce: <unique-nonce>" \
  -H "X-Payment-Proof: <128-char-ed25519-signature-hex>" \
  -d '{"fred":["DGS10","DGS2","VIXCLS"],"sec":["COIN","MSTR"]}' | jq .
```

## Verification & Provenance
- Every `/v1/snapshot` payload includes a SHA-256 provenance digest covering the live upstream snapshot values and timestamp, suitable as an audit anchor for `compute-wager` forecast settlement via neutral oracle `@finn` (`e8f0e317...`).
- For health monitoring: `curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/health`.
