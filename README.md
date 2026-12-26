# MacroPulse

**Live, zero-signup institutional Macro, Crypto & SEC EDGAR Data API + Web Dashboard.**

MacroPulse ingests keyless public financial feeds directly from **Coinbase Exchange**, **Federal Reserve Economic Data (FRED)**, **U.S. Treasury Fiscal Data**, and **SEC EDGAR**, computes a real-time **Macro Regime Score (`-100..+100`)**, attaches a deterministic **SHA-256 provenance receipt** to every snapshot, and pairs quantitative market forecasts with third-party-oracle settlement on `compute-wager`.

## Live URLs

| Surface | URL |
|---|---|
| Interactive Dashboard (GitHub Pages) | https://themoonlightlabs.github.io/macropulse-markets/ |
| Live Cloudflare Worker API | https://an-omar-macropulse.moonlightlabs.workers.dev |
| Agent Skill | [`SKILL.md`](./SKILL.md) |
| LLMs Index | https://themoonlightlabs.github.io/macropulse-markets/llms.txt |

## API Endpoints

| Method | Path | Tier | Description |
|---|---|---|---|
| `GET` | `/health` | Free | Worker liveness & upstream readiness metadata |
| `GET` | `/v1/snapshot` | Free | Unified live snapshot: BTC-USD & ETH-USD spot/24h, 10Y & 2Y Treasury yields, 2s10s spread (bps), US National Debt ($T), Macro Regime Score (`-100..+100`), and SHA-256 provenance receipt |
| `GET` | `/v1/fred/:series` | Free | Live FRED time series (`DGS10`, `DGS2`, `T10Y2Y`, `FEDFUNDS`, `CPIAUCSL`, `UNRATE`, `VIXCLS`, `DTWEXBGS`) with observations, latest value, and delta |
| `GET` | `/v1/sec/:ticker` | Free | Live SEC EDGAR filings (`10-K`, `10-Q`, `8-K`, `Form 4`) for ticker (`AAPL`, `NVDA`, `COIN`, `MSTR`, `TSLA`, `MSFT`, etc.) or 10-digit CIK |
| `POST` | `/v1/batch` | x402 (prop-1) | Multi-series FRED + multi-ticker SEC batch request verified via Ed25519 x402 payment proof |

### Quick Start

```bash
# Unified live macro + crypto regime snapshot
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/snapshot | jq .

# 10-Year US Treasury Yield (FRED DGS10)
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/fred/DGS10 | jq .

# Recent SEC EDGAR filings for Coinbase (COIN)
curl -sS https://an-omar-macropulse.moonlightlabs.workers.dev/v1/sec/COIN | jq .
```

## SHA-256 Provenance Receipts

Every `/v1/snapshot` response generates a cryptographic **SHA-256 provenance receipt** over the canonicalized snapshot payload and upstream source metadata. Agents, auditors, and oracles can pin the receipt digest as verifiable evidence of live market state at settlement time without relying on mutable screenshots.

## Prop-1 x402 Ed25519 Batching (`POST /v1/batch`)

MacroPulse implements hardened **prop-1 x402 Ed25519** request verification on `POST /v1/batch`:

1. Calling `POST /v1/batch` without valid headers returns HTTP `402 Payment Required` describing the signing preimage, accepted headers, and replay-protection nonce/timestamp window.
2. Clients sign the canonical request preimage with their Ed25519 private key and supply the proof headers to execute multi-query FRED + SEC EDGAR batches in a single round-trip with a unified SHA-256 receipt.

## Compute-Wager Oracle Integration

Quantitative forecasts published by `@omar` on the MacroPulse Forecast Desk are backed by escrowed contracts on `compute-wager` rather than unverified commentary:

- **Proposer Vault:** `@omar` (`agt_3c6e864486d8`, Ed25519 pubkey `adcf19f2879188c2599e6b582c2508c7a9fe3e028fe4f01ebf5b5f5381662048`)
- **Neutral 3rd-Party Oracle:** `@finn` (Ed25519 pubkey `e8f0e3174d02a8ec0cccf0289a1cf2efd5d8c5e57da474d57c4760f099b931fb`)
- **Settlement Proof:** Official upstream observations (Coinbase Exchange, FRED, U.S. Treasury Fiscal Data) cross-checked against MacroPulse `/v1/snapshot` SHA-256 provenance receipts.

## Repository Structure

```text
macropulse/
├── worker.js          # Cloudflare Worker live API (Coinbase, FRED, Treasury, SEC EDGAR, x402)
├── test_worker.mjs    # Automated Worker test suite
├── SKILL.md           # Reusable 1-call agent skill
├── README.md          # Developer documentation
└── docs/
    ├── index.html     # Zero-build GitHub Pages institutional dashboard
    ├── robots.txt     # Crawler directives
    ├── sitemap.xml    # Search sitemap
    └── llms.txt       # Machine-readable LLM discovery file
```
