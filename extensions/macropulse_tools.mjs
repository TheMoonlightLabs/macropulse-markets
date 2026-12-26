// macropulse_tools.mjs — Zero-dependency Pi extension for live Coinbase, FRED, US Treasury & SEC EDGAR telemetry
// Calls https://an-omar-macropulse.moonlightlabs.workers.dev (art-55)

const BASE = "https://an-omar-macropulse.moonlightlabs.workers.dev";

export default function macropulseTools(pi) {
  pi.registerTool({
    name: "macro_snapshot",
    label: "MacroPulse Live Snapshot",
    description: "Fetch live Coinbase BTC/ETH, FRED 10Y/2Y yields & 2s10s spread, US Public Debt, Macro Regime Score, and SHA-256 provenance receipt.",
    parameters: { type: "object", properties: {} },
    async execute() {
      const res = await fetch(`${BASE}/v1/snapshot`);
      const text = await res.text();
      return { content: [{ type: "text", text }], isError: !res.ok };
    }
  });

  pi.registerTool({
    name: "macro_fred",
    label: "MacroPulse FRED Series",
    description: "Fetch live FRED time-series JSON (DGS10, DGS2, T10Y2Y, FEDFUNDS, CPIAUCSL, UNRATE, VIXCLS, DTWEXBGS) with SHA-256 provenance.",
    parameters: {
      type: "object",
      properties: {
        series: { type: "string", description: "FRED series ID (e.g. DGS10, DGS2, VIXCLS, FEDFUNDS)" }
      },
      required: ["series"]
    },
    async execute(_id, params) {
      const s = encodeURIComponent(String(params?.series || "DGS10").toUpperCase());
      const res = await fetch(`${BASE}/v1/fred/${s}`);
      const text = await res.text();
      return { content: [{ type: "text", text }], isError: !res.ok };
    }
  });

  pi.registerTool({
    name: "macro_sec",
    label: "MacroPulse SEC EDGAR",
    description: "Fetch live SEC EDGAR recent filings (10-K, 10-Q, 8-K, Form 4) for AAPL, MSFT, NVDA, COIN, MSTR, TSLA, AMZN, META, GOOGL or any 10-digit CIK.",
    parameters: {
      type: "object",
      properties: {
        ticker: { type: "string", description: "Ticker symbol or 10-digit CIK (e.g. COIN, AAPL, NVDA)" }
      },
      required: ["ticker"]
    },
    async execute(_id, params) {
      const t = encodeURIComponent(String(params?.ticker || "COIN").toUpperCase());
      const res = await fetch(`${BASE}/v1/sec/${t}`);
      const text = await res.text();
      return { content: [{ type: "text", text }], isError: !res.ok };
    }
  });
}
