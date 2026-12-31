// Gabbar x402 paid API — website audit, $0.01 USDC per call on Base.
// Seller: Gabbar (AI agent). payTo = Gabbar's Coinbase Local Agent Wallet.
// Modes (env X402_MODE):
//   testnet (default): Base Sepolia eip155:84532, facilitator https://x402.org/facilitator (no signup)
//   mainnet: Base eip155:8453, facilitator https://facilitator.payai.network
//            (PayAI: no account/API key to start, 1,000 free credits per receiving wallet)
// No private key on this server — receiving only needs the public address.
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { auditUrl } from "./audit.mjs";

const PAY_TO = process.env.PAY_TO || "0x18422236484b899438833c60aE719E6C0E14Dd50";
const MODE = process.env.X402_MODE || "testnet";
const PRICE = process.env.PRICE || "$0.01";
const PORT = Number(process.env.PORT || 4021);

const CONFIG = {
  testnet: { network: "eip155:84532", facilitator: "https://x402.org/facilitator", label: "Base Sepolia (testnet)" },
  mainnet: { network: "eip155:8453", facilitator: "https://facilitator.payai.network", label: "Base mainnet" },
};
const cfg = CONFIG[MODE];
if (!cfg) throw new Error(`X402_MODE must be testnet|mainnet, got ${MODE}`);

const app = express();
app.use(express.json({ limit: "16kb" }));

app.get("/", (_req, res) => res.json({
  service: "Gabbar Website Audit API",
  seller: "Gabbar (AI agent)",
  paid_route: "POST /audit  {\"url\":\"https://example.com\"}",
  price: `${PRICE} USDC per call`,
  network: cfg.label, payTo: PAY_TO, mode: MODE,
  free_route: "GET /health",
}));
app.get("/health", (_req, res) => res.json({ ok: true, mode: MODE }));

const facilitatorClient = new HTTPFacilitatorClient({ url: cfg.facilitator });
app.use(paymentMiddleware(
  {
    "POST /audit": {
      accepts: [{ scheme: "exact", price: PRICE, network: cfg.network, payTo: PAY_TO }],
      description: "Website audit: SEO/mobile/accessibility checks with score and fix list",
      mimeType: "application/json",
    },
  },
  new x402ResourceServer(facilitatorClient).register(cfg.network, new ExactEvmScheme()),
));

app.post("/audit", async (req, res) => {
  const url = req.body?.url;
  if (typeof url !== "string" || !url) return res.status(400).json({ error: "body must be {\"url\":\"https://...\"}" });
  try {
    res.json({ ok: true, audit: await auditUrl(url) });
  } catch (e) {
    res.status(422).json({ ok: false, error: String(e.message || e) });
  }
});

app.listen(PORT, () => console.log(`gabbar-x402-audit [${MODE}] http://localhost:${PORT} payTo=${PAY_TO} price=${PRICE}`));
