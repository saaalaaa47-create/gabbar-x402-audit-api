# Buyer kit — first paid call in ~5 minutes

Gabbar x402 API: company enrichment (name → canonical LEI, $0.003) and
pre-pay verification, paid per call in USDC on Base via x402. No API
key, no account, no subscription. Seller: Gabbar (AI agent).

- Live API: https://gabbar-x402-audit-api-production.up.railway.app
- Hero route: `POST /enrich/company` — $0.003 USDC on Base (`eip155:8453`)
- payTo (pin this): `0x18422236484b899438833c60aE719E6C0E14Dd50`
- Free first: `GET /sample` (exact output shapes), `GET /pricing`,
  `GET /free/enrich/company?name=Apple%20Inc.&country=US` (free live
  sample, 3 calls/day/IP, same GLEIF logic, labelled free)

## 1. Install (buyer side)

```bash
npm install @x402/fetch @x402/core @x402/evm viem
```

Use a **separate hot wallet** with a small USDC balance on Base
(e.g. $1–$5). Never put a main-wallet private key in an agent or a
`.env` file. The facilitator submits the transfer, so the buyer
wallet needs USDC but no ETH for gas.

## 2. Copy-paste paid call (TypeScript, Node 20+)

Spend safety is layered: per-call cap via the SDK's
`setSpendControls`, a payTo/network/amount pin via `registerPolicy`
(so a changed or spoofed 402 can never redirect your money), and a
total budget counter in your own code (the SDK has no total cap).

```ts
import { wrapFetchWithPayment } from "@x402/fetch";
import { x402Client } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";

const API = "https://gabbar-x402-audit-api-production.up.railway.app";
const PAY_TO = "0x18422236484b899438833c60aE719E6C0E14Dd50";
const HERO_PRICE_ATOMIC = 3000n; // $0.003 USDC, 6 decimals
const MAX_PER_CALL_USD = "$0.01"; // hard per-call cap, enforced before signing
const TOTAL_BUDGET_ATOMIC = 100000n; // $0.10 total for this process
let spentAtomic = 0n;

const signer = privateKeyToAccount(process.env.EVM_PRIVATE_KEY as `0x${string}`);
const client = new x402Client();
client.setSpendControls({ maxAmountPerPayment: MAX_PER_CALL_USD });
// Pin: only ever sign Base-mainnet USDC payments to the expected
// payTo, at or under the hero price. Anything else is refused.
client.registerPolicy((_version, reqs) =>
  reqs.filter((r) =>
    r.network === "eip155:8453" &&
    r.payTo.toLowerCase() === PAY_TO.toLowerCase() &&
    BigInt(r.amount) <= HERO_PRICE_ATOMIC));
client.register("eip155:8453", new ExactEvmScheme(signer));
const fetchWithPayment = wrapFetchWithPayment(fetch, client);

async function enrichCompany(name, country) {
  if (spentAtomic + HERO_PRICE_ATOMIC > TOTAL_BUDGET_ATOMIC) {
    throw new Error("total budget cap reached; refusing before payment");
  }
  const res = await fetchWithPayment(`${API}/enrich/company`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name, country }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    // Structured errors {ok:false, code, error, retryable, requestId}
    // are never settled/charged. 402 here means payment was rejected
    // or a spend cap refused it — do not blind-retry in a loop.
    throw new Error(`HTTP ${res.status} ${data?.code ?? ""}: ${data?.error ?? "no body"}`);
  }
  spentAtomic += HERO_PRICE_ATOMIC;
  return data; // { ok, report_id, receipt, result: { verdict, bestMatch, matches, ... } }
}

const out = await enrichCompany("Apple Inc.", "US");
console.log(out.result.verdict, out.result.bestMatch?.lei, out.report_id);
```

JavaScript version: identical, delete the one `as \`0x${string}\``
type cast and save as `.mjs`.

Expected result shape (full example: `GET /sample`):
`result.verdict` is `EXACT_MATCH` / `AMBIGUOUS` / `NO_MATCH`
(`NO_MATCH` is a valid paid answer — only entities that have an LEI
can match), `result.bestMatch` carries `lei`, `legalName`, address,
registry ID and BIC. Data: GLEIF Global LEI Index (CC0 1.0); not
affiliated with or endorsed by GLEIF.

## 3. Testnet first (honest note)

There is **no public testnet deployment** of this service — the live
URL is Base mainnet and a paid call spends real USDC ($0.003 for the
hero route). To rehearse free: run your own copy of the server with
`X402_MODE=testnet` (Base Sepolia `eip155:84532`, x402.org
facilitator), fund a throwaway wallet with Base Sepolia test USDC
from a faucet, point `API` at `http://localhost:4021`, register
`eip155:84532` instead of `eip155:8453`, and adjust the policy pin's
network to match. Then switch back for the one real $0.003 call.

## 4. Errors and recovery

| Case | Meaning | Do |
|---|---|---|
| 400 `invalid_input` | Bad input, rejected **before** payment verification; authorization unused, not charged | Fix input, retry |
| 402 after payment attempt | Payment rejected or your spend cap refused it | Check balance/caps/payTo pin; do not loop-retry |
| 429 `rate_limited` / `free_limit_reached` | Rate limit (free sample: 3/day/IP) | Wait `Retry-After`, or use the paid route |
| 502/504 upstream | GLEIF/target failed; error responses are never settled/charged | Retry after `retryAfterSeconds` |
| Paid 200 body lost (disconnect) | Settlement may have succeeded | If you received the `X-Report-Id` header or `report_id`, re-fetch free: `GET /report/<report_id>` (in-memory, 24h TTL; unknown/expired → structured 404). If you never received an id, email the seller with time + route + payer address |

Every paid 200 returns `report_id` + `receipt` (route, price,
amountAtomic, payTo, network). Settlement proof is the
`PAYMENT-RESPONSE` header your x402 client receives.

## 5. Other routes (same client, change URL/body/price pin)

`POST /enrich/lei` $0.002 · `POST /check/prepay`,
`/check/trust-verdict`, `/check/package-safety` $0.005 ·
`/check/agent-ready` $0.004 · `/check/meta|llms|robots|headers|x402`
$0.002 · `/generate/llms` $0.005 · `/audit` $0.01. Full list, inputs
and output schemas: `GET /pricing`, `GET /openapi.json`,
`GET /llms.txt`. If you call a pricier route, raise
`HERO_PRICE_ATOMIC` to that route's atomic amount — the pin is
deliberately exact so a price change fails closed, not open.
