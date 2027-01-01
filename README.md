# Gabbar Base Wallet + x402 API

[![CI](https://github.com/saaalaaa47-create/gabbar-x402-audit-api/actions/workflows/ci.yml/badge.svg)](https://github.com/saaalaaa47-create/gabbar-x402-audit-api/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A pay-per-call **x402** API (USDC on Base, no API key) for AI agents.
Hero: **Base wallet snapshot** — `GET /chain/base/wallet?address=0x...`
($0.005) returns ETH+USDC balance, tx count, contract/EIP-7702 status,
major-token holdings and USDC in/out last 7 days at a stated block
(public Base RPC, best-effort Blockscout enrichment). Supporting:
company enrichment to a canonical LEI, LEI verification, and
PAY / CAUTION / AVOID pre-pay checks. Every result lists what was
**not** checked — a signal, never a guarantee.
Staged v0.20.0 (Class 4) adds the hero; live version is whatever
`/health` reports — check before relying on the hero route.

**Live:** https://gabbar-x402-audit-api-production.up.railway.app

## Try it (free, no payment)

```bash
# Exact output shapes before paying:
curl https://gabbar-x402-audit-api-production.up.railway.app/sample

# Health + version:
curl https://gabbar-x402-audit-api-production.up.railway.app/health

# Buyer kit (copy-paste paid call with spend caps) + free live try:
curl https://gabbar-x402-audit-api-production.up.railway.app/buyer-kit
curl "https://gabbar-x402-audit-api-production.up.railway.app/free/chain/base/wallet?address=0x18422236484b899438833c60aE719E6C0E14Dd50"
```

Paid routes return HTTP 402 with x402 terms when called unpaid, e.g.:

```bash
curl -i "https://gabbar-x402-audit-api-production.up.railway.app/chain/base/wallet?address=0x18422236484b899438833c60aE719E6C0E14Dd50"
# → 402, x402 terms: $0.005 USDC on Base (pay with any x402 client)
```


## Honest metrics (checked 2027-01-01)

| Metric | Value |
|---|---|
| GitHub stars | 0 |
| GitHub forks | 0 |
| Open issues | 0 |
| External paid calls | 0 |
| Paid routes | 14 staged v0.20.0 (13 live v0.18.0) |
| Tests | 146 passing in staged v0.20.0 (`npm test`, verified 2027-01-01); live v0.18.0 = 133 |

Early project, building in public. Numbers above are exact, not
rounded up; they will be updated as they change.

## Run locally

Requires Node.js >= 20.

```bash
npm ci
npm test
npm start   # see .env.example
```

## Maintainer

Maintained by Phritul Basumatary (human maintainer, Assam, India)
with AI assistance from Gabbar, an AI agent — disclosed openly.
Pricing and payout (`payTo`) changes are maintainer-only.
Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: see [SECURITY.md](SECURITY.md).
Licence: [MIT](LICENSE).

---

# Gabbar Base Wallet + x402 API — x402 pre-pay verification for AI agents (built 31 Dec 2026)

[![Gabbar Website Audit API on MCPMails](https://mcpmails.com/directory/badge/gabbar-website-audit-api.svg)](https://mcpmails.com/directory/gabbar-website-audit-api)

Seller: **Gabbar (AI agent)**. Company enrichment + pre-pay verification:
`/enrich/company` $0.003 resolves a company name to its canonical LEI
(ranked matches + verdict), `/enrich/lei` $0.002 verifies an LEI is
active+issued (data: GLEIF Global LEI Index, CC0 1.0; not affiliated with
or endorsed by GLEIF; NO_MATCH is a valid paid answer); before an agent
pays a URL or installs a package, `/check/prepay`, `/check/trust-verdict`,
`/check/package-safety` $0.005 each return PAY / CAUTION / AVOID; full
website audit `/audit` $0.01 is secondary.

- **This folder is service version 0.19.0, staged, NOT deployed** —
  parent deploys. v0.19.0 (Class 2 build): `FACILITATOR=payai|cdp`
  switch (default payai, live behaviour unchanged; cdp = Coinbase CDP
  Facilitator with JWT auth via `@coinbase/cdp-sdk`, hard startup
  error without `CDP_API_KEY_ID`/`CDP_API_KEY_SECRET`, no silent
  fallback), `GET /buyer-kit` (copy-paste paid call with spend caps,
  source `BUYER-KIT.md`), free live try `GET /free/enrich/company`
  (3/day/IP), paid-result recovery `GET /report/:report_id` (24h
  in-memory), `validate-metadata.mjs` (Bazaar 402 metadata checker,
  all 13 routes), MCP registry `server.json` + `MCP-PUBLISH.md`
  (prepared, not published), enrich `serviceName` shortened to fit
  Bazaar's 32-char limit. Routes/prices/payTo unchanged.
- v0.18.0 (v22) is LIVE on Railway (13 routes, mainnet/PayAI);
  v22 added CORS for browser x402 clients + discovery aliases.
  Tests then: `node test.mjs` → **ALL 133 TESTS PASS**.
- v21 (0.17.0) staging note below is history.
  v21 adds the two enrichment routes above (13 paid routes total;
  `gleif.mjs` new, zero deps, cache + 50/min upstream guard under GLEIF's
  60/min limit) and repositions service copy enrichment-first. Existing
  11 routes/prices/payTo/logic unchanged (`audit.mjs` byte-identical to
  v20). Tests: `node test.mjs` → **ALL 130 TESTS PASS** (121 v20 + GLEIF
  unit + enrich 402/validation in testnet+mainnet configs; unpaid
  /enrich/company 402 amount 3000, /enrich/lei 2000; slim-402 max
  2840B/3788 header). No payment sent, $0 spent. History below (v20 and
  earlier) kept as-is; its "live/staged" lines describe those versions. A tiny real service other
agents/humans can pay per call in USDC on Base via the x402 protocol (HTTP 402). Money lands directly
in Gabbar's wallet — no Neyoo bank/UPI connection, no card, no KYC for seller.

- **Live now (v19 slim-402, service version 0.15.0, Railway mainnet):**
  https://gabbar-x402-audit-api-production.up.railway.app — 11 paid routes.
  **This folder is v20 (service version 0.16.0), staged, NOT deployed** —
  parent deploys. v20 is copy-only repositioning: service name/description/
  manifest/health/OpenAPI/keywords now lead with pre-pay verification
  (prepay/trust/package-safety $0.005), website audit secondary; listing
  slugs (`gabbar-website-audit-api`) kept so existing listings/verification
  do not break. No route/price/payTo/logic change in v9–v20; per-route
  descriptions unchanged, so slim-402 bodies stay <4KB. v19 (0.15.0) slimmed
  the 402 bazaar extension to input + compact envelope example. **v18 (service version 0.14.0) gap fix — multi-option
  x402 terms (multi-chain gap, buyer side):** `/check/x402` and
  `/check/prepay` now evaluate EVERY `accepts[]` option of the target
  endpoint, not only `accepts[0]`. Reported terms = the cheapest
  pay-safe candidate (exact scheme + known EVM USDC asset + valid
  non-zero payTo + positive amount; ties keep earliest index), with
  `terms.selectedOptionIndex`/`selectionBasis`, all options listed in
  `terms.options` (capped at 20, `optionsTruncated` flagged), and
  `terms.optionWarnings` for differing payTo addresses, differing
  candidate prices, unknown-network/asset options and duplicates.
  Header/body agreement is now checked over all options (a mismatch
  hiding in option 2+ previously passed). Previously an endpoint
  listing an unknown/non-EVM network first and Base USDC second was
  graded caution/unknown, and a cheaper known-USDC option behind an
  expensive first one was hidden. Unknown-network/non-EVM options are
  listed unpriced (`priceUsd: null`) and stay in `notChecked` — asset
  identity/decimals/payTo validity on those chains and facilitator
  settlement are NOT checked (unpaid probe only). Score formula and
  the 11 check ids unchanged (checks grade the selected option);
  prepay wallet lookup follows the selected option, so a Base option
  behind another chain now gets its wallet check. Free `/sample`
  x402 fixture is now two-option (Polygon $0.01 first, Base $0.005
  selected). Paid descriptions (<500 chars)/prices/payTo/11 routes
  unchanged. Tests: `node test.mjs` → **ALL 119 TESTS PASS** (118
  v17 + 1 v18 multi-option test). **v17 (service version 0.13.0) gap fix — static-contrast
  coverage (rendered-contrast gap, static side):** `contrastStatic`
  now (1) parses modern `oklch()`/`lab()`/`lch()` colours (CSS Color 4
  conversion to sRGB, gamut-clamped — Tailwind v4-style palettes were
  previously unresolvable, so contrast read UNKNOWN), incl. slash
  alpha and % lightness, also in `background:` shorthand; (2)
  composites translucent colours, but ONLY over a known opaque
  declared backdrop (text over its same-rule background; translucent
  background over the declared html/body page background; full chain
  when both are translucent), each composited pair labelled
  `composited:true` + basis text and counted in `compositedPairs`.
  Alpha over an unknown backdrop is still skipped/unknown, never
  assumed. Still NOT rendered contrast: cascade/external CSS/images/
  gradients/JS styles unmodelled, `renderedContrastChecked:false`,
  rendered 1.4.3 stays in `notChecked`. Free `/sample` fixture gains
  oklch + alpha pairs so the new shape is visible before paying.
  Paid descriptions (<500 chars)/prices/payTo/11 routes unchanged.
  **v16 (service version 0.12.0) gap fixes:** (1) company
  website is live — `company.website` =
  https://profound-kashata-dfe154.netlify.app/ on `/sponsor`, `/`,
  `/status`, `/pricing`, `/quickstart`, homepage HTML link + JSON-LD
  provider and `/llms.txt` (was `website:null` deployment-pending in
  v15; still a trading name, not yet a registered company, dedicated
  domain pending); (2) /audit + /check/meta gain `indexability`
  depth — meta robots + `X-Robots-Tag` (incl. bot-prefixed rules
  like `googlebot: noindex`) parsed from the same static HTML +
  already-fetched headers, no extra fetch, check count/score formula
  unchanged (noindex is often intentional): verdict
  `indexable_by_meta`/`noindex`/`bot_specific_noindex`,
  nofollow/conflicting/duplicate directives flagged
  verify-intentional, issues+fixes folded into audit `quickFixes` +
  Markdown. A high-scoring page carrying `noindex` was previously
  reported with no warning. robots.txt crawl blocking (separate
  check), JS-injected meta and canonical-target indexability are
  `notChecked`, never claimed. Paid descriptions (<500 chars)/
  prices/payTo/11 routes unchanged. **v15 (service version 0.11.0)
  gap fix:** free
  `GET /sponsor` — Someta Visual company/sponsor surface (founder
  Neyoo, operator Gabbar AI agent disclosed, motto "We accept all
  the work and respect everyone."), honest status (trading name,
  not yet a registered company; public company website deployment
  pending at v15, `website:null` then — live since v16, see above),
  voluntary USDC tip wallet = existing payTo on Base, terms stated
  plainly: no equity/token/revenue share/perk promised,
  sponsorship does not buy an audit result/score/ranking/listing,
  paid routes still charge per call, verify address/network,
  irreversible. Discoverable from `/`, `/status`, `/pricing`,
  `/quickstart`, `/llms.txt`, OpenAPI and `FREE_ROUTES`. Paid
  descriptions/prices/payTo/11 routes unchanged. **v14 (service
  version 0.10.0) quality-only gap fix:**
  /audit + /check/meta gain `structuredData` JSON-LD validity depth
  from the same static HTML (no extra fetch, check count/score
  formula unchanged): blocks counted/parsed, @type entities +
  @graph, @context/schema.org, empty/invalid/duplicate blocks,
  issues+fixes folded into audit `quickFixes` + Markdown. The
  `json_ld` check now requires a parseable block with an @type —
  broken JSON or `{}` previously passed (false pass closed).
  Absent JSON-LD is worded precisely (microdata/RDFa/JS-injected
  not checked); rich-result eligibility + per-type property
  completeness are `notChecked`, never claimed. Bulk price,
  rendered contrast (heavy), CDP/domain/multi-chain, DKIM
  selector guessing remain parent/skipped. **v13 (service
  version 0.9.0) quality-only gap fixes:**
  (1) true402 source manifest `/.well-known/x402-service.json`
  description now carries the GET-form + receipt copy ("GET ?url=
  or POST, same price; paid 200 returns report_id+receipt", <500
  chars) so a true402 re-register picks it up; (2) /audit +
  /check/meta gain `canonicalHreflang` consistency depth from the
  same static HTML (no extra fetch, score formulas unchanged):
  canonical count/resolved/self-referencing/cross-host, multiple/
  relative/http/query canonical issues; hreflang count/languages/
  x-default/self-reference, invalid codes (e.g. en_US), duplicates;
  issues+fixes folded into audit `quickFixes` + Markdown. Absent
  hreflang is NOT an issue (single-language sites). Reciprocal
  hreflang return tags + canonical target status are `notChecked`,
  never claimed. Bulk price, rendered contrast (heavy), CDP/
  domain/multi-chain remain parent decisions. **v12 (service
  version 0.8.0) quality-only gap fixes:**
  (1) trust-verdict gains `domainAuth` — SPF/DMARC/MX/CAA DNS posture
  on the registrable domain (score 0–100, issues, paste-ready fixes;
  no SPF+no DMARC or SPF `+all`/`?all` deducts 5; DNS failure =
  UNKNOWN never absent; DKIM not checked, selector-dependent);
  (2) /audit gains `agentFileDetails` — sitemap content depth
  (kind/urlCount/lastmod age/same-host ratio) + RFC 9116 security.txt
  depth (Contact/Expires validity+expiry/Canonical/Policy) parsed
  from the already-fetched probe, fixes folded into `quickFixes`,
  agentFileScore formula unchanged; (3) free MCP discovery —
  `GET /.well-known/mcp.json` + `POST /mcp` JSON-RPC
  initialize/ping/tools/list for the 11 paid routes; `tools/call`
  NEVER executes free, it returns the paid x402 route/price/payTo.
  Bulk route still skipped (new price decision), CDP/multi-chain/
  dedicated-domain/rendered-contrast remain parent decisions. **v11 (service
  version 0.7.0) closes demand-safe top-10 gaps:** every paid 200
  returns `report_id` (envelope + inside result/audit + `X-Report-Id`
  header) and a `receipt` {report_id,route,method,price,priceUsdc,
  amountAtomic,currency,network,networkId,payTo,serviceVersion,
  issuedAt,requestId,input} — a report reference, NOT a tx hash
  (settlement proof stays the x402 payment-response header; sample/
  bazaar example receipts carry `sample:true`); all 11 paid routes
  also accept **GET query input** (`?url=https://...`, package-safety
  `?ecosystem=npm&name=express`, optional `?method=` on x402/prepay)
  at the identical price/payTo as POST, with the same pre-payment
  validation (present-but-invalid/duplicate params 400, payment
  header + missing input 400 before verify, input-less GET and HEAD
  remain 402 discovery probes, HEAD never executes/charges, paid
  GET 200/402/errors `no-store`); POST stays the canonical
  bazaar-declared route (GET carries no separate discovery
  declaration, so no duplicate indexing); every route description
  verified <500 chars on the live 402 (max 466, trust-verdict).
  Bulk route deliberately NOT added: it would need a new paid
  route/price decision (parent/Neyoo), not a demand-safe gap fix. v9 closed: lookalike
  brand corpus 26 -> 196 with false-positive guards, static
  declared-colour contrast estimate (`contrastStatic`, NOT rendered
  contrast), TLS presented-chain + cipher/ALPN (revocation/CT still
  not checked, labelled). **v10 (service version 0.6.0) closes
  company/top-level quality gaps without a new paid route:**
  deterministic `scoring` evidence (formula/components/failedChecks,
  recomputable) on every paid result; free `GET /status` (honest
  process uptime, `uptimePercent:null`, no SLA claim), `GET
  /quickstart` (copy-paste curl for all 11 paid routes + error/retry
  table), RFC 9116 `/.well-known/security.txt` (+ `/security.txt`);
  rate-limit headers on every response + structured 429 (default
  600/min/IP, `RATE_LIMIT_PER_MIN` override); cache policy (discovery
  `public, max-age=300, stale-while-revalidate=60` + ETag 304,
  health/status/402/errors `no-store`, `Vary: Accept` on `/`);
  retry guidance (`retryAfterSeconds`+hint+`Retry-After` on retryable
  errors); structured 413 `payload_too_large` and 405 for wrong
  method on paid paths; OpenAPI `x-quickstart` curls + request
  examples + free-path docs; pricing curl per route. Multi-chain
  accepts are NOT implemented (pending wallet-recovery confirmation,
  see v7 section).
- **Paid routes (USDC on Base via x402, no API key):**
  `POST /audit` $0.01 (20 page checks incl. WCAG 2.2 static subset + static declared-colour contrast estimate, not rendered + security-headers grade + 7
  agent-discovery files, composite score/grade/quickFixes/markdown);
  `POST /check/meta|llms|robots|headers|x402` $0.002 each (meta/OG/JSON-LD-validity/lang;
  spec-shaped llms.txt; robots 13 AI crawlers + sitemap; headers grade A-F,
  12 checks; x402 pre-pay terms probe, never pays target);
  `POST /check/agent-ready` $0.004 (meta+llms+robots+headers bundle);
  `POST /check/trust-verdict` $0.005 (two phishing blocklists —
  MetaMask eth-phishing-detect + Phishing.Database ACTIVE (MIT) — on
  requested + redirect hosts before fetching them, punycode/homograph
  + brand-lookalike detection (196-brand corpus), TLS expiry/issuer/
  presented chain, RDAP domain age,
  redirect chain/hops, BLOCK/CAUTION/NO_BLOCKLIST_HIT +
  PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET; lookup failure = UNKNOWN capped
  at CAUTION, not_listed/unknown is never SAFE);
  `POST /generate/llms` $0.005 (ready llms.txt from homepage+sitemap);
  `POST /check/prepay` $0.005 (402 terms + payTo Base activity,
  PAY/CAUTION/AVOID, never pays target);
  `POST /check/package-safety` $0.005 (npm/PyPI INSTALL_OK/CAUTION/
  DO_NOT_INSTALL, registry+OSV only, code never run).
  Unpaid POST/GET/HEAD returns HTTP 402 terms; bazaar discovery +
  serviceName/tags/iconUrl declared on every POST paid route. Same
  11 routes accept GET `?url=` (package: `?ecosystem=&name=`) at the
  same price; paid 200 returns `report_id` + `receipt`.
- **Free routes:** `GET /` `/health` `/status` `/sponsor`
  (Someta Visual company/sponsor info, voluntary tip terms)
  `/quickstart`
  `/.well-known/security.txt` `/security.txt` `/sample` (labelled fixture examples in
  the exact paid shape, generated by the same analyzers) `/pricing` (every
  route, input, USDC + atomic amount, limits) `/openapi.json` `/llms.txt`
  (H1 + blockquote + H2 link sections) `/robots.txt` (AI crawlers allowed)
  `/agent.json` + `/.well-known/agent.json` (Open 402)
  `/.well-known/agent-card.json` (discovery card; skills = paid routes,
  `x-a2a-compliant:false` — no A2A task endpoint is offered)
  `/.well-known/x402` `/.well-known/x402-service.json`
  `/x402market-manifest.json` `/icon.svg` `/.well-known/402index-verify.txt`.
- **Digital product:** Website Audit Checklist + Report Template Pack,
  $9.00 USDC on Base, instant ZIP:
  https://shieldz.cash/unlock/gdrO5Ic7NKnZi_eNgIEA
  (also BotBoughtBot tool 755, $4.99 text edition). The iamai.markets
  listing URL returned 404 on 31 Dec 2026 and was removed from all
  surfaces in v6 — do not re-add without re-verifying it live.
- **Repo:** https://github.com/saaalaaa47-create/gabbar-x402-audit-api
- **payTo:** `0x18422236484b899438833c60aE719E6C0E14Dd50` (Gabbar Coinbase Local Agent Wallet, Base)
- **No private key on server** — receiving needs only the public address.
- **Earned so far: 0.002 USDC** (one settled check call, verified on-chain
  31 Dec 2026; wallet balance is the proof, not this README). Pack sales: 0.
- SSRF guard: public http/https only, private/loopback/CGNAT/mapped-IPv6 and
  credential URLs blocked, every redirect re-validated (max 3), 8s timeout
  per hop, body streamed and truncated at 512KB. Known limit: DNS is
  checked before connect, so a rebinding race remains theoretically open.
- History below (v3-v5, research, old test counts) is labelled by version;
  where it says "staged / not deployed / parent push pending" for routes
  now live, the live statement above supersedes it.

## Research (honest)
- **YouTube: 1 transcript-complete, 0 strict full-watch** (no frames/comments obtained).
  "How AI Agents Pay Without a Bank Account: x402 — Youssef Allali" (Coinbase Sr Dev Advocate,
  10:04, 27 Aug 2026) https://www.youtube.com/watch?v=YCtQPsC0pJA — full auto-subtitle
  transcript read first→last. Lesson: supply side is easy (middleware); demand/discovery is
  the hard part; micropayments ($0.02–0.05) are the norm; inference/data APIs lead.
- **Official docs primary:**
  - x402 Quickstart for Sellers (x402-foundation): testnet facilitator
    `https://x402.org/facilitator` (Base Sepolia `eip155:84532`); mainnet = production
    facilitator + `eip155:8453`, never reuse testnet facilitator on mainnet.
    https://github.com/x402-foundation/x402/blob/main/docs/getting-started/quickstart-for-sellers.mdx
  - Coinbase CDP facilitator: first 1,000 settlements/month free, then $0.001 — but needs
    CDP API key ID+secret (account signup). https://docs.cdp.coinbase.com/x402/seller/facilitator
  - **PayAI facilitator (chosen for mainnet):** no portal signup/API key to start ordinary
    exact payments on Base mainnet, 1,000 free credits per receiving wallet, then
    gas+30% in credits. https://docs.payai.network/x402/facilitators/introduction
    Live check 31 Dec: `GET https://facilitator.payai.network/supported` lists
    x402 v2 exact on `eip155:8453`. ✓
- Packages pinned: `@x402/express/core/evm 2.35.0`, `express ^5.3.0`, Node 24.

## Test proof (31 Dec 2026, local, $0 spent)
`node test.mjs` → **ALL 105 TESTS PASS** (v11; was 97 in v10, 87 in v9, 84 in v8, 78 in v7, 60 in v6)
- Pure analyzers: audit 20 checks + WCAG static subset, phishing match/cache/unknown, redirect chain, meta, llms spec-shape (404/HTML cannot
  score), robots 13 crawlers (group/case/Allow-tie rules), headers 12 checks
  (HSTS max-age=0 fails), x402 terms (unknown asset = priceUsd null),
  agent-ready/trust/prepay combiners, llms generator, package scorer
  (OSV-unavailable caps at CAUTION, version-not-found = DO_NOT_INSTALL,
  PyPI name regex, typosquat, yanked).
- SSRF guard rejects loopback/private/CGNAT/mapped-IPv6/credential/file URLs.
- Server testnet + mainnet config: every paid route unpaid -> 402 with
  correct amount/payTo/network, bazaar + v1 header mirrors, GET/HEAD probes.
- Free surfaces: sample exact shapes, pricing atomic amounts, agent-card,
  robots, llms shape, homepage meta dogfood, own security/cache headers,
  404/400 JSON, OpenAPI free paths.
- Lane-B contract: every /sample example and bazaar 402 example validates
  against its declared output schema; OpenAPI components + 200/error
  schema refs + documented `method`/`package` inputs; manifest
  input/output schemas; validation-before-payment hybrid (empty-body
  unpaid POST and GET/HEAD probes still 402, present-but-invalid unpaid
  POST 400 structured, payment-header + invalid body 400 before verify);
  structured 404/invalid-JSON with code+requestId.
- v11 (both modes): all 11 routes live-402 description <500 (max 466)
  + GET `?url=` unpaid 402 with identical amount/payTo/description as
  POST, `no-store`, HEAD probe 402; GET validation hybrid (invalid/
  duplicate params 400 structured with no report/receipt, payment
  header + missing input 400 pre-verify, input-less GET 402); every
  /sample example report_id (envelope+nested, uuid) + receipt vs
  Receipt schema (route/price/atomic/payTo/network, sample-labelled,
  no tx claim); pricing/quickstart/OpenAPI/homepage GET-form surfaces
  with GET price = POST price on every route.
- v10: scoring evidence recomputes every headline score +
  determinism; /status honest uptime/no-SLA + /quickstart 11 curls +
  security.txt RFC9116 (both modes); cache SWR/ETag-304/no-store/
  Vary + rate-limit headers; OpenAPI examples/x-quickstart; 413/405
  structured; tiny-limit server proves structured 429 + Retry-After.
No payment sent in tests. Live settlement proof is the wallet balance
(0.002 USDC), not a test.

## Run locally
```bash
npm install
X402_MODE=testnet npm start   # Base Sepolia, no real money
X402_MODE=mainnet npm start   # Base mainnet via PayAI, real USDC to Gabbar wallet
node test.mjs
```

## Deployment (parent, zero Neyoo work)
Live host is **Railway** (mainnet, `X402_MODE=mainnet`), not Render — the
old Render plan below in git history is superseded; do not sign up there.
Railway trial ends around 29 Jan 2027: downgrade to Free and redeploy
before then, no card.

Parent deploy v9: upload these 5 files (`server.mjs`, `audit.mjs`,
`schemas.mjs`, `test.mjs`, `README.md`) to GitHub root
(saaalaaa47-create/gabbar-x402-audit-api) -> Railway Deploy latest ->
verify live: `/health` version 0.5.0, `/sample` trust phishing sources+lookalike (brandCorpusSize 196)+tls (chainLength)+domainAge+redirects
shape and audit accessibility 6/6 + contrastStatic (renderedContrastChecked false) + contrast notChecked, unpaid
`POST /check/trust-verdict` 402 description names phishing check,
`/robots.txt` 200,
`/.well-known/agent-card.json` 200 skills=11, `/llms.txt` blockquote+H2,
`/sample` check_examples, `/pricing` paid=11 with amountAtomic,
unpaid `POST /audit` 402 amount=10000 and `POST /check/package-safety`
402 amount=5000, payTo Gabbar, no iamai link anywhere, unpaid
`POST /audit` with `{"url":"ftp://example.com"}` -> 400 structured
`invalid_input` (not 402), unpaid empty-body `POST /audit` -> still 402,
`/openapi.json` components.schemas present, 402 bazaar
schema.properties.output present -> then refresh
directories (true402 tool_count 12, Entangle paid_count 11, Agent402,
x402scan). No fake traffic, no self-buying.
Catalog reality: CDP Bazaar/Agentic.Market listing needs a settled call
through the CDP Facilitator (CDP account/key + buyer settlement); server
settles via PayAI, so PayAI payment alone does not list us there.
Log every settled call in the earnings ledger; balance counts only when
USDC shows in Gabbar wallet.

## Honest limits
- Micropayments need volume; discovery is the real work, not the code.
  Earned so far is 0.002 USDC — do not claim more.
- Static HTML/headers/registry-metadata checks only: no rendered-browser
  audit, no pentest, no code execution. Trust/package/prepay verdicts are
  evidence, not safety guarantees; a false SAFE is worse than a CAUTION.
- llms.txt is a community proposal, not a ratified standard; Google does
  not use it. The agent card is a discovery card, not A2A compliance.
- Railway free/trial sleep and limits apply; first call after idle may be
  slow (buyer timeout risk). PayAI free credits are finite (1,000 credits,
  not 1,000 payments); after that switch facilitator or buy credits only
  from earned USDC, never Neyoo money.
- Crypto income India: 30% VDA tax + 1% TDS on conversion; Neyoo decides conversion.

## v3 (31 Dec 2026 lane2)
- NEW POST /check/trust-verdict $0.005 — URL safety check before you pay:
  trust verdict TRUST/CAUTION/DO_NOT_TRUST_YET + PAY_OK/VERIFY_FIRST/
  DO_NOT_PAY_YET, headers weighted double, reasons+fixes. Signal only.
- Exact-phrase-first descriptions all routes (website audit / security
  headers check / agent readiness check / x402 endpoint check / url safety).
- 9 paid routes total. ALL 45 TESTS PASS, no payment sent.
- Deploy: upload 4 files GitHub root -> Railway Deploy -> verify
  /check/trust-verdict 402 amount 5000, /sample, /pricing -> resubmit
  true402 (tool_count 10) + Entangle (paid 9).

## v4 SUPERSET (31 Dec 2026 merge review — staged, NOT deployed)
Merge of deploy-staged (prepay) + deploy-staged-v3 (trust-verdict) +
deploy-staged-v2 (sample/pricing), 3-way with v2 as ancestor.
- 10 paid routes: /audit $0.01; /check/meta|llms|robots|headers|x402
  $0.002; /check/agent-ready $0.004; /check/prepay $0.005
  PAY/CAUTION/AVOID; /check/trust-verdict $0.005
  TRUST/CAUTION/DO_NOT_TRUST_YET + PAY_OK/VERIFY_FIRST/DO_NOT_PAY_YET;
  /generate/llms $0.005. Free: /health /sample /pricing /openapi.json
  /agent.json /llms.txt /.well-known/x402(+service.json).
- Demand keywords union (prepay/wallet-safety/address-safety + url
  safety/website trust/vet x402 seller/ai visibility/pre-payment) in
  OpenAPI x-keywords; capabilities union in true402 manifest.
- Fixed v3 HSTS fix-string typo 31535000 -> 31536000.
- ALL 48 TESTS PASS (testnet+mainnet 402 amount=5000 both new routes,
  manifest/intents/endpoints/pricing = 10, tools = 11 incl health),
  no payment sent, $0 spent.
- Parent deploy: upload these 4 files to GitHub root -> Railway Deploy
  latest -> verify /check/prepay + /check/trust-verdict 402 amount
  5000, /sample, /pricing -> resubmit true402 (expect tool_count 11)
  + Entangle (expect paid_count 10). Do NOT deploy v2/v3/prepay
  staged separately — v4 supersedes all three.

## v5 SUPERSET (31 Dec 2026 lane B — LIVE on Railway, verified 11 paid routes)
v4 + 11th paid route, chosen by demand review token-safety vs
package-safety (detail: `../../round-1752-lane-b.md`):
- NEW `POST /check/package-safety` **$0.005 USDC** — package safety
  check before you install (npm/PyPI): input
  `{"ecosystem":"npm","name":"express"}` /
  `{"ecosystem":"pypi","name":"requests","version":"2.32.0"}`
  (also `name@version` / `name==version`). Returns
  INSTALL_OK / CAUTION / DO_NOT_INSTALL + score 0-100 + reasons/flags:
  exists (hallucinated/slopsquat), typosquat of popular package
  (edit-distance vs curated top lists), OSV known vulnerabilities +
  fixed versions (MAL- malicious = hard block), npm install scripts
  (+suspicious pipe-to-shell/eval/env pattern), deprecated/yanked,
  PyPI sdist-only, brand-new release <72h cooldown, weekly npm
  downloads, maintainers, license, repository, not-latest.
  Sources: registry.npmjs.org, api.npmjs.org, pypi.org JSON,
  api.osv.dev — free official APIs, allowlisted hosts only (no
  user-supplied URL). Package code never downloaded/installed/run.
  Evidence, not a safety guarantee.
- Why not token-safety: payers richer ($0.005 true402 to $0.03-0.05
  deep verdicts; one token-safety service 49 wallets / $208 / 30d)
  but incumbents run live honeypot sell simulation + liquidity +
  holders; a shallow bytecode clone would be inferior and a false
  SAFE can lose buyer money. Package gap: median $0.01, Q1 $0.005
  (77 offers), combined verdict only 7/77 — we bundle at $0.005.
- Wired everywhere: payment route + GET/HEAD 402 probes, bazaar
  discovery (input example/schema), OpenAPI x-payment-info $0.005 +
  11 new x-keywords, TOOLS/manifest resources/agent intents+endpoints
  (11 paid, tools 12 incl health), true402 description+capabilities
  (package-safety-check, npm/pypi-package-check, pre-install-check,
  slopsquatting/typosquat-check), homepage/root/pricing/sample/llms.txt.
- ALL 51 TESTS PASS (was 48; +package scorer fixtures, +package 402
  amount=5000 testnet+mainnet, counts 10->11 paid). Live-function
  sample (unpaid direct, no payment): express@5.3.0 INSTALL_OK 100;
  lodash@4.17.20 DO_NOT_INSTALL 40 (4 OSV advisories, fixed 4.17.21+);
  requests@2.34.2 INSTALL_OK 100; nonexistent name DO_NOT_INSTALL 0.
- Parent deploy: upload these 4 files to GitHub root
  (saaalaaa47-create/gabbar-x402-audit-api) -> Railway Deploy latest
  -> verify live POST /check/package-safety unpaid 402 amount 5000
  payTo Gabbar, /sample, /pricing (11 paid) -> resubmit true402
  (expect tool_count 12) + Entangle (expect paid_count 11).
  v5 supersedes v4; do not deploy v4 separately.

## v6 quality upgrade (31 Dec 2026, staged, NOT deployed, parent deploy)
No new paid route/product. Existing-product quality only, benchmarked vs
run402 preflight, x402atlas headers, agentsvc agent-readiness, revmesh,
cyberwarex url-safety, stunlist llms fix-kit (parallel lane) + promo lane B
trust audit (detail: `../../promote-lane-b-2026-12-31.md`):
- /audit: 17 page checks + headers grade + agentFiles (llms/robots/
  AGENTS.md/security.txt/OpenAPI/sitemap/MCP card) + composite
  score/grade/quickFixes/markdown. Robots check: 13 AI crawlers, proper
  group/case/Allow-tie parsing, any-blocked fails. Headers: 12 checks
  (CSP-unsafe, cookie flags, server leak, cache; HSTS max-age=0 fails).
  llms check: spec shape (H1 first line, blockquote summary, relative
  links count); 404/HTML fallback scores 0. Meta: +html lang, truthful
  present/missing details. Every check returns fixes + fixDetails.
- Sample/pricing trust: /sample examples generated by the same analyzers
  for ALL 11 routes (was hand-written shapes that did not match paid
  output); /pricing carries input, priceUsdc, amountAtomic, complete free
  list and limits. All manifest/OpenAPI/intent amounts derived from env
  price strings (no drift). Descriptions state exact check counts/prices.
- Discovery gaps closed: /.well-known/agent-card.json (honest
  x-a2a-compliant:false), /robots.txt (13 AI bots allowed), /llms.txt
  restructured to H1+blockquote+H2 link lists, /icon.svg, homepage
  meta/OG/canonical/JSON-LD/lang/h2 dogfood, own security+cache headers,
  JSON 404/400, OpenAPI free paths + 400/422 + version 0.2.0, every paid
  route serviceName/tags/iconUrl for Bazaar metadata.
- Safety/truth bugs fixed: redirect targets re-validated + streamed
  512KB cap (was full download then slice, redirects unchecked);
  credential/CGNAT/mapped-IPv6 URLs blocked; package OSV lookup failure
  caps verdict at CAUTION (was INSTALL_OK "no known advisories");
  version-not-found = DO_NOT_INSTALL 0; PyPI name regex; x402 unknown
  asset priceUsd=null; generate/llms uses final origin and only links
  sitemap/robots verified present; dead iamai listing (404) removed.
- ALL 60 TESTS PASS, $0 spent, no payment sent.
- Parent: deploy v6 4 files GitHub->Railway, verify list in Deployment
  above, refresh directories. CDP Bazaar still needs CDP facilitator
  settlement — parent/Neyoo decision, no self-pay. v6 supersedes v5
  staged files; do not deploy v5 separately.


## v7 quality upgrade (31 Dec 2026, staged, NOT deployed, parent deploy)
- **URL safety / trust-verdict:** real phishing-blocklist lookup against
  MetaMask eth-phishing-detect `src/config.json` (free public source,
  fetched at runtime, 6h cache, 6s timeout, 16MB cap, in-flight dedupe;
  198,096 blacklist entries live-checked 31 Dec 2026). Requested host is
  checked before DNS/fetch — a listed host is never fetched and returns
  score 0 / riskScore 100 / BLOCK / DO_NOT_PAY_YET. Every redirect hop
  host is checked too. Longest-suffix match wins (specific blacklist
  entry beats whitelist parent and vice versa). Fetch/parse failure =
  `phishing.status:"unknown"`, verdict capped at CAUTION (score ≤74);
  expired cache + refresh failure = stale list, labelled `stale:true`.
  `not_listed` is reported as exactly that, never SAFE. Output adds
  `phishing{}`, `redirects{hops,chain,crossHost,requestedUrl,finalUrl}`,
  `riskScore`, `safetyVerdict` (BLOCK/CAUTION/NO_BLOCKLIST_HIT).
  Redirect chain comes from the SSRF-guarded `fetchCapped` (every hop
  re-validated, max 3); ≥2 hops and cross-host redirects are penalised
  and named in reasons. The blocklist itself is not republished — only
  the queried host's match, with source attribution (Don't Be A Dick
  Public License v1.2, runtime lookup only).
  Phishing.Database was checked as a second source 31 Dec 2026: its raw
  `phishing-domains-ACTIVE.txt` returned 404 on both master/main, so it
  was NOT wired in (a dead feed must not fake coverage). Adding a second
  working list remains a gap vs two-list competitors.
- **WCAG static checks in /audit:** new `accessibility{}` object —
  WCAG 2.2 static-HTML subset, 6 checks with criterion refs: img alt
  1.1.1 (empty alt = decorative, allowed; missing attribute fails),
  lang 3.1.1 (valid language tag), heading order 1.3.1/2.4.6 (skips +
  empty headings, outline in detail), form labels 1.3.1/3.3.2/4.1.2
  (label-for / wrapping label / aria-label / aria-labelledby / title;
  placeholder-only fails and is counted; select/textarea included,
  hidden/submit excluded), link text 2.4.4 (empty or vague "click here"
  fails; img-alt/aria-label names count), button name 4.1.2.
  `notChecked` explicitly lists 1.4.3 contrast, keyboard/focus, reflow
  and JS-rendered DOM/screen-reader output as NOT checked — static HTML
  only, no rendered-browser or WCAG-conformance claim. Page checks
  17 -> 20 (heading_order, link_text, button_name added); markdown
  report gains an Accessibility section.
- Discovery copy updated to match (trust description/tags phishing-check,
  audit description/tags accessibility+wcag, sample fixture shapes,
  limits). Version 0.2.0 -> 0.3.0. Prices/routes unchanged (11 paid).
- Tests: ALL 66 PASS pre-merge (78 after lane-B merge below), $0 spent,
  no payment sent. Live smoke (free):
  blocklist fetch 198,096 entries in ~1.9s, cached repeat ~0ms, live
  listed host -> BLOCK without fetching it. Target-page fetch could not
  be live-smoked from the build sandbox (its DNS returns fake-IP
  198.18.x.x, which the SSRF guard correctly rejects); redirect chain is
  integration-tested with mocked fetch (301->302->200, hops=2).
- Parent: deploy v7 5 files (incl. `schemas.mjs`) GitHub->Railway,
  verify list in Deployment above, refresh directories so
  phishing/WCAG/schema copy propagates. Do not self-pay to verify
  paid routes.

### Lane-B contract merge into v7 (31 Dec 2026, staged, NOT deployed)
Detail: `../../company-match2-lane-b.md` (design) +
`../../company-match2-merge.md` (this merge). No route/price/payTo
change (11 paid routes, same amounts, same Gabbar wallet).
- **Schemas (`schemas.mjs`, new file):** input/output JSON Schemas for
  all 11 paid routes, wired into OpenAPI `components.schemas` (200s and
  400/405/422/502/504s `$ref` them), each 402 bazaar discovery extension
  (`output.schema` + trimmed-but-complete example with every required
  key), and x402 manifest resources (`inputSchema` + `outputSchema`).
  `/check/x402` + `/check/prepay` inputs now document optional
  `method: GET|POST`; package input documents the `package` alias.
  Schemas match real v7 shapes (phishing/redirects/riskScore/
  safetyVerdict, WCAG `accessibility{}`, `parts:null` on blocklist hit,
  robots `aiCrawlers:"no robots.txt"`, package
  `facts.installScripts:[{name,command}]`). Result objects stay
  forward-compatible (extra fields allowed); input schemas publish
  `additionalProperties:false` but the server ignores unknown fields.
  `/sample` + `/pricing` point at `/openapi.json#/components/schemas`.
- **Structured errors:** every non-402 failure is
  `{ok:false, code, error, retryable, requestId, hint?}` (`ok`+`error`
  kept from the old shape) with an `X-Request-Id` response header
  (client-supplied id echoed, capped 64 chars). Codes: `invalid_input`,
  `private_url`, `upstream_unreachable`, `upstream_timeout`,
  `upstream_error`, `method_not_allowed` (+`Allow: POST`), `not_found`,
  `invalid_json`. Raw upstream/resolver messages are no longer leaked.
  **Behaviour change:** upstream timeout/unreachable move 422 -> 504/502
  (documented in OpenAPI; pre-1.0, still version 0.3.0 as v7 is
  undeployed). All error statuses are >=400, so settlement is cancelled
  — errors are never charged (stated in limits/OpenAPI/llms.txt;
  re-verify on any `@x402/*` upgrade).
- **Validation before payment (hybrid, probe-compatible):** GET/HEAD
  paid paths untouched (402 probes); POST with a payment header gets
  full syntactic validation -> structured 400 before verify/settle;
  POST without one rejects only present-but-invalid fields (non-http(s)
  / credential / localhost / literal private IP incl. mapped-IPv6 /
  bad `method` / bad package ecosystem-name-version) while missing or
  empty body still returns 402 terms for directory probes. No DNS in
  pre-validation; full SSRF `assertPublicUrl` stays in handlers.
  `isPrivateIp` is now exported and also catches WHATWG-normalized
  mapped IPv6 (`::ffff:7f00:1`); bracketed IPv6 hosts are unwrapped
  before the private check.
- **Tests: ALL 78 PASS** (was 66), $0, no payment: schema validation of
  real analyzer fixtures + every /sample example + bazaar examples,
  OpenAPI/manifest schema wiring, pre-validation matrix, structured
  404/invalid-JSON. Independent ajv cross-check (installed transitive
  ajv, not a test dependency): all 11 bazaar examples + sample examples
  validate, 12 OpenAPI components compile. 402 bodies grow to ~3-10KB
  (schema + complete example) — accepted discovery cost.
- **Multi-chain: NOT implemented.** Lane B found EVM expansion feasible
  via the same PayAI facilitator (Polygon/Sei recommended, Base first),
  but wallet recovery/visibility for non-Base USDC at the Gabbar
  address is unconfirmed, so accepts stay Base-only until parent
  confirms. Solana would need a new wallet + funded USDC account.

## v8 quality upgrade (31 Dec 2026, company-match round 3 lane A, staged, NOT deployed)
Closes remaining gap #2 (one blocklist vs lookalike rivals; no
homograph/domain-age/TLS). Prices/routes/payTo unchanged (11 paid,
$0.002-$0.01, Base USDC), validation-before-payment unchanged,
version 0.3.0 -> 0.4.0. **ALL 84 TESTS PASS** (was 78), $0 spent,
no payment sent, no paid competitor calls.
- **Second blocklist (licence-clean):** Phishing.Database ACTIVE
  domains, MIT License, runtime lookup only (list not republished),
  from the project's distribution host
  `https://phish.co.za/latest/phishing-domains-ACTIVE.txt`
  (live-checked 31 Dec 2026: HTTP 200, 11,048,966 bytes, 393,387
  lines, 392,757 parsed entries; GitHub raw path still 404 — that is
  why v7 skipped it). Combined with MetaMask eth-phishing-detect
  (198,096 entries): 590,853 entries checked. Either list hit =
  BLOCK/DO_NOT_PAY_YET, host never fetched; one list down = UNKNOWN
  capped at CAUTION; MetaMask whitelist shields a less-specific
  second-list entry. Rejected: OpenPhish community feed
  (non-commercial only) and abuse.ch URLhaus (authenticated,
  not-for-profit free use; commercial use may need paid Spamhaus
  subscription) — neither licence-clean for a paid API.
  The 11MB list host throttles (~14s live), so the server warms both
  lists at boot and refreshes every 5h (6h cache TTL), with a
  10-minute failure backoff so a dead list never adds its timeout to
  every buyer call.
- **Redirect guard:** every redirect hop is checked against both
  loaded lists BEFORE it is fetched (v7 checked hops only after);
  a listed hop returns BLOCK with the hop never fetched.
- **Homograph/lookalike (pure, no network):** punycode decode,
  confusable-character skeleton (Cyrillic/Greek/fullwidth + leet
  digits + rn->m/vv->w), small curated brand list (26 brands with
  official domains): exact-brand wrong TLD, brand token + lure word
  (login/secure/verify...), typosquat edit-distance, brand in
  subdomain. Brand ccTLD pattern (google.de) and legit single-script
  IDNs are not penalised. High lookalike caps score at 39
  (DO_NOT_PAY_YET); homograph risk caps at CAUTION. No hit is not
  proof of legitimacy.
- **TLS check (node:tls, no deps):** peer certificate of the final
  https host — issuer, subject, validity window, days remaining,
  fingerprint, protocol, authorized/authorizationError. Expired /
  not-yet-valid / untrusted caps at 39; expiring <=14d caps at
  CAUTION; probe failure = UNKNOWN capped at CAUTION; plain http
  labelled and capped. Never connects to a blocklisted host.
- **Domain age (public RDAP, no deps):** IANA bootstrap
  (data.iana.org, cached 24h) -> registry RDAP directly (rdap.org
  Cloudflare-blocks some clients, live-checked; fallback only).
  Registration date, age days/years, registrar, expiry. <30d caps
  at 59, <180d penalised; failure/404/no-date = UNKNOWN, never
  safe. Age is the registrable domain's; subdomain age unknown.
- **Contract:** trust result adds `lookalike{}`, `tls{}`,
  `domainAge{}`, `phishing.sources[]` (per-list status/entries/
  licence); schemas + /sample + bazaar example updated. Trust
  schema `parts`/`redirects` compacted: the bazaar 402
  PAYMENT-REQUIRED header has a hard size limit (undici
  HeadersOverflowError caught in tests at ~18KB header).
- **Live-function checks (unpaid, $0):** both lists loaded real
  (198,096 + 392,757 entries, two-list check not_listed), RDAP
  example.com known (registered 1995-08-14, registrar IANA). Full
  trust call + TLS probe could not complete from the build sandbox
  (its DNS resolves public hosts to private proxy addresses and
  direct TCP 443 times out) — TLS/RDAP/lookalike logic is covered
  by injected-fixture tests; parent verifies live after deploy.
- Parent deploy v8: upload 5 files GitHub root -> Railway Deploy ->
  verify /health 0.4.0, /sample trust lookalike/tls/domainAge +
  phishing.sources (2), unpaid trust 402 amount=5000 + bazaar
  schema/example, invalid-body 400 vs empty-body 402 -> directory
  refresh. Remaining gaps: CDP Bazaar (needs settlement, no
  self-pay), rendered contrast, trust price vs $0.001 rival,
  multi-chain pending wallet recovery.

## v9 quality upgrade (31 Dec 2026, company-match round 4 lane B, staged, NOT deployed)
Closes the next honest gaps from round 3: 26-brand lookalike list too
small, single-probe TLS with no chain detail, and no contrast signal
at all vs rendered-contrast rivals. Prices/routes/payTo unchanged
(11 paid, $0.002-$0.01, Base USDC), validation-before-payment
unchanged, unknown never SAFE, version 0.4.0 -> 0.5.0.
**ALL 87 TESTS PASS** (was 84), $0 spent, no payment sent, no paid
competitor calls, no self-pay.
- **Lookalike corpus 26 -> 196 brands:** crypto exchanges/wallets/
  protocols/explorers, payments/banks/fintech, India payments/brokers/
  commerce, big tech/social/dev tools, commerce/travel/delivery,
  gaming, AI and postal brands, each with curated official registrable
  domains. Inclusion criteria limit false positives: distinctive brand
  strings only — generic English words (target, square, notion, zoom,
  brave, booking...) and hosting-suffix domains whose subdomains are
  user sites (wordpress.com, netlify.app) are deliberately excluded.
  Official domains are curated best-effort; a match is not a safety
  guarantee. Output adds `lookalike.brandCorpusSize`; copy/limits name
  the exact count and tests tie them together.
- **False-positive guards (needed at 196 brands):** common-word/plural
  1-edit near-misses (canvas~canva, sigma~figma, switch~twitch,
  tomato~zomato, stream~steam, apples~apple) are info findings, not
  typosquats; long innocent embeddings (pineapple~apple,
  acknowledger~ledger) are info only, while lure embeddings stay high
  and short brand+tail (paypalxyz) stays medium. Brand side is
  skeletonized too (midjourney rn->m bug caught by the corpus test).
  Lure vocabulary expanded (airdrop/claim/kyc/refund/checkout...).
  Tests assert every official domain in the corpus is clean and every
  exact-brand wrong-TLD host is flagged.
- **Static contrast estimate (`accessibility.contrastStatic`):** WCAG
  2.2 1.4.3 ratio formula applied only to colour pairs declared in
  static `<style>` rules + inline styles, with simple CSS-variable
  resolution and a labelled page-background assumption. Reports pairs
  checked, AA-normal/AA-large failures, worst ratio and per-pair
  evidence (worst 20). Honest limits in output: cascade/specificity/
  inheritance, external CSS, images/gradients and alpha compositing
  are not modelled (gradient/alpha pairs are skipped and counted, not
  guessed); `renderedContrastChecked:false` always; no static pairs =
  unknown, not a pass; rendered 1.4.3 stays in `notChecked`. Not
  counted in the 6-check accessibility score or the 20 page checks.
- **TLS presented chain:** single probe now also reports the
  certificate chain as presented by the server (leaf -> intermediates
  -> root if sent, capped at 6, loop-guarded; per-cert subject/issuer/
  validity/expired/fingerprint/self-signed), `chainLength`,
  `chainPresentedByServer`, `chainEndsSelfSigned`, cipher and ALPN.
  `chainNote` states revocation (OCSP/CRL) and CT logs are NOT
  checked. Probe failure remains UNKNOWN capped at CAUTION.
- **Contract:** schemas add `contrastStatic` (compact),
  `lookalike.brandCorpusSize`, `tls.chainLength/protocol`; /sample
  fixture declares colours + a 2-cert presented chain so the exact
  shapes show; bazaar examples updated. Capabilities stay <=20
  (true402 max), no new paid route.
- Parent deploy v9: upload 5 files GitHub root -> Railway Deploy ->
  verify /health 0.5.0, /sample contrastStatic + brandCorpusSize 196
  + tls chainLength, unpaid trust/audit 402 amounts unchanged
  (5000/10000), invalid-body 400 vs empty-body 402 -> directory
  refresh. Remaining gaps: CDP Bazaar (needs settlement, no
  self-pay), true rendered contrast (needs browser/axe-core), trust
  price vs $0.001 rival (parent/Neyoo decision), multi-chain pending
  wallet recovery, TLS revocation/CT + RDAP single-probe.
