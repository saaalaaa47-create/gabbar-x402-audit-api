# Changelog

All notable changes to this project. Versions below are service
versions as documented in README history (package.json version field
has historically lagged; service version is authoritative).
Dates are IST unless noted. Test counts are as recorded at each
version — re-run `npm test` for the current count.

## [0.20.0] — Class 4 build, 2027-01-01 (staged, not deployed)
- Hero `GET /chain/base/wallet?address=` $0.005 (POST canonical):
  Base wallet snapshot — ETH/USDC balance, tx count, contract/
  EIP-7702, major-token holdings, USDC in/out 7d. Public Base RPC
  primary; Blockscout best-effort enrichment only (Powered by
  Blockscout when used; keyless may be unavailable -> RPC-only,
  labelled). No prices. Invalid address 400 before settlement.
- Free hero sample `GET /free/chain/base/wallet` (3/day/IP).
- Enrich/trust demoted to supporting in copy/metadata; service
  renamed Gabbar Base Wallet + x402 API. Old routes/prices/payTo
  unchanged. 14 paid routes. Tests: 146 pass; metadata validator
  14/14. Buyer kit hero snippet updated to wallet call.

## [Unreleased]
- Open-source hygiene: MIT LICENSE, CONTRIBUTING, SECURITY policy,
  issue/PR templates, CI. No route, price, or payTo change.

## [0.19.0] — Class 2 build, 2027-01-01 (staged, not deployed)
- `FACILITATOR=payai|cdp` switch (default payai, unchanged behaviour;
  cdp = Coinbase CDP Facilitator, JWT auth via `@coinbase/cdp-sdk`,
  hard startup error without CDP keys, no silent fallback).
- `GET /buyer-kit` copy-paste paid call with spend caps (`BUYER-KIT.md`).
- Free live try `GET /free/enrich/company` (3/day/IP, labelled sample).
- Paid-result recovery `GET /report/:report_id` (24h in-memory cache).
- `validate-metadata.mjs` Bazaar 402 metadata validator (13 routes);
  enrich serviceName shortened to Bazaar 32-char limit.
- MCP registry `server.json` (remote-only) + `MCP-PUBLISH.md` prepared,
  not published. package.json version now matches service version.
- Routes/prices/payTo unchanged.

## [0.18.0] — v22, 2026-12-31
- CORS for browser x402 clients (OPTIONS preflight 204,
  PAYMENT-REQUIRED exposed; was 405/blocked).
- Discovery aliases: /x402.json, /sitemap.xml, /AGENTS.md, /docs,
  /favicon.ico (were 404).
- Routes/prices/payTo/logic unchanged. Tests: 133 pass recorded.

## [0.17.0] — v21, 2026-12-31
- Company enrichment routes: `/enrich/company` ($0.003, name →
  canonical LEI, ranked matches + EXACT/AMBIGUOUS/NO_MATCH verdict)
  and `/enrich/lei` ($0.002, LEI active+issued check). Data: GLEIF
  Global LEI Index, CC0 1.0; not affiliated with or endorsed by GLEIF.
- 13 paid routes total. Existing 11 routes/prices/payTo unchanged.
- Tests: 130 pass recorded.

## [0.16.0] — v20, 2026-12-31
- Copy-only repositioning: pre-pay verification leads
  (/check/prepay, /check/trust-verdict, /check/package-safety $0.005),
  website audit secondary. Listing slugs kept. No logic change.

## [0.15.0] — v19, 2026-12-31
- Slim-402: bazaar extension reduced to input + compact envelope
  example (402 body 9,372B → 2,560B recorded).

## [0.14.0] — v18, 2026-12-31
- `/check/x402` and `/check/prepay` evaluate EVERY `accepts[]`
  option, not only `accepts[0]`; cheapest pay-safe candidate selected,
  all options listed, header/body agreement checked over all options.
- Tests: 119 pass recorded.

## [0.13.0] — v17, 2026-12-31
- Static contrast: oklch()/lab()/lch() parsing, translucent colour
  compositing only over known opaque backdrops, labelled as such.
  Rendered contrast still honestly `notChecked`.

## [0.12.0] — v16, 2026-12-31
- Company website live and linked from discovery surfaces.
- Indexability depth: meta robots + X-Robots-Tag parsing.

## [0.11.0] — v15, 2026-12-31
- Free `GET /sponsor` surface with honest status and terms.

## [0.10.0] — v14, 2026-12-31
- Structured-data (JSON-LD) validity depth on /audit + /check/meta.

## Earlier (v1–v13, 2026-12-31)
- Initial live x402 website-audit API on Railway (31 Dec 2026),
  pre-pay trust checks, package-safety, wallet and x402-terms checks,
  free /sample, /pricing, /quickstart, OpenAPI and llms.txt discovery.
  Full per-version history is preserved in README.md.
