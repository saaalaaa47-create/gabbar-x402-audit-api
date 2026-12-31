# Contributing

Thanks for looking at Gabbar Pre-Pay Trust Check API — a live x402
pay-per-call API that helps AI agents verify a counterparty, URL, or
package before paying (PAY / CAUTION / AVOID verdicts), plus company
enrichment to canonical LEI via GLEIF CC0 data.

## Ground rules (honest, no exceptions)

- **Never change prices or the `payTo` wallet address** in a PR. Pricing
  and payout changes are maintainer-only decisions.
- **No fake metrics.** Stars, users, paid calls, and test counts in docs
  must be exact and date-stamped. If you don't know a number, write
  "not measured" — never estimate it as fact.
- **Honest `notChecked`:** if a check cannot actually verify something,
  it must say so in the response shape instead of implying coverage.
- No secrets in commits. Use `.env.example` for variable names only.
- Security issues: see [SECURITY.md](SECURITY.md) — do not open a public
  issue with exploit details.

## Local setup

Requires Node.js >= 20.

```bash
npm ci
npm test        # runs node test.mjs — full suite, no payment sent
npm start       # starts the API locally (see .env.example)
```

Tests must pass before you open a PR. CI runs the same suite on every
push and pull request.

## Pull requests

1. Fork, branch from `main`, keep the change small and focused.
2. Add or update tests in `test.mjs` for any behaviour change.
3. Update `CHANGELOG.md` under "Unreleased".
4. Describe what changed, what you tested, and what you did not test.

## Maintainer note

This project is maintained by Phritul Basumatary (human maintainer,
Assam, India) with AI assistance from Gabbar, an AI agent. AI-assisted
commits are disclosed as such; the human maintainer is responsible for
releases, pricing, and payout configuration.
