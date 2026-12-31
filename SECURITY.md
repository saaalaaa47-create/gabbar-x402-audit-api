# Security Policy

## Supported versions

Only the latest release on `main` is supported. The live service runs
from this repository; older tags are history, not maintained branches.

## Reporting a vulnerability

Please do **not** open a public issue with exploit details.

Report privately via GitHub: repository → **Security** tab →
**Report a vulnerability** (private vulnerability reporting). If that
tab is unavailable, open an issue titled "Security contact request"
with no technical details and the maintainer will follow up.

Include: affected route/version, reproduction steps, and impact.
You will get an acknowledgement as fast as a solo maintainer can —
no fixed SLA is promised.

## Scope notes

- This API is a pre-pay *signal*, not a guarantee: verdicts
  (PAY / CAUTION / AVOID) are advisory, and every response lists what
  was `notChecked`. Never treat a verdict as proof a counterparty is safe.
- The service never asks for private keys, seed phrases, or card
  details. Anything claiming to be this API and asking for those is fake.
- Payment is x402 USDC on Base only, per call, to the published
  `payTo` address in the 402 response. Verify address and network
  before paying; on-chain payments are irreversible.
