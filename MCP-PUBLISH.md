# MCP publish path — prepared, NOT published

Prepared in the v0.19.0 staged build. Nothing here has been submitted.
Publishing is a parent step (browser/GitHub identity), free-only, and
needs **no npm** — the official MCP Registry accepts remote-only
servers, so the parked npm-token route stays parked.

## ⚠ Blocker to decide before publishing

The live `POST /mcp` endpoint is currently **discovery-only**:
`initialize` + `tools/list` work, but `tools/call` never executes or
charges — it returns the paid x402 HTTP route to call instead
(audit F2). Listing it in registries as a working MCP server would
send MCP clients to a door that cannot sell. Options, in order:

1. **Best:** make `/mcp` `tools/call` execute via the same paid
   routes (x402 payment-required via `@x402/mcp`), then publish.
2. Publish as-is only with eyes open: some registries scan
   `tools/list` and will list it; buyers then hit the HTTP redirect
   note. Honest but weak.
3. Smithery/Glama listing of the GitHub repo instead of the remote.

`server.json` in this folder is ready for option 1/2 either way:
remote-only format, name `io.github.saaalaaa47-create/gabbar-x402`
(GitHub-namespace proof), description 93 chars (≤100 hard limit),
version `0.19.0` (unique per publish, immutable), one
`streamable-http` remote to the live `/mcp`. No `packages` array —
that is what makes npm unnecessary.

## 1. Official MCP Registry (registry.modelcontextprotocol.io) — free

Metadata only, still in preview (breaking changes/data resets
possible). Aggregators (Glama, PulseMCP) ingest it, so this one
publish feeds the others.

```bash
# Install the publisher CLI (official mcp-publisher releases):
#   https://github.com/modelcontextprotocol/registry/releases
mcp-publisher --help

# From the repo root (server.json lives there):
mcp-publisher validate        # checks server.json against the schema
mcp-publisher login github    # device flow; proves io.github.saaalaaa47-create/* namespace
mcp-publisher publish         # publishes server.json as-is
```

Notes: namespace proof only — remote URL ownership is not verified.
Each publish needs a new unique `version`. Verify afterwards by
searching the registry API for `gabbar-x402`.

## 2. Smithery (smithery.ai/new) — free listing

Sign-in required (email/Google/GitHub). Either paste the public
Streamable HTTP URL `https://gabbar-x402-audit-api-production.up.railway.app/mcp`
in the web form, or CLI:

```bash
smithery mcp publish "https://gabbar-x402-audit-api-production.up.railway.app/mcp" -n saaalaaa47-create/gabbar-x402
```

Smithery scans tools; if auth ever blocks the scan, serve a static
`/.well-known/mcp/server-card.json`, and unauthenticated requests
must return 401, not 403.

## 3. Glama (glama.ai/mcp/servers) — free listing, skip paid hosting

Add MCP Server with the GitHub repo URL
(`https://github.com/saaalaaa47-create/gabbar-x402-audit-api`,
needs write/admin access) or as a remote connector with the `/mcp`
HTTPS URL. Optional `glama.json` in the repo root for metadata.
Glama also auto-ingests the official registry — if it appears from
step 1, claim that listing instead of creating a duplicate.
Automated build/security/quality scoring runs on submission.

## Not doing

- **npm publish** of the stdio wrapper: parked (no token, never ask
  Neyoo again); remote-only registry path makes it unnecessary.
- **mcp.so**: pricing conflicting in sources checked (free-with-review
  vs paid from $69) — treat as paid until the live page proves free.
  Do not pay.

## Pre-publish checklist (parent)

- [ ] Decide blocker option 1/2/3 above
- [ ] `curl -X POST .../mcp` initialize + tools/list still answer 200
- [ ] `mcp-publisher validate` passes on the committed `server.json`
- [ ] Version in `server.json` not previously published
- [ ] After publish: confirm registry search finds `gabbar-x402`,
      then check Glama/PulseMCP ingestion before duplicating listings
