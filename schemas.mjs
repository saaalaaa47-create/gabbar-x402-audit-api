// schemas.mjs — input/output JSON Schemas for the 14 paid routes (v21 adds
// /enrich/company + /enrich/lei, GLEIF CC0 company enrichment).
// Used by: OpenAPI components and x402 manifest inputSchema/outputSchema.
// (v19: full output schemas no longer ride inside the 402 bazaar
// extension — compact output example only there; see server.mjs.) Shapes verified against the real
// analyzers in audit.mjs (v8: two blocklists + lookalike/TLS/domain-age;
// v9: 196-brand corpus, TLS presented chain, static contrast estimate;
// v10: deterministic scoring evidence on every paid result, retry
// guidance + rate_limited/payload_too_large error codes;
// v11: report_id + receipt on every paid 200 envelope, GET ?url= form;
// v12: trust domainAuth SPF/DMARC/MX/CAA, audit agentFileDetails
// sitemap/security.txt depth — compact in-schema, full shape /sample;
// v13: canonicalHreflang consistency on audit+meta, same compact rule;
// v14: structuredData JSON-LD validity+types on audit+meta, compact;
// v16: indexability meta-robots/X-Robots-Tag noindex on audit+meta)
// and the /sample fixture examples (test.mjs validates both).
// Result objects keep additionalProperties open (forward-compatible:
// new fields may be added without breaking buyers). Input schemas
// publish additionalProperties:false as the contract, but the server
// validator ignores unknown fields instead of rejecting them, so
// existing buyers sending extras do not break. No format:"uri" anywhere:
// the bazaar extension ajv logs "unknown format" warnings for it at
// startup; the ^https?:// pattern does the real work.
export const CheckItem = { type: "object", required: ["id", "pass", "detail"], additionalProperties: true,
  properties: { id: { type: "string" }, pass: { type: "boolean" }, detail: { type: "string" },
    fix: { type: "string" }, wcag: { type: "string" } } };
// v10: deterministic scoring evidence (formula + inputs, recomputable).
export const Scoring = { type: "object", required: ["method", "deterministic", "score"],
  properties: { method: { type: "string" }, deterministic: { const: true },
    score: { type: "number", minimum: 0, maximum: 100 },
    totalChecks: { type: "integer" }, passedChecks: { type: "integer" },
    failedChecks: { type: "array", items: { type: "string" } },
    pointsPerCheck: { type: "number" }, components: { type: "object" } } };
export const FixDetail = { type: "object", required: ["id", "fix"],
  properties: { id: { type: "string" }, fix: { type: "string" } } };
export const QuickFix = { type: "object", required: ["fix"],
  properties: { id: { type: "string" }, fix: { type: "string" }, evidence: { type: "string" } } };
const score = { type: "number", minimum: 0, maximum: 100 };
const grade = { type: "string", enum: ["A", "B", "C", "D", "F"] };
const strArr = { type: "array", items: { type: "string" } };
const passedStr = { type: "string", pattern: "^[0-9]+/[0-9]+$" };

// Structured error body for every non-402 failure. ok+error kept from
// the old shape (backwards compatible); code/retryable/requestId added.
// Error responses are never settled/charged (settlement only after 200).
export const ErrorBody = { type: "object", required: ["ok", "code", "error", "retryable", "requestId"],
  properties: { ok: { const: false },
    code: { type: "string", enum: ["invalid_input", "invalid_url", "private_url", "upstream_unreachable",
      "upstream_timeout", "upstream_error", "method_not_allowed", "not_found", "invalid_json", "internal_error",
      "rate_limited", "payload_too_large"] },
    error: { type: "string" }, retryable: { type: "boolean" }, requestId: { type: "string" },
    retryAfterSeconds: { type: "integer", minimum: 0 },
    hint: { type: "string" }, phishing: { type: "object" } } };

// v11 receipt: server-issued report reference (no tx hash/settlement
// claim; settlement proof is the x402 payment-response header).
// Compact on purpose (402 PAYMENT-REQUIRED header size limit): required
// keys + the two constrained fields; priceUsdc/network/serviceVersion/
// input/sample/note are also returned (see /sample), object stays open.
export const Receipt = { type: "object",
  required: ["report_id", "route", "method", "price", "amountAtomic", "currency",
    "networkId", "payTo", "issuedAt", "requestId"],
  properties: { method: { type: "string", enum: ["POST", "GET"] },
    currency: { const: "USDC" } } };

const checkBase = { type: "object",
  required: ["check", "url", "status", "score", "passed", "checks", "fixes", "fixDetails"],
  properties: { report_id: { type: "string" }, check: { type: "string" }, url: { type: "string" }, status: { type: "integer" },
    score, passed: passedStr,
    checks: { type: "array", items: CheckItem }, fixes: strArr, scoring: Scoring,
    fixDetails: { type: "array", items: FixDetail },
    present: { type: "boolean" }, title: { type: ["string", "null"] }, grade,
    // v13 compact: {canonical:{present,count,resolvedUrl,selfReferencing,
    // crossHost},hreflang:{present,count,xDefault,selfReferencing,
    // duplicates,invalid},issues,fixes,notChecked} — full shape /sample
    canonicalHreflang: { type: "object" },
    // v14 compact: {present,blockCount,validBlocks,invalidBlocks,
    // entityCount,types,hasContext,schemaOrgContext,issues,fixes,
    // notChecked} — full shape /sample
    structuredData: { type: "object" },
    // v16 compact: {present,verdict,indexableByMeta,noindex,nofollow,
    // directives,metaRobots,xRobotsTag,issues,fixes,notChecked}
    indexability: { type: "object" },
    // robots check: "no robots.txt" is the real value when the file is absent
    aiCrawlers: { type: "object",
      additionalProperties: { type: "string", enum: ["allowed", "blocked", "no robots.txt"] } } } };
export const CheckResult = checkBase; // /check/meta|llms|robots|headers

const x402Terms = { type: ["object", "null"],
  properties: { x402Version: { type: ["integer", "null"] }, scheme: { type: ["string", "null"] },
    network: { type: ["string", "null"] }, asset: { type: ["string", "null"] },
    payTo: { type: ["string", "null"] }, amount: { type: ["string", "null"] },
    priceUsd: { type: ["number", "null"] }, maxTimeoutSeconds: { type: ["number", "null"] },
    resource: { type: ["string", "null"] }, description: { type: ["string", "null"] },
    acceptsCount: { type: "integer" },
    // v18: every accepts[] option evaluated; top-level fields = selected
    // option (cheapest pay-safe candidate). options[] items are objects
    // {index,scheme,network,asset,payTo,amount,priceUsd,knownUsdcAsset,
    // paySafeCandidate,...} — kept compact for the 402 header limit.
    selectedOptionIndex: { type: ["integer", "null"] },
    selectionBasis: { type: "string" },
    options: { type: "array", items: { type: "object" } },
    optionsTruncated: { type: "boolean" }, optionWarnings: strArr } };
export const X402Result = { type: "object",
  required: ["check", "url", "probeMethod", "status", "is402", "score", "passed", "verdict", "terms", "checks", "warnings"],
  properties: { report_id: { type: "string" }, check: { const: "x402" }, url: { type: "string" },
    probeMethod: { type: "string", enum: ["GET", "POST"] }, status: { type: "integer" },
    is402: { type: "boolean" }, score, passed: passedStr, verdict: { type: "string" },
    terms: x402Terms, checks: { type: "array", items: CheckItem }, scoring: Scoring,
    notChecked: strArr, warnings: strArr } };

export const AccessibilityResult = { type: "object",
  required: ["standard", "score", "passed", "checks", "notChecked", "note"],
  properties: { standard: { type: "string" }, score, passed: passedStr,
    checks: { type: "array", items: CheckItem }, scoring: Scoring, notChecked: strArr, note: { type: "string" },
    // v9 static declared-colour estimate; renderedContrastChecked is
    // always false — this is NOT rendered WCAG 1.4.3 contrast.
    contrastStatic: { type: "object",
      required: ["status", "renderedContrastChecked", "pairsChecked", "failingAaNormal"],
      properties: { status: { type: "string",
          enum: ["static_pairs_estimated", "no_static_pairs_found"] },
        renderedContrastChecked: { const: false },
        pairsChecked: { type: "integer" }, compositedPairs: { type: "integer" },
        failingAaNormal: { type: "integer" },
        worstRatio: { type: ["number", "null"] } } } } };

export const AuditResult = { type: "object",
  required: ["url", "status", "score", "grade", "pageScore", "agentFileScore", "passed", "checks",
    "fixes", "fixDetails", "quickFixes", "markdown", "headers", "agentFiles", "accessibility"],
  properties: { report_id: { type: "string" }, url: { type: "string" }, status: { type: "integer" }, fetchMs: { type: "number" },
    htmlBytes: { type: "integer" }, title: { type: ["string", "null"] },
    score, grade, pageScore: score, agentFileScore: score, passed: passedStr,
    checks: { type: "array", items: CheckItem }, fixes: strArr,
    fixDetails: { type: "array", items: FixDetail },
    quickFixes: { type: "array", items: QuickFix }, markdown: { type: "string" },
    headers: checkBase, accessibility: AccessibilityResult, scoring: Scoring,
    agentFiles: { type: "object", additionalProperties: { type: "object",
      required: ["present", "status", "bytes"],
      properties: { present: { type: "boolean" }, status: { type: "integer" }, bytes: { type: "integer" } } } },
    // v12 compact (402 header limit): {sitemap:{present,kind,urlCount,
    // lastmodAgeDays,sameHostRatio,issues,fixes}, securityTxt:{present,
    // contact,expires,expired,canonical,issues,fixes}} — see /sample
    agentFileDetails: { type: "object" }, canonicalHreflang: { type: "object" },
    structuredData: { type: "object" }, indexability: { type: "object" },
    truncated: { type: "boolean" }, note: { type: "string" } } };

const parts = { type: "object", required: ["meta", "llms", "robots", "headers"],
  properties: { meta: checkBase, llms: checkBase, robots: checkBase, headers: checkBase } };
const redirectHop = { type: "object", required: ["from", "status", "to"],
  properties: { from: { type: "string" }, status: { type: "integer" }, to: { type: "string" } } };

export const AgentReadyResult = { type: "object",
  required: ["check", "url", "score", "grade", "verdict", "parts", "fixes", "quickFixes", "markdown"],
  properties: { report_id: { type: "string" }, check: { const: "agent-ready" }, url: { type: "string" },
    requestedUrl: { type: "string" }, redirectChain: { type: "array", items: redirectHop },
    redirectHops: { type: "integer" }, crossHostRedirect: { type: "boolean" },
    score, grade, verdict: { type: "string" }, parts, fixes: strArr, scoring: Scoring,
    quickFixes: { type: "array", items: QuickFix }, markdown: { type: "string" } } };

// Compact on purpose (pre-v19 these rode inside the bazaar 402 header;
// now served via OpenAPI/manifest only). Optional fields beyond those
// listed are still returned (see /sample).
const phishingSource = { type: "object", required: ["name", "url", "status", "listed"],
  properties: { name: { type: "string" }, url: { type: "string" },
    status: { type: "string", enum: ["listed", "not_listed", "unknown"] },
    listed: { type: "array" }, entries: { type: ["integer", "null"] },
    fetchedAt: { type: ["string", "null"] }, stale: { type: "boolean" },
    error: { type: "string" } } };
export const PhishingResult = { type: "object", required: ["status", "listed", "checkedHosts", "source"],
  properties: { status: { type: "string", enum: ["listed", "not_listed", "unknown"] },
    listed: { type: "array", items: { type: "object", required: ["host", "matchedEntry"],
      properties: { host: { type: "string" }, matchedEntry: { type: "string" },
        source: { type: "string" } } } },
    checkedHosts: strArr, source: { type: "string" }, sourceUrl: { type: "string" },
    sources: { type: "array", items: phishingSource },
    entries: { type: ["integer", "null"] },
    fetchedAt: { type: ["string", "null"] },
    stale: { type: "boolean" }, error: { type: "string" }, meaning: { type: "string" } } };

export const LookalikeResult = { type: "object",
  required: ["host", "unicodeHost", "isPunycode", "status", "brandMatch", "official",
    "confusables", "findings", "meaning"],
  properties: { host: { type: "string" }, unicodeHost: { type: "string" },
    isPunycode: { type: "boolean" },
    status: { type: "string", enum: ["lookalike", "homograph_risk", "no_lookalike_found"] },
    brandMatch: { type: ["string", "null"] }, official: { type: "boolean" },
    brandCorpusSize: { type: "integer" },
    confusables: strArr,
    findings: { type: "array", items: { type: "object",
      required: ["severity", "kind", "detail"],
      properties: { severity: { type: "string" }, kind: { type: "string" },
        detail: { type: "string" }, brand: { type: "string" } } } },
    meaning: { type: "string" } } };

export const TlsResult = { type: "object", required: ["status", "host"],
  properties: { status: { type: "string", enum: ["valid", "expiring_soon", "expired",
      "not_yet_valid", "untrusted", "unknown", "not_applicable_http",
      "not_checked_blocklisted"] },
    host: { type: ["string", "null"] }, authorized: { type: "boolean" },
    issuer: { type: ["string", "null"] }, validTo: { type: "string" },
    daysRemaining: { type: "integer" }, error: { type: "string" },
    // v9: chain as presented by server (revocation/CT not checked)
    chainLength: { type: "integer" }, protocol: { type: ["string", "null"] },
    meaning: { type: "string" } } };

export const DomainAgeResult = { type: "object", required: ["status"],
  properties: { status: { type: "string", enum: ["known", "unknown",
      "not_checked_blocklisted"] },
    domain: { type: ["string", "null"] }, registeredAt: { type: "string" },
    ageDays: { type: "integer" }, registrar: { type: ["string", "null"] },
    error: { type: "string" }, meaning: { type: "string" } } };

// v12 compact (402 header limit): full {spf,dmarc,mx,caa,score,issues,
// fixes} shape in /sample; DKIM deliberately not checked.
export const DomainAuthResult = { type: "object", required: ["status"],
  properties: { status: { type: "string", enum: ["known", "unknown",
      "not_checked_blocklisted"] },
    domain: { type: ["string", "null"] }, score,
    error: { type: "string" }, meaning: { type: "string" } } };

export const TrustResult = { type: "object",
  required: ["check", "url", "requestedUrl", "score", "riskScore", "grade", "verdict", "safetyVerdict",
    "payVerdict", "phishing", "lookalike", "tls", "domainAge", "domainAuth", "redirects", "reasons", "parts",
    "fixes", "note"],
  properties: { report_id: { type: "string" }, check: { const: "trust-verdict" }, url: { type: "string" },
    requestedUrl: { type: "string" }, score, riskScore: score, grade,
    // verdicts are prefixed strings, not enums (v7 adds DO_NOT_TRUST: for blocklist hits)
    verdict: { type: "string", pattern: "^(TRUST|CAUTION|DO_NOT_TRUST)" },
    safetyVerdict: { type: "string", enum: ["BLOCK", "CAUTION", "NO_BLOCKLIST_HIT"] },
    payVerdict: { type: "string", enum: ["PAY_OK", "VERIFY_FIRST", "DO_NOT_PAY_YET"] },
    phishing: PhishingResult, lookalike: LookalikeResult, tls: TlsResult,
    domainAge: DomainAgeResult, domainAuth: DomainAuthResult,
    // compact (402 header limit): full shapes in /sample + AgentReady schema
    redirects: { type: "object", required: ["hops", "chain", "crossHost", "requestedUrl", "finalUrl"] },
    reasons: strArr, scoring: Scoring,
    parts: { anyOf: [{ type: "object", required: ["meta", "llms", "robots", "headers"] },
      { type: "null" }] }, // null when a listed host is never fetched
    fixes: strArr, note: { type: "string" } } };

export const PrepayResult = { type: "object",
  required: ["check", "url", "priceUsd", "score", "verdict", "reasons", "terms", "payToWallet", "x402Checks", "warnings", "note"],
  properties: { report_id: { type: "string" }, check: { const: "prepay" }, url: { type: "string" },
    priceUsd: { type: ["number", "null"] }, score,
    verdict: { type: "string", pattern: "^(PAY|CAUTION|AVOID)\\b" }, reasons: strArr, terms: x402Terms,
    payToWallet: { type: ["object", "null"],
      properties: { address: { type: ["string", "null"] }, chain: { type: "string" },
        eth: { type: ["number", "null"] }, usdc: { type: ["number", "null"] },
        txCount: { type: ["integer", "null"] }, isContract: { type: ["boolean", "null"] } } },
    x402Checks: { type: "array", items: CheckItem }, warnings: strArr, scoring: Scoring, note: { type: "string" } } };

export const PackageResult = { type: "object",
  required: ["check", "ecosystem", "name", "version", "latestVersion", "exists", "score", "verdict",
    "reasons", "flags", "typosquat", "vulns", "facts", "sources", "note"],
  properties: { report_id: { type: "string" }, check: { const: "package-safety" },
    ecosystem: { type: "string", enum: ["npm", "pypi"] }, name: { type: "string" },
    version: { type: ["string", "null"] }, latestVersion: { type: ["string", "null"] },
    exists: { type: "boolean" }, score,
    verdict: { type: "string", enum: ["INSTALL_OK", "CAUTION", "DO_NOT_INSTALL"] },
    reasons: strArr, flags: strArr,
    typosquat: { type: ["object", "null"],
      properties: { closest: { type: "string" }, distance: { type: "integer" },
        separatorVariant: { type: "boolean" } } },
    vulns: { type: "array", items: { type: "object",
      properties: { id: { type: "string" }, summary: { type: "string" },
        severity: { type: ["string", "number", "null"] },
        fixed: { type: "array", items: { type: "string" } },
        aliases: { type: "array", items: { type: "string" } } } } },
    facts: { type: "object",
      properties: { deprecated: { type: ["string", "boolean", "null"] }, yanked: { type: "boolean" },
        // real shape: [{name, command}] objects, not strings
        installScripts: { type: "array", items: { type: "object", required: ["name", "command"],
          properties: { name: { type: "string" }, command: { type: "string" } } } },
        sdistOnly: { type: "boolean" }, publishedAt: { type: ["string", "null"] },
        createdAt: { type: ["string", "null"] }, weeklyDownloads: { type: ["number", "null"] },
        maintainers: { type: ["number", "null"] }, license: { type: ["string", "null"] },
        repository: { type: ["string", "null"] }, osvOk: { type: ["boolean", "null"] } } },
    sources: { type: "array", items: { type: "string", pattern: "^https?://" } },
    scoring: Scoring, note: { type: "string" } } };

export const GenerateResult = { type: "object",
  required: ["generate", "url", "title", "pagesUsed", "sitemapUrls", "sitemapPresent", "robotsPresent",
    "existingScore", "existingPresent", "install", "llmsTxt", "generatedScore"],
  properties: { report_id: { type: "string" }, generate: { const: "llms.txt" }, url: { type: "string" },
    title: { type: ["string", "null"] }, pagesUsed: { type: "integer" },
    sitemapUrls: { type: "integer" }, sitemapPresent: { type: "boolean" },
    robotsPresent: { type: "boolean" },
    existingScore: { type: ["number", "null"], minimum: 0, maximum: 100 },
    existingPresent: { type: "boolean" }, install: { type: "string" }, scoring: Scoring,
    llmsTxt: { type: "string" }, generatedScore: score } };

export const UrlInput = { type: "object", required: ["url"], additionalProperties: false,
  properties: { url: { type: "string", pattern: "^https?://", maxLength: 2048 } } };
// /check/x402 and /check/prepay also accept an optional probe method
export const UrlMethodInput = { type: "object", required: ["url"], additionalProperties: false,
  properties: { url: { type: "string", pattern: "^https?://", maxLength: 2048 },
    method: { type: "string", enum: ["GET", "POST"], default: "POST" } } };
export const PackageInput = { type: "object", required: ["name"], additionalProperties: false,
  properties: { ecosystem: { type: "string", enum: ["npm", "pypi"], default: "npm" },
    name: { type: "string", minLength: 1, maxLength: 214 },
    version: { type: "string", maxLength: 64 },
    package: { type: "string", description: "Deprecated alias for name" } } };
// v21 GLEIF enrichment inputs. GET query forms coerce limit/includeParents
// from strings server-side; POST JSON types below are the contract.
export const CompanyInput = { type: "object", required: ["name"], additionalProperties: false,
  properties: { name: { type: "string", minLength: 2, maxLength: 200 },
    country: { type: "string", pattern: "^[A-Za-z]{2}$" },
    limit: { type: "integer", minimum: 1, maximum: 10, default: 5 },
    includeParents: { type: "boolean", default: false } } };
export const LeiInput = { type: "object", required: ["lei"], additionalProperties: false,
  properties: { lei: { type: "string", pattern: "^[A-Za-z0-9]{18}[0-9]{2}$" },
    includeParents: { type: "boolean", default: false } } };
// Flattened LEI entity (gleif.mjs normalizeRecord). Compact: nested
// address/registration/parent objects stay open; full shape in /sample.
const LeiEntity = { type: "object",
  required: ["lei", "legalName", "status", "legalAddress", "registration", "bic", "warnings"],
  properties: { lei: { type: ["string", "null"] }, legalName: { type: ["string", "null"] },
    otherNames: strArr, status: { type: ["string", "null"] },
    category: { type: ["string", "null"] }, jurisdiction: { type: ["string", "null"] },
    legalFormId: { type: ["string", "null"] }, registeredAs: { type: ["string", "null"] },
    legalAddress: { type: ["object", "null"] }, headquartersAddress: { type: ["object", "null"] },
    creationDate: { type: ["string", "null"] }, registration: { type: "object" },
    bic: strArr, mic: { type: ["string", "null"] },
    hasDirectParent: { type: "boolean" }, hasUltimateParent: { type: "boolean" },
    successorLei: { type: ["string", "null"] }, gleifUrl: { type: ["string", "null"] },
    matchScore: score, matchReasons: strArr, warnings: strArr,
    directParent: { type: ["object", "null"] }, ultimateParent: { type: ["object", "null"] } } };
const GleifSource = { type: "object", required: ["name", "licence", "attribution", "endorsement"],
  properties: { name: { type: "string" }, licence: { const: "CC0 1.0" },
    attribution: { type: "string" }, endorsement: { type: "string" },
    goldenCopyPublishDate: { type: ["string", "null"] } } };
export const EnrichCompanyResult = { type: "object",
  required: ["check", "query", "verdict", "bestMatch", "matches", "totalCandidates",
    "candidatesFetched", "truncated", "guidance", "source", "cached", "latencyMs"],
  properties: { report_id: { type: "string" }, check: { const: "company-enrichment" },
    query: { type: "object" },
    // NO_MATCH is a valid paid 200 answer (no LEI record for that name)
    verdict: { type: "string", enum: ["EXACT_MATCH", "LIKELY_MATCH", "AMBIGUOUS", "WEAK_MATCH", "NO_MATCH"] },
    bestMatch: { anyOf: [LeiEntity, { type: "null" }] },
    matches: { type: "array", items: LeiEntity },
    totalCandidates: { type: "integer", minimum: 0 },
    candidatesFetched: { type: "integer", minimum: 0 }, truncated: { type: "boolean" },
    guidance: { type: "string" }, source: GleifSource, cached: { type: "boolean" },
    stale: { type: "boolean" }, latencyMs: { type: "number", minimum: 0 } } };
export const LeiLookupResult = { type: "object",
  required: ["check", "query", "verdict", "entity", "source", "cached", "latencyMs"],
  properties: { report_id: { type: "string" }, check: { const: "lei-lookup" },
    query: { type: "object" },
    verdict: { type: "string", enum: ["ACTIVE_ISSUED", "CHECK_WARNINGS", "NOT_FOUND"] },
    entity: { anyOf: [LeiEntity, { type: "null" }] }, guidance: { type: "string" },
    source: GleifSource, cached: { type: "boolean" }, stale: { type: "boolean" },
    latencyMs: { type: "number", minimum: 0 } } };

// v0.20.0 hero: Base wallet snapshot (chain.mjs output shape).
export const WalletInput = { type: "object", required: ["address"], additionalProperties: false,
  properties: { address: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" } } };
export const WalletResult = { type: "object",
  required: ["check", "address", "chain", "chainId", "network", "blockNumber",
    "isContract", "eth", "usdc", "txCount", "holdings", "holdingsChecked",
    "usdcFlows7d", "activity", "sources", "notChecked", "note", "cached"],
  properties: { report_id: { type: "string" }, check: { const: "base-wallet" },
    address: { type: "string", pattern: "^0x[0-9a-f]{40}$" },
    chain: { const: "Base" }, chainId: { const: 8453 },
    network: { const: "eip155:8453" }, blockNumber: { type: "integer", minimum: 0 },
    isContract: { type: "boolean" },
    eip7702Delegate: { type: ["string", "null"] },
    eth: { type: "object", required: ["balance", "atomic"] },
    usdc: { type: "object", required: ["balance", "atomic", "address"] },
    txCount: { type: "integer", minimum: 0 },
    holdings: { type: "array", items: { type: "object",
      required: ["symbol", "address", "decimals", "balance", "atomic"] } },
    holdingsChecked: strArr,
    usdcFlows7d: { type: ["object", "null"] },
    activity: { type: "string", enum: ["active", "no_activity_seen"] },
    explorer: { type: "object" }, sources: { type: "object" },
    notChecked: strArr, note: { type: "string" }, cached: { type: "boolean" } } };

// Paid success envelope (v11): {ok:true, report_id, receipt, audit|result}
// report_id also appears inside audit/result and the X-Report-Id header.
export const wrap = (key, schema) => ({ type: "object",
  required: ["ok", "report_id", "receipt", key],
  properties: { ok: { const: true }, report_id: { type: "string" },
    receipt: Receipt, [key]: schema } });
