// Gabbar x402 v21 — GLEIF company enrichment (POST /enrich/company + /enrich/lei),
// integrated from gleif-prototype (round 18) as-is: cache + upstream guard unchanged.
// Upstream: GLEIF API v1 https://api.gleif.org/api/v1 — free, no key/registration,
// 60 req/min/user rate limit (official quick-start), LEI data under CC0 1.0
// (LEI Data Terms of Use §II). We charge for normalization + match ranking +
// caching convenience, never for the data itself, and never imply GLEIF
// endorsement (§IV). Node >= 20, zero dependencies.

// Operator/test override only (default is the real GLEIF API); tests
// point this at a local stub so free-try/report paths run offline.
const BASE = (process.env.GLEIF_BASE_URL || "https://api.gleif.org/api/v1").replace(/\/$/, "");
const UA = "gabbar-x402-enrich/0.17 (+https://gabbar-x402-audit-api-production.up.railway.app)";
const SOURCE = {
  name: "GLEIF Global LEI Index (api.gleif.org)",
  licence: "CC0 1.0",
  attribution: "Source: Global Legal Entity Identifier Foundation (GLEIF), LEI data under CC0 1.0.",
  endorsement: "Not affiliated with or endorsed by GLEIF. Data as-is; verify before relying on it.",
};

export class GleifError extends Error {
  constructor(code, message, status) { super(message); this.code = code; this.status = status; }
}

// ---------- LEI validation (ISO 17442: 18 alnum + 2 check digits, mod-97 = 1) ----------
export function validateLei(lei) {
  if (typeof lei !== "string") return { valid: false, reason: "lei must be a string" };
  const v = lei.trim().toUpperCase();
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(v)) return { valid: false, reason: "LEI must be 20 chars: 18 alphanumeric + 2 digits" };
  let rem = 0;
  for (const ch of v) {
    const n = ch >= "0" && ch <= "9" ? ch : String(ch.charCodeAt(0) - 55); // A=10..Z=35
    for (const d of n) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1 ? { valid: true, lei: v } : { valid: false, reason: "LEI check digits fail ISO 17442 mod-97" };
}

// ---------- Name normalization + match scoring ----------
const SUFFIXES = new Set(["inc","incorporated","corp","corporation","co","company","ltd","limited","llc","llp","lp","plc","gmbh","ag","sa","sas","sarl","bv","nv","oy","ab","as","kk","gk","pte","pvt","private","public","holdings","holding","group","the","and","&"]);
export function normalizeName(name) {
  return String(name || "")
    .normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .toLowerCase().replace(/&/g, " and ")
    .replace(/[^a-z0-9 ]+/g, " ").replace(/\s+/g, " ").trim();
}
export function coreName(name) {
  const toks = normalizeName(name).split(" ").filter((t) => t && !SUFFIXES.has(t));
  return toks.join(" ") || normalizeName(name);
}

export function scoreMatch(query, entity, country) {
  const q = normalizeName(query), qc = coreName(query);
  const n = normalizeName(entity.legalName), nc = coreName(entity.legalName);
  const reasons = [];
  let score;
  if (q === n) { score = 100; reasons.push("exact legal-name match"); }
  else if (qc && qc === nc) { score = 96; reasons.push("exact match ignoring legal-form suffix"); }
  else {
    const qt = new Set(qc.split(" ").filter(Boolean)), nt = new Set(nc.split(" ").filter(Boolean));
    const inter = [...qt].filter((t) => nt.has(t)).length;
    const jaccard = inter / Math.max(1, new Set([...qt, ...nt]).size);
    const containment = qt.size ? inter / qt.size : 0;
    score = Math.round(85 * (0.55 * containment + 0.45 * jaccard));
    if (nc.startsWith(qc) || qc.startsWith(nc)) {
      // Prefix boost only when the shorter name is substantial; a bare
      // one-word query ("Apple") must not boost every "APPLE <word>" entity.
      const shorter = Math.min(qc.length, nc.length), longer = Math.max(qc.length, nc.length);
      const floor = shorter / longer >= 0.6 ? 82 : 70;
      if (score < floor) { score = floor; reasons.push("one name is a prefix of the other"); }
    }
    if (containment === 1 && qt.size) reasons.push("all query words present in legal name");
    else if (inter) reasons.push(`${inter}/${qt.size} query words in legal name`);
  }
  if (country) {
    if (entity.legalAddress?.country === country) { score += 3; reasons.push(`legal address country = ${country}`); }
    else { score -= 15; reasons.push(`legal address country ${entity.legalAddress?.country || "?"} != ${country}`); }
  }
  if (entity.status === "ACTIVE") score += 2; else { score -= 10; reasons.push(`entity status ${entity.status}`); }
  if (entity.registration?.status === "ISSUED") score += 2;
  else { score -= 8; reasons.push(`LEI registration ${entity.registration?.status || "unknown"} (not ISSUED)`); }
  return { score: Math.max(0, Math.min(100, score)), reasons };
}

// ---------- Flatten one JSON:API lei-record into agent-ready shape ----------
const flatAddr = (a) => !a ? null : {
  lines: a.addressLines || [], city: a.city || null, region: a.region || null,
  postalCode: a.postalCode || null, country: a.country || null,
  formatted: [...(a.addressLines || []), a.city, a.region, a.postalCode, a.country].filter(Boolean).join(", "),
};
export function normalizeRecord(rec, now = Date.now()) {
  const at = rec?.attributes || {}, e = at.entity || {}, r = at.registration || {};
  const rel = rec?.relationships || {};
  const nextRenewal = r.nextRenewalDate || null;
  return {
    lei: at.lei || rec?.id || null,
    legalName: e.legalName?.name || null,
    otherNames: (e.otherNames || []).map((o) => o.name).filter(Boolean),
    status: e.status || null,                       // ACTIVE | INACTIVE
    category: e.category || null,                   // GENERAL | FUND | ...
    jurisdiction: e.jurisdiction || null,
    legalFormId: e.legalForm?.id || null,
    registeredAs: e.registeredAs || null,           // local registry ID
    registeredAtId: e.registeredAt?.id || null,     // registration authority code
    legalAddress: flatAddr(e.legalAddress),
    headquartersAddress: flatAddr(e.headquartersAddress),
    creationDate: e.creationDate || null,
    registration: {
      status: r.status || null,                     // ISSUED | LAPSED | ...
      initialRegistrationDate: r.initialRegistrationDate || null,
      lastUpdateDate: r.lastUpdateDate || null,
      nextRenewalDate: nextRenewal,
      daysToRenewal: nextRenewal ? Math.floor((Date.parse(nextRenewal) - now) / 864e5) : null,
      corroborationLevel: r.corroborationLevel || null,
      managingLou: r.managingLou || null,
    },
    bic: at.bic || [], mic: at.mic || null,
    conformityFlag: at.conformityFlag || null,
    hasDirectParent: Boolean(rel["direct-parent"]?.links?.related),
    hasUltimateParent: Boolean(rel["ultimate-parent"]?.links?.related),
    successorLei: e.successorEntity?.lei || null,
    gleifUrl: rec?.links?.self || (at.lei ? `${BASE}/lei-records/${at.lei}` : null),
  };
}

function warningsFor(entity) {
  const w = [];
  if (entity.status !== "ACTIVE") w.push(`Entity status is ${entity.status}, not ACTIVE.`);
  if (entity.registration.status === "LAPSED") w.push("LEI registration has LAPSED (not renewed); data may be stale.");
  else if (entity.registration.status !== "ISSUED") w.push(`LEI registration status is ${entity.registration.status}.`);
  const d = entity.registration.daysToRenewal;
  if (d !== null && d < 0) w.push(`LEI renewal date passed ${-d} days ago.`);
  else if (d !== null && d <= 90) w.push(`LEI renewal due in ${d} days.`);
  if (entity.successorLei) w.push(`Successor LEI exists: ${entity.successorLei}.`);
  return w;
}

// ---------- Client: cache + upstream rate guard + one retry ----------
export function createGleifClient(opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const cacheTtlMs = opts.cacheTtlMs ?? 24 * 3600e3;        // LEI records: golden copy updates 3x/day
  const searchTtlMs = opts.searchTtlMs ?? 6 * 3600e3;
  const negativeTtlMs = opts.negativeTtlMs ?? 3600e3;
  const maxCache = opts.maxCache ?? 500;
  const maxPerMinute = opts.maxPerMinute ?? 50;              // stay under GLEIF's 60/min/user
  const timeoutMs = opts.timeoutMs ?? 8000;
  const cache = new Map();                                   // key -> {at, ttl, value}
  const callTimes = [];
  const stats = { upstreamCalls: 0, cacheHits: 0, retries: 0 };

  async function throttle() {
    for (;;) {
      const now = Date.now();
      while (callTimes.length && now - callTimes[0] >= 60e3) callTimes.shift();
      if (callTimes.length < maxPerMinute) { callTimes.push(now); return; }
      await new Promise((s) => setTimeout(s, 60e3 - (now - callTimes[0]) + 25));
    }
  }

  async function upstream(path) {
    for (let attempt = 0; attempt < 2; attempt++) {
      await throttle();
      stats.upstreamCalls++;
      let res;
      try {
        res = await fetchImpl(BASE + path, {
          headers: { Accept: "application/vnd.api+json", "User-Agent": UA },
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        if (attempt === 0) { stats.retries++; await new Promise((s) => setTimeout(s, 600)); continue; }
        throw new GleifError("UPSTREAM_UNREACHABLE", `GLEIF API unreachable: ${err.message}`);
      }
      if (res.status === 404) return null;
      if ((res.status === 429 || res.status >= 500) && attempt === 0) {
        stats.retries++;
        const wait = Math.min(5000, (Number(res.headers?.get?.("retry-after")) || 1.2) * 1000);
        await new Promise((s) => setTimeout(s, wait));
        continue;
      }
      if (!res.ok) throw new GleifError("UPSTREAM_ERROR", `GLEIF API HTTP ${res.status}`, res.status);
      return res.json();
    }
    throw new GleifError("UPSTREAM_ERROR", "GLEIF API failed after retry");
  }

  async function cached(key, ttl, loader) {
    const hit = cache.get(key);
    if (hit && Date.now() - hit.at < hit.ttl) { stats.cacheHits++; return { value: hit.value, cached: true }; }
    try {
      const value = await loader();
      cache.set(key, { at: Date.now(), ttl: value === null ? negativeTtlMs : ttl, value });
      if (cache.size > maxCache) cache.delete(cache.keys().next().value);
      return { value, cached: false };
    } catch (err) {
      if (hit) return { value: hit.value, cached: true, stale: true }; // stale-if-error
      throw err;
    }
  }

  async function parentsOf(entity) {
    const out = { directParent: null, ultimateParent: null };
    for (const [field, seg, has] of [["directParent", "direct-parent", entity.hasDirectParent],
                                     ["ultimateParent", "ultimate-parent", entity.hasUltimateParent]]) {
      if (!has) continue; // reporting-exception link instead: no parent LEI, skip the call
      const { value } = await cached(`parent:${entity.lei}:${seg}`, cacheTtlMs,
        () => upstream(`/lei-records/${entity.lei}/${seg}`));
      const rec = value?.data;
      if (rec) { const p = normalizeRecord(rec); out[field] = { lei: p.lei, legalName: p.legalName, status: p.status, country: p.legalAddress?.country || null }; }
    }
    return out;
  }

  // POST /enrich/company  {name, country?, limit?, includeParents?}
  async function enrichCompany({ name, country, limit = 5, includeParents = false } = {}) {
    const t0 = Date.now();
    if (!name || typeof name !== "string" || name.trim().length < 2 || name.length > 200)
      throw new GleifError("INVALID_INPUT", 'body must be {"name":"Apple Inc.","country":"US"(optional, ISO-2),"limit":5,"includeParents":false}');
    const ctry = country ? String(country).trim().toUpperCase() : null;
    if (ctry && !/^[A-Z]{2}$/.test(ctry)) throw new GleifError("INVALID_INPUT", "country must be ISO-2, e.g. US, IN, DE");
    const lim = Math.max(1, Math.min(10, Number(limit) || 5));

    const search = async (q) => {
      // Fetch a wide candidate page (1 upstream call) so ranking sees the
      // real match even when upstream relevance order buries it (bare
      // "Apple" = 385 candidates; Apple Inc. is absent from page of 25).
      const p = new URLSearchParams({ "filter[entity.legalName]": q, "page[size]": "100", "page[number]": "1" });
      if (ctry) p.set("filter[entity.legalAddress.country]", ctry);
      return cached(`search:${normalizeName(q)}:${ctry || ""}`, searchTtlMs, () => upstream(`/lei-records?${p}`));
    };
    let { value: body, cached: wasCached, stale } = await search(name.trim());
    let records = body?.data || [];
    if (!records.length && coreName(name) !== normalizeName(name)) { // retry once without legal suffix
      ({ value: body, cached: wasCached, stale } = await search(coreName(name)));
      records = body?.data || [];
    }
    const ranked = records.map((rec) => {
      const entity = normalizeRecord(rec);
      const { score, reasons } = scoreMatch(name, entity, ctry);
      return { ...entity, matchScore: score, matchReasons: reasons, warnings: warningsFor(entity) };
    }).sort((a, b) => b.matchScore - a.matchScore
      || coreName(a.legalName).length - coreName(b.legalName).length).slice(0, lim);

    const totalCandidates = body?.meta?.pagination?.total ?? records.length;
    const truncated = totalCandidates > records.length;
    const top = ranked[0], second = ranked[1];
    let verdict = "NO_MATCH";
    if (top) {
      if (second && top.matchScore - second.matchScore < 10 && top.matchScore < 100) verdict = "AMBIGUOUS";
      else if (top.matchScore >= 95) verdict = "EXACT_MATCH";
      else if (top.matchScore >= 75) verdict = "LIKELY_MATCH";
      else verdict = "WEAK_MATCH";
      // Unseen candidates could tie/beat a suffix-stripped exact match;
      // only a full legal-name exact match keeps EXACT_MATCH when truncated.
      if (truncated && verdict === "EXACT_MATCH" && !top.matchReasons.includes("exact legal-name match"))
        verdict = "LIKELY_MATCH";
    }
    const bestMatch = top ? { ...top } : null;
    if (bestMatch && includeParents) Object.assign(bestMatch, await parentsOf(bestMatch));
    return { ok: true, result: {
      check: "company-enrichment", query: { name: name.trim(), country: ctry, limit: lim },
      verdict, bestMatch, matches: ranked,
      totalCandidates, candidatesFetched: records.length, truncated,
      guidance: (truncated ? `Ranked top ${records.length} of ${totalCandidates} candidates; add country or full legal name to narrow. ` : "")
        + (verdict === "AMBIGUOUS" ? "Top matches are close: confirm country/address/registry ID before using an LEI."
        : verdict === "NO_MATCH" ? "No LEI record found. The entity may have no LEI, or try its full legal name / country filter."
        : "Use bestMatch.lei as the canonical entity ID; check warnings before relying on it."),
      source: { ...SOURCE, goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate || null },
      cached: wasCached, ...(stale ? { stale: true } : {}), latencyMs: Date.now() - t0,
    } };
  }

  // POST /enrich/lei  {lei, includeParents?}
  async function enrichLei({ lei, includeParents = false } = {}) {
    const t0 = Date.now();
    const v = validateLei(lei);
    if (!v.valid) throw new GleifError("INVALID_INPUT", `invalid LEI: ${v.reason}`);
    const { value: body, cached: wasCached, stale } = await cached(`lei:${v.lei}`, cacheTtlMs,
      () => upstream(`/lei-records/${v.lei}`));
    if (!body?.data) return { ok: true, result: {
      check: "lei-lookup", query: { lei: v.lei }, verdict: "NOT_FOUND", entity: null,
      guidance: "Checksum is valid but no such LEI exists in the Global LEI Index.",
      source: SOURCE, cached: wasCached, latencyMs: Date.now() - t0 } };
    const entity = normalizeRecord(body.data);
    const out = { ...entity, warnings: warningsFor(entity) };
    if (includeParents) Object.assign(out, await parentsOf(entity));
    return { ok: true, result: {
      check: "lei-lookup", query: { lei: v.lei },
      verdict: entity.status === "ACTIVE" && entity.registration.status === "ISSUED" ? "ACTIVE_ISSUED" : "CHECK_WARNINGS",
      entity: out,
      source: { ...SOURCE, goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate || null },
      cached: wasCached, ...(stale ? { stale: true } : {}), latencyMs: Date.now() - t0,
    } };
  }

  return { enrichCompany, enrichLei, stats, cacheSize: () => cache.size };
}
