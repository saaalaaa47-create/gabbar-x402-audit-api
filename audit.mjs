// Website audit logic — pure, testable, no payment code here.
// SSRF guard: public http(s) URLs only, private/loopback hosts blocked,
// credentials rejected, every redirect target re-validated (max 3),
// 8s timeout per hop, body streamed and truncated at 512KB (not fully
// downloaded first). DNS is checked before each hop; a rebinding race
// between lookup and connect remains a known limit (see README).
import dns from "node:dns/promises";
import net from "node:net";

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) ||
      (a === 192 && b === 0) || (a === 198 && b === 51) || (a === 203 && b === 0);
  }
  const v = ip.toLowerCase().replace(/^::ffff:/, "");
  if (net.isIPv4(v)) return isPrivateIp(v);
  const mapped = v.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mapped && ip.toLowerCase().startsWith("::ffff:")) {
    const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
    return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  return v === "::1" || v === "::" || v.startsWith("fe8") || v.startsWith("fe9") ||
    v.startsWith("fea") || v.startsWith("feb") || v.startsWith("fc") || v.startsWith("fd") ||
    v.startsWith("ff") || v.startsWith("2001:db8");
}

export async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("only http/https URLs");
  if (u.username || u.password) throw new Error("URLs with embedded credentials are not auditable");
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal"))
    throw new Error("local/internal hosts are not auditable");
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error("private IP URLs are not auditable");
  } else {
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length || addrs.some((a) => isPrivateIp(a.address)))
      throw new Error("host resolves to a private address");
  }
  return u;
}

const FIX_GUIDANCE = {
  https: "Serve the page over HTTPS and redirect http to https.",
  status_200: "Return HTTP 200 for the canonical page URL.",
  title: "Use a descriptive <title> of 10-70 characters.",
  meta_description: 'Add <meta name="description"> of 50-170 characters.',
  viewport_mobile: 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
  single_h1: "Use exactly one <h1> for the page topic.",
  img_alt: 'Give every informative <img> a short alt="..." text; decorative images use alt="" (empty, present).',
  fast_first_byte: "Reduce server response time (target under 2s to fetch).",
  compression_or_cache: "Enable gzip/brotli compression or send Cache-Control headers.",
  og_title: 'Add <meta property="og:title" content="...">.',
  og_image: 'Add <meta property="og:image" content="https://.../share.png">.',
  canonical: 'Add <link rel="canonical" href="https://.../this-page">.',
  json_ld: 'Add <script type="application/ld+json"> structured data.',
  html_lang: 'Set <html lang="en"> (or the page language).',
  llms_present: "Publish /llms.txt at the site root (text/plain, UTF-8).",
  llms_h1: "Start /llms.txt with an H1: # Site name.",
  llms_summary: "Add a blockquote summary after the H1: > What this site is.",
  llms_links: "List at least 3 key pages as markdown links: - [Name](url): note.",
  llms_sections: "Group links under H2 sections: ## Key pages.",
  robots_present: "Publish /robots.txt at the site root.",
  sitemap_declared: "Add a Sitemap: https://.../sitemap.xml line to /robots.txt.",
  lang: 'Set <html lang="en"> (or the page language).',
  charset: 'Add <meta charset="utf-8"> as the first head element.',
  open_graph: 'Add og:title and og:image meta tags for sharing/agents.',
  heading_structure: "Add <h2> section headings under the single <h1>.",
  links_present: "Link at least 3 key pages from the homepage.",
  form_labels: "Label every form field with <label for=id>, a wrapping <label>, aria-label or aria-labelledby (placeholder alone is not a label).",
  heading_order: "Keep heading levels in order (h1 then h2 then h3); do not skip levels or leave headings empty.",
  link_text: "Give every link descriptive text or aria-label (not empty, not 'click here'/'read more').",
  button_name: "Give every <button> visible text or aria-label so it has an accessible name.",
  ai_crawlers_allowed: "Allow the AI crawlers you want citing you (13 checked: GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot, OAI-SearchBot and more) in /robots.txt.",
};
export const fixDetailsFor = (checks) =>
  checks.filter((c) => !c.pass).map((c) => ({ id: c.id, fix: c.fix || FIX_GUIDANCE[c.id] || `Fix ${c.id}` }));


// --- WCAG static subset (v7) ---
// Static HTML only: checks what source markup can prove. Contrast (1.4.3),
// keyboard/focus, reflow and screen-reader output need a rendered page and
// are reported in notChecked, never claimed as passed.
const attrOf = (tag, name) => {
  const m = tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"));
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
};
const textOf = (inner) => inner.replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ")
  .replace(/&amp;/gi, "&").replace(/\s+/g, " ").trim();
export function analyzeAccessibility(html) {
  const imgs = [...html.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsMissingAlt = imgs.filter((t) => attrOf(t, "alt") === null).length;
  const imgsEmptyAlt = imgs.filter((t) => attrOf(t, "alt") === "").length;
  const langVal = html.match(/<html\b[^>]*>/i)?.[0] ? attrOf(html.match(/<html\b[^>]*>/i)[0], "lang") : null;
  const langOk = Boolean(langVal && /^[a-z]{2,3}(-[a-z0-9]{2,8})*$/i.test(langVal.trim()));
  const headings = [...html.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi)]
    .map((m) => ({ level: Number(m[1]), text: textOf(m[2]) }));
  let prev = 0, skips = 0;
  for (const h of headings) { if (prev && h.level > prev + 1) skips++; prev = h.level; }
  const emptyHeadings = headings.filter((h) => !h.text).length;
  const labelFors = new Set([...html.matchAll(/<label\b[^>]*>/gi)]
    .map((m) => attrOf(m[0], "for")).filter(Boolean));
  const labelSpans = [...html.matchAll(/<label\b[^>]*>[\s\S]*?<\/label>/gi)]
    .map((m) => [m.index, m.index + m[0].length]);
  const ids = new Set([...html.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)].map((m) => m[1] || m[2]));
  const fields = [];
  for (const m of html.matchAll(/<(input|select|textarea)\b[^>]*>/gi)) {
    const tag = m[0], kind = m[1].toLowerCase();
    const type = (attrOf(tag, "type") || (kind === "input" ? "text" : kind)).toLowerCase();
    if (kind === "input" && ["hidden", "submit", "button", "reset", "image"].includes(type)) continue;
    const id = attrOf(tag, "id");
    const labelledBy = (attrOf(tag, "aria-labelledby") || "").split(/\s+/).filter(Boolean);
    const labelled = Boolean((id && labelFors.has(id)) ||
      labelSpans.some(([a, b]) => m.index > a && m.index < b) ||
      (attrOf(tag, "aria-label") || "").trim() ||
      (labelledBy.length && labelledBy.every((x) => ids.has(x))) ||
      (attrOf(tag, "title") || "").trim());
    fields.push({ kind, type, labelled, placeholderOnly: !labelled && Boolean((attrOf(tag, "placeholder") || "").trim()) });
  }
  const unlabelled = fields.filter((f) => !f.labelled).length;
  const placeholderOnly = fields.filter((f) => f.placeholderOnly).length;
  const vague = new Set(["click here", "here", "read more", "more", "link", "this", "go", "details"]);
  const links = [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)]
    .filter((m) => attrOf(`<a${m[1]}>`, "href") !== null)
    .map((m) => {
      const imgAlt = m[2].match(/<img\b[^>]*>/i) ? attrOf(m[2].match(/<img\b[^>]*>/i)[0], "alt") : null;
      const name = textOf(m[2]) || (attrOf(`<a${m[1]}>`, "aria-label") || "").trim() ||
        (imgAlt || "").trim() || (attrOf(`<a${m[1]}>`, "title") || "").trim();
      return { name, bad: !name || vague.has(name.toLowerCase()) };
    });
  const badLinks = links.filter((l) => l.bad).length;
  const buttons = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)]
    .map((m) => textOf(m[2]) || (attrOf(`<button${m[1]}>`, "aria-label") || "").trim() ||
      (attrOf(`<button${m[1]}>`, "title") || "").trim());
  const unnamedButtons = buttons.filter((b) => !b).length;
  const checks = [
    { id: "img_alt", wcag: "1.1.1 Non-text Content (A)", pass: imgsMissingAlt === 0,
      detail: `${imgsMissingAlt}/${imgs.length} images missing alt attribute (${imgsEmptyAlt} empty alt = decorative, allowed)` },
    { id: "lang", wcag: "3.1.1 Language of Page (A)", pass: langOk,
      detail: langOk ? `html lang="${langVal}"` : langVal ? `html lang="${langVal}" is not a valid language tag` : "missing html lang" },
    { id: "heading_order", wcag: "1.3.1 Info and Relationships (A), 2.4.6 Headings and Labels (AA)",
      pass: skips === 0 && emptyHeadings === 0,
      detail: headings.length ? `outline ${headings.map((h) => "h" + h.level).join(">")}; ${skips} skipped level(s), ${emptyHeadings} empty heading(s)` : "no headings found" },
    { id: "form_labels", wcag: "1.3.1 (A), 3.3.2 Labels or Instructions (A), 4.1.2 Name Role Value (A)",
      pass: unlabelled === 0,
      detail: `${unlabelled}/${fields.length} form fields without a programmatic label${placeholderOnly ? ` (${placeholderOnly} placeholder-only, which is not a label)` : ""}` },
    { id: "link_text", wcag: "2.4.4 Link Purpose (In Context) (A)", pass: badLinks === 0,
      detail: `${badLinks}/${links.length} links with empty or vague text (e.g. "click here")` },
    { id: "button_name", wcag: "4.1.2 Name Role Value (A)", pass: unnamedButtons === 0,
      detail: `${unnamedButtons}/${buttons.length} buttons without an accessible name` },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { standard: "WCAG 2.2 static-HTML subset (not a conformance claim)",
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`, checks,
    notChecked: [
      "1.4.3 Contrast (Minimum) — needs rendered computed colours; NOT checked statically",
      "2.1.1 Keyboard / 2.4.7 Focus Visible / 2.4.3 Focus Order — needs rendered page + keyboard",
      "1.4.10 Reflow / 1.4.4 Resize Text — needs rendered layout at zoom/narrow width",
      "JavaScript-rendered DOM, ARIA widget behaviour and screen-reader output — not seen in static HTML",
    ],
    note: "Static HTML only, no rendered browser. A pass here does not mean WCAG conformant; contrast and keyboard checks still need a rendered audit (e.g. axe-core in a browser)." };
}

export function analyzeHtml(html, finalUrl, status, ms, headers) {
  const get = (re) => (html.match(re)?.[1] ?? "").trim();
  const title = get(/<title[^>]*>([^<]*)<\/title>/i);
  const metaDesc = get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    get(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const h1s = [...html.matchAll(/<h1[\s>]/gi)].length;
  const a11y = analyzeAccessibility(html);
  const a11yById = Object.fromEntries(a11y.checks.map((c) => [c.id, c]));
  const checks = [
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "status_200", pass: status === 200, detail: `HTTP ${status}` },
    { id: "title", pass: title.length >= 10 && title.length <= 70, detail: `${title.length} chars: ${title.slice(0, 80)}` },
    { id: "meta_description", pass: metaDesc.length >= 50 && metaDesc.length <= 170, detail: `${metaDesc.length} chars` },
    { id: "viewport_mobile", pass: viewport, detail: viewport ? "present" : "missing — mobile layout risk" },
    { id: "single_h1", pass: h1s === 1, detail: `${h1s} h1 tags` },
    { id: "img_alt", pass: a11yById.img_alt.pass, detail: a11yById.img_alt.detail },
    { id: "fast_first_byte", pass: ms < 2000, detail: `${ms}ms to fetch` },
    { id: "compression_or_cache", pass: Boolean(headers["content-encoding"] || headers["cache-control"]),
      detail: headers["content-encoding"] || headers["cache-control"] || "neither header seen" },
  ];
  const lang=a11yById.lang.pass;
  const charset=/<meta[^>]+charset=/i.test(html);
  const canonical=/<link[^>]+rel=["']canonical["']/i.test(html);
  const og=/property=["']og:(title|image)["']/i.test(html);
  const jsonld=/application\/ld\+json/i.test(html);
  const h2s=[...html.matchAll(/<h2[\s>]/gi)].length;
  const links=[...html.matchAll(/<a\b[^>]*href=/gi)].length;

  checks.push(
    {id:"lang",pass:lang,detail:a11yById.lang.detail},
    {id:"charset",pass:charset,detail:charset?"charset declared":"missing charset"},
    {id:"canonical",pass:canonical,detail:canonical?"canonical present":"missing canonical"},
    {id:"open_graph",pass:og,detail:og?"og tags present":"missing og:title/og:image"},
    {id:"json_ld",pass:jsonld,detail:jsonld?"structured data present":"missing JSON-LD"},
    {id:"heading_structure",pass:h2s>0,detail:`${h2s} h2 tags`},
    {id:"links_present",pass:links>=3,detail:`${links} links`},
    {id:"form_labels",pass:a11yById.form_labels.pass,detail:a11yById.form_labels.detail},
    {id:"heading_order",pass:a11yById.heading_order.pass,detail:a11yById.heading_order.detail},
    {id:"link_text",pass:a11yById.link_text.pass,detail:a11yById.link_text.detail},
    {id:"button_name",pass:a11yById.button_name.pass,detail:a11yById.button_name.detail},
  );
  const passed = checks.filter((c) => c.pass).length;
  return {
    url: finalUrl, status, fetchMs: ms, htmlBytes: Buffer.byteLength(html),
    title, accessibility: a11y, score: Math.round((passed / checks.length) * 100),
    passed: `${passed}/${checks.length}`, checks,
    fixes: checks.filter((c) => !c.pass).map((c) => c.id),
    fixDetails: fixDetailsFor(checks),
    quickFixes: fixDetailsFor(checks).map((f) => ({ fix: f.fix, id: f.id })),
    markdown: `# Website audit: ${finalUrl}\n\nScore ${Math.round((passed / checks.length) * 100)}/100 (${passed}/${checks.length} checks passed).\n\n## Accessibility (WCAG static subset ${a11y.score}/100)\n${a11y.checks.map((c) => `- ${c.pass ? "PASS" : "FAIL"} ${c.id} (${c.wcag}): ${c.detail}`).join("\n")}\n\nNot checked (needs rendered page): ${a11y.notChecked.join("; ")}.\n\n## Fixes\n${fixDetailsFor(checks).map((f) => `- ${f.fix}`).join("\n") || "- None"}\n`,
  };
}

async function fetchCapped(u, validate = assertPublicUrl) {
  let current = u;
  const redirectChain = [];
  for (let hop = 0; hop <= 3; hop++) {
    const t0 = Date.now();
    const res = await fetch(current, {
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
      headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 paid API)" },
    });
    const ms = Date.now() - t0;
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      await res.body?.cancel().catch(() => {});
      if (hop === 3) throw new Error("too many redirects (max 3)");
      const next = await validate(new URL(res.headers.get("location"), current).href);
      redirectChain.push({ from: current.href, status: res.status, to: next.href });
      current = next;
      continue;
    }
    const cap = 512 * 1024;
    const chunks = []; let total = 0, truncated = false;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > cap) { chunks.push(value.subarray(0, value.length - (total - cap))); truncated = true; await reader.cancel().catch(() => {}); break; }
        chunks.push(value);
      }
    }
    const text = Buffer.concat(chunks).toString("utf8");
    return { text, finalUrl: current.href, status: res.status, ms, truncated,
      redirectChain, redirectHops: redirectChain.length,
      headers: Object.fromEntries(res.headers.entries()) };
  }
  throw new Error("too many redirects (max 3)");
}
export { fetchCapped as _fetchCappedForTests };

export async function auditUrl(raw) {
  const u = await assertPublicUrl(raw);
  const f = await fetchCapped(u);
  const page = analyzeHtml(f.text, f.finalUrl, f.status, f.ms, f.headers);
  const origin = new URL(f.finalUrl).origin;
  const probe = async (path) => { try { const x = await fetchCapped(await assertPublicUrl(new URL(path, origin).href));
    return { present: x.status===200 && x.text.trim().length>0 && !/^\s*</.test(x.text) || (x.status===200 && path.endsWith(".xml")), status:x.status, bytes:Buffer.byteLength(x.text) };
  } catch { return { present:false, status:0, bytes:0 }; } };
  const [llmsTxt,robotsTxt,agentsMd,securityTxt,openapi,sitemap,mcpCard] = await Promise.all(
    ["/llms.txt","/robots.txt","/AGENTS.md","/.well-known/security.txt","/openapi.json","/sitemap.xml","/.well-known/mcp.json"].map(probe));
  const agentFiles={llmsTxt,robotsTxt,agentsMd,securityTxt,openapi,sitemap,mcpCard};
  const headers=analyzeHeaders(f.headers,f.finalUrl,f.status);
  const agentFileScore=Math.round(Object.values(agentFiles).filter(x=>x.present).length/7*100);
  const score=Math.round(page.score*0.6+headers.score*0.25+agentFileScore*0.15);
  const grade=score>=90?"A":score>=75?"B":score>=60?"C":score>=40?"D":"F";
  const quickFixes=[...(page.fixDetails||[]).map(d=>({id:d.id,fix:d.fix,evidence:d.detail||""})),
    ...headers.fixes.map(fx=>({id:"header",fix:fx,evidence:"response headers"})),
    ...Object.entries(agentFiles).filter(([,v])=>!v.present).map(([k])=>({id:k,fix:`Publish ${k} for agent discovery/trust`,evidence:"not found"}))];
  const markdown=`# Website audit: ${f.finalUrl}\n\nScore ${score}/100 (grade ${grade}) — page ${page.score}, headers ${headers.score} (${headers.grade}), agent files ${agentFileScore}.\n\n## Quick fixes\n${quickFixes.slice(0,12).map(q=>`- ${q.fix}`).join("\n")||"- None"}\n`;
  return { ...page, score, grade, pageScore:page.score, headers, agentFiles, agentFileScore,
    quickFixes, markdown, truncated:f.truncated,
    note:"One public URL + agent-discovery files. Static HTML/headers only (incl. WCAG static subset; contrast/keyboard not checked), not a pentest or rendered-browser audit." };
}

// --- Cheap single checks ($0.002 routes) ---

export function analyzeMeta(html, finalUrl, status) {
  const base = analyzeHtml(html, finalUrl, status, 0, {});
  const og = (prop) => new RegExp(`<meta[^>]+property=["']og:${prop}["'][^>]+content=["'][^"']+["']`, "i").test(html) ||
    new RegExp(`<meta[^>]+content=["'][^"']+["'][^>]+property=["']og:${prop}["']`, "i").test(html);
  const checks = [
    ...base.checks.filter((c) => ["title", "meta_description", "viewport_mobile", "single_h1"].includes(c.id)),
    { id: "og_title", pass: og("title"), detail: og("title") ? "present" : "missing og:title" },
    { id: "og_image", pass: og("image"), detail: og("image") ? "present" : "missing og:image" },
    { id: "canonical", pass: /<link[^>]+rel=["']canonical["']/i.test(html), detail: /<link[^>]+rel=["']canonical["']/i.test(html) ? "present" : "missing canonical link" },
    { id: "json_ld", pass: /application\/ld\+json/i.test(html), detail: /application\/ld\+json/i.test(html) ? "present" : "missing structured data for AI/search" },
    { id: "html_lang", pass: /<html[^>]+lang=["'][a-z-]+["']/i.test(html), detail: html.match(/<html[^>]+lang=["']([a-z-]+)["']/i)?.[1] || "missing lang attribute" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "meta", url: finalUrl, status, title: base.title,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

export function analyzeLlms(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0 && !/^\s*</.test(text);
  const body = present ? text : "";
  const firstLine = body.split(/\r?\n/).find((l) => l.trim()) || "";
  const links = (body.match(/(?<!!)\[[^\]]+\]\((?!#)[^)\s]+\)/g) || []).length;
  const checks = [
    { id: "llms_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes${status === 200 && /^\s*</.test(text) ? ", HTML not markdown" : ""}` },
    { id: "llms_h1", pass: /^#\s+\S/.test(firstLine), detail: "first line is # title" },
    { id: "llms_summary", pass: /^>\s+\S/m.test(body), detail: "blockquote summary after title" },
    { id: "llms_links", pass: links >= 3, detail: `${links} markdown links` },
    { id: "llms_sections", pass: /^##\s+\S/m.test(body), detail: "has ## sections" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "llms", url: finalUrl, status, present,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

const AI_CRAWLERS = ["GPTBot","ChatGPT-User","OAI-SearchBot","ClaudeBot","Claude-User","PerplexityBot","Perplexity-User","Google-Extended","Googlebot","Bingbot","CCBot","Applebot-Extended","Meta-ExternalAgent"];

export function analyzeRobots(text, status, finalUrl) {
  const present = status === 200 && text.trim().length > 0;
  // Group parse: consecutive User-agent lines share the rules that follow;
  // agent names are case-insensitive; comments stripped. Root access uses
  // longest matching Allow/Disallow pattern for "/", Allow wins ties.
  const groups = {};
  let agents = [], inRules = false;
  for (const rawLine of present ? text.split(/\r?\n/) : []) {
    const line = rawLine.replace(/#.*$/, "").trim();
    const m = line.match(/^(user-agent|disallow|allow)\s*:\s*(.*)$/i);
    if (!m) continue;
    const key = m[1].toLowerCase(), val = m[2].trim();
    if (key === "user-agent") {
      if (inRules) { agents = []; inRules = false; }
      const a = val.toLowerCase();
      if (!agents.includes(a)) agents.push(a);
      groups[a] ??= [];
    } else {
      inRules = true;
      for (const a of agents) groups[a]?.push({ type: key, pattern: val });
    }
  }
  const blocked = (bot) => {
    const rules = groups[bot.toLowerCase()] ?? groups["*"] ?? [];
    let best = null;
    for (const r of rules) {
      if (!r.pattern) continue;
      const pat = r.pattern.replace(/\*.*$/, "").replace(/\$$/, "");
      if (pat && "/".startsWith(pat) || pat === "/") {
        if (!best || pat.length > best.len || (pat.length === best.len && r.type === "allow"))
          best = { len: pat.length, type: r.type };
      }
    }
    return best?.type === "disallow";
  };
  const crawlers = Object.fromEntries(AI_CRAWLERS.map((b) => [b, present ? (blocked(b) ? "blocked" : "allowed") : "no robots.txt"]));
  const blockedList = AI_CRAWLERS.filter((b) => present && blocked(b));
  const checks = [
    { id: "robots_present", pass: present, detail: `HTTP ${status}, ${Buffer.byteLength(text)} bytes` },
    { id: "sitemap_declared", pass: present && /^\s*sitemap\s*:/im.test(text), detail: present && /^\s*sitemap\s*:/im.test(text) ? "Sitemap: line present" : "no Sitemap: line" },
    { id: "ai_crawlers_allowed", pass: present && blockedList.length === 0,
      detail: !present ? "no robots.txt" : blockedList.length ? `blocked: ${blockedList.join(",")}` : `all allowed: ${AI_CRAWLERS.join(",")}` },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return { check: "robots", url: finalUrl, status, present, aiCrawlers: crawlers,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    checks, fixes: checks.filter((c) => !c.pass).map((c) => c.id), fixDetails: fixDetailsFor(checks) };
}

export function analyzeHeaders(headers, finalUrl, status) {
  const h=(k)=>headers[k]||"";
  const checks=[
    {id:"https",pass:finalUrl.startsWith("https://"),detail:finalUrl.split("/")[0],fix:"Serve over HTTPS"},
    {id:"hsts",pass:Number(h("strict-transport-security").match(/max-age=(\d+)/)?.[1]||0)>=15552000,detail:h("strict-transport-security")||"missing (need max-age>=15552000)",fix:"Strict-Transport-Security: max-age=31536000; includeSubDomains"},
    {id:"csp",pass:Boolean(h("content-security-policy")),detail:!h("content-security-policy")?"missing":/unsafe-inline|unsafe-eval/.test(h("content-security-policy"))?"present but allows unsafe-inline/unsafe-eval":"present",fix:"Content-Security-Policy: default-src 'self'"},
    {id:"x_content_type_options",pass:h("x-content-type-options").toLowerCase()==="nosniff",detail:h("x-content-type-options")||"missing",fix:"X-Content-Type-Options: nosniff"},
    {id:"frame_protection",pass:Boolean(h("x-frame-options"))||/frame-ancestors/.test(h("content-security-policy")),detail:h("x-frame-options")||"missing",fix:"X-Frame-Options: SAMEORIGIN"},
    {id:"referrer_policy",pass:Boolean(h("referrer-policy")),detail:h("referrer-policy")||"missing",fix:"Referrer-Policy: strict-origin-when-cross-origin"},
    {id:"permissions_policy",pass:Boolean(h("permissions-policy")),detail:h("permissions-policy")?"present":"missing",fix:"Permissions-Policy: camera=(), microphone=(), geolocation=()"},
    {id:"cors_not_wildcard",pass:h("access-control-allow-origin")!=="*",detail:h("access-control-allow-origin")||"no CORS header",fix:"Restrict Access-Control-Allow-Origin to trusted origins"},
  ];
  const csp=h("content-security-policy");
  checks.push(
    {id:"csp_no_unsafe",pass:Boolean(csp)&&!/unsafe-inline|unsafe-eval/.test(csp),detail:csp?(/unsafe-inline|unsafe-eval/.test(csp)?"CSP allows unsafe-inline/eval":"CSP without unsafe"):"missing CSP",fix:"Remove 'unsafe-inline'/'unsafe-eval' from Content-Security-Policy; use nonces/hashes"},
    {id:"cookie_flags",pass:!/set-cookie/.test(JSON.stringify(headers))||/httponly/i.test(h("set-cookie")),detail:h("set-cookie")?"Set-Cookie present, check HttpOnly/Secure/SameSite":"no Set-Cookie on this response",fix:"Set cookies with HttpOnly; Secure; SameSite=Lax"},
    {id:"server_leak",pass:!h("server")||!/\d+\.\d+/.test(h("server")),detail:h("server")||"no Server header",fix:"Hide server version in Server header"},
    {id:"cache_control",pass:Boolean(h("cache-control")),detail:h("cache-control")||"missing",fix:"Cache-Control: public, max-age=3600 (tune per page)"},
  );
  const passed=checks.filter(c=>c.pass).length, score=Math.round(passed/checks.length*100);
  const grade=score>=90?"A":score>=75?"B":score>=60?"C":score>=40?"D":"F";
  return {check:"headers",url:finalUrl,status,score,grade,passed:`${passed}/${checks.length}`,checks,fixes:checks.filter(c=>!c.pass).map(c=>c.fix),fixDetails:fixDetailsFor(checks)};
}
// --- x402 pre-pay probe ($0.002 route, demand: Delynith x402-check $0.002) ---
// One UNPAID probe (no payment header ever sent): decode the target's 402
// PAYMENT-REQUIRED header/body and grade the terms before an agent pays.
const KNOWN_USDC = {
  "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // Base
  "eip155:84532": "0x036cbd53842c5426634e7929541ec2318f3dcf7e", // Base Sepolia
  "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", // Ethereum
  "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", // Polygon
  "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831", // Arbitrum
  "eip155:10": "0x0b2c639c533813f4aa9d7837caf62653d097ff85", // Optimism
};
export function analyzeX402(status, headers, bodyText, finalUrl, probeMethod = "POST") {
  let terms = null, headerOk = false;
  const hdr = headers["payment-required"] || headers["x-payment-required"] || "";
  if (hdr) { try { terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8")); headerOk = true; } catch { /* bad base64/json */ } }
  let bodyTerms = null;
  try { const b = JSON.parse(bodyText); if (Array.isArray(b.accepts)) bodyTerms = b; } catch { /* not json */ }
  if (!terms && bodyTerms) terms = bodyTerms;
  const a = terms?.accepts?.[0] || {};
  const amount = a.amount ?? a.maxAmountRequired ?? terms?.amount ?? terms?.maxAmountRequired;
  const payTo = a.payTo || terms?.payTo || "";
  const network = a.network || terms?.network || "";
  const asset = (a.asset || terms?.asset || "").toLowerCase();
  const scheme = a.scheme || terms?.scheme || "";
  const is402 = status === 402;
  const bodyAgrees = !bodyTerms || !headerOk ||
    String(bodyTerms.accepts?.[0]?.amount ?? bodyTerms.accepts?.[0]?.maxAmountRequired ?? "") === String(amount ?? "");
  const checks = [
    { id: "status_402", pass: is402, detail: `HTTP ${status} on unpaid ${probeMethod} probe` },
    { id: "payment_required_header", pass: headerOk, detail: headerOk ? "decodable PAYMENT-REQUIRED header" : "missing/undecodable header" },
    { id: "accepts_present", pass: Boolean(terms?.accepts?.length), detail: `${terms?.accepts?.length || 0} accepts[] options` },
    { id: "scheme_exact", pass: scheme === "exact", detail: scheme || "no scheme" },
    { id: "known_network", pass: network in KNOWN_USDC, detail: network || "no network" },
    { id: "known_usdc_asset", pass: KNOWN_USDC[network] === asset, detail: asset || "no asset" },
    { id: "payto_valid", pass: /^0x[0-9a-f]{40}$/i.test(payTo) && !/^0x0{40}$/i.test(payTo), detail: payTo || "no payTo" },
    { id: "amount_positive", pass: Number(amount) > 0, detail: amount != null ? `${amount} atomic units` : "no amount" },
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "header_body_agree", pass: bodyAgrees, detail: bodyAgrees ? "header/body amounts agree (or body has no terms)" : "MISMATCH header vs body amount — do not pay" },
    { id: "bazaar_discovery", pass: Boolean(terms?.extensions?.bazaar), detail: terms?.extensions?.bazaar ? "bazaar extension declared" : "no bazaar extension" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  const priceUsd = Number(amount) > 0 && KNOWN_USDC[network] === asset ? Number(amount) / 1e6 : null; // only known USDC (6 decimals); unknown asset = unknown price
  return { check: "x402", url: finalUrl, probeMethod, status, is402,
    score: Math.round((passed / checks.length) * 100), passed: `${passed}/${checks.length}`,
    verdict: !is402 ? "not-x402 (no 402 on unpaid probe — free, wrong method/path, or auth-gated)"
      : passed >= 9 ? "terms look pay-safe (still verify deliverable/reputation)"
      : "caution — terms incomplete/unusual, review checks before paying",
    terms: is402 ? { x402Version: terms?.x402Version ?? null, scheme, network, asset: a.asset || terms?.asset || null,
      payTo, amount: amount != null ? String(amount) : null, priceUsd,
      maxTimeoutSeconds: a.maxTimeoutSeconds ?? null,
      resource: terms?.resource?.url || null, description: terms?.resource?.description || null,
      acceptsCount: terms?.accepts?.length || 0 } : null,
    checks, warnings: checks.filter((c) => !c.pass).map((c) => c.id) };
}
export async function probeX402(raw, method = "POST") {
  const m = String(method || "POST").toUpperCase();
  if (!["GET", "POST"].includes(m)) throw new Error("method must be GET or POST");
  const u = await assertPublicUrl(raw);
  const res = await fetch(u, { method: m, redirect: "follow", signal: AbortSignal.timeout(8000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 pre-pay probe, unpaid)", ...(m === "POST" ? { "content-type": "application/json" } : {}) },
    ...(m === "POST" ? { body: "{}" } : {}) });
  const text = Buffer.from(await res.arrayBuffer()).subarray(0, 512 * 1024).toString("utf8");
  return analyzeX402(res.status, Object.fromEntries(res.headers.entries()), text, res.url || u.href, m);
}
// --- Agent-readiness bundle ($0.004 route) ---
// One call = meta + llms + robots + headers (4x$0.002 singles = $0.008;
// bundle $0.004). Demand: Agent Reader agent-ready $0.004, Delynith
// ai-readiness $0.005 (round-demand.md). Pure combiner + one home fetch
// reused for meta/headers, plus /llms.txt and /robots.txt fetches.
export function combineAgentReady({ meta, llms, robots, headers, url, redirectChain = [], requestedUrl = null }) {
  const parts = { meta, llms, robots, headers };
  const score = Math.round((meta.score + llms.score + robots.score + headers.score) / 4);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const fixes = Object.entries(parts).flatMap(([k, p]) =>
    (p.fixes || []).map((f) => `${k}: ${f}`));
  return { check: "agent-ready", url, requestedUrl: requestedUrl || url,
    redirectChain, redirectHops: redirectChain.length,
    crossHostRedirect: Boolean(requestedUrl && new URL(requestedUrl).hostname !== new URL(url).hostname),
    score, grade,
    verdict: score >= 75 ? "agent-ready: AI crawlers/agents can read and trust this site"
      : score >= 50 ? "partly agent-ready: fix list below, llms/robots first"
      : "not agent-ready: agents likely cannot read/trust this site yet",
    parts, fixes,
    quickFixes: fixes.map(f=>({fix:f})),
    markdown: `# Agent readiness: ${url}\n\nScore ${score}/100 (grade ${grade}).\n\n## Fixes\n${fixes.map(f=>`- ${f}`).join("\n")||"- None"}\n` };
}
export async function agentReadyUrl(raw) {
  const u = await assertPublicUrl(raw);
  const home = await fetchCapped(u);
  const meta = analyzeMeta(home.text, home.finalUrl, home.status);
  const headers = analyzeHeaders(home.headers, home.finalUrl, home.status);
  const origin = new URL(home.finalUrl).origin;
  const fetchPart = async (file, fn) => {
    try { const f = await fetchCapped(await assertPublicUrl(new URL(file, origin).href));
      return fn(f.text, f.status, f.finalUrl);
    } catch (e) { return fn("", 0, new URL(file, origin).href); }
  };
  const [llms, robots] = await Promise.all([
    fetchPart("/llms.txt", analyzeLlms), fetchPart("/robots.txt", analyzeRobots)]);
  return combineAgentReady({ meta, llms, robots, headers, url: home.finalUrl,
    redirectChain: home.redirectChain || [], requestedUrl: u.href });
}
export async function checkUrl(kind, raw, opts = {}) {
  const u = await assertPublicUrl(raw);
  if (kind === "x402") return probeX402(u.href, opts.method);
  if (kind === "headers") { const f=await fetchCapped(u); return analyzeHeaders(f.headers,f.finalUrl,f.status); }
  if (kind === "meta") {
    const f = await fetchCapped(u);
    return analyzeMeta(f.text, f.finalUrl, f.status);
  }
  const file = kind === "llms" ? "/llms.txt" : "/robots.txt";
  const target = await assertPublicUrl(new URL(file, u.origin).href);
  const f = await fetchCapped(target);
  return kind === "llms" ? analyzeLlms(f.text, f.status, f.finalUrl)
    : analyzeRobots(f.text, f.status, f.finalUrl);
}

// --- llms.txt generator ($0.005 route) ---
// Demand evidence 31 Dec 2026: multiple x402 sellers charge $0.002-$0.015
// for llms.txt generation (deliverable, not just a check). We crawl homepage
// + sitemap (SSRF-guarded, capped) and synthesize spec-shaped llms.txt.
const stripTags = (s) => s.replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/&quot;/g, '"')
  .replace(/&#39;|&apos;/g, "'").replace(/\s+/g, " ").trim();
const cleanMd = (s) => { const t = stripTags(String(s || "")).replace(/[\[\]()]/g, ""); return t.length > 120 ? t.slice(0, 117).replace(/\s+\S*$/, "") + "…" : t; };

export function composeLlmsTxt({ title, summary, origin, pages, includeSitemap = true, includeRobots = true }) {
  const seen = new Set(); const links = [];
  for (const p of pages || []) {
    try {
      const u = new URL(p.url, origin);
      if (u.origin !== new URL(origin).origin) continue;
      u.hash = "";
      if (seen.has(u.href)) continue;
      seen.add(u.href);
      links.push({ url: u.href, label: cleanMd(p.label) || u.pathname, note: cleanMd(p.note) });
      if (links.length >= 40) break;
    } catch { /* skip bad url */ }
  }
  const docs = links.filter((l) => /\/(docs?|api|guide|reference|blog|about|pricing|faq)(\/|$)/i.test(new URL(l.url).pathname));
  const rest = links.filter((l) => !docs.includes(l));
  const line = (l) => `- [${l.label}](${l.url})${l.note ? `: ${l.note}` : ""}`;
  let out = `# ${cleanMd(title) || new URL(origin).hostname}\n\n`;
  if (summary) out += `> ${cleanMd(summary).slice(0, 300)}\n\n`;
  out += `## Key pages\n\n${(docs.length ? docs : rest.slice(0, 10)).map(line).join("\n") || `- [Home](${origin}/)`}\n`;
  const more = docs.length ? rest : rest.slice(10);
  if (more.length) out += `\n## More\n\n${more.map(line).join("\n")}\n`;
  const optional = [...(includeSitemap ? [`- [Sitemap](${origin}/sitemap.xml): XML sitemap`] : []),
    ...(includeRobots ? [`- [Robots](${origin}/robots.txt): crawler rules`] : [])];
  if (optional.length) out += `\n## Optional\n\n${optional.join("\n")}\n`;
  return out;
}

export async function generateLlms(raw) {
  const u = await assertPublicUrl(raw);
  const home = await fetchCapped(u);
  const origin = new URL(home.finalUrl).origin;
  const title = stripTags(home.text.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] || "") || new URL(origin).hostname;
  const summary = home.text.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i)?.[1] ||
    home.text.match(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i)?.[1] || "";
  const pages = [{ url: home.finalUrl, label: title, note: summary }];
  for (const m of home.text.matchAll(/<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    const label = stripTags(m[2]);
    if (label.length >= 2) pages.push({ url: m[1], label });
    if (pages.length > 120) break;
  }
  let sitemapUrls = 0, sitemapPresent = false, robotsPresent = false;
  try {
    const sm = await fetchCapped(await assertPublicUrl(new URL("/sitemap.xml", origin).href));
    sitemapPresent = sm.status === 200 && /<loc>/i.test(sm.text);
    if (sitemapPresent) {
      for (const m of sm.text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
        pages.push({ url: m[1], label: "" }); sitemapUrls++;
        if (sitemapUrls >= 40) break;
      }
    }
  } catch { /* sitemap optional */ }
  let existing = null;
  try {
    const ex = await fetchCapped(await assertPublicUrl(new URL("/llms.txt", origin).href));
    existing = analyzeLlms(ex.text, ex.status, ex.finalUrl);
  } catch { /* optional */ }
  try {
    const rb = await fetchCapped(await assertPublicUrl(new URL("/robots.txt", origin).href));
    robotsPresent = rb.status === 200 && rb.text.trim().length > 0;
  } catch { /* optional */ }
  const llmsTxt = composeLlmsTxt({ title, summary, origin, pages, includeSitemap: sitemapPresent, includeRobots: robotsPresent });
  const linksInOutput = (llmsTxt.match(/(?<!!)\[[^\]]+\]\([^)]+\)/g) || []).length;
  return { generate: "llms.txt", url: home.finalUrl, title,
    pagesUsed: Math.max(0, linksInOutput - (sitemapPresent ? 1 : 0) - (robotsPresent ? 1 : 0)),
    sitemapUrls, sitemapPresent, robotsPresent,
    existingScore: existing?.score ?? null, existingPresent: existing?.present ?? false,
    install: "Save llmsTxt as /llms.txt at site root (text/plain, UTF-8).",
    llmsTxt, generatedScore: analyzeLlms(llmsTxt, 200, `${origin}/llms.txt`).score };
}

// --- Pre-pay verdict bundle ($0.005): x402 terms + payTo on-chain activity ---
// Demand: address-safety $0.005 (true402), wallet screen $0.003 (Nightshift),
// BlockSec light screening $0.20. One call answers: should I pay this endpoint?
const BASE_RPCS = ["https://mainnet.base.org","https://base.drpc.org","https://base-rpc.publicnode.com"];
const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
async function rpc(method, params) {
  for (const u of BASE_RPCS) {
    try {
      const r = await fetch(u, { method:"POST", signal: AbortSignal.timeout(6000),
        headers:{"content-type":"application/json"},
        body: JSON.stringify({jsonrpc:"2.0",id:1,method,params}) });
      const j = await r.json();
      if (j && j.result !== undefined) return j.result;
    } catch { /* next rpc */ }
  }
  return null;
}
export function scorePrepay(x402, wallet) {
  const reasons = [];
  let score = x402.score * 0.6;
  if (!x402.is402) reasons.push("endpoint did not return 402 terms");
  if (wallet) {
    if (wallet.txCount > 100) { score += 20; reasons.push(`payTo active: ${wallet.txCount} txs`); }
    else if (wallet.txCount > 0) { score += 10; reasons.push(`payTo has ${wallet.txCount} txs`); }
    else reasons.push("payTo has 0 outgoing txs (fresh or receive-only)");
    if (wallet.usdc > 0) { score += 10; reasons.push(`payTo holds ${wallet.usdc} USDC`); }
    if (wallet.isContract) { score += 5; reasons.push("payTo is a contract"); }
    if (wallet.eth > 0) score += 5;
  } else reasons.push("payTo on-chain lookup unavailable");
  score = Math.min(100, Math.round(score));
  const verdict = !x402.is402 ? "AVOID — not a verifiable x402 endpoint"
    : score >= 75 ? "PAY — terms valid, payTo active on Base"
    : score >= 50 ? "CAUTION — terms ok, payTo history thin; pay small first"
    : "AVOID — terms/history too weak";
  return { score, verdict, reasons };
}
export async function prepayUrl(raw, method = "POST") {
  const x402 = await probeX402(raw, method);
  let wallet = null;
  const payTo = x402.terms?.payTo;
  if (payTo && /^0x[0-9a-f]{40}$/i.test(payTo) && x402.terms.network === "eip155:8453") {
    const pad = payTo.slice(2).toLowerCase().padStart(64, "0");
    const [bal, nonce, code, usdcRaw] = await Promise.all([
      rpc("eth_getBalance",[payTo,"latest"]),
      rpc("eth_getTransactionCount",[payTo,"latest"]),
      rpc("eth_getCode",[payTo,"latest"]),
      rpc("eth_call",[{to:USDC_BASE,data:"0x70a08231"+pad},"latest"]),
    ]);
    if (bal !== null || nonce !== null) wallet = {
      address: payTo, chain: "Base (eip155:8453)",
      eth: bal ? Number(BigInt(bal)) / 1e18 : 0,
      usdc: usdcRaw && usdcRaw !== "0x" ? Number(BigInt(usdcRaw)) / 1e6 : 0,
      txCount: nonce ? Number(BigInt(nonce)) : 0,
      isContract: Boolean(code && code !== "0x"),
    };
  }
  const s = scorePrepay(x402, wallet);
  return { check:"prepay", url: x402.url, priceUsd: x402.terms?.priceUsd ?? null,
    ...s, terms: x402.terms, payToWallet: wallet,
    x402Checks: x402.checks, warnings: x402.warnings,
    note: "Unpaid probe only — no payment sent to target. Verdict is evidence, not a guarantee." };
}

// --- URL safety / trust verdict ($0.005 route, lane2 31 Dec 2026; v7) ---
// v7 adds a real phishing-blocklist lookup + redirect-hop reporting.
// Source (free, public, fetched at runtime, cached 6h, 6s timeout, 16MB
// cap): MetaMask eth-phishing-detect src/config.json — "blacklist" hosts
// (198k entries when checked 31 Dec 2026) + "whitelist". The list itself
// is never republished in our output; only the matched host/entry for the
// queried URL is reported, with attribution. Licence: Don't Be A Dick
// Public License v1.2 — runtime lookup only.
// Honesty rules: a fetch/parse failure or stale-only data is reported as
// status "unknown" and caps the verdict at CAUTION (never fake SAFE);
// "not_listed" means only "not in this one list", never "safe".
// A listed requested host is NOT fetched at all (verdict from the list).
// Redirect hops come from fetchCapped, which re-validates every hop with
// assertPublicUrl (SSRF guard) and caps at 3 hops.
export const PHISHING_SOURCE = {
  name: "MetaMask eth-phishing-detect",
  url: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json",
  repo: "https://github.com/MetaMask/eth-phishing-detect",
  license: "Don't Be A Dick Public License v1.2 (runtime lookup only, list not republished)",
};
const PHISHING_TTL_MS = 6 * 60 * 60 * 1000;
let phishingCache = null; // {blacklist:Set, whitelist:Set, fetchedAt, entries, version}
let phishingInflight = null;
export function resetPhishingBlocklistCache() { phishingCache = null; phishingInflight = null; }
const normHost = (h) => String(h || "").trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
async function fetchPhishingConfig(fetchImpl) {
  const res = await fetchImpl(PHISHING_SOURCE.url, {
    signal: AbortSignal.timeout(6000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 url-safety blocklist lookup)" },
  });
  if (!res.ok) throw new Error(`blocklist HTTP ${res.status}`);
  const cap = 16 * 1024 * 1024;
  let text;
  if (res.body?.getReader) {
    const reader = res.body.getReader(); const chunks = []; let total = 0;
    for (;;) { const { done, value } = await reader.read(); if (done) break;
      total += value.length;
      if (total > cap) { await reader.cancel().catch(() => {}); throw new Error("blocklist response too large"); }
      chunks.push(value); }
    text = Buffer.concat(chunks).toString("utf8");
  } else text = await res.text();
  if (Buffer.byteLength(text) > cap) throw new Error("blocklist response too large");
  const cfg = JSON.parse(text);
  if (!Array.isArray(cfg.blacklist) || cfg.blacklist.length < 1000)
    throw new Error("blocklist config shape unexpected (no blacklist array)");
  return { blacklist: new Set(cfg.blacklist.map(normHost).filter(Boolean)),
    whitelist: new Set((cfg.whitelist || []).map(normHost).filter(Boolean)),
    entries: cfg.blacklist.length, version: cfg.version ?? null, fetchedAt: Date.now() };
}
export async function loadPhishingBlocklist(opts = {}) {
  const now = opts.now ?? Date.now();
  if (phishingCache && now - phishingCache.fetchedAt < PHISHING_TTL_MS)
    return { ...phishingCache, stale: false };
  if (!phishingInflight) {
    phishingInflight = fetchPhishingConfig(opts.fetchImpl || fetch)
      .then((cfg) => { phishingCache = cfg; return cfg; })
      .finally(() => { phishingInflight = null; });
  }
  try { return { ...(await phishingInflight), stale: false }; }
  catch (e) {
    if (phishingCache) return { ...phishingCache, stale: true, refreshError: String(e.message || e) };
    throw e;
  }
}
// Longest-suffix match wins: a specific blacklist entry beats a whitelist
// parent, and a whitelist entry beats a blacklist parent.
function suffixMatch(host, set) {
  const labels = normHost(host).split(".").filter(Boolean);
  for (let i = 0; i + 1 < labels.length; i++) {
    const cand = labels.slice(i).join(".");
    if (set.has(cand)) return cand;
  }
  return null;
}
export function matchPhishingHost(host, list) {
  const black = suffixMatch(host, list.blacklist);
  if (!black) return null;
  const white = suffixMatch(host, list.whitelist);
  if (white && white.split(".").length >= black.split(".").length) return null;
  return black;
}
export async function checkPhishingHosts(hosts, opts = {}) {
  const checkedHosts = [...new Set((hosts || []).map(normHost).filter(Boolean))];
  const base = { source: PHISHING_SOURCE.name, sourceUrl: PHISHING_SOURCE.url, checkedHosts };
  let list;
  try { list = opts.list || await loadPhishingBlocklist(opts); }
  catch (e) {
    return { ...base, status: "unknown", listed: [], entries: null, fetchedAt: null,
      error: `blocklist fetch failed: ${String(e.message || e)} — phishing status UNKNOWN, not safe` };
  }
  const listed = checkedHosts
    .map((host) => ({ host, matchedEntry: matchPhishingHost(host, list) }))
    .filter((x) => x.matchedEntry);
  return { ...base, status: listed.length ? "listed" : "not_listed", listed,
    entries: list.entries, listVersion: list.version ?? null,
    fetchedAt: new Date(list.fetchedAt).toISOString(),
    cacheAgeSeconds: Math.max(0, Math.round(((opts.now ?? Date.now()) - list.fetchedAt) / 1000)),
    stale: Boolean(list.stale),
    ...(list.refreshError ? { refreshError: list.refreshError } : {}),
    meaning: listed.length
      ? "host is on the MetaMask eth-phishing-detect blacklist — do not open, connect a wallet, or pay"
      : "host not found in this one blocklist — that is NOT proof the site is safe" };
}
export function combineTrustVerdict(agentReady, safety = null) {
  const p = agentReady.parts;
  const phishing = safety?.phishing || { status: "unknown", listed: [], checkedHosts: [],
    source: PHISHING_SOURCE.name, sourceUrl: PHISHING_SOURCE.url,
    error: "blocklist not checked in this call — phishing status UNKNOWN, not safe" };
  const redirectChain = safety?.redirectChain ?? agentReady.redirectChain ?? [];
  const redirectHops = safety?.redirectHops ?? agentReady.redirectHops ?? redirectChain.length;
  const requestedUrl = safety?.requestedUrl ?? agentReady.requestedUrl ?? agentReady.url;
  const crossHostRedirect = safety?.crossHostRedirect ?? agentReady.crossHostRedirect ??
    Boolean(requestedUrl && agentReady.url &&
      new URL(requestedUrl).hostname !== new URL(agentReady.url).hostname);
  let score = Math.round((p.headers.score * 2 + p.meta.score + p.llms.score + p.robots.score) / 5);
  const reasons = [
    `security headers ${p.headers.score}/100 (grade ${p.headers.grade || "?"})`,
    `meta/identity ${p.meta.score}/100`, `llms.txt ${p.llms.score}/100`,
    `robots AI-crawler access ${p.robots.score}/100`,
  ];
  if (phishing.status === "listed") {
    score = 0;
    reasons.unshift(`PHISHING BLOCKLIST HIT: ${phishing.listed.map((x) => `${x.host} (entry ${x.matchedEntry})`).join(", ")} on ${phishing.source}`);
  } else if (phishing.status === "not_listed") {
    reasons.push(`not in ${phishing.source} blacklist (${phishing.entries} entries, fetched ${phishing.fetchedAt}${phishing.stale ? ", STALE cache" : ""}) — absence is not proof of safety`);
  } else {
    score = Math.min(score, 74);
    reasons.push(`phishing blocklist UNKNOWN (${phishing.error || "lookup failed"}) — verdict capped at CAUTION, never SAFE`);
  }
  if (redirectHops >= 2) { score = Math.max(0, score - 5); reasons.push(`${redirectHops} redirect hops before the final page`); }
  else reasons.push(`${redirectHops} redirect hop(s)`);
  if (crossHostRedirect) { score = Math.max(0, score - 5); reasons.push(`redirects cross-host: ${requestedUrl} -> ${agentReady.url}`); }
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const verdict = phishing.status === "listed"
    ? "DO_NOT_TRUST: phishing blocklist hit — do not open, connect or pay"
    : score >= 75 ? "TRUST: no blocklist hit and strong signals; cite/pay with normal care"
    : score >= 50 ? "CAUTION: verify manually before paying or citing"
    : "DO_NOT_TRUST_YET: weak security/agent signals, do not pay yet";
  return { check: "trust-verdict", url: agentReady.url, requestedUrl, score,
    riskScore: 100 - score, grade, verdict,
    safetyVerdict: phishing.status === "listed" ? "BLOCK"
      : phishing.status === "unknown" || score < 75 ? "CAUTION" : "NO_BLOCKLIST_HIT",
    payVerdict: phishing.status === "listed" || score < 50 ? "DO_NOT_PAY_YET"
      : score >= 75 ? "PAY_OK" : "VERIFY_FIRST",
    phishing,
    redirects: { hops: redirectHops, chain: redirectChain, crossHost: crossHostRedirect,
      requestedUrl, finalUrl: agentReady.url },
    reasons, parts: p, fixes: agentReady.fixes,
    note: "Signal + one phishing blocklist check only, not a guarantee of safety or legitimacy. not_listed is not SAFE." };
}
export async function trustVerdictUrl(raw, opts = {}) {
  // Pre-check the requested host first (before DNS/fetch): a listed host is
  // never fetched, and still gets a BLOCK verdict if its DNS is dead.
  const parsed = new URL(raw);
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("only http/https URLs");
  if (parsed.username || parsed.password) throw new Error("URLs with embedded credentials are not auditable");
  const pre = await checkPhishingHosts([parsed.hostname], opts);
  if (pre.status === "listed") {
    return { check: "trust-verdict", url: parsed.href, requestedUrl: parsed.href, score: 0, riskScore: 100,
      grade: "F", verdict: "DO_NOT_TRUST: phishing blocklist hit — do not open, connect or pay",
      safetyVerdict: "BLOCK", payVerdict: "DO_NOT_PAY_YET", phishing: pre,
      redirects: { hops: 0, chain: [], crossHost: false, requestedUrl: parsed.href, finalUrl: null },
      reasons: [`PHISHING BLOCKLIST HIT: ${pre.listed.map((x) => `${x.host} (entry ${x.matchedEntry})`).join(", ")} on ${pre.source}`,
        "listed host was not fetched"],
      parts: null, fixes: ["Do not open this URL, connect a wallet, or pay it."],
      note: "Signal + one phishing blocklist check only, not a guarantee of safety or legitimacy. not_listed is not SAFE." };
  }
  const u = await assertPublicUrl(parsed.href);
  let agentReady;
  try { agentReady = await agentReadyUrl(u.href); }
  catch (e) {
    // Target unreachable: still report blocklist state honestly, then fail
    // as before (no fabricated score for a page we could not read).
    e.phishing = pre;
    throw e;
  }
  const hosts = [u.hostname, ...agentReady.redirectChain.flatMap((h) =>
    [new URL(h.from).hostname, new URL(h.to).hostname]),
    new URL(agentReady.url).hostname];
  const phishing = pre.status === "unknown" && hosts.every((h) => h === u.hostname)
    ? pre : await checkPhishingHosts(hosts, opts);
  return combineTrustVerdict(agentReady, { phishing,
    redirectChain: agentReady.redirectChain, redirectHops: agentReady.redirectHops,
    requestedUrl: u.href, crossHostRedirect: agentReady.crossHostRedirect });
}

// --- Package safety pre-install verdict ($0.005, lane B 31 Dec 2026) ---
// Demand: package-scan median $0.01 / Q1 $0.005 across 77 x402 offers
// (Tanod Bazaar snapshot 2026-10-10, hand-checked); combined pre-install
// verdict was only 7/77 primary function. Token-safety payers are richer
// but incumbents run live honeypot sell simulation — a shallow bytecode
// clone would be inferior/misleading, so package-safety is the honest MVP.
// Sources (free, official, allowlisted hosts only — no user-supplied URL,
// so no SSRF surface): registry.npmjs.org + api.npmjs.org downloads,
// pypi.org JSON API, api.osv.dev /v1/query. Metadata + advisories only:
// package code is never downloaded, installed or executed.
const POPULAR_NPM = ["react","react-dom","express","lodash","axios","chalk","commander","debug","typescript","vite","webpack","eslint","prettier","jest","mocha","next","vue","angular","svelte","tailwindcss","zod","uuid","dotenv","cors","mongoose","prisma","socket.io","ws","yargs","inquirer","node-fetch","request","moment","dayjs","underscore","async","glob","rimraf","mkdirp","semver","minimist","qs","body-parser","jsonwebtoken","bcrypt","passport","pg","mysql2","redis","ioredis","openai","langchain","@types/node","@angular/core","@babel/core","@vue/compiler-sfc","three","babylonjs","electron","puppeteer","playwright","cheerio","sharp","jimp","ffmpeg-static"];
const POPULAR_PYPI = ["requests","numpy","pandas","django","flask","fastapi","pytest","setuptools","pip","wheel","urllib3","certifi","charset-normalizer","idna","six","python-dateutil","pytz","pyyaml","click","jinja2","markupsafe","werkzeug","sqlalchemy","pydantic","typing-extensions","annotated-types","httpx","aiohttp","boto3","botocore","s3transfer","cryptography","cffi","pycparser","pillow","matplotlib","scipy","scikit-learn","tensorflow","torch","transformers","openai","langchain","beautifulsoup4","lxml","selenium","playwright","uvicorn","starlette","gunicorn","celery","redis","psycopg2","pymongo","mysql-connector-python","openpyxl","xlrd","tqdm","colorama","packaging","attrs","pluggy","iniconfig","exceptiongroup","tomli","regex","filelock","huggingface-hub","tokenizers","safetensors","numpy-financial","python-dotenv","loguru","rich","typer","black","flake8","mypy","ruff"];
const editDistance = (a, b) => {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    dp[i][j] = Math.min(dp[i-1][j] + 1, dp[i][j-1] + 1, dp[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1));
  return dp[a.length][b.length];
};
export function typosquatOf(ecosystem, name) {
  const list = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const n = name.toLowerCase();
  if (list.includes(n)) return null;
  const bare = n.replace(/^@[^/]+\//, "");
  let best = null;
  for (const p of list) {
    const pb = p.replace(/^@[^/]+\//, "");
    const sepVariant = bare.replace(/[-_.]/g, "") === pb.replace(/[-_.]/g, "") && bare !== pb;
    const d = sepVariant ? 1 : editDistance(bare, pb);
    if ((d === 1 || (d === 2 && bare.length >= 8)) && (!best || d < best.distance))
      best = { closest: p, distance: d, separatorVariant: sepVariant };
  }
  return best;
}
export function normalizePackageInput(input = {}) {
  let eco = String(input.ecosystem || "npm").toLowerCase().trim();
  if (["py", "python", "pypi"].includes(eco)) eco = "pypi";
  if (["js", "node", "nodejs", "npm"].includes(eco)) eco = "npm";
  if (!["npm", "pypi"].includes(eco)) throw new Error("ecosystem must be npm or pypi");
  let name = String(input.name || input.package || "").trim();
  let version = input.version ? String(input.version).trim() : null;
  if (eco === "pypi" && name.includes("==")) { const [a, b] = name.split("=="); name = a.trim(); version = version || b.trim(); }
  if (eco === "npm" && !version) {
    const at = name.lastIndexOf("@");
    if (at > 0) { version = name.slice(at + 1); name = name.slice(0, at); }
  }
  if (eco === "npm") {
    name = name.toLowerCase();
    if (!/^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name) || name.length > 214)
      throw new Error("invalid npm package name");
  } else {
    if (!/^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(name) || name.length > 100)
      throw new Error("invalid PyPI package name");
    name = name.toLowerCase().replace(/[-_.]+/g, "-");
  }
  if (version && !/^[A-Za-z0-9][A-Za-z0-9.+-]*$/.test(version)) throw new Error("invalid version");
  return { ecosystem: eco, name, version };
}
const SUSPICIOUS_SCRIPT = /(curl|wget)[^|]*\|\s*(sh|bash)|eval\s*\(|base64\s+(-d|--decode)|child_process|process\.env|https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i;
export function scorePackageSafety(f) {
  const reasons = [], flags = [];
  if (!f.exists) {
    return { score: 0, verdict: "DO_NOT_INSTALL",
      reasons: [`${f.ecosystem} package "${f.name}" does not exist on the registry — hallucinated/slopsquat name risk; do not install`],
      flags: ["not_found", ...(f.typosquat ? ["typosquat"] : [])] };
  }
  if (f.versionNotFound) {
    return { score: 0, verdict: "DO_NOT_INSTALL",
      reasons: [`version ${f.version} does not exist on ${f.ecosystem} (latest ${f.latestVersion || "unknown"}) — do not install this version`],
      flags: ["version_not_found", ...(f.typosquat ? ["typosquat"] : [])] };
  }
  let score = 100;
  const vulns = f.vulns || [];
  if (f.osvOk === false) { score -= 20; flags.push("osv_unavailable"); reasons.push("OSV vulnerability lookup unavailable — known-vulnerability status unknown, not clean"); }
  const malicious = vulns.some((v) => /^MAL-/i.test(v.id) || (v.aliases || []).some((a) => /^MAL-/i.test(a)));
  if (malicious) { score = 0; flags.push("malicious_advisory"); reasons.push("OSV malicious-package advisory (MAL-) for this version"); }
  else if (vulns.length) {
    const sev = (v) => /CRITICAL/i.test(v.severity || "") ? 25 : /HIGH/i.test(v.severity || "") ? 20 : /MODERATE|MEDIUM/i.test(v.severity || "") ? 12 : 8;
    const cut = Math.min(50, vulns.reduce((s, v) => s + sev(v), 0));
    score -= cut; flags.push("known_vulnerabilities");
    reasons.push(`${vulns.length} known OSV advisor${vulns.length === 1 ? "y" : "ies"} for ${f.version}` +
      (vulns[0]?.fixed?.length ? `; fixed in ${vulns[0].fixed.join(", ")}` : ""));
  } else if (f.osvOk !== false) reasons.push(`no known OSV advisories for ${f.version}`);
  if (f.deprecated) { score -= 40; flags.push("deprecated"); reasons.push(`deprecated: ${String(f.deprecated).slice(0, 120)}`); }
  if (f.yanked) { score -= 40; flags.push("yanked"); reasons.push("this version is yanked on PyPI"); }
  const scripts = f.installScripts || [];
  if (scripts.length) {
    const bad = scripts.some((s) => SUSPICIOUS_SCRIPT.test(s.command || ""));
    score -= bad ? 35 : 15; flags.push(bad ? "suspicious_install_script" : "install_script");
    reasons.push(`runs install script(s) ${scripts.map((s) => s.name).join(", ")}${bad ? " with suspicious pattern (pipe-to-shell/eval/env/network)" : ""}`);
  }
  if (f.sdistOnly) { score -= 10; flags.push("sdist_only"); reasons.push("PyPI sdist-only release: install builds from source (setup.py execution risk)"); }
  if (f.typosquat) {
    score -= f.typosquat.distance === 1 ? 35 : 20; flags.push("typosquat");
    reasons.push(`name is edit-distance ${f.typosquat.distance} from popular "${f.typosquat.closest}" — verify you meant this package`);
  }
  const days = (iso) => iso ? (Date.now() - Date.parse(iso)) / 864e5 : null;
  const vAge = days(f.publishedAt), pAge = days(f.createdAt);
  if (vAge !== null && vAge < 3) { score -= 15; flags.push("brand_new_release"); reasons.push(`version published ${Math.max(0, Math.floor(vAge))}d ago (<72h supply-chain cooldown)`); }
  else if (vAge !== null && vAge < 14) { score -= 7; reasons.push(`version published ${Math.floor(vAge)}d ago`); }
  if (pAge !== null && pAge < 30) { score -= 15; flags.push("new_package"); reasons.push(`package first published ${Math.max(0, Math.floor(pAge))}d ago`); }
  else if (pAge !== null && pAge < 180) score -= 5;
  if (f.weeklyDownloads != null) {
    if (f.weeklyDownloads < 100) { score -= 15; flags.push("low_downloads"); reasons.push(`only ${f.weeklyDownloads} npm downloads last week`); }
    else if (f.weeklyDownloads < 1000) { score -= 7; reasons.push(`${f.weeklyDownloads} npm downloads last week`); }
    else reasons.push(`${f.weeklyDownloads} npm downloads last week`);
  }
  if (f.maintainers != null && f.maintainers <= 1) { score -= 5; reasons.push(`${f.maintainers} maintainer(s) — bus-factor risk`); }
  if (!f.license) { score -= 10; flags.push("no_license"); reasons.push("no license declared"); }
  if (!f.repository) { score -= 10; flags.push("no_repository"); reasons.push("no source repository declared"); }
  if (f.latestVersion && f.version && f.version !== f.latestVersion) { score -= 5; reasons.push(`not latest (latest ${f.latestVersion})`); }
  if (f.ecosystem === "pypi") reasons.push("PyPI download counts and maintainer count not checked (no official count used)");
  score = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = malicious || score < 50 ? "DO_NOT_INSTALL" : score >= 80 && f.osvOk !== false ? "INSTALL_OK" : "CAUTION";
  return { score, verdict, reasons, flags };
}
async function fetchJsonCapped(url, opts = {}, cap = 8 * 1024 * 1024) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(10000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; package safety check)", ...(opts.headers || {}) } });
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > cap) throw new Error(`upstream response too large: ${new URL(url).host}`);
  let json = null;
  try { json = JSON.parse(buf.subarray(0, cap).toString("utf8")); } catch { /* non-json */ }
  return { status: res.status, json };
}
async function osvVulns(ecosystem, name, version) {
  try {
    const { status, json } = await fetchJsonCapped("https://api.osv.dev/v1/query", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ package: { name, ecosystem: ecosystem === "npm" ? "npm" : "PyPI" }, version }) });
    if (status !== 200 || !json) return { vulns: [], osvOk: false };
    return { osvOk: true, vulns: (json.vulns || []).slice(0, 20).map((v) => ({
      id: v.id, aliases: v.aliases || [], summary: String(v.summary || "").slice(0, 200),
      severity: v.database_specific?.severity || v.severity?.[0]?.score || null,
      fixed: [...new Set((v.affected || []).flatMap((a) => (a.ranges || []).flatMap((r) =>
        (r.events || []).filter((e) => e.fixed).map((e) => e.fixed))))].slice(0, 5),
    })) };
  } catch { return { vulns: [], osvOk: false }; }
}
export async function checkPackageSafety(input) {
  const { ecosystem, name, version: asked } = normalizePackageInput(input);
  const typosquat = typosquatOf(ecosystem, name);
  let facts;
  if (ecosystem === "npm") {
    const enc = encodeURIComponent(name);
    const [reg, dl] = await Promise.all([
      fetchJsonCapped(`https://registry.npmjs.org/${enc}`),
      fetchJsonCapped(`https://api.npmjs.org/downloads/point/last-week/${enc}`).catch(() => ({ status: 0, json: null })),
    ]);
    if (reg.status === 404) facts = { exists: false, ecosystem, name, typosquat };
    else if (reg.status !== 200 || !reg.json) throw new Error(`npm registry upstream HTTP ${reg.status}`);
    else {
      const latestVersion = reg.json["dist-tags"]?.latest || null;
      const version = asked || latestVersion;
      const vm = reg.json.versions?.[version];
      if (!vm) facts = { exists: true, ecosystem, name, version, latestVersion, typosquat, versionNotFound: true,
        deprecated: null, vulns: [], license: null, repository: reg.json.repository?.url || null };
      else facts = { exists: true, ecosystem, name, version, latestVersion, typosquat,
        deprecated: vm.deprecated || null, yanked: false,
        installScripts: ["preinstall", "install", "postinstall"].filter((k) => vm.scripts?.[k])
          .map((k) => ({ name: k, command: String(vm.scripts[k]).slice(0, 300) })),
        publishedAt: reg.json.time?.[version] || null, createdAt: reg.json.time?.created || null,
        weeklyDownloads: dl.json?.downloads ?? null,
        maintainers: Array.isArray(reg.json.maintainers) ? reg.json.maintainers.length : null,
        license: typeof vm.license === "string" ? vm.license : vm.license?.type || null,
        repository: typeof vm.repository === "string" ? vm.repository : vm.repository?.url || reg.json.repository?.url || null };
    }
  } else {
    const reg = await fetchJsonCapped(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
    if (reg.status === 404) facts = { exists: false, ecosystem, name, typosquat };
    else if (reg.status !== 200 || !reg.json) throw new Error(`PyPI upstream HTTP ${reg.status}`);
    else {
      const info = reg.json.info || {};
      const latestVersion = info.version || null;
      const version = asked || latestVersion;
      const files = reg.json.releases?.[version] || [];
      const allTimes = Object.values(reg.json.releases || {}).flat().map((f) => f.upload_time_iso_8601).filter(Boolean).sort();
      facts = { exists: true, ecosystem, name, version, latestVersion, typosquat,
        versionNotFound: files.length === 0,
        deprecated: null,
        yanked: files.length > 0 && files.every((f) => f.yanked),
        installScripts: [], sdistOnly: files.length > 0 && files.every((f) => f.packagetype === "sdist"),
        publishedAt: files.map((f) => f.upload_time_iso_8601).filter(Boolean).sort()[0] || null,
        createdAt: allTimes[0] || null, weeklyDownloads: null, maintainers: null,
        license: info.license_expression || info.license || null,
        repository: info.project_urls?.Source || info.project_urls?.Repository || info.project_urls?.Homepage || info.home_page || null };
    }
  }
  let osvOk = null;
  if (facts.exists && facts.version && !facts.versionNotFound) {
    const o = await osvVulns(ecosystem, name, facts.version);
    facts.vulns = o.vulns; osvOk = o.osvOk; facts.osvOk = o.osvOk;
  }
  const s = scorePackageSafety(facts);
  return { check: "package-safety", ecosystem, name, version: facts.version || asked || null,
    latestVersion: facts.latestVersion || null, exists: facts.exists, ...s,
    typosquat, vulns: facts.vulns || [],
    facts: { deprecated: facts.deprecated || null, yanked: Boolean(facts.yanked),
      installScripts: facts.installScripts || [], sdistOnly: Boolean(facts.sdistOnly),
      publishedAt: facts.publishedAt || null, createdAt: facts.createdAt || null,
      weeklyDownloads: facts.weeklyDownloads ?? null, maintainers: facts.maintainers ?? null,
      license: facts.license || null, repository: facts.repository || null, osvOk },
    sources: ecosystem === "npm"
      ? [`https://registry.npmjs.org/${name}`, `https://api.npmjs.org/downloads/point/last-week/${name}`, "https://api.osv.dev/v1/query"]
      : [`https://pypi.org/pypi/${name}/json`, "https://api.osv.dev/v1/query"],
    note: "Registry metadata + OSV advisories only; package code was not downloaded or executed. Evidence, not a safety guarantee." };
}
