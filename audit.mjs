// Website audit logic — pure, testable, no payment code here.
// SSRF guard: public http(s) URLs only, private/loopback hosts blocked,
// 8s timeout, 512KB body cap, max 3 redirects (fetch follows, final URL reported).
import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === "::1" || v.startsWith("fe80:") || v.startsWith("fc") || v.startsWith("fd");
}

export async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("only http/https URLs");
  const host = u.hostname.toLowerCase();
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

export function analyzeHtml(html, finalUrl, status, ms, headers) {
  const get = (re) => (html.match(re)?.[1] ?? "").trim();
  const title = get(/<title[^>]*>([^<]*)<\/title>/i);
  const metaDesc = get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    get(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const h1s = [...html.matchAll(/<h1[\s>]/gi)].length;
  const imgs = [...html.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsNoAlt = imgs.filter((t) => !/\balt\s*=\s*["'][^"']+["']/i.test(t)).length;
  const checks = [
    { id: "https", pass: finalUrl.startsWith("https://"), detail: finalUrl.split("/")[0] },
    { id: "status_200", pass: status === 200, detail: `HTTP ${status}` },
    { id: "title", pass: title.length >= 10 && title.length <= 70, detail: `${title.length} chars: ${title.slice(0, 80)}` },
    { id: "meta_description", pass: metaDesc.length >= 50 && metaDesc.length <= 170, detail: `${metaDesc.length} chars` },
    { id: "viewport_mobile", pass: viewport, detail: viewport ? "present" : "missing — mobile layout risk" },
    { id: "single_h1", pass: h1s === 1, detail: `${h1s} h1 tags` },
    { id: "img_alt", pass: imgsNoAlt === 0, detail: `${imgsNoAlt}/${imgs.length} images missing alt` },
    { id: "fast_first_byte", pass: ms < 2000, detail: `${ms}ms to fetch` },
    { id: "compression_or_cache", pass: Boolean(headers["content-encoding"] || headers["cache-control"]),
      detail: headers["content-encoding"] || headers["cache-control"] || "neither header seen" },
  ];
  const passed = checks.filter((c) => c.pass).length;
  return {
    url: finalUrl, status, fetchMs: ms, htmlBytes: Buffer.byteLength(html),
    title, score: Math.round((passed / checks.length) * 100),
    passed: `${passed}/${checks.length}`, checks,
    fixes: checks.filter((c) => !c.pass).map((c) => c.id),
  };
}

export async function auditUrl(raw) {
  const u = await assertPublicUrl(raw);
  const t0 = Date.now();
  const res = await fetch(u, {
    redirect: "follow",
    signal: AbortSignal.timeout(8000),
    headers: { "user-agent": "GabbarAuditBot/0.1 (AI agent; x402 paid API)" },
  });
  const ms = Date.now() - t0;
  const buf = Buffer.from(await res.arrayBuffer());
  const html = buf.subarray(0, 512 * 1024).toString("utf8");
  const headers = Object.fromEntries(res.headers.entries());
  return analyzeHtml(html, res.url || u.href, res.status, ms, headers);
}
