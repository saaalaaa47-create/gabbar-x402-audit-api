// Local test proof — no spending. Checks:
// 1) audit logic on fixture HTML + SSRF guard rejects private/local URLs
// 2) server boots in testnet mode, /health free, POST /audit unpaid -> HTTP 402
//    with PAYMENT-REQUIRED terms naming Gabbar payTo, $0.01, Base Sepolia
// 3) same 402 check in mainnet config (PayAI facilitator, Base eip155:8453) —
//    challenge only, no payment sent.
import { spawn } from "node:child_process";
import assert from "node:assert";
import { analyzeHtml, assertPublicUrl } from "./audit.mjs";

const PAY_TO = "0x18422236484b899438833c60aE719E6C0E14Dd50";
let n = 0;
const ok = (name) => console.log(`PASS ${++n}. ${name}`);

// 1) audit logic
const good = analyzeHtml(
  `<html><head><title>A Very Good Website Title Here</title>
   <meta name="description" content="${"x".repeat(80)}"><meta name="viewport" content="width=device-width"></head>
   <body><h1>Hi</h1><img src="a.png" alt="a"></body></html>`,
  "https://example.com/", 200, 300, { "content-encoding": "gzip" });
assert.equal(good.score, 100, JSON.stringify(good.checks));
ok(`audit fixture good site scores 100 (${good.passed})`);

const bad = analyzeHtml(`<html><head><title>x</title></head><body><img src="a.png"></body></html>`,
  "http://example.com/", 200, 5000, {});
assert.ok(bad.score < 50 && bad.fixes.includes("viewport_mobile") && bad.fixes.includes("img_alt"));
ok(`audit fixture bad site scores ${bad.score}, fixes=${bad.fixes.join(",")}`);

for (const u of ["http://127.0.0.1/admin", "http://localhost:4021/", "file:///etc/passwd", "http://192.168.1.1/"]) {
  await assert.rejects(() => assertPublicUrl(u), undefined, u);
}
ok("SSRF guard rejects loopback/private/local/file URLs");

// 2+3) server 402 challenges
async function challenge(mode, port) {
  const srv = spawn("node", ["server.mjs"], {
    cwd: new URL(".", import.meta.url).pathname,
    env: { ...process.env, X402_MODE: mode, PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("server boot timeout")), 20000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.stderr.on("data", (d) => process.stderr.write(`[${mode}] ${d}`));
      srv.on("exit", (c) => reject(new Error(`server exited ${c}`)));
    });
    const health = await fetch(`http://localhost:${port}/health`);
    assert.equal(health.status, 200);
    const res = await fetch(`http://localhost:${port}/audit`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(res.status, 402, `expected 402 got ${res.status}`);
    const hdr = res.headers.get("payment-required");
    assert.ok(hdr, "PAYMENT-REQUIRED header present");
    const terms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    const accept = terms.accepts?.[0] ?? {};
    assert.equal((accept.payTo || "").toLowerCase(), PAY_TO.toLowerCase(), JSON.stringify(terms));
    assert.equal(accept.network, mode === "mainnet" ? "eip155:8453" : "eip155:84532");
    assert.equal(String(accept.amount), "10000"); // $0.01 USDC, 6 decimals
    ok(`${mode}: unpaid POST /audit -> 402, payTo=Gabbar, amount=10000 ($0.01), network=${accept.network}`);
    assert.ok(terms.extensions?.bazaar?.info?.input?.body?.url, "bazaar discovery extension declared");
    ok(`${mode}: 402 carries extensions.bazaar (input example + schema)`);
    for (const method of ["GET", "HEAD"]) {
      const probe = await fetch(`http://localhost:${port}/audit`, { method });
      assert.equal(probe.status, 402, `${method} /audit expected 402 got ${probe.status}`);
      assert.ok(probe.headers.get("payment-required"), `${method} /audit PAYMENT-REQUIRED header`);
    }
    ok(`${mode}: GET/HEAD /audit probes -> 402 payment terms (not 404)`);
    for (const path of ["/openapi.json", "/.well-known/x402", "/.well-known/x402-service.json", "/llms.txt"]) {
      const doc = await fetch(`http://localhost:${port}${path}`);
      assert.equal(doc.status, 200, `${path} expected 200 got ${doc.status}`);
      const text = await doc.text();
      assert.ok(text.includes("/audit") && text.includes("0.01"), `${path} names paid route + price`);
    }
    const openapi = await (await fetch(`http://localhost:${port}/openapi.json`)).json();
    assert.equal(openapi.paths["/audit"].post["x-payment-info"].price.amount, "0.01");
    assert.equal(openapi.info.contact.email, "dddjd682@gmail.com");
    ok(`${mode}: /openapi.json (x-payment-info) + /.well-known/x402(+service.json) + /llms.txt -> 200`);
    return terms;
  } finally {
    srv.kill("SIGTERM");
  }
}

await challenge("testnet", 4022);
await challenge("mainnet", 4023);
console.log(`\nALL ${n} TESTS PASS — no payment sent, $0 spent.`);
