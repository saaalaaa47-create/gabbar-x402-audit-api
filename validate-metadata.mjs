#!/usr/bin/env node
// Bazaar metadata validator (v0.19.0). Probes unpaid 402 challenges
// for all 14 paid routes and checks the fields CDP Bazaar / Agentic
// Market indexing depends on (docs: get-discovered + bazaar extension):
//   serviceName <=32 printable ASCII, tags <=5 (each <=32 ASCII),
//   description <=500 chars, iconUrl https and not SVG,
//   accepts[0] scheme/network/amount/payTo/asset exact,
//   extensions.bazaar info.input + schema with input body schema,
//   PAYMENT-REQUIRED header present and matching the body accepts.
// No payment is ever sent. Exit 0 = all pass, 1 = any failure.
//
// Usage:
//   node validate-metadata.mjs                 # spawn local mainnet-config server on :4199, probe, kill
//   node validate-metadata.mjs --base http://localhost:4021 --mode testnet
//   node validate-metadata.mjs --base https://gabbar-x402-audit-api-production.up.railway.app
import { spawn } from "node:child_process";

const args = process.argv.slice(2);
const argOf = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const MODE = argOf("--mode", "mainnet");
const BASE_ARG = argOf("--base", null);
const PORT = Number(argOf("--port", "4199"));
const BASE = (BASE_ARG || `http://localhost:${PORT}`).replace(/\/$/, "");

const PAY_TO = "0x18422236484b899438833c60aE719E6C0E14Dd50";
const EXPECTED = {
  network: MODE === "mainnet" ? "eip155:8453" : "eip155:84532",
  // Base mainnet USDC; testnet asset checked for address shape only.
  asset: MODE === "mainnet" ? "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" : null,
};
const ROUTES = [
  ["/chain/base/wallet", "5000", { address: "0x18422236484b899438833c60aE719E6C0E14Dd50" }],
  ["/audit", "10000", { url: "https://example.com" }],
  ["/check/meta", "2000", { url: "https://example.com" }],
  ["/check/llms", "2000", { url: "https://example.com" }],
  ["/check/robots", "2000", { url: "https://example.com" }],
  ["/check/headers", "2000", { url: "https://example.com" }],
  ["/check/x402", "2000", { url: "https://example.com/paid" }],
  ["/check/agent-ready", "4000", { url: "https://example.com" }],
  ["/check/trust-verdict", "5000", { url: "https://example.com" }],
  ["/check/prepay", "5000", { url: "https://example.com/paid" }],
  ["/check/package-safety", "5000", { ecosystem: "npm", name: "express" }],
  ["/generate/llms", "5000", { url: "https://example.com" }],
  ["/enrich/company", "3000", { name: "Apple Inc.", country: "US" }],
  ["/enrich/lei", "2000", { lei: "HWUPKR0MPOU8FGXBT394" }],
];
const printableAscii = (s) => typeof s === "string" && /^[\x20-\x7e]+$/.test(s);

function checkRoute(path, amount, status, headerTerms, body) {
  const fails = [];
  const bad = (cond, msg) => { if (!cond) fails.push(msg); };
  bad(status === 402, `status ${status} != 402`);
  bad(headerTerms, "PAYMENT-REQUIRED header missing/undecodable");
  const t = headerTerms || body || {};
  bad(t.x402Version === 2, `x402Version ${t.x402Version} != 2`);
  const r = t.resource || {};
  bad(typeof r.url === "string" && r.url.endsWith(path), `resource.url ${r.url} does not end ${path}`);
  bad(typeof r.description === "string" && r.description.length > 0 && r.description.length <= 500,
    `description length ${r.description?.length} not in 1..500`);
  bad(printableAscii(r.serviceName) && r.serviceName.length <= 32,
    `serviceName ${JSON.stringify(r.serviceName)} not <=32 printable ASCII`);
  bad(Array.isArray(r.tags) && r.tags.length >= 1 && r.tags.length <= 5 &&
    r.tags.every((x) => printableAscii(x) && x.length <= 32),
    `tags ${JSON.stringify(r.tags)} not 1..5 x <=32 ASCII`);
  bad(typeof r.iconUrl === "string" && r.iconUrl.startsWith("https://") &&
    !/\.svg($|\?)/i.test(r.iconUrl) && r.iconUrl.length <= 2048,
    `iconUrl ${r.iconUrl} not https non-SVG`);
  const a = t.accepts?.[0] || {};
  bad(a.scheme === "exact", `scheme ${a.scheme} != exact`);
  bad(a.network === EXPECTED.network, `network ${a.network} != ${EXPECTED.network}`);
  bad(String(a.amount) === amount, `amount ${a.amount} != ${amount}`);
  bad((a.payTo || "").toLowerCase() === PAY_TO.toLowerCase(), `payTo ${a.payTo} != ${PAY_TO}`);
  if (EXPECTED.asset) bad((a.asset || "").toLowerCase() === EXPECTED.asset.toLowerCase(),
    `asset ${a.asset} != Base USDC`);
  else bad(/^0x[0-9a-fA-F]{40}$/.test(a.asset || ""), `asset ${a.asset} not an address`);
  const bz = t.extensions?.bazaar;
  bad(bz?.info?.input?.type === "http" && bz.info.input.method === "POST",
    "extensions.bazaar.info.input missing/not http POST");
  bad(bz?.info?.input?.body && typeof bz.info.input.body === "object",
    "bazaar info.input.body example missing");
  const inputSchema = bz?.schema?.properties?.input?.properties?.body;
  bad(inputSchema && inputSchema.type === "object" &&
    inputSchema.properties && Object.keys(inputSchema.properties).length > 0,
    "bazaar schema input body schema missing/empty");
  if (body && headerTerms) {
    bad(JSON.stringify(body.accepts) === JSON.stringify(headerTerms.accepts),
      "body accepts != PAYMENT-REQUIRED header accepts");
  }
  return fails;
}

async function probeAll() {
  let failures = 0;
  for (const [path, amount, input] of ROUTES) {
    let status = 0, headerTerms = null, body = null;
    try {
      const res = await fetch(`${BASE}${path}`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
      });
      status = res.status;
      const hdr = res.headers.get("payment-required");
      if (hdr) { try { headerTerms = JSON.parse(Buffer.from(hdr, "base64").toString("utf8")); } catch {} }
      body = await res.json().catch(() => null);
    } catch (e) {
      console.log(`FAIL POST ${path}: fetch error ${e.message}`);
      failures += 1;
      continue;
    }
    const fails = checkRoute(path, amount, status, headerTerms, body);
    if (fails.length) {
      failures += 1;
      console.log(`FAIL POST ${path} (amount ${amount}):\n  - ${fails.join("\n  - ")}`);
    } else {
      console.log(`PASS POST ${path} amount=${amount} serviceName=${JSON.stringify(headerTerms.resource.serviceName)} desc=${headerTerms.resource.description.length}ch tags=${headerTerms.resource.tags.length}`);
    }
  }
  console.log(failures === 0
    ? `\nVALIDATE-METADATA: ALL ${ROUTES.length} ROUTES PASS (${MODE}, ${BASE}) — unpaid probes only, no payment sent.`
    : `\nVALIDATE-METADATA: ${failures}/${ROUTES.length} ROUTES FAILED (${MODE}, ${BASE})`);
  return failures;
}

let srv = null;
try {
  if (!BASE_ARG) {
    srv = spawn("node", ["server.mjs"], {
      cwd: new URL(".", import.meta.url).pathname,
      env: { ...process.env, X402_MODE: MODE, PORT: String(PORT), RATE_LIMIT_PER_MIN: "100000" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("server boot timeout")), 30000);
      srv.stdout.on("data", (d) => { if (String(d).includes("gabbar-x402-audit")) { clearTimeout(t); resolve(); } });
      srv.stderr.on("data", (d) => process.stderr.write(String(d)));
      srv.on("exit", (c) => reject(new Error(`server exited ${c}`)));
    });
  }
  process.exitCode = (await probeAll()) === 0 ? 0 : 1;
} finally {
  if (srv) srv.kill("SIGTERM");
}
