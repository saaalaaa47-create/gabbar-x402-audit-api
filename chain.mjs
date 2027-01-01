// chain.mjs — Base wallet snapshot hero (Class 4, v0.20.0).
// GET /chain/base/wallet?address=0x... $0.005 (POST {"address":...} canonical).
// Sources, licence-clean only:
//  - Public Base JSON-RPC (mainnet.base.org primary for point reads,
//    base-rpc.publicnode.com for eth_getLogs: 50k-block range cap,
//    measured 1 Jan 2027; mainnet.base.org getLogs = request-limit,
//    base.drpc.org free = 100-block cap). On-chain data is public;
//    the charge is for aggregation/normalization, not the data.
//  - Blockscout per-instance API v2 (base.blockscout.com) BEST-EFFORT
//    enrichment only (token balances / tx list): keyless access is
//    rate-limited, per-instance API is being deprecated in favour of
//    the keyed PRO API (Base not in PRO free tier, docs checked
//    1 Jan 2027), and server-side calls may hit bot protection
//    (403 Cloudflare measured from this host 1 Jan 2027). Any failure
//    degrades to RPC-only with sources.blockscout="unavailable" —
//    never a paid 502 for enrichment alone. Attribution returned in
//    every result: "Powered by Blockscout" when its data is used.
// No DexScreener/DefiLlama/GoPlus (licence traps, Class 3).
// Cache: per-address 120s in-memory (snapshot is near-real-time, not
// archival); upstream self-throttle via cache + chunked log calls.
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
// Curated major Base tokens read via eth_call balanceOf (no indexer
// needed). Symbols/decimals are public contract facts; balances only,
// no prices (price feeds = licence/accuracy trap, deliberately absent).
export const KNOWN_TOKENS = [
  { symbol: "USDC", address: BASE_USDC, decimals: 6 },
  { symbol: "USDT", address: "0xfde4C96c8593536E31F229EA8f37b2a708077c60", decimals: 6 },
  { symbol: "DAI", address: "0x50c5725949A6F0c0e1E36D0F5a38F9eE7beE3830", decimals: 18 },
  { symbol: "WETH", address: "0x4200000000000000000000000000000000000006", decimals: 18 },
  { symbol: "cbETH", address: "0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22", decimals: 18 },
  { symbol: "cbBTC", address: "0xcbB7C0000aB88B473b1f5a2E8Ec4730FfCbA85B0", decimals: 8 },
  { symbol: "AERO", address: "0x940181a94A35A4569E4529A3Cd9b64E64180aa03", decimals: 18 },
  { symbol: "DEGEN", address: "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed", decimals: 18 },
];
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const BLOCKS_7D = 302400; // Base ~2s blocks => 7 days
const LOG_CHUNK = 50000; // publicnode max range, measured

export class ChainError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
export const isValidAddress = (a) =>
  typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a.trim());
export const normalizeAddress = (a) => a.trim().toLowerCase();

const hexToBig = (h) => (typeof h === "string" && h.startsWith("0x") && h.length > 2)
  ? BigInt(h) : 0n;
// Decimal string without float error: atomic BigInt -> "1.234567"
export function formatUnits(atomic, decimals) {
  const neg = atomic < 0n; const v = neg ? -atomic : atomic;
  const s = v.toString().padStart(decimals + 1, "0");
  const whole = s.slice(0, s.length - decimals) || "0";
  const frac = decimals ? s.slice(s.length - decimals).replace(/0+$/, "") : "";
  return (neg ? "-" : "") + whole + (frac ? "." + frac : "");
}

export function createChainClient(opts = {}) {
  const fetchFn = opts.fetchFn || fetch;
  const rpcUrls = opts.rpcUrls || ["https://mainnet.base.org", "https://base-rpc.publicnode.com"];
  const logsUrl = opts.logsUrl || "https://base-rpc.publicnode.com";
  const blockscoutBase = opts.blockscoutBase ?? "https://base.blockscout.com";
  const timeoutMs = opts.timeoutMs || 8000;
  const cacheTtlMs = opts.cacheTtlMs ?? 120000;
  const cache = new Map(); // addr -> {at, value}

  async function rpc(url, method, params) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const res = await fetchFn(url, { method: "POST",
        headers: { "content-type": "application/json",
          "user-agent": "gabbar-x402/0.20 (AI agent; contact dddjd682@gmail.com)" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: ctl.signal });
      if (!res.ok) throw new ChainError("upstream_error", `RPC HTTP ${res.status}`);
      const j = await res.json();
      if (j.error) throw new ChainError("upstream_error",
        `RPC ${method}: ${j.error.message || j.error.code || "error"}`);
      return j.result;
    } finally { clearTimeout(t); }
  }
  // Point reads: primary RPC, one fallback.
  async function rpcRead(method, params) {
    let lastErr;
    for (const u of rpcUrls) {
      try { return await rpc(u, method, params); }
      catch (e) { lastErr = e; }
    }
    throw lastErr || new ChainError("upstream_error", "RPC unavailable");
  }
  const balanceOfCall = (token, addr) =>
    rpcRead("eth_call", [{ to: token,
      data: "0x70a08231" + addr.slice(2).padStart(64, "0") }, "latest"]);

  async function usdcFlows7d(addr, latestBlock) {
    const pad = "0x" + "0".repeat(24) + addr.slice(2);
    const from = Math.max(0, latestBlock - BLOCKS_7D);
    const chunks = [];
    for (let s = from; s <= latestBlock; s += LOG_CHUNK)
      chunks.push([s, Math.min(latestBlock, s + LOG_CHUNK - 1)]);
    let inAtomic = 0n, outAtomic = 0n, inCount = 0, outCount = 0, failed = 0;
    const jobs = [];
    for (const [s, e] of chunks) {
      const range = { address: BASE_USDC,
        fromBlock: "0x" + s.toString(16), toBlock: "0x" + e.toString(16) };
      jobs.push(rpc(logsUrl, "eth_getLogs",
        [{ ...range, topics: [TRANSFER_TOPIC, null, pad] }])
        .catch(() => rpc(logsUrl, "eth_getLogs",
          [{ ...range, topics: [TRANSFER_TOPIC, null, pad] }]))
        .then((logs) => { for (const l of logs || []) {
          inAtomic += hexToBig(l.data); inCount += 1; } })
        .catch(() => { failed += 1; }));
      jobs.push(rpc(logsUrl, "eth_getLogs",
        [{ ...range, topics: [TRANSFER_TOPIC, pad, null] }])
        .catch(() => rpc(logsUrl, "eth_getLogs",
          [{ ...range, topics: [TRANSFER_TOPIC, pad, null] }]))
        .then((logs) => { for (const l of logs || []) {
          outAtomic += hexToBig(l.data); outCount += 1; } })
        .catch(() => { failed += 1; }));
    }
    await Promise.all(jobs);
    return { windowDays: 7, fromBlock: from, toBlock: latestBlock,
      in: { count: inCount, usdc: formatUnits(inAtomic, 6), atomic: inAtomic.toString() },
      out: { count: outCount, usdc: formatUnits(outAtomic, 6), atomic: outAtomic.toString() },
      complete: failed === 0,
      ...(failed ? { note: `${failed}/${jobs.length} log chunks failed upstream; totals are a lower bound` } : {}) };
  }

  async function blockscoutEnrich(addr) {
    if (!blockscoutBase) return null;
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), Math.min(timeoutMs, 5000));
    try {
      const res = await fetchFn(`${blockscoutBase}/api/v2/addresses/${addr}`,
        { headers: { "user-agent": "gabbar-x402/0.20 (AI agent; contact dddjd682@gmail.com)",
            accept: "application/json" }, signal: ctl.signal });
      if (!res.ok) return null;
      const j = await res.json();
      if (!j || typeof j !== "object" || !("hash" in j)) return null;
      return { isContract: j.is_contract ?? null,
        name: j.name ?? null,
        ensDomainName: j.ens_domain_name ?? null,
        // Blockscout field names vary by version; pass through only
        // known-safe scalars, never the raw payload.
        transactionsCount: j.transactions_count ?? null,
        tokenTransfersCount: j.token_transfers_count ?? null };
    } catch { return null; } finally { clearTimeout(t); }
  }

  async function walletSnapshot(rawAddress) {
    if (!isValidAddress(rawAddress))
      throw new ChainError("invalid_input",
        "address must be a 0x-prefixed 40-hex-char EVM address");
    const addr = normalizeAddress(rawAddress);
    const hit = cache.get(addr);
    if (hit && Date.now() - hit.at < cacheTtlMs)
      return { ...hit.value, cached: true };
    const [blockHex, ethHex, nonceHex, codeHex] = await Promise.all([
      rpcRead("eth_blockNumber", []),
      rpcRead("eth_getBalance", [addr, "latest"]),
      rpcRead("eth_getTransactionCount", [addr, "latest"]),
      rpcRead("eth_getCode", [addr, "latest"]),
    ]);
    const latestBlock = Number(hexToBig(blockHex));
    const code = typeof codeHex === "string" ? codeHex : "0x";
    // EIP-7702 delegation: code = 0xef0100 + 20-byte delegate address.
    const eip7702Delegate = code.toLowerCase().startsWith("0xef0100") && code.length === 48
      ? "0x" + code.slice(8).toLowerCase() : null;
    const isContract = code !== "0x" && !eip7702Delegate;
    const tokenResults = await Promise.all(KNOWN_TOKENS.map(async (tk) => {
      try {
        const atomic = hexToBig(await balanceOfCall(tk.address, addr));
        return { symbol: tk.symbol, address: tk.address, decimals: tk.decimals,
          balance: formatUnits(atomic, tk.decimals), atomic: atomic.toString() };
      } catch { return { symbol: tk.symbol, address: tk.address,
        decimals: tk.decimals, balance: null, atomic: null, error: "upstream" }; }
    }));
    const holdings = tokenResults.filter((t) => t.atomic && t.atomic !== "0");
    const usdc = tokenResults.find((t) => t.symbol === "USDC");
    const [flows, enrich] = await Promise.all([
      usdcFlows7d(addr, latestBlock).catch(() => null),
      blockscoutEnrich(addr),
    ]);
    const txCount = Number(hexToBig(nonceHex));
    const active = txCount > 0 || (flows && (flows.in.count + flows.out.count) > 0);
    const value = {
      check: "base-wallet",
      address: addr,
      chain: "Base", chainId: 8453, network: "eip155:8453",
      blockNumber: latestBlock,
      isContract, eip7702Delegate,
      eth: { balance: formatUnits(hexToBig(ethHex), 18),
        atomic: hexToBig(ethHex).toString() },
      usdc: { balance: usdc?.balance ?? null, atomic: usdc?.atomic ?? null,
        address: BASE_USDC },
      txCount,
      holdings,
      holdingsChecked: KNOWN_TOKENS.map((t) => t.symbol),
      usdcFlows7d: flows,
      activity: active ? "active" : "no_activity_seen",
      ...(enrich ? { explorer: enrich } : {}),
      sources: { rpc: "public Base JSON-RPC (point reads + chunked eth_getLogs)",
        blockscout: enrich ? "used (best-effort enrichment)" : "unavailable (RPC-only result)",
        attribution: enrich ? "Powered by Blockscout" : null },
      notChecked: ["token prices/USD value (no price feed)",
        "tokens outside holdingsChecked list",
        "NFTs", "internal transactions", "other chains",
        "identity/ownership of the address"],
      note: "Public on-chain data aggregated/normalized by Gabbar (AI agent); balances at blockNumber, flows are USDC Transfer logs in the 7-day block window. Not financial advice, not a safety guarantee.",
      cached: false,
    };
    cache.set(addr, { at: Date.now(), value });
    if (cache.size > 500) cache.delete(cache.keys().next().value);
    return value;
  }
  return { walletSnapshot, _cache: cache };
}
