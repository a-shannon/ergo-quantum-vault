#!/usr/bin/env node
/**
 * Reproducible 2026 Ergo Mainnet Post-Quantum Exposure Census (Zero Dependencies).
 *
 * Cross-verifies:
 *   1. ErgoWatch public analytics API (`https://api.ergo.watch`)
 *   2. Public indexed Ergo Mainnet reference node (`http://213.239.193.208:9053`)
 *   3. Ergo Platform Explorer API (`https://api.ergoplatform.com/api/v0/info`)
 *
 * Accounting Identity (verified against `abchrisxyz/ergowatch` SQL source):
 *   - Ergo consensus max supply = 97,739,924.000000000 ERG
 *   - ErgoWatch `/contracts/supply` sums all non-P2PK balances (`address_id % 10 != 1`)
 *     excluding Original Emission (`address_id = 13`) and Foundation (`address_id = 33`),
 *     meaning it INCLUDES EIP-27 Re-emission (`22WkKcV...`) and `payToReemission` (`6Kxused...`).
 *   - Therefore:
 *       totalEmittedExclOrigEmission = MAX_SUPPLY - originalEmissionBox
 *       p2pkTotalSupply              = totalEmittedExclOrigEmission - ewContractsSupply
 *       nonProtocolContractSupply    = ewContractsSupply - reemissionBox - payToReemissionBox
 *       nonProtocolTotalSupply       = p2pkTotalSupply + nonProtocolContractSupply
 *
 * Usage:
 *   node scripts/ergo-mainnet-pq-census.mjs [outJsonPath]
 *
 * MIT License
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sdk = require("../docs/ergo-pq-tx-sdk.js");

const EW_BASE = "https://api.ergo.watch";
const NODE_BASE = process.env.ERGO_NODE_URL || "http://213.239.193.208:9053";
const EXPLORER_V0 = "https://api.ergoplatform.com/api/v0/info";

const MAX_SUPPLY_NANO = 97_739_924_000_000_000n;
const REEMISSION_NFT_ID = "d3feeffa87f2df63a7a15b4905e618ae3ce4c69a7975f171bd314d0b877927b8";
const PAY_TO_REEMISSION_ADDR = "6KxusedL87PBibr1t1f4ggzAyTAmWEPqSpqXbkdoybNwHVw5Nb7cUESBmQw5XK8TyvbQiueyqkR9XMNaUgpWx3jT54p";

const ONE_ERG = 1_000_000_000n;

function toErg(nano) {
  return Number(BigInt(nano)) / 1e9;
}

function pct(partNano, wholeNano) {
  return (Number(BigInt(partNano)) * 100.0) / Number(BigInt(wholeNano));
}

async function fetchJson(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(opts.timeoutMs || 20000) });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} on ${url}`);
  }
  return res.json();
}

async function fetchText(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(opts.timeoutMs || 20000) });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} on ${url}`);
  }
  return res.text();
}

async function fetchNodeBoxSummary(address) {
  const boxList = await fetchJson(`${NODE_BASE}/blockchain/box/unspent/byAddress?offset=0&limit=100`, {
    method: "POST",
    headers: { "Content-Type": "text/plain" },
    body: address
  });
  const txsResp = await fetchJson(`${NODE_BASE}/blockchain/transaction/byAddress?offset=0&limit=1`, {
    method: "POST",
    headers: { "Content-Type": "text/plain" },
    body: address
  });
  let maxBoxNano = 0n;
  let minCreationHeight = null;
  let maxCreationHeight = null;
  const sampleTokens = new Map();
  for (const b of boxList) {
    const v = BigInt(b.value);
    if (v > maxBoxNano) maxBoxNano = v;
    if (minCreationHeight === null || b.creationHeight < minCreationHeight) minCreationHeight = b.creationHeight;
    if (maxCreationHeight === null || b.creationHeight > maxCreationHeight) maxCreationHeight = b.creationHeight;
    for (const a of (b.assets || [])) {
      if (!sampleTokens.has(a.tokenId)) sampleTokens.set(a.tokenId, a.amount);
    }
  }
  return {
    unspentBoxCountSampled: boxList.length,
    unspentBoxesCappedAt100: boxList.length >= 100,
    maxSingleBoxErg: toErg(maxBoxNano),
    minCreationHeight,
    maxCreationHeight,
    totalTxCount: typeof txsResp.total === "number" ? txsResp.total : null,
    sampleTokenIds: [...sampleTokens.keys()].slice(0, 5)
  };
}

async function resolveTokenName(tokenId) {
  try {
    const t = await fetchJson(`${NODE_BASE}/blockchain/token/byId/${tokenId}`, { timeoutMs: 8000 });
    return t.name || tokenId.slice(0, 12);
  } catch (_) {
    return tokenId.slice(0, 12);
  }
}

async function main() {
  const startedAt = new Date().toISOString();
  console.log(`[1/6] Querying synchronized tip height & supply metrics (${startedAt})...`);

  const [ewSync, nodeInfo, explorerV0, ewContractsSupplyRaw, ewContractsCount, ewP2pkCount, sigmaUsd, exchanges] =
    await Promise.all([
      fetchJson(`${EW_BASE}/sync_height`),
      fetchJson(`${NODE_BASE}/info`),
      fetchJson(EXPLORER_V0).catch(() => null),
      fetchText(`${EW_BASE}/contracts/supply`),
      fetchJson(`${EW_BASE}/contracts/count`),
      fetchJson(`${EW_BASE}/p2pk/count`),
      fetchJson(`${EW_BASE}/sigmausd/state`),
      fetchJson(`${EW_BASE}/exchanges/tracklist`)
    ]);

  const snapshotHeight = ewSync.height;
  const ewContractsSupplyNano = BigInt(ewContractsSupplyRaw.trim());

  // 2. Fetch exact live Original Emission box & EIP-27 Re-emission + payToReemission boxes
  console.log(`[2/6] Verifying live Emission & EIP-27 Re-emission boxes at height ${snapshotHeight}...`);
  const blkIds = await fetchJson(`${NODE_BASE}/blocks/at/${snapshotHeight}`);
  const blkTxs = await fetchJson(`${NODE_BASE}/blocks/${blkIds[0]}/transactions`);
  const origEmissionOut = blkTxs.transactions[0].outputs[0];
  const origEmissionAddr = sdk.encodeP2SAddress(origEmissionOut.ergoTree, "mainnet");
  const origEmissionNano = BigInt(origEmissionOut.value);
  const ewOrigEmissionNano = BigInt((await fetchText(`${EW_BASE}/addresses/${origEmissionAddr}/balance`)).trim());

  const reemBoxes = await fetchJson(`${NODE_BASE}/blockchain/box/unspent/byTokenId/${REEMISSION_NFT_ID}`);
  const reemBox = reemBoxes[0];
  const reemAddr = sdk.encodeP2SAddress(reemBox.ergoTree, "mainnet");
  const reemNano = BigInt(reemBox.value);
  const ewReemNano = BigInt((await fetchText(`${EW_BASE}/addresses/${reemAddr}/balance`)).trim());

  const ewPayToReemNano = BigInt((await fetchText(`${EW_BASE}/addresses/${PAY_TO_REEMISSION_ADDR}/balance`)).trim());

  // Core reconciliation
  const protocolEmissionTotalNano = origEmissionNano + reemNano + ewPayToReemNano;
  const nonProtocolContractSupplyNano = ewContractsSupplyNano - ewReemNano - ewPayToReemNano;
  const p2pkTotalSupplyNano = (MAX_SUPPLY_NANO - origEmissionNano) - ewContractsSupplyNano;
  const nonProtocolTotalSupplyNano = p2pkTotalSupplyNano + nonProtocolContractSupplyNano;

  if (p2pkTotalSupplyNano + nonProtocolContractSupplyNano + protocolEmissionTotalNano !== MAX_SUPPLY_NANO) {
    throw new Error("Supply conservation reconciliation failed!");
  }

  // 3. Fetch Top 10,000 addresses from ErgoWatch (excludes 3 emission/re-emission addresses)
  console.log(`[3/6] Fetching Top 10,000 non-emission addresses from ErgoWatch...`);
  const top10k = await fetchJson(`${EW_BASE}/lists/addresses/by/balance?limit=10000`, { timeoutMs: 30000 });
  const topP2pk = top10k.filter(x => x.address.startsWith("9"));
  const topContracts = top10k.filter(x => !x.address.startsWith("9"));

  const sumN = (arr, n) => arr.slice(0, n).reduce((acc, x) => acc + BigInt(x.balance), 0n);
  const topP2pkMetrics = {
    top1:    { count: 1,    erg: toErg(sumN(topP2pk, 1)),    pctOfP2pk: pct(sumN(topP2pk, 1), p2pkTotalSupplyNano),    pctOfNonProtocol: pct(sumN(topP2pk, 1), nonProtocolTotalSupplyNano) },
    top10:   { count: 10,   erg: toErg(sumN(topP2pk, 10)),   pctOfP2pk: pct(sumN(topP2pk, 10), p2pkTotalSupplyNano),   pctOfNonProtocol: pct(sumN(topP2pk, 10), nonProtocolTotalSupplyNano) },
    top20:   { count: 20,   erg: toErg(sumN(topP2pk, 20)),   pctOfP2pk: pct(sumN(topP2pk, 20), p2pkTotalSupplyNano),   pctOfNonProtocol: pct(sumN(topP2pk, 20), nonProtocolTotalSupplyNano) },
    top50:   { count: 50,   erg: toErg(sumN(topP2pk, 50)),   pctOfP2pk: pct(sumN(topP2pk, 50), p2pkTotalSupplyNano),   pctOfNonProtocol: pct(sumN(topP2pk, 50), nonProtocolTotalSupplyNano) },
    top100:  { count: 100,  erg: toErg(sumN(topP2pk, 100)),  pctOfP2pk: pct(sumN(topP2pk, 100), p2pkTotalSupplyNano),  pctOfNonProtocol: pct(sumN(topP2pk, 100), nonProtocolTotalSupplyNano) },
    top500:  { count: 500,  erg: toErg(sumN(topP2pk, 500)),  pctOfP2pk: pct(sumN(topP2pk, 500), p2pkTotalSupplyNano),  pctOfNonProtocol: pct(sumN(topP2pk, 500), nonProtocolTotalSupplyNano) },
    top1000: { count: 1000, erg: toErg(sumN(topP2pk, 1000)), pctOfP2pk: pct(sumN(topP2pk, 1000), p2pkTotalSupplyNano), pctOfNonProtocol: pct(sumN(topP2pk, 1000), nonProtocolTotalSupplyNano) },
    allInTop10k: {
      count: topP2pk.length,
      erg: toErg(sumN(topP2pk, topP2pk.length)),
      pctOfP2pk: pct(sumN(topP2pk, topP2pk.length), p2pkTotalSupplyNano),
      pctOfNonProtocol: pct(sumN(topP2pk, topP2pk.length), nonProtocolTotalSupplyNano),
      cutoffErg: toErg(topP2pk[topP2pk.length - 1].balance)
    }
  };

  // 4. P2PK & Contract count buckets
  console.log(`[4/6] Querying exact P2PK & contract balance-tier counts...`);
  const thresholds = [1_000_000, 100_000, 10_000, 1_000, 100, 10, 1];
  const buckets = [];
  for (const th of thresholds) {
    const nano = BigInt(th) * ONE_ERG;
    const [pCnt, cCnt] = await Promise.all([
      fetchJson(`${EW_BASE}/p2pk/count?bal_ge=${nano}`),
      fetchJson(`${EW_BASE}/contracts/count?bal_ge=${nano}`)
    ]);
    buckets.push({ minErg: th, p2pkAddresses: pCnt, contractAddresses: cCnt });
  }

  // 5. Tracked CEX omnibus breakdown
  const exchangeAddrMap = new Map();
  let trackedCexTotalNano = 0n;
  const cexByExchange = {};
  for (const ex of exchanges) {
    const bal = BigInt(ex.balance || 0);
    exchangeAddrMap.set(ex.address, ex.cex);
    trackedCexTotalNano += bal;
    cexByExchange[ex.cex] = (cexByExchange[ex.cex] || 0n) + bal;
  }
  const cexSummary = Object.entries(cexByExchange)
    .map(([cex, nano]) => ({ cex, erg: toErg(nano), pctOfP2pk: pct(nano, p2pkTotalSupplyNano) }))
    .sort((a, b) => b.erg - a.erg);

  // 6. Inspect Top 20 P2PK whales + Top 10 non-protocol contracts directly on live node
  console.log(`[5/6] Inspecting Top 20 P2PK addresses & Top 10 non-protocol contracts on live node...`);
  const top20P2pkDetailed = [];
  for (let i = 0; i < 20; i++) {
    const row = topP2pk[i];
    const info = await fetchNodeBoxSummary(row.address);
    const balErg = toErg(row.balance);
    // Simulate Layer 1 stateless per-box drip at 1,000 ERG/box/day (720 blocks)
    const dripDaysAt1000PerBox = Math.ceil(info.maxSingleBoxErg / 1000.0);
    top20P2pkDetailed.push({
      rank: i + 1,
      address: row.address,
      erg: Number(balErg.toFixed(4)),
      trackedCex: exchangeAddrMap.get(row.address) || null,
      unspentBoxes: info.unspentBoxesCappedAt100 ? ">=100" : info.unspentBoxCountSampled,
      maxSingleBoxErg: Number(info.maxSingleBoxErg.toFixed(4)),
      totalTxCount: info.totalTxCount,
      minCreationHeight: info.minCreationHeight,
      maxCreationHeight: info.maxCreationHeight,
      daysToDrainLargestBoxAt1kPerDay: dripDaysAt1000PerBox
    });
  }

  const top10ContractsDetailed = [];
  const topContractsSumNano = sumN(topContracts, topContracts.length);
  for (let i = 0; i < Math.min(10, topContracts.length); i++) {
    const row = topContracts[i];
    const info = await fetchNodeBoxSummary(row.address);
    const tokenNames = [];
    for (const tid of info.sampleTokenIds.slice(0, 4)) {
      tokenNames.push(await resolveTokenName(tid));
    }
    top10ContractsDetailed.push({
      rank: i + 1,
      addressShort: `${row.address.slice(0, 14)}...${row.address.slice(-8)}`,
      addressLen: row.address.length,
      erg: Number(toErg(row.balance).toFixed(4)),
      pctOfNonProtocolContracts: Number(pct(row.balance, nonProtocolContractSupplyNano).toFixed(2)),
      unspentBoxes: info.unspentBoxesCappedAt100 ? ">=100" : info.unspentBoxCountSampled,
      totalTxCount: info.totalTxCount,
      sampleTokens: tokenNames
    });
  }

  console.log(`[6/6] Assembling reconciled census snapshot...`);
  const report = {
    generatedAtUtc: startedAt,
    snapshot: {
      ergoWatchSyncHeight: snapshotHeight,
      nodeFullHeight: nodeInfo.fullHeight,
      nodeAppVersion: nodeInfo.appVersion,
      blockIdAtSnapshotHeight: blkIds[0],
      explorerV0CirculatingSupplyErg: explorerV0 ? Number(explorerV0.supply) / 1e9 : null
    },
    supplyReconciliation: {
      maxSupplyErg: toErg(MAX_SUPPLY_NANO),
      originalEmissionErg: toErg(origEmissionNano),
      originalEmissionErgoWatchMatch: origEmissionNano === ewOrigEmissionNano,
      eip27ReemissionErg: toErg(reemNano),
      eip27ReemissionErgoWatchMatch: reemNano === ewReemNano,
      eip27PayToReemissionErg: toErg(ewPayToReemNano),
      protocolEmissionTotalErg: toErg(protocolEmissionTotalNano),
      nonProtocolTotalErg: toErg(nonProtocolTotalSupplyNano),
      p2pkTotalErg: toErg(p2pkTotalSupplyNano),
      p2pkShareOfNonProtocolPct: Number(pct(p2pkTotalSupplyNano, nonProtocolTotalSupplyNano).toFixed(2)),
      nonProtocolContractsTotalErg: toErg(nonProtocolContractSupplyNano),
      nonProtocolContractsSharePct: Number(pct(nonProtocolContractSupplyNano, nonProtocolTotalSupplyNano).toFixed(2)),
      topContractsIn10kCount: topContracts.length,
      topContractsIn10kSumErg: toErg(topContractsSumNano),
      topContractsIn10kCoveragePct: Number(pct(topContractsSumNano, nonProtocolContractSupplyNano).toFixed(2))
    },
    baselineComparison2022vs2026: {
      baseline2022Height: 753934,
      baseline2022P2pkSharePct: 95.9,
      baseline2022Top20Height: 783047,
      baseline2022Top20Erg: 13997363,
      baseline2022Top20ShareOfExposedPct: 26.2,
      current2026Height: snapshotHeight,
      current2026P2pkSharePct: Number(pct(p2pkTotalSupplyNano, nonProtocolTotalSupplyNano).toFixed(2)),
      current2026Top20Erg: Number(topP2pkMetrics.top20.erg.toFixed(2)),
      current2026Top20ShareOfP2pkPct: Number(topP2pkMetrics.top20.pctOfP2pk.toFixed(2)),
      deltaP2pkSharePts: Number((pct(p2pkTotalSupplyNano, nonProtocolTotalSupplyNano) - 95.9).toFixed(2))
    },
    addressCounts: {
      totalNonEmptyP2pkAddresses: ewP2pkCount,
      totalNonEmptyContractAddresses: ewContractsCount,
      nonProtocolContractAddresses: ewContractsCount - 3,
      buckets
    },
    p2pkConcentration: topP2pkMetrics,
    trackedExchanges: {
      trackedAddressCount: exchanges.length,
      totalTrackedCexErg: Number(toErg(trackedCexTotalNano).toFixed(2)),
      pctOfP2pkSupply: Number(pct(trackedCexTotalNano, p2pkTotalSupplyNano).toFixed(2)),
      byExchange: cexSummary
    },
    sigmaUsdReserveErg: Number(toErg(BigInt(sigmaUsd.reserves)).toFixed(2)),
    top20P2pkDetailed,
    top10ContractsDetailed
  };

  const outPath = process.argv[2] || path.join(__dirname, "..", "docs", "MAINNET-PQ-CENSUS-2026-SNAPSHOT.local.json");
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");

  console.log("\n=== 2026 ERGO MAINNET QUANTUM EXPOSURE CENSUS SUMMARY ===");
  console.log(`Snapshot Height              : #${snapshotHeight} (Node #${nodeInfo.fullHeight}, ${nodeInfo.appVersion})`);
  console.log(`Max Supply                   : ${report.supplyReconciliation.maxSupplyErg.toLocaleString()} ERG`);
  console.log(`Protocol Emission+Reemission : ${report.supplyReconciliation.protocolEmissionTotalErg.toLocaleString()} ERG (Orig=${report.supplyReconciliation.originalEmissionErg.toLocaleString()}, Reem=${report.supplyReconciliation.eip27ReemissionErg.toLocaleString()}, Pay2Reem=${report.supplyReconciliation.eip27PayToReemissionErg.toLocaleString()})`);
  console.log(`Non-Protocol Circulating ERG : ${report.supplyReconciliation.nonProtocolTotalErg.toLocaleString()} ERG`);
  console.log(`  -> Plain P2PK (at rest!)   : ${report.supplyReconciliation.p2pkTotalErg.toLocaleString()} ERG (${report.supplyReconciliation.p2pkShareOfNonProtocolPct}%) across ${ewP2pkCount.toLocaleString()} addresses`);
  console.log(`  -> Non-Protocol Contracts  : ${report.supplyReconciliation.nonProtocolContractsTotalErg.toLocaleString()} ERG (${report.supplyReconciliation.nonProtocolContractsSharePct}%) across ${(ewContractsCount - 3).toLocaleString()} contracts`);
  console.log(`Top 10 P2PK                  : ${topP2pkMetrics.top10.erg.toFixed(0)} ERG (${topP2pkMetrics.top10.pctOfP2pk.toFixed(2)}% of P2PK)`);
  console.log(`Top 20 P2PK                  : ${topP2pkMetrics.top20.erg.toFixed(0)} ERG (${topP2pkMetrics.top20.pctOfP2pk.toFixed(2)}% of P2PK)  [2022: 13,997,363 ERG / 26.2%]`);
  console.log(`Top 100 P2PK                 : ${topP2pkMetrics.top100.erg.toFixed(0)} ERG (${topP2pkMetrics.top100.pctOfP2pk.toFixed(2)}% of P2PK)`);
  console.log(`Top 1,000 P2PK               : ${topP2pkMetrics.top1000.erg.toFixed(0)} ERG (${topP2pkMetrics.top1000.pctOfP2pk.toFixed(2)}% of P2PK)`);
  console.log(`Top ${topP2pk.length} P2PK (in 10k)     : ${topP2pkMetrics.allInTop10k.erg.toFixed(0)} ERG (${topP2pkMetrics.allInTop10k.pctOfP2pk.toFixed(2)}% of P2PK, cutoff=${topP2pkMetrics.allInTop10k.cutoffErg.toFixed(1)} ERG)`);
  console.log(`Tracked CEX Omnibus P2PK     : ${report.trackedExchanges.totalTrackedCexErg.toLocaleString()} ERG (${report.trackedExchanges.pctOfP2pkSupply}% of P2PK) across ${exchanges.length} tracked addrs`);
  console.log(`Saved JSON snapshot to       : ${outPath}`);
}

main().catch(err => {
  console.error("Census failed:", err);
  process.exit(1);
});
