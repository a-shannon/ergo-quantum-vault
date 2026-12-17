#!/usr/bin/env node
/**
 * Ergo Global Post-Quantum Migration Simulator (zero external dependencies).
 *
 * Consumes the archived Block #1,931,740 Ergo Mainnet PQ Exposure Census
 * (`docs/MAINNET-PQ-CENSUS-2026-SNAPSHOT.json`) together with exact mainnet
 * epoch #1,934,336 block ceilings (`ergo-6.0.8.jar`: `maxBlockSize = 1,271,009 B`,
 * `maxBlockCost = 8,001,091`) and measured / projected transaction profiles to
 * answer a concrete protocol question:
 *
 *   How many blocks, days, and ERG fees are required to migrate Ergo's exposed
 *   P2PK supply without paralyzing ordinary Ergo DeFi and transfer traffic?
 *
 * Distinguishes four separate regimes so reviewers never conflate them:
 *   1. Proactive pre-Q-Day migration (`P2PK -> PQ Vault`): spends compact legacy
 *      Schnorr P2PK inputs into `64 B` Layer 0 stubs or `104 B` Layer 2 boxes.
 *   2. Peacetime Layer 1 `0x01` enrollment: optimistic pre-AVL-proof upper bound
 *      capped at Rev 5 `<= 64` registry writes/block (`W_block = 64`; in the
 *      reproducible `regMiner` marker experiment at `26,560` entries [`~26.5k+`],
 *      Rev 5's `24,576 B` Extension framing cap binds below `64` writes/block
 *      [`24,809 B` rejected; `60` writes fit at `23,394 B`], enrollment proof
 *      sizes remain unmeasured, and mandatory `0x05` rent events take priority).
 *   3. Emergency post-arming Q-Day recovery (Layer 1 Lanes 1, 2, optional 3, 4).
 *   4. Post-migration steady-state PQ spending throughput and mixed-traffic
 *      block-capacity headroom (Legacy P2PK vs Layer 0 vs Layer 2 `0xBA` vs
 *      experimental `SHRINCS`).
 *
 * Usage:
 *   node scripts/ergo-pq-migration-simulator.mjs [--markdown | --json]
 *     [--cohort top100|top1000|whales9922|ge10|ge1|all]
 *     [--block-share 0.10|0.25|0.50|1.00]
 *     [--utxos-per-addr 1|2|4|10|20]
 *     [--fee-erg 0.0011]
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

// Exact Ergo Mainnet epoch #1,934,336 consensus parameters (ergo-6.0.8.jar)
export const ERGO_MAINNET_PARAMS = Object.freeze({
  maxBlockSizeBytes: 1_271_009,
  maxBlockCost: 8_001_091,
  blocksPerDay: 720, // ~120s target block time
  blocksPerHour: 30,
  txInitCost: 10_000,
  inputCost: 2_407,
  outputCost: 298,
  tokenAccessCost: 100,
  // Measured on ergo-6.0.8.jar: 1in/2out P2PK Schnorr tx = 253 B, 13,406 cost
  // (10,000 init + 2,407 in + 2*298 out + 403 script/proveDlog)
  legacyP2pk1In2OutBytes: 253,
  legacyP2pk1In2OutCost: 13_406,
  legacyP2pkPerExtraInputBytes: 90, // 32B boxId + 1B proofLen + 56B Schnorr proof + 1B extCount
  legacyP2pkPerExtraInputCost: 2_810, // 2,407 inputCost + 403 proveDlog
  // Output delta when destination is a 64 B Layer 0 stub (+28 B over 36 B P2PK) or 104 B Layer 2 (+68 B)
  layer0StubOutputDeltaBytes: 28,
  layer2NativeOutputDeltaBytes: 68,
  // Layer 1 Rev 5 consensus cap on registry writes per block (tx bytes/cost are modeled estimates; W_block = 64 binds)
  layer1MaxRegistryWritesPerBlock: 64,
  layer1EnrollmentTxBytes: 8_500, // modeled estimate: P2PK input + 7,856 B SLH-DSA PoP + 0x01 sentinel + fee/change
  layer1EnrollmentTxCost: 25_000, // modeled estimate: native PoP verification + legacy P2PK input + AVL insert
  layer1DripPeriodBlocks: 725, // P_drip (720) + W (5)
  maxP2pRelayTxBytes: 98_304, // 96 KiB standard P2P relay cap
});

// Measured & projected steady-state 1in/2out spend profiles (pinned to SECURITY_AUDIT_PACK.md & Layer 2 Draft)
export const STEADY_STATE_PROFILES = Object.freeze([
  {
    id: "legacy-p2pk-schnorr",
    label: "Legacy P2PK Schnorr (Baseline)",
    layer: "Legacy",
    forkRequired: "None",
    quantumSafe: false,
    txBytes: 253,
    nodeCost: 13_406,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; 10,000 init + 2,407 in + 2*298 out + 403 proveDlog)",
    notes: "Broken by Shor; 93.02% of non-protocol ERG exposed at rest.",
  },
  {
    id: "layer0-slhdsa-pure-1in",
    label: "Layer 0 Pure SLH-DSA (64 B stub, 1in/2out)",
    layer: "Layer 0",
    forkRequired: "None (v3 live today)",
    quantumSafe: true,
    txBytes: 9_724,
    nodeCost: 104_400,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; Mainnet PoC #1,935,300)",
    notes: "Stateless NIST FIPS 205; cost-bound; requires off-chain 1,660 B AST backup.",
  },
  {
    id: "layer0-slhdsa-hybrid-mode0",
    label: "Layer 0 Hybrid SLH-DSA Mode 0 (64 B stub, 1in/2out)",
    layer: "Layer 0",
    forkRequired: "None (v3 live today)",
    quantumSafe: true,
    txBytes: 9_919,
    nodeCost: 106_569,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; Mainnet PoC #1,937,559)",
    notes: "Dual SLH-DSA + Schnorr; separate-cold-seed Mode 1 escape; cost-bound.",
  },
  {
    id: "layer0-slhdsa-pure-batch40",
    label: "Layer 0 Pure SLH-DSA Mode 2 Batch (40 UTXOs -> 1)",
    layer: "Layer 0",
    forkRequired: "None (v3 live today)",
    quantumSafe: true,
    txBytes: 76_065,
    nodeCost: 335_146,
    utxosPerTx: 40,
    basis: "Measured (ergo-6.0.8.jar; SECURITY_AUDIT_PACK.md Section 2.7; < 96 KiB relay)",
    notes: "1 SLH-DSA sig covers 40 same-script UTXOs (16 batches/blk = 640 UTXOs/blk).",
  },
  {
    id: "layer2-native-0xba",
    label: "Layer 2 Native 0xBA SLH-DSA (104 B, 1in/2out)",
    layer: "Layer 2",
    forkRequired: "Soft fork (ErgoTree v4)",
    quantumSafe: true,
    txBytes: 8_106,
    nodeCost: 18_036,
    utxosPerTx: 1,
    basis: "Projected (5,033 script + 13,003 fixed; ~250 B tx overhead)",
    notes: "Wire-size-bound (~2.05x tx/blk and ~5.8x lower cost vs Layer 0); zero AST backup.",
  },
  {
    id: "experimental-shrincs-leaf0",
    label: "Experimental Zero-Fork SHRINCS (UXMSS leaf 0)",
    layer: "Research",
    forkRequired: "None (v3 offline gate)",
    quantumSafe: true,
    txBytes: 3_171,
    nodeCost: 28_495,
    utxosPerTx: 1,
    basis: "Measured offline (ergo-6.0.8.jar, 47/47 gate; SECURITY_AUDIT_PACK.md Section 2.8)",
    notes: "Pre-standard stateful-first; requires hardware-qualified monotonic counter.",
  },
  {
    id: "experimental-shrincs-stateless",
    label: "Experimental Zero-Fork SHRINCS (Stateless fallback)",
    layer: "Research",
    forkRequired: "None (v3 offline gate)",
    quantumSafe: true,
    txBytes: 8_400,
    nodeCost: 79_073,
    utxosPerTx: 1,
    basis: "Measured offline (ergo-6.0.8.jar, 47/47 gate; SECURITY_AUDIT_PACK.md Section 2.8)",
    notes: "Used after counter loss/recovery until change rotates to a fresh key.",
  },
]);

export function loadMainnetCensus(snapshotPath = path.join(repoRoot, "docs", "MAINNET-PQ-CENSUS-2026-SNAPSHOT.json")) {
  const raw = JSON.parse(fs.readFileSync(snapshotPath, "utf8"));
  if (!raw?.snapshot?.ergoWatchSyncHeight || !raw?.addressCounts?.totalNonEmptyP2pkAddresses) {
    throw new Error(`Invalid census snapshot JSON at ${snapshotPath}`);
  }
  return raw;
}

export function buildCohorts(census) {
  const totalAddrs = census.addressCounts.totalNonEmptyP2pkAddresses;
  const totalP2pkErg = census.supplyReconciliation.p2pkTotalErg;
  const buckets = new Map(census.addressCounts.buckets.map((b) => [b.minErg, b.p2pkAddresses]));
  return Object.freeze({
    top100: {
      id: "top100",
      label: "Top 100 P2PK Whales",
      addresses: census.p2pkConcentration.top100.count,
      erg: census.p2pkConcentration.top100.erg,
      pctOfP2pk: census.p2pkConcentration.top100.pctOfP2pk,
    },
    top1000: {
      id: "top1000",
      label: "Top 1,000 P2PK Addresses",
      addresses: census.p2pkConcentration.top1000.count,
      erg: census.p2pkConcentration.top1000.erg,
      pctOfP2pk: census.p2pkConcentration.top1000.pctOfP2pk,
    },
    whales9922: {
      id: "whales9922",
      label: "Top 9,922 P2PK (>= 363.73 ERG)",
      addresses: census.p2pkConcentration.allInTop10k.count,
      erg: census.p2pkConcentration.allInTop10k.erg,
      pctOfP2pk: census.p2pkConcentration.allInTop10k.pctOfP2pk,
    },
    ge10: {
      id: "ge10",
      label: "All P2PK >= 10 ERG",
      addresses: buckets.get(10),
      erg: null, // exact sum not separately reported in snapshot buckets (strictly between 96.69% and 100%)
      pctOfP2pk: null,
    },
    ge1: {
      id: "ge1",
      label: "All P2PK >= 1 ERG",
      addresses: buckets.get(1),
      erg: null,
      pctOfP2pk: null,
    },
    all: {
      id: "all",
      label: "All Non-Empty P2PK Addresses",
      addresses: totalAddrs,
      erg: totalP2pkErg,
      pctOfP2pk: 100.0,
    },
  });
}

function assertPositiveFinite(name, val) {
  if (typeof val !== "number" || !Number.isFinite(val) || val <= 0) {
    throw new RangeError(`${name} must be a positive finite number (got ${val})`);
  }
}

function assertBlockShare(share) {
  if (typeof share !== "number" || !Number.isFinite(share) || share <= 0 || share > 1) {
    throw new RangeError(`blockShare must be in (0, 1] (got ${share})`);
  }
}

/**
 * Computes tx/block capacity and binding bottleneck (size vs cost) for one homogeneous
 * transaction profile within a specified fraction `blockShare` of Ergo mainnet block limits.
 */
export function computeBlockCapacity(txBytes, nodeCost, blockShare = 1.0, params = ERGO_MAINNET_PARAMS) {
  assertPositiveFinite("txBytes", txBytes);
  assertPositiveFinite("nodeCost", nodeCost);
  assertBlockShare(blockShare);
  const sizeBudget = Math.floor(params.maxBlockSizeBytes * blockShare);
  const costBudget = Math.floor(params.maxBlockCost * blockShare);
  const maxBySize = Math.floor(sizeBudget / txBytes);
  const maxByCost = Math.floor(costBudget / nodeCost);
  const txPerBlock = Math.min(maxBySize, maxByCost);
  const bottleneck = maxByCost < maxBySize ? "cost" : maxBySize < maxByCost ? "size" : "tied";
  const usedSizePct = (txPerBlock * txBytes * 100) / params.maxBlockSizeBytes;
  const usedCostPct = (txPerBlock * nodeCost * 100) / params.maxBlockCost;
  return {
    txBytes,
    nodeCost,
    blockShare,
    maxBySize,
    maxByCost,
    txPerBlock,
    bottleneck,
    usedSizePct: Number(usedSizePct.toFixed(2)),
    usedCostPct: Number(usedCostPct.toFixed(2)),
    remainingFreeSizePct: Number((100 - usedSizePct).toFixed(2)),
    remainingFreeCostPct: Number((100 - usedCostPct).toFixed(2)),
    txPerDay: txPerBlock * params.blocksPerDay,
    txPerSecond: Number(((txPerBlock * params.blocksPerDay) / 86_400).toFixed(4)),
  };
}

/**
 * Simulates PROACTIVE pre-Q-Day migration (`legacy P2PK -> PQ Vault`).
 *
 * Key eUTXO property: spending legacy P2PK boxes into a Layer 0 (`64 B` stub) or
 * Layer 2 (`104 B` `0xBA`) destination pays only legacy Schnorr input validation
 * (`56 B` proof per input), NOT a `7,856 B` SLH-DSA signature. Multi-UTXO addresses
 * consolidate up to `maxInputsPerTx` legacy boxes per migration transaction.
 */
export function simulateProactiveMigration({
  cohort,
  utxosPerAddress = 1,
  maxInputsPerTx = 40,
  target = "layer0-stub64", // "layer0-stub64" | "layer2-0xba"
  blockShare = 0.25,
  feeErgPerTx = 0.0011,
  params = ERGO_MAINNET_PARAMS,
}) {
  if (!cohort || !Number.isInteger(cohort.addresses) || cohort.addresses <= 0) {
    throw new RangeError("cohort.addresses must be a positive integer");
  }
  if (!Number.isInteger(utxosPerAddress) || utxosPerAddress <= 0) {
    throw new RangeError(`utxosPerAddress must be a positive integer (got ${utxosPerAddress})`);
  }
  if (!Number.isInteger(maxInputsPerTx) || maxInputsPerTx <= 0 || maxInputsPerTx > 100) {
    throw new RangeError(`maxInputsPerTx must be an integer in 1..100 (got ${maxInputsPerTx})`);
  }
  assertBlockShare(blockShare);
  assertPositiveFinite("feeErgPerTx", feeErgPerTx);

  const destDeltaBytes =
    target === "layer0-stub64"
      ? params.layer0StubOutputDeltaBytes
      : target === "layer2-0xba"
        ? params.layer2NativeOutputDeltaBytes
        : (() => {
            throw new RangeError(`Unknown proactive migration target: ${target}`);
          })();

  // Split addresses with > maxInputsPerTx into full chunks + remainder tx
  const fullChunksPerAddr = Math.floor(utxosPerAddress / maxInputsPerTx);
  const remInputs = utxosPerAddress % maxInputsPerTx;
  const txGroups = [];
  if (fullChunksPerAddr > 0) {
    txGroups.push({
      inputs: maxInputsPerTx,
      txCount: cohort.addresses * fullChunksPerAddr,
    });
  }
  if (remInputs > 0) {
    txGroups.push({
      inputs: remInputs,
      txCount: cohort.addresses,
    });
  }

  let totalTxs = 0;
  let totalBlocks = 0;
  let totalBytes = 0;
  let totalCost = 0;
  const breakdown = [];

  for (const g of txGroups) {
    const txBytes =
      params.legacyP2pk1In2OutBytes + destDeltaBytes + (g.inputs - 1) * params.legacyP2pkPerExtraInputBytes;
    const nodeCost = params.legacyP2pk1In2OutCost + (g.inputs - 1) * params.legacyP2pkPerExtraInputCost;
    if (txBytes > params.maxP2pRelayTxBytes) {
      throw new RangeError(`Consolidated tx (${txBytes} B) exceeds 96 KiB P2P relay limit`);
    }
    const cap = computeBlockCapacity(txBytes, nodeCost, blockShare, params);
    if (cap.txPerBlock <= 0) {
      throw new RangeError(
        `blockShare=${blockShare} is too small to fit even 1 tx (txBytes=${txBytes}, nodeCost=${nodeCost})`
      );
    }
    const blocks = Math.ceil(g.txCount / cap.txPerBlock);
    totalTxs += g.txCount;
    totalBlocks += blocks;
    totalBytes += g.txCount * txBytes;
    totalCost += g.txCount * nodeCost;
    breakdown.push({
      inputsPerTx: g.inputs,
      txCount: g.txCount,
      txBytes,
      nodeCost,
      txPerBlock: cap.txPerBlock,
      bottleneck: cap.bottleneck,
      blocks,
      remainingFreeSizePct: cap.remainingFreeSizePct,
      remainingFreeCostPct: cap.remainingFreeCostPct,
    });
  }

  const primary = breakdown[0];
  const minRemainingFreeSizePct = Math.min(...breakdown.map((b) => b.remainingFreeSizePct));
  const minRemainingFreeCostPct = Math.min(...breakdown.map((b) => b.remainingFreeCostPct));
  const { feeNanoPerTx, normalizedFeeErgPerTx } = normalizeExactNanoErgFee("feeErgPerTx", feeErgPerTx);
  const totalFeesNanoBig = BigInt(totalTxs) * feeNanoPerTx;
  const totalFeesNanoErg = totalFeesNanoBig.toString();
  return {
    regime: "proactive-p2pk-to-pq",
    target,
    cohortId: cohort.id,
    cohortLabel: cohort.label,
    addresses: cohort.addresses,
    ergCovered: cohort.erg,
    pctOfP2pk: cohort.pctOfP2pk,
    utxosPerAddress,
    totalUtxos: cohort.addresses * utxosPerAddress,
    totalTxs,
    blockShare,
    txPerBlock: primary.txPerBlock,
    txPerBlockByGroup: breakdown.map((b) => ({ inputsPerTx: b.inputsPerTx, txPerBlock: b.txPerBlock })),
    bottleneck: primary.bottleneck,
    remainingFreeSizePct: minRemainingFreeSizePct,
    remainingFreeCostPct: minRemainingFreeCostPct,
    blocks: totalBlocks,
    hours: Number((totalBlocks / params.blocksPerHour).toFixed(2)),
    days: Number((totalBlocks / params.blocksPerDay).toFixed(2)),
    feeErgPerTx: normalizedFeeErgPerTx,
    totalFeesErg: Number((Number(totalFeesNanoBig) / 1e9).toFixed(4)),
    totalFeesNanoErg,
    totalChainDataMiB: Number((totalBytes / (1024 * 1024)).toFixed(2)),
    totalCostUnits: totalCost,
    breakdown,
  };
}

/**
 * Simulates peacetime Layer 1 `0x01` enrollment as an optimistic pre-AVL-proof upper bound
 * (`<= 64` registry writes/block consensus cap; in the reproducible `regMiner` marker
 * experiment at `26,560` entries [`~26.5k+`], Rev 5's `24,576 B` Extension framing cap
 * binds below `64` writes/block [`24,809 B` rejected; `60` writes fit at `23,394 B`],
 * enrollment proof sizes remain unmeasured, and mandatory `0x05` rent events take priority).
 */
export function simulateLayer1PeacetimeEnrollment({
  cohort,
  blockShare = 0.25,
  feeErgPerTx = 0.002,
  params = ERGO_MAINNET_PARAMS,
}) {
  if (!cohort || !Number.isInteger(cohort.addresses) || cohort.addresses <= 0) {
    throw new RangeError("cohort.addresses must be a positive integer");
  }
  assertBlockShare(blockShare);
  assertPositiveFinite("feeErgPerTx", feeErgPerTx);

  const wireCostCap = computeBlockCapacity(
    params.layer1EnrollmentTxBytes,
    params.layer1EnrollmentTxCost,
    blockShare,
    params
  );
  const registryCap = Math.floor(params.layer1MaxRegistryWritesPerBlock * blockShare);
  const enrollmentsPerBlock = Math.min(wireCostCap.txPerBlock, registryCap);
  if (enrollmentsPerBlock <= 0) {
    throw new RangeError(
      `blockShare=${blockShare} is too small to fit even 1 Layer 1 enrollment write (registryCap=${registryCap}, wireCap=${wireCostCap.txPerBlock})`
    );
  }
  const bottleneck = registryCap <= wireCostCap.txPerBlock ? "registry-64-writes-cap" : wireCostCap.bottleneck;
  const blocks = Math.ceil(cohort.addresses / enrollmentsPerBlock);
  const usedSizePct = Number(((enrollmentsPerBlock * params.layer1EnrollmentTxBytes * 100) / params.maxBlockSizeBytes).toFixed(2));
  const usedCostPct = Number(((enrollmentsPerBlock * params.layer1EnrollmentTxCost * 100) / params.maxBlockCost).toFixed(2));
  const { feeNanoPerTx, normalizedFeeErgPerTx } = normalizeExactNanoErgFee("feeErgPerTx", feeErgPerTx);
  const totalFeesNanoBig = BigInt(cohort.addresses) * feeNanoPerTx;
  const totalFeesNanoErg = totalFeesNanoBig.toString();

  return {
    regime: "layer1-peacetime-0x01-enrollment",
    cohortId: cohort.id,
    cohortLabel: cohort.label,
    addresses: cohort.addresses,
    ergCovered: cohort.erg,
    pctOfP2pk: cohort.pctOfP2pk,
    blockShare,
    enrollmentsPerBlock,
    bottleneck,
    usedSizePct,
    usedCostPct,
    remainingFreeSizePct: Number((100 - usedSizePct).toFixed(2)),
    remainingFreeCostPct: Number((100 - usedCostPct).toFixed(2)),
    blocks,
    hours: Number((blocks / params.blocksPerHour).toFixed(2)),
    days: Number((blocks / params.blocksPerDay).toFixed(2)),
    feeErgPerTx: normalizedFeeErgPerTx,
    totalFeesErg: Number((Number(totalFeesNanoBig) / 1e9).toFixed(4)),
    totalFeesNanoErg,
  };
}

/**
 * Simulates emergency post-arming sweeps (Layer 1 Rev 5 Lanes 1, 2, optional 3, and Lane 4 drip).
 */
export function simulateEmergencyLanes(census, blockShare = 1.0, params = ERGO_MAINNET_PARAMS) {
  assertBlockShare(blockShare);
  const whales = census.p2pkConcentration.allInTop10k.count; // 9,922
  const allP2pk = census.addressCounts.totalNonEmptyP2pkAddresses; // 145,091
  const nonOmnibusWhales = whales - 1; // excluding at least Gate.io omnibus (matches Turnstile dossier)
  const illustrativeSeedEligibleAll = 127_375; // matches TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md

  // Lane 1 (0x01 pre-enrolled): Rev 5 Section 4.1 adds auth records, PQ key + 7,856 B SLH-DSA sig,
  // and registry lookup proofs on top of the legacy spend (> 8,209 B before framing/proofs -> <= 154 tx/blk
  // strict wire upper bound at 100% block). Do NOT substitute ordinary Layer 0/2 spend profiles!
  const lane1MinPayloadBytesNoFraming =
    params.legacyP2pk1In2OutBytes + params.layer2NativeOutputDeltaBytes + 32 + 7_856; // 8,209 B
  const lane1WireUpperBoundTxPerBlock = Math.floor(
    Math.floor(params.maxBlockSizeBytes * blockShare) / lane1MinPayloadBytesNoFraming
  );

  // Lane 2: commit-reveal (commit capped strictly by floor(64 * blockShare); zero-capacity -> null)
  const lane2CommitPerBlock = Math.floor(params.layer1MaxRegistryWritesPerBlock * blockShare);

  // Lane 3: optional EIP-0045 STARK Turnstile (matches TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md wire model)
  // Wire formula: 600 B base + 6 B/chunk + 280 B/key + proofBytes (249,856 B expected / 299,712 B AtMost)
  function turnstileScenario(id, label, addresses, M, proofBytes, assumptionNote) {
    const chunks = Math.ceil(proofBytes / 65_535);
    const txBytes = 600 + 6 * chunks + 280 * M + proofBytes;
    const sizeBudget = Math.floor(params.maxBlockSizeBytes * blockShare);
    const txPerBlock = Math.floor(sizeBudget / txBytes);
    const totalProofs = Math.ceil(addresses / M);
    const blocks = txPerBlock > 0 ? Math.ceil(totalProofs / txPerBlock) : null;
    return {
      id,
      label,
      addresses,
      keysPerProofM: M,
      proofBytes,
      txBytes,
      txPerBlock,
      addressesPerBlock: txPerBlock * M,
      totalTxs: totalProofs,
      blocks,
      hours: blocks !== null ? Number((blocks / params.blocksPerHour).toFixed(2)) : null,
      days: blocks !== null ? Number((blocks / params.blocksPerDay).toFixed(2)) : null,
      assumptionNote,
    };
  }

  // Lane 4: exact Rev 5 declining drip D(v) = min(v, 100 ERG, max(10 ERG, floor(v/100))) per 725 blocks
  function simulateDecliningDrip(boxValueNano) {
    const ONE_ERG = 1_000_000_000n;
    const TEN_ERG = 10n * ONE_ERG;
    const HUNDRED_ERG = 100n * ONE_ERG;
    let remaining = BigInt(boxValueNano);
    let periods = 0;
    while (remaining > 0n) {
      const onePct = remaining / 100n;
      const floorTen = onePct > TEN_ERG ? onePct : TEN_ERG;
      let allow = floorTen < HUNDRED_ERG ? floorTen : HUNDRED_ERG;
      if (allow > remaining) allow = remaining;
      remaining -= allow;
      periods += 1;
    }
    const blocks = periods * params.layer1DripPeriodBlocks;
    return {
      periods,
      blocks,
      years: Number((blocks / (params.blocksPerDay * 365.25)).toFixed(1)),
    };
  }

  const gateMaxBoxNano = BigInt(Math.round(census.top20P2pkDetailed[0].maxSingleBoxErg * 1e9));
  const gateDrip = simulateDecliningDrip(gateMaxBoxNano);

  // Convex KuCoin Rank #2 ceiling: sum D(v_i) <= 10*N + 0.009*V_total (for N=1,835 boxes, V=2,473,149.6191 ERG)
  const kucoinRank2Erg = census.top20P2pkDetailed[1].erg;
  const kucoinRank2Boxes = 1_835; // archived ErgoWatch total box count (MAINNET-PQ-EXPOSURE-CENSUS-2026.md)
  const kucoinConvexCeilingErg = Number((10 * kucoinRank2Boxes + 0.009 * kucoinRank2Erg).toFixed(2));
  const kucoinConvexCeilingPct = Number(((kucoinConvexCeilingErg * 100) / kucoinRank2Erg).toFixed(2));

  return {
    blockShare,
    lane1PreEnrolledStatus: {
      dedicatedProfileAvailable: false,
      minPayloadBytesBeforeFramingAndProofs: lane1MinPayloadBytesNoFraming,
      strictWireCeilingTxPerBlock: lane1WireUpperBoundTxPerBlock,
      note: "Rev 5 Section 4.1 adds authorization records, credentials, and registry proofs (> 8,209 B before framing/proofs; <= 154 tx/blk ceiling at 100% block). Dedicated Lane 1 throughput awaits the Layer 1 node prototype.",
    },
    lane2CommitRevealFloor: {
      commitsPerBlock: lane2CommitPerBlock,
      whalesMinCommitBlocks: lane2CommitPerBlock > 0 ? Math.ceil(whales / lane2CommitPerBlock) : null,
      whalesMinCommitHours:
        lane2CommitPerBlock > 0 ? Number((Math.ceil(whales / lane2CommitPerBlock) / params.blocksPerHour).toFixed(2)) : null,
      allP2pkMinCommitBlocks: lane2CommitPerBlock > 0 ? Math.ceil(allP2pk / lane2CommitPerBlock) : null,
      allP2pkMinCommitDays:
        lane2CommitPerBlock > 0 ? Number((Math.ceil(allP2pk / lane2CommitPerBlock) / params.blocksPerDay).toFixed(2)) : null,
      note: "Excludes mandatory commit-to-reveal wait window and separate reveal transactions; null when blockShare permits 0 commits/block.",
    },
    lane3OptionalStarkTurnstile: [
      turnstileScenario(
        "whales-m1",
        "9,921 non-omnibus whale upper bound (M=1, expected 244 KiB)",
        nonOmnibusWhales,
        1,
        249_856,
        "Upper bound subtracting Gate.io omnibus; wire-only projection excluding extra proof overhead; Lane 3 disabled until EIP-0045 Part II ZK+QROM."
      ),
      turnstileScenario(
        "whales-m16",
        "9,921 non-omnibus whale upper bound (M=16, expected 244 KiB)",
        nonOmnibusWhales,
        16,
        249_856,
        "Upper bound subtracting Gate.io omnibus; M=16 requires common seeds across batched addresses; wire-only projection."
      ),
      turnstileScenario(
        "all-seed-m32",
        "127,375 illustrative seed-eligible (M=32, expected 244 KiB)",
        illustrativeSeedEligibleAll,
        32,
        249_856,
        "Illustrative value-share projection (not proven seed eligibility); M=32 requires common seeds; wire-only."
      ),
      turnstileScenario(
        "all-seed-m64-atmost",
        "127,375 illustrative seed-eligible (M=64, AtMost 292.7 KiB)",
        illustrativeSeedEligibleAll,
        64,
        299_712,
        "Illustrative value-share projection (not proven seed eligibility); M=64 requires common seeds; wire-only."
      ),
    ],
    lane4DecliningDrip: {
      gateLargestBoxErg: census.top20P2pkDetailed[0].maxSingleBoxErg,
      gatePeriods: gateDrip.periods,
      gateBlocks: gateDrip.blocks,
      gateYears: gateDrip.years,
      kucoinRank2Erg,
      kucoinRank2ReportedBoxes: kucoinRank2Boxes,
      kucoinFirstPeriodConvexCeilingErg: kucoinConvexCeilingErg,
      kucoinFirstPeriodConvexCeilingPct: kucoinConvexCeilingPct,
    },
  };
}

function normalizeExactNanoErgFee(name, feeErg) {
  assertPositiveFinite(name, feeErg);
  const rounded = Math.round(feeErg * 1e9);
  if (!Number.isSafeInteger(rounded) || rounded <= 0 || rounded / 1e9 !== feeErg) {
    throw new RangeError(`${name} must represent a positive whole number of nanoERG (got ${feeErg})`);
  }
  return { feeNanoPerTx: BigInt(rounded), normalizedFeeErgPerTx: rounded / 1e9 };
}

export function buildFullSimulationReport(options = {}) {
  const census = loadMainnetCensus(options.snapshotPath);
  const cohorts = buildCohorts(census);
  const { normalizedFeeErgPerTx: feeErgPerTx } = normalizeExactNanoErgFee("feeErg", options.feeErg ?? 0.0011);

  const proactiveMatrix = [];
  for (const cohortKey of ["top100", "top1000", "whales9922", "all"]) {
    for (const blockShare of [0.1, 0.25, 0.5, 1.0]) {
      for (const utxosPerAddress of [1, 4]) {
        proactiveMatrix.push(
          simulateProactiveMigration({
            cohort: cohorts[cohortKey],
            utxosPerAddress,
            target: "layer0-stub64",
            blockShare,
            feeErgPerTx,
          })
        );
      }
    }
  }

  const enrollmentMatrix = [];
  for (const cohortKey of ["whales9922", "all"]) {
    for (const blockShare of [0.25, 0.5, 1.0]) {
      enrollmentMatrix.push(
        simulateLayer1PeacetimeEnrollment({
          cohort: cohorts[cohortKey],
          blockShare,
          feeErgPerTx: 0.002,
        })
      );
    }
  }

  const steadyState = STEADY_STATE_PROFILES.map((p) => {
    const cap100 = computeBlockCapacity(p.txBytes, p.nodeCost, 1.0);
    const cap25 = computeBlockCapacity(p.txBytes, p.nodeCost, 0.25);
    return {
      ...p,
      at100PctBlock: cap100,
      at25PctBlock: cap25,
      utxosPerBlockAt100Pct: cap100.txPerBlock * p.utxosPerTx,
    };
  });

  const emergencyAt100 = simulateEmergencyLanes(census, 1.0);
  const emergencyAt50 = simulateEmergencyLanes(census, 0.5);

  return {
    format: "ergo-pq-migration-simulation/v1",
    censusHeight: census.snapshot.ergoWatchSyncHeight,
    censusUtc: census.generatedAtUtc,
    censusBlockId: census.snapshot.blockIdAtSnapshotHeight,
    feeErgPerTx,
    mainnetParams: ERGO_MAINNET_PARAMS,
    cohorts,
    proactiveMatrix,
    enrollmentMatrix,
    steadyState,
    emergency: {
      at100PctBlock: emergencyAt100,
      at50PctBlock: emergencyAt50,
    },
  };
}

export function formatMarkdownReport(report) {
  const lines = [];
  lines.push(`# Ergo Mainnet Post-Quantum Migration Simulation (Census Block #${report.censusHeight.toLocaleString("en-US")})`);
  lines.push("");
  lines.push(
    `- **Census Snapshot:** \`${report.censusUtc}\` (\`blockId = ${report.censusBlockId.slice(0, 16)}...\`), \`${report.cohorts.all.addresses.toLocaleString("en-US")}\` non-empty P2PK addresses holding \`${report.cohorts.all.erg.toLocaleString("en-US", { maximumFractionDigits: 2 })} ERG\` (\`93.02%\` of non-protocol circulating ERG).`
  );
  lines.push(
    `- **Block Ceilings (\`ergo-6.0.8.jar\` epoch \`#1,934,336\`):** \`maxBlockSize = ${report.mainnetParams.maxBlockSizeBytes.toLocaleString("en-US")} B\`, \`maxBlockCost = ${report.mainnetParams.maxBlockCost.toLocaleString("en-US")}\`, \`720\` blocks/day (\`~2 min/block\`).`
  );
  lines.push("");
  lines.push("## 1. Proactive Pre-Q-Day Migration (`Legacy P2PK -> Layer 0 64 B Stub` or `Layer 2 104 B`)");
  lines.push("");
  lines.push(
    "Hypothetical homogeneous UTXO-per-address capacity scenarios spending **legacy Schnorr P2PK inputs** (`56 B` proof, not `7,856 B` SLH-DSA). Note: the archived census top 20 addresses alone hold `>= 402` boxes, so the `1` UTXO/addr rows are lower-bound baselines; check `4+` UTXOs/addr for multi-box consolidation:"
  );
  lines.push("");
  lines.push(`| Cohort | Block Share | UTXOs/Addr | Tx/Blk (Min Free Cost %) | Blocks | Time | Est. Fees (\`${report.feeErgPerTx} ERG/tx\`) |`);
  lines.push("| :--- | :---: | :---: | :---: | ---: | ---: | ---: |");
  const pick = report.proactiveMatrix.filter(
    (r) =>
      (r.cohortId === "top1000" && r.blockShare === 0.1 && r.utxosPerAddress === 1) ||
      (r.cohortId === "whales9922" && [0.1, 0.25].includes(r.blockShare)) ||
      (r.cohortId === "all" && [0.1, 0.25, 0.5].includes(r.blockShare))
  );
  for (const r of pick) {
    const timeStr = r.days < 1 ? `${r.hours} h` : `${r.days} days`;
    lines.push(
      `| ${r.cohortLabel} | ${Math.round(r.blockShare * 100)}% | ${r.utxosPerAddress} | ${r.txPerBlock} (${r.remainingFreeCostPct}% free) | ${r.blocks.toLocaleString("en-US")} | ${timeStr} | ${r.totalFeesErg.toFixed(2)} ERG |`
    );
  }
  lines.push("");
  lines.push("## 2. Peacetime Layer 1 `0x01` Enrollment (Optimistic Pre-AVL-Proof Upper Bound, `<= 64` Writes/Block Cap)");
  lines.push("");
  lines.push(
    "Optimistic pre-AVL-proof upper bound assuming `W_block = 64` writes/block are available for optional `0x01` enrollments. In the reproducible `regMiner` marker experiment at `26,560` entries (`~26.5k+`), Rev 5's `24,576 B` Layer 1 Extension framing cap binds below `64` writes/block (`24,809 B` rejected; `60` writes fit at `23,394 B`; `0x01` enrollment proof sizes remain unmeasured), and mandatory `0x05` statutory rent events take priority."
  );
  lines.push("");
  lines.push("| Cohort | Registry Share | Optimistic Upper Bound (Writes/Blk) | Blocks | Time | Est. Fees (`0.002 ERG/tx`) |");
  lines.push("| :--- | :---: | :---: | ---: | ---: | ---: |");
  for (const r of report.enrollmentMatrix) {
    const timeStr = r.days < 1 ? `${r.hours} h` : `${r.days} days`;
    lines.push(
      `| ${r.cohortLabel} | ${Math.round(r.blockShare * 100)}% | ${r.enrollmentsPerBlock} (${r.bottleneck}) | ${r.blocks.toLocaleString("en-US")} | ${timeStr} | ${r.totalFeesErg.toFixed(2)} ERG |`
    );
  }
  lines.push("");
  lines.push("## 3. Post-Migration Steady-State Spending Capacity (Why Layer 2 `0xBA` Matters After Migration)");
  lines.push("");
  lines.push("| Profile | Tx Bytes | Node Cost | Max Tx/Blk (100%) | Bottleneck | Tx/Day (25% Share) | Free Cost % @ 25% |");
  lines.push("| :--- | ---: | ---: | ---: | :---: | ---: | ---: |");
  for (const s of report.steadyState) {
    lines.push(
      `| ${s.label} | ${s.txBytes.toLocaleString("en-US")} B | ${s.nodeCost.toLocaleString("en-US")} | ${s.at100PctBlock.txPerBlock} | ${s.at100PctBlock.bottleneck} | ${s.at25PctBlock.txPerDay.toLocaleString("en-US")} | ${s.at25PctBlock.remainingFreeCostPct}% |`
    );
  }
  lines.push("");
  lines.push("## 4. Emergency Post-Arming Recovery (Q-Day Without Proactive Migration)");
  lines.push("");
  const e100 = report.emergency.at100PctBlock;
  lines.push(
    `- **Lane 1 (\`0x01\` pre-enrolled):** Dedicated Rev 5 Section 4.1 wire/cost profiles await the Layer 1 node prototype (even before framing and registry proofs, payload exceeds \`${e100.lane1PreEnrolledStatus.minPayloadBytesBeforeFramingAndProofs.toLocaleString("en-US")} B\`, giving a strict \`<= ${e100.lane1PreEnrolledStatus.strictWireCeilingTxPerBlock}\` tx/blk wire ceiling at 100% block; do not substitute ordinary Layer 0/2 spend profiles).`
  );
  lines.push(
    `- **Lane 2 (Unenrolled BIP39 commit-reveal floor, 100% cap):** \`>= ${e100.lane2CommitRevealFloor.whalesMinCommitBlocks}\` blks (\`${e100.lane2CommitRevealFloor.whalesMinCommitHours} h\`) for \`9,922\` whales; \`>= ${e100.lane2CommitRevealFloor.allP2pkMinCommitBlocks}\` blks (\`${e100.lane2CommitRevealFloor.allP2pkMinCommitDays} days\`) for all \`145,091\` addresses (commits only).`
  );
  lines.push(
    `- **Lane 3 (Optional disabled \`EIP-0045\` STARK Turnstile, wire-only conditional projection at 100% block; batching requires common seeds):** \`9,921\` non-omnibus whale upper bound in \`${e100.lane3OptionalStarkTurnstile[0].blocks}\` blks (\`${e100.lane3OptionalStarkTurnstile[0].hours} h\`) at \`M = 1\` vs \`${e100.lane3OptionalStarkTurnstile[1].blocks}\` blks (\`${e100.lane3OptionalStarkTurnstile[1].hours} h\`) at \`M = 16\`; \`127,375\` illustrative value-share seed-eligible count in \`${e100.lane3OptionalStarkTurnstile[2].blocks}\` blks (\`${e100.lane3OptionalStarkTurnstile[2].hours} h\`) at \`M = 32\` or \`${e100.lane3OptionalStarkTurnstile[3].blocks}\` blks (\`${e100.lane3OptionalStarkTurnstile[3].hours} h\`) at \`M = 64\` \`AtMost\`.`
  );
  lines.push(
    `- **Lane 4 (Unenrolled CEX omnibus declining drip \`D(v)\`):** \`Gate.io\` largest box (\`${e100.lane4DecliningDrip.gateLargestBoxErg.toLocaleString("en-US")} ERG\`) takes **\`${e100.lane4DecliningDrip.gatePeriods.toLocaleString("en-US")}\` periods (\`~${e100.lane4DecliningDrip.gateYears} years\`)**; \`KuCoin\` Rank #2 convex first-period ceiling is **\`<= ${e100.lane4DecliningDrip.kucoinFirstPeriodConvexCeilingErg.toLocaleString("en-US")} ERG\` (\`${e100.lane4DecliningDrip.kucoinFirstPeriodConvexCeilingPct}%\`)**.`
  );
  return lines.join("\n");
}

function parseCliArgs(argv) {
  const opts = {
    help: false,
    json: false,
    markdown: false,
    cohort: null,
    target: "layer0-stub64",
    blockShare: null,
    utxosPerAddr: null,
    feeErg: 0.0011,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") {
      opts.help = true;
    } else if (a === "--json") {
      opts.json = true;
    } else if (a === "--markdown") {
      opts.markdown = true;
    } else if (a === "--cohort" || a === "--target" || a === "--block-share" || a === "--utxos-per-addr" || a === "--fee-erg") {
      if (i + 1 >= argv.length) throw new RangeError(`Missing value for ${a}`);
      const val = argv[++i];
      if (a === "--cohort") opts.cohort = val;
      else if (a === "--target") opts.target = val;
      else if (a === "--block-share") opts.blockShare = Number(val);
      else if (a === "--utxos-per-addr") opts.utxosPerAddr = Number(val);
      else if (a === "--fee-erg") opts.feeErg = Number(val);
    } else {
      throw new RangeError(`Unknown CLI option: ${a}`);
    }
  }
  return opts;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(
      "Usage: node scripts/ergo-pq-migration-simulator.mjs [--markdown | --json] [--cohort top100|top1000|whales9922|ge10|ge1|all] [--target layer0-stub64|layer2-0xba] [--block-share 0.10] [--utxos-per-addr 1] [--fee-erg 0.0011]"
    );
    process.exit(0);
  }
  if (opts.cohort || opts.blockShare !== null || opts.utxosPerAddr !== null || opts.target !== "layer0-stub64") {
    const census = loadMainnetCensus();
    const cohorts = buildCohorts(census);
    const cohort = cohorts[opts.cohort || "whales9922"];
    if (!cohort) {
      throw new RangeError(`Unknown cohort '${opts.cohort}'. Expected one of: ${Object.keys(cohorts).join(", ")}`);
    }
    const result = simulateProactiveMigration({
      cohort,
      utxosPerAddress: opts.utxosPerAddr ?? 1,
      target: opts.target,
      blockShare: opts.blockShare ?? 0.25,
      feeErgPerTx: opts.feeErg,
    });
    console.log(JSON.stringify(result, null, 2));
  } else {
    const report = buildFullSimulationReport({ feeErg: opts.feeErg });
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatMarkdownReport(report));
    }
  }
}
