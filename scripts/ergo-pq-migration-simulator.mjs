#!/usr/bin/env node
/**
 * Ergo Global Post-Quantum Migration Simulator (zero external dependencies).
 *
 * Consumes the archived Block #1,931,740 Ergo Mainnet PQ Exposure Census
 * (`docs/MAINNET-PQ-CENSUS-2026-SNAPSHOT.json`) together with exact mainnet
 * epoch #1,934,336 block ceilings (`ergo-6.0.8.jar`: `maxBlockSize = 1,271,009 B`,
 * `maxBlockCost = 8,001,091`; steady-state capacity is also reported after the reference miner's
 * `500,000` cost reserve, `7,501,091`) and measured / projected transaction profiles to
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
 *      [`24,809 B` rejected; `60` writes fit at `23,394 B`], and mandatory `0x05`
 *      rent events take priority). The measured `reg01` (`48 B`) saturation curve
 *      adds a selected-batch reference at `145,091` entries: `64` writes first
 *      breach `24,576 B` at `13,520` entries (`20` full batches still fit later),
 *      and at `145,091` entries `W_max = 46` on the primary batch (`45..48` across
 *      alternative empty-`regMiner` batches; `31` with `1,000` markers, `24` with
 *      `26,560` markers).
 *   3. Emergency post-arming Q-Day recovery (Layer 1 Lanes 1, 2, optional 3, 4).
 *   4. Post-migration steady-state PQ spending throughput and mixed-traffic
 *      block-capacity headroom (Legacy P2PK vs Layer 0 vs Layer 2 `0xBA` vs
 *      experimental `SHRINCS` vs promoted zero-fork `W_v2` / Variant B / Airlock /
 *      Wave 4 `W_1shot-C` / `W_Kshot-C` / Burn-On-Expire / Wave 5 Zero-Copy
 *      `W_1shot-C` / `W_Kshot-C` / Pareto `w=16 S=352` / `W_v2-C` / Mode J3),
 *      including the exact `CandidateGenerator` full-block law (fee + emission txs).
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
  // ergo-6.0.8.jar CandidateGenerator.scala:750-769: the reference miner assembles block candidates against
  // maxBlockCost - safeGap (safeGap = 500,000 once maxBlockCost >= 5,000,000). The emission and fee
  // transactions draw on the same reduced budget. Miner assembly policy, not a consensus validity rule.
  candidateGeneratorCostReserve: 500_000,
  effectiveBlockCostAfterReserve: 7_501_091, // 8,001,091 - 500,000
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
  // Measured on unmodified ergo-6.0.8.jar (CandidateGenerator.collectTxs + ErgoState.execTransactions, epoch #1,934,336
  // parameters, block height 1,934,400; candidate-block-assembly-608.log). The miner fee-collection tx costs
  // 10,298 + 2,496 * k for k collected fee boxes (one fee box per user tx); the EIP-27 emission tx costs 14,059 (424 B).
  // Closed form, exact against collectTxs on every fixed-cost profile:
  //   N max = floor((maxBlockCost - reserve - 1 - 10,298 - 14,059) / (nodeCost + 2,496)) (plain P2PK 13,406 -> 470).
  collectFeesBaseCost: 10_298,
  collectFeesPerTxCost: 2_496,
  collectEmissionCost: 14_059,
  collectEmissionTxBytes: 424,
  // Per-transaction node limit: mainnet.conf overrides the application.conf fallback (both read from the jar)
  maxTransactionCostMainnet: 4_900_000, // effective Mainnet default (mainnet.conf)
  maxTransactionCostBaseDefault: 1_000_000, // application.conf base fallback
  // Parameters.updateParams: an approved vote (> 512 of 1,024 headers) moves maxBlockCost / maxBlockSize by
  // floor(current / 100) per epoch; 70 consecutive approved epochs (71,680 blocks, ~99.6 days) double maxBlockCost.
  paramVotingStepPct: 1,
  paramVotingEpochBlocks: 1_024,
  paramVotingDoubleEpochs: 70,
  // reg01 (0x01, 48 B Entry01) AVL+ saturation on ergo-6.0.8.jar BatchAVLProver (reg01-saturation-145k-608.log):
  // with 145,091 entries and an empty regMiner, the 24,576 B Layer 1 Extension cap admits W_max = 46 writes/block
  // (31 with 1,000 regMiner 0x05 markers; 24 with 26,560 markers); the first 64-write block over the cap
  // occurs at 13,520 entries.
  reg01MaxWritesAt145kEmptyRegMiner: 46,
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
    basis: "Measured (ergo-6.0.8.jar 1in/2out fixture; live Mainnet PoC #1,935,300 was a 2-UTXO batch at 11,423 B)",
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
    basis: "Measured (ergo-6.0.8.jar 1in/2out fixture; live Mainnet PoC #1,937,559 measured 9,917 B)",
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
  // Promoted zero-fork shortcuts (ergo.quantum.ZeroForkPqShortcuts), measured on unmodified ergo-6.0.8.jar through
  // parse -> roundtrip -> statelessValidity -> statefulValidity (promoted-hardened-608.log, 126/126 cases passed)
  {
    id: "layer0-p2mr-v2-leaf0",
    label: "Layer 0 W_v2 Single-Copy P2MR-PQ (Peacetime Leaf 0, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 364,
    nodeCost: 14_524,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; promoted-hardened-608.log A_mode10_peacetime_addr0)",
    notes: "0 B EC key at rest; unlinkable per-address L_Q at rest (L_Q(0) != L_Q(1)); SLH-DSA only on the crisis path.",
  },
  {
    id: "layer0-slhdsa-variant-b-hoisted",
    label: "Layer 0 Variant B Hoisted SLH-DSA (64 B stub, 1in/2out, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 9_760,
    nodeCost: 83_536,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; promoted-hardened-608.log A01_stub_variantB1696)",
    notes: "1,696 B hoisted verifier AST; -20,864 cost vs the frozen 1,660 B AST (104,400).",
  },
  {
    id: "layer0-p2mr-v2-crossaddr-batch",
    label: "Layer 0 W_v2 Cross-Address Sweep (260 addrs, <= 1M cost, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 39_202,
    nodeCost: 998_409,
    utxosPerTx: 260,
    basis: "Measured (ergo-6.0.8.jar; promoted-hardened-608.log W_v2 portable 1M exact max N=260, default var(7) = d10100 followers)",
    notes: "1 SLH-DSA sig sweeps 260 distinct HD addresses (unlinkable at rest; joint sweep links them on chain) under the 1,000,000 base cost with the portable 3 B sigmaProp(false) var(7) filler; 783 fit under 96 KiB / 4.9M Mainnet cost.",
  },
  {
    id: "layer0-quantum-airlock-solo",
    label: "Layer 0 Quantum Airlock Solo Evacuation (offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 635,
    nodeCost: 15_348,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar; promoted-hardened-608.log C_solo_erg_only)",
    notes: "0 SLH-DSA sig during the crisis; watchtower push to the owner's own Pure PQ vault.",
  },
  // Wave 4 zero-fork profiles (W_1shot-C, W_Kshot-C, Burn-On-Expire), measured on unmodified ergo-6.0.8.jar
  // + sigma-rust@e8689340 (wave4-promoted-608.log fe928868; wave4-burn-and-zerojoin-608.log be27b3b6)
  {
    id: "layer0-w1shot-c-p2mr",
    label: "Layer 0 W_1shot-C Blake2b 528 B (138 B P2MR, S=320, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 1_365,
    nodeCost: 19_866,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar + sigma-rust@e8689340; wave4-promoted-608.log fe928868; 334 assembled CandGen tx/blk)",
    notes: "0 B EC key at rest; 528 B R*-folded WOTS+C Leaf 0 + Variant C SLH-DSA Leaf 1 fallback; requires strict local burn-before-sign discipline; 334 real CandGen tx/blk (356 at 0 res).",
  },
  {
    id: "layer0-w1shot-c-inline",
    label: "Layer 0 W_1shot-C Blake2b 528 B (Inline P2S, S=320, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 729,
    nodeCost: 18_188,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar + sigma-rust@e8689340; wave4-promoted-608.log fe928868; 361 assembled CandGen tx/blk)",
    notes: "Inline 668 B P2S (711 B resting box, < 1,717 B ergo#2251); 0 B AST on spend wire; 361 real CandGen tx/blk (385 at 0 res).",
  },
  {
    id: "layer0-wkshot-c-h10-p2mr",
    label: "Layer 0 Zero-Fork SHRINCS W_Kshot-C h=10 (1,024 spends, 138 B P2MR, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 1_726,
    nodeCost: 20_761,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar + sigma-rust@e8689340; wave4-promoted-608.log fe928868; 321 assembled CandGen tx/blk)",
    notes: "1,024 fast reusable-address PQ spends (21.8 ms h=10 keygen, promoted wave4-promoted-608 timing) + Variant C SLH-DSA Leaf 1 stateless fallback; requires monotonic NV state; 321 real CandGen tx/blk (342 at 0 res).",
  },
  {
    id: "layer0-burn-on-expire-reveal",
    label: "Layer 0 Burn-On-Expire Reveal (32 B witness, 138 B P2MR, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 883,
    nodeCost: 14_727,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar + sigma-rust@e8689340 102/102; wave4-burn-and-zerojoin-608.log be27b3b6; 434 assembled CandGen tx/blk)",
    notes: "2-phase bonded commit-reveal (k=30 maturity, T_expire=2,160 irreversible burn to 64 B V_slhdsa_only, B_grief=max(20 ERG, 1%)); 434 real CandGen reveals/blk (467 inline).",
  },
  // Wave 5 zero-fork Zero-Copy WOTS+C and Pareto profiles, measured on unmodified ergo-6.0.8.jar
  // (epoch #1,934,336; wave5-wv2c-pareto-608.log SHA-256 6512481a)
  {
    id: "layer0-w1shot-c-p2mr-zerocopy",
    label: "Layer 0 Zero-Copy W_1shot-C (138 B P2MR, 528 B Blake2b WOTS+C S=320, 1in/2out, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 1_304,
    nodeCost: 17_856,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar, epoch #1,934,336; wave5-wv2c-pareto-608.log 6512481a; 367 assembled CandGen tx/blk)",
    notes: "0 B EC key at rest; Zero-Copy 528 B Blake2b WOTS+C S=320 Leaf 0 + Variant C SLH-DSA Leaf 1 fallback; 367 real CandGen tx/blk (500k res) / 391 tx/blk (0 res).",
  },
  {
    id: "layer0-w1shot-c-inline-zerocopy",
    label: "Layer 0 Zero-Copy W_1shot-C (Direct Inline P2S, 528 B Blake2b WOTS+C S=320, 1in/2out, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 729,
    nodeCost: 16_237,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar, epoch #1,934,336; wave5-wv2c-pareto-608.log 6512481a; 399 assembled CandGen tx/blk)",
    notes: "Direct Inline P2S Zero-Copy 528 B Blake2b WOTS+C S=320; 0 B AST on spend wire; 399 real CandGen tx/blk (500k res) / 425 tx/blk (0 res).",
  },
  {
    id: "layer0-wkshot-c-h10-p2mr-zerocopy",
    label: "Layer 0 Zero-Copy W_Kshot-C h=10 (1,024 spends, 138 B P2MR, 1in/2out, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 1_674,
    nodeCost: 18_823,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar, epoch #1,934,336; wave5-wv2c-pareto-608.log 6512481a; 350 assembled CandGen tx/blk)",
    notes: "Zero-Copy 1,024 fast reusable-address PQ spends (138 B P2MR) + Variant C SLH-DSA Leaf 1 fallback; requires monotonic NV state; 350 real CandGen tx/blk (500k res) / 374 tx/blk (0 res).",
  },
  {
    id: "layer0-w1shot-c-w16-352-inline-zerocopy",
    label: "Layer 0 Zero-Copy W_1shot-C Pareto w=16 S=352 (Direct Inline P2S, 528 B, 128 hashes, ~204 ms med sign, 1in/2out, offline-tested, unaudited)",
    layer: "Layer 0",
    forkRequired: "None (v3 offline-tested, unaudited)",
    quantumSafe: true,
    txBytes: 729,
    nodeCost: 15_837,
    utxosPerTx: 1,
    basis: "Measured (ergo-6.0.8.jar, epoch #1,934,336; wave5-wv2c-pareto-608.log 6512481a; 407 assembled CandGen tx/blk)",
    notes: "Direct Inline P2S Zero-Copy Pareto w=16 S=352 (528 B sig, 128 hashes, ~204 ms med sign); 407 real CandGen tx/blk at 500k res (86.6% of classical 470 P2PK) / 435 tx/blk at 0 res.",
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
 *
 * `txPerBlock`, `maxByCost` and `bottleneck` use the full consensus `maxBlockCost` (what a valid block
 * may contain). `effectiveTxPerBlockAfterReserve` applies the reference miner's
 * `candidateGeneratorCostReserve` (`CandidateGenerator.scala:750-769`) before the cost division: it is the
 * upper bound for blocks assembled by unmodified `ergo-6.0.8.jar` miners, before the emission and fee
 * transactions take their part of that budget.
 *
 * `effectiveCandidateTxPerBlock` is the full real `CandidateGenerator.collectTxs` result: the reserved budget
 * also pays the emission tx (`14,059`) and the fee-collection tx (`10,298 + 2,496` per user tx), and
 * `correctLimits` is strict (`total < limit`, hence the `- 1`). It is computed for a full block and then scaled by
 * `blockShare` (plain P2PK `13,406` at `blockShare = 1.0` -> `470`, equal to the measured collectTxs result).
 * The size side subtracts the `424 B` emission tx and the strict `- 1`; fee-tx bytes are not modeled there.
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
  const costReserve = params.candidateGeneratorCostReserve ?? 0;
  const maxByCostAfterReserve = Math.floor(((params.maxBlockCost - costReserve) * blockShare) / nodeCost);
  const effectiveTxPerBlockAfterReserve = Math.min(maxBySize, maxByCostAfterReserve);
  const bottleneckAfterReserve =
    maxByCostAfterReserve < maxBySize ? "cost" : maxBySize < maxByCostAfterReserve ? "size" : "tied";
  const fullCandByCost = Math.max(
    0,
    Math.floor(
      (params.maxBlockCost - costReserve - 1 - (params.collectFeesBaseCost ?? 0) - (params.collectEmissionCost ?? 0)) /
        (nodeCost + (params.collectFeesPerTxCost ?? 0))
    )
  );
  const fullCandBySize = Math.max(
    0,
    Math.floor((params.maxBlockSizeBytes - 1 - (params.collectEmissionTxBytes ?? 0)) / txBytes)
  );
  const effectiveCandidateTxPerBlock = Math.floor(Math.min(fullCandByCost, fullCandBySize) * blockShare);
  const bottleneckCandidate =
    fullCandByCost < fullCandBySize ? "cost" : fullCandBySize < fullCandByCost ? "size" : "tied";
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
    maxByCostAfterReserve,
    effectiveTxPerBlockAfterReserve,
    bottleneckAfterReserve,
    fullCandByCost,
    fullCandBySize,
    effectiveCandidateTxPerBlock,
    bottleneckCandidate,
    usedSizePct: Number(usedSizePct.toFixed(2)),
    usedCostPct: Number(usedCostPct.toFixed(2)),
    remainingFreeSizePct: Number((100 - usedSizePct).toFixed(2)),
    remainingFreeCostPct: Number((100 - usedCostPct).toFixed(2)),
    txPerDay: txPerBlock * params.blocksPerDay,
    txPerSecond: Number(((txPerBlock * params.blocksPerDay) / 86_400).toFixed(4)),
  };
}

/**
 * Dynamic parameter-voting envelope (`Parameters.updateParams`, `ergo-6.0.8.jar`): every consecutive approved
 * epoch raises `maxBlockCost` by `floor(current * paramVotingStepPct / 100)`. Returns the epochs, blocks and days
 * needed to reach `+10%` and `2x`, showing that voting is a pre-positioning tool rather than a crisis lever.
 */
export function simulateParamVotingEnvelope(params = ERGO_MAINNET_PARAMS) {
  function epochsToReach(target) {
    let value = params.maxBlockCost;
    let epochs = 0;
    while (value < target) {
      value += Math.max(1, Math.floor((value * params.paramVotingStepPct) / 100));
      epochs += 1;
    }
    const blocks = epochs * params.paramVotingEpochBlocks;
    return { epochs, blocks, days: Number((blocks / params.blocksPerDay).toFixed(1)), valueReached: value };
  }
  return {
    stepPct: params.paramVotingStepPct,
    epochBlocks: params.paramVotingEpochBlocks,
    plus10Pct: epochsToReach(Math.ceil(params.maxBlockCost * 1.1)),
    double: epochsToReach(params.maxBlockCost * 2),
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
 * and mandatory `0x05` rent events take priority).
 *
 * Measured `reg01` (`48 B` Entry01) saturation curve on `ergo-6.0.8.jar` `BatchAVLProver`: a `64`-write block
 * first breaches the `24,576 B` Layer 1 cap at `13,520` entries (`20` full batches still fit later); at
 * `145,091` entries with an empty `regMiner`, the primary selected batch gives `W_max = 46` writes/block
 * (`45..48` across alternative empty-`regMiner` batches; `31` with `1,000` `regMiner` markers, `24` with
 * `26,560` markers). The existing return fields keep the optimistic `64`-write bound; the additive
 * `measuredReg01*` fields apply `W_max = 46` across the campaign as a selected-batch reference (not a hard
 * lower bound once `regMiner` carries `0x05` markers).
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
  const measuredWmax = params.reg01MaxWritesAt145kEmptyRegMiner;
  const measuredReg01WritesPerBlock = Number.isInteger(measuredWmax)
    ? Math.min(wireCostCap.txPerBlock, Math.floor(measuredWmax * blockShare))
    : null;
  const measuredReg01Blocks =
    measuredReg01WritesPerBlock !== null && measuredReg01WritesPerBlock > 0
      ? Math.ceil(cohort.addresses / measuredReg01WritesPerBlock)
      : null;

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
    measuredReg01WmaxAt145kEmptyRegMiner: Number.isInteger(measuredWmax) ? measuredWmax : null,
    measuredReg01WritesPerBlock,
    measuredReg01Blocks,
    measuredReg01Days: measuredReg01Blocks !== null ? Number((measuredReg01Blocks / params.blocksPerDay).toFixed(2)) : null,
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
      effectiveTxPerBlockAfterReserve: cap100.effectiveTxPerBlockAfterReserve,
      utxosPerBlockAt100PctAfterReserve: cap100.effectiveTxPerBlockAfterReserve * p.utxosPerTx,
      effectiveCandidateTxPerBlock: cap100.effectiveCandidateTxPerBlock,
      utxosPerBlockAt100PctCandidate: cap100.effectiveCandidateTxPerBlock * p.utxosPerTx,
    };
  });
  const paramVotingEnvelope = simulateParamVotingEnvelope();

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
    paramVotingEnvelope,
    mempoolSorting: "random",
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
    `- **Block Ceilings (\`ergo-6.0.8.jar\` epoch \`#1,934,336\`):** \`maxBlockSize = ${report.mainnetParams.maxBlockSizeBytes.toLocaleString("en-US")} B\`, \`maxBlockCost = ${report.mainnetParams.maxBlockCost.toLocaleString("en-US")}\` (reference miner assembles against \`${report.mainnetParams.effectiveBlockCostAfterReserve.toLocaleString("en-US")}\` after its \`${report.mainnetParams.candidateGeneratorCostReserve.toLocaleString("en-US")}\` cost reserve; see Section 3), \`720\` blocks/day (\`~2 min/block\`).`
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
    "Optimistic pre-AVL-proof upper bound assuming `W_block = 64` writes/block are available for optional `0x01` enrollments. In the reproducible `regMiner` marker experiment at `26,560` entries (`~26.5k+`), Rev 5's `24,576 B` Layer 1 Extension framing cap binds below `64` writes/block (`24,809 B` rejected; `60` writes fit at `23,394 B`), and mandatory `0x05` statutory rent events take priority."
  );
  lines.push("");
  lines.push(
    "Measured `reg01` (`48 B` Entry01) saturation curve on `ergo-6.0.8.jar` `BatchAVLProver`: a `64`-write block first breaches the `24,576 B` cap at `13,520` entries (`20` full batches still fit later); at `145,091` entries with an empty `regMiner`, the primary selected batch gives `W_max = 46` writes/block (`45..48` across alternative batches; `31` with `1,000` `regMiner` markers, `24` with `26,560` markers). The last column applies `W_max = 46` to the campaign as a selected-batch empty-`regMiner` reference."
  );
  lines.push("");
  lines.push("| Cohort | Registry Share | Optimistic Upper Bound (Writes/Blk) | Blocks | Time | Est. Fees (`0.002 ERG/tx`) | Selected Batch `W_max = 46` (45..48) (Writes/Blk, Blocks) |");
  lines.push("| :--- | :---: | :---: | ---: | ---: | ---: | ---: |");
  for (const r of report.enrollmentMatrix) {
    const timeStr = r.days < 1 ? `${r.hours} h` : `${r.days} days`;
    const floorStr =
      r.measuredReg01Blocks !== null
        ? `${r.measuredReg01WritesPerBlock} (${r.measuredReg01Blocks.toLocaleString("en-US")} blks)`
        : "N/A";
    lines.push(
      `| ${r.cohortLabel} | ${Math.round(r.blockShare * 100)}% | ${r.enrollmentsPerBlock} (${r.bottleneck}) | ${r.blocks.toLocaleString("en-US")} | ${timeStr} | ${r.totalFeesErg.toFixed(2)} ERG | ${floorStr} |`
    );
  }
  lines.push("");
  lines.push("## 3. Post-Migration Steady-State Spending Capacity (Why Layer 2 `0xBA` Matters After Migration)");
  lines.push("");
  lines.push("| Profile | Tx Bytes | Node Cost | After 500k Reserve (Tx/Blk, 100%) | Consensus Ceiling (Tx/Blk, 100%) | Bottleneck | Tx/Day (25% Share) | Free Cost % @ 25% | Real Candidate (Fee+Emis) (Tx/Blk, 100%) |");
  lines.push("| :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |");
  for (const s of report.steadyState) {
    lines.push(
      `| ${s.label} | ${s.txBytes.toLocaleString("en-US")} B | ${s.nodeCost.toLocaleString("en-US")} | ${s.at100PctBlock.effectiveTxPerBlockAfterReserve} | ${s.at100PctBlock.txPerBlock} | ${s.at100PctBlock.bottleneck} | ${s.at25PctBlock.txPerDay.toLocaleString("en-US")} | ${s.at25PctBlock.remainingFreeCostPct}% | ${s.effectiveCandidateTxPerBlock} |`
    );
  }
  lines.push("");
  lines.push(
    `**Reading the two capacity columns:** \`Consensus Ceiling\` divides the full \`maxBlockCost = ${report.mainnetParams.maxBlockCost.toLocaleString("en-US")}\`, the most a valid block may contain. \`After 500k Reserve\` divides \`${report.mainnetParams.effectiveBlockCostAfterReserve.toLocaleString("en-US")}\` (\`${report.mainnetParams.maxBlockCost.toLocaleString("en-US")} - ${report.mainnetParams.candidateGeneratorCostReserve.toLocaleString("en-US")}\`): the \`ergo-6.0.8.jar\` reference miner (\`CandidateGenerator.scala:750-769\`) assembles candidates against that reduced budget, and the emission and fee transactions draw on it too, so it is the practical upper bound for user transactions in blocks from unmodified miners. The reserve is miner assembly policy, not a consensus rule, and size-bound profiles are unaffected. \`Bottleneck\`, \`Tx/Day\` and \`Free Cost %\` keep using the consensus ceiling.`
  );
  lines.push("");
  const mp = report.mainnetParams;
  const p2pkRow = report.steadyState.find((s) => s.id === "legacy-p2pk-schnorr");
  lines.push(
    `**Real Candidate (Fee+Emis):** the exact \`ergo-6.0.8.jar\` \`CandidateGenerator.collectTxs\` full-block law. The reserved budget also pays the emission tx (\`${mp.collectEmissionCost.toLocaleString("en-US")}\`, \`${mp.collectEmissionTxBytes} B\`) and the fee-collection tx (\`${mp.collectFeesBaseCost.toLocaleString("en-US")} + ${mp.collectFeesPerTxCost.toLocaleString("en-US")}\` per user tx), with strict limits: \`N = floor((${mp.maxBlockCost.toLocaleString("en-US")} - ${mp.candidateGeneratorCostReserve.toLocaleString("en-US")} - 1 - ${mp.collectFeesBaseCost.toLocaleString("en-US")} - ${mp.collectEmissionCost.toLocaleString("en-US")}) / (nodeCost + ${mp.collectFeesPerTxCost.toLocaleString("en-US")}))\`, capped by \`floor((${mp.maxBlockSizeBytes.toLocaleString("en-US")} - 1 - ${mp.collectEmissionTxBytes}) / txBytes)\`. Plain \`1-in/2-out\` P2PK (\`13,406\`) gives **\`${p2pkRow.effectiveCandidateTxPerBlock}\`** tx/blk (vs \`${p2pkRow.at100PctBlock.effectiveTxPerBlockAfterReserve}\` after the reserve only and \`${p2pkRow.at100PctBlock.txPerBlock}\` at the consensus ceiling), equal to the measured \`collectTxs\` result. Per-transaction node limit: \`maxTransactionCost = ${mp.maxTransactionCostMainnet.toLocaleString("en-US")}\` (\`mainnet.conf\` effective Mainnet default; \`application.conf\` base fallback \`${mp.maxTransactionCostBaseDefault.toLocaleString("en-US")}\`).`
  );
  lines.push("");
  const pv = report.paramVotingEnvelope;
  lines.push(
    `**Dynamic parameter-voting envelope:** \`+${pv.stepPct}%/epoch\` (\`${pv.epochBlocks.toLocaleString("en-US")}\` blocks, approval needs \`> 512\` headers) reaches \`+10%\` in \`${pv.plus10Pct.epochs}\` epochs (\`${pv.plus10Pct.days} d\`) and \`2x\` \`maxBlockCost\` / \`maxBlockSize\` in \`${pv.double.epochs}\` epochs (\`${pv.double.blocks.toLocaleString("en-US")}\` blocks, \`~${pv.double.days} d\`): parameter voting is a pre-positioning tool, not a crisis lever. Mempool ordering: \`mempoolSorting = "${report.mempoolSorting}"\` makes one startup draw between \`FeePerByte\` and \`FeePerCycle\`, kept for the node's lifetime.`
  );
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
  lines.push("");
  lines.push(
    "**Mixed-cost fallback parity (Lean 4.24.0, `formal/Wave4Theorems.lean`):** Machine-checked mixed-cost fallback parity theorems (`zeroForkFallbackParity` at `118/344 = 34.30%` Wave 4 baseline P2MR, Wave 5 Zero-Copy P2MR at `116/366 = 31.69%`, and `nativeFallbackParity` at `131/381 = 34.38%` modeled Native) show that shrinking a stateless fallback from `7,856 B` (`0xBA`, `8,106 B` tx) to `2,754 B` (`3,020 B` / `3,004 B` tx) yields zero extra tx/blk below `34.30%` (Wave 4 baseline P2MR) or `31.69%` (Wave 5 Zero-Copy P2MR, `116/366`; first differs at `117` fallbacks, `364` vs `366` tx/blk) fallback traffic; the `1,365 B` Wave 4 P2MR mix first differs at `119` fallbacks (`343` vs `344` tx/blk). These results rest on two assumptions: (a) equal per-tx verification cost (`18,036` block cost units, the projected `0xBA` cost) for both fallback sizes, so a cheaper compact verifier would add capacity; (b) the native `0xBA` soft-fork fallback, not the zero-fork Leaf 1 (`9,499 B`, `~81k-82k` block cost units, cost-bound at `~88-90` tx/blk), where a single fallback already lowers the Wave 4 P2MR mixed maximum from `334` to `331`."
  );
  lines.push("");
  lines.push(
    "**Wave 5 Zero-Copy, `W_v2-C`, and Mode J3 breakthroughs (measured on unmodified `ergo-6.0.8.jar`, epoch `#1,934,336`, `wave5-wv2c-pareto-608.log` `6512481a` (Zero-Copy and `W_v2-C`) and `wave5-zerojoin-j3-608.log` `ecb1c303` (Mode J3), offline-tested, unaudited):** (1) Zero-Fork `W_v2-C` single-sig HD consolidation (`0 B` EC key at rest, unlinkable HD addresses, hardened `var(127)` leader-age guard) beats classical `40`-in P2PK at `500k` reserve (`2,520-2,808` vs `2,360` UTXOs/blk): plain baseline `M=40` ties classical `2,360`, while `M=40` Zero-Copy anchor reaches `2,520` (`+6.8%`), `M=200` Zero-Copy anchor reaches `2,800` (`+18.6%`), and `M=1,404` Baseline reaches `2,808` (`+19.0%`, `70.0 B/UTXO`; requires `4.9M` tx cost policy; `2,618` at `M=374` under `1M`); separately at `0` reserve, `W_v2-C` Zero-Copy anchor reaches `2,720-3,000` vs classical `2,520` (`2,720` at `M=40`, `3,000` at `M=200`). (2) Zero-Copy P2MR (`1,304 B` / `17,856` block cost) Lean 4.24.0 mixed-cost `0xBA` fallback parity cutoff is `116/366` (`31.69%`; first diff `364` vs `366` at `117` fallbacks), under both explicit assumptions: (a) equal `18,036` block cost units for both fallback sizes, and (b) native `0xBA` soft-fork fallback, not zero-fork Leaf 1. (3) Mode J3 true `O(k)` unlinkable PQ-ZeroJoin reaches `k_max = 125` (`138/125` cost/size under `1M` `application.conf`; size-capped at `<= 96 KiB`), `467,957` block cost at `k=64`, and `960-1,056` anonymous participants/blk across separate joins (`k <= 125` per anonymity set; `960` at `k = 32`, `500k` reserve; `1,056` at `k = 32`, `0` reserve)."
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
