#!/usr/bin/env node
/**
 * Automated verification suite for `scripts/ergo-pq-migration-simulator.mjs` and `docs/migration-simulator.html`.
 *
 * Verifies:
 *   1. Exact Block #1,931,740 census ingestion (`145,091` P2PK addrs, `77,810,269.12 ERG`, `9,922` whales).
 *   2. Exact steady-state block capacities & bottlenecks (Legacy P2PK `596`, Layer 0 Pure `76`,
 *      Layer 0 Hybrid `75`, Layer 0 Mode 2 `40`-UTXO batch `16` = `640` UTXOs/blk, Layer 2 Native `0xBA`
 *      `156`, SHRINCS `280` / `101`), plus the reference miner's `500,000` cost reserve
 *      (`CandidateGenerator.scala:750-769`, `7,501,091` effective): Legacy P2PK `559`, Layer 0 Pure `71`,
 *      Layer 0 Hybrid `70`, SHRINCS `263` / `94`, size-bound profiles unchanged (`16`, `156`).
 *   2c. Exact `ergo-6.0.8.jar` `CandidateGenerator.collectTxs` full-block law (fee tx `10,298 + 2,496 * k`, emission
 *      tx `14,059` / `424 B`, strict limits): Legacy P2PK `470`, profiles (b) `107`, (c) `59`, (e) `458`, no-reserve
 *      `501`, Variant B Hoisted `86`, the 4 promoted zero-fork profiles (`439`, `86`, `7` x `260`, `419`), plus the
 *      4 Wave 4 zero-fork profiles (`334`, `361`, `321`, `434`), the 4 Wave 5 Zero-Copy profiles
 *      (`367`, `399`, `350`, `407`), and exact Markdown/HTML parity for the Wave 4 and Wave 5 notes.
 *   2d. Dynamic parameter-voting envelope (`+10%` in `10` epochs / `14.2 d`, `2x` in `70` epochs / `71,680` blocks
 *      / `~99.6 d`), measured `reg01` saturation floor (`W_max = 46`) as additive enrollment fields.
 *   3. Proactive migration invariants, monotonicity across shares (`0.10..1.00`) & UTXOs (`1..65`),
 *      multi-chunk min headroom (`65` UTXOs @ `95%` -> `5.02%`), exact nanoERG totals, and custom fee heading.
 *   4. Peacetime Layer 1 `0x01` enrollment `64` writes/blk cap and strict zero-capacity fail-closed behavior (`1%` share).
 *   5. Emergency lanes: dedicated Lane 1 status (`<= 154` tx/blk wire ceiling, no substituted L0/L2 spends),
 *      Turnstile wire scenarios (`1,985`, `156`, `996`, `664`), Rev 5 Lane 4 (`Gate.io` `52,896` periods / `145.8` yrs,
 *      `KuCoin` `40,608.35 ERG` / `1.64%`), and zero-capacity `null` handling (zero `Infinity`).
 *   6. Executable `node:vm` DOM-stub parity executing `docs/migration-simulator.html`'s inline script across
 *      all `1,440` control combinations (`6` cohorts x `20` shares `5%..100%` x `6` UTXO options x `2` targets)
 *      and verifying 0 mismatches against CLI formulas, zero `.innerHTML`, and zero em/en dashes.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import {
  ERGO_MAINNET_PARAMS,
  buildCohorts,
  STEADY_STATE_PROFILES,
  buildFullSimulationReport,
  computeBlockCapacity,
  formatMarkdownReport,
  loadMainnetCensus,
  simulateEmergencyLanes,
  simulateLayer1PeacetimeEnrollment,
  simulateParamVotingEnvelope,
  simulateProactiveMigration,
} from "./ergo-pq-migration-simulator.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

let checksPassed = 0;
function check(label, fn) {
  fn();
  checksPassed += 1;
}

const census = loadMainnetCensus();
const cohorts = buildCohorts(census);
const report = buildFullSimulationReport();

// 1. Census snapshot ingestion parity
check("census-snapshot-exact", () => {
  assert.equal(census.snapshot.ergoWatchSyncHeight, 1_931_740);
  assert.equal(cohorts.all.addresses, 145_091);
  assert.equal(cohorts.whales9922.addresses, 9_922);
  assert.equal(cohorts.top1000.addresses, 1_000);
  assert.equal(cohorts.top100.addresses, 100);
  assert.equal(cohorts.ge10.addresses, 39_810);
  assert.equal(cohorts.ge1.addresses, 65_964);
  assert.ok(Math.abs(cohorts.all.erg - 77_810_269.12022904) < 1e-4);
  assert.ok(Math.abs(cohorts.whales9922.pctOfP2pk - 96.6935798) < 1e-4);
});

// 2. Exact steady-state capacities & bottlenecks
check("steady-state-capacities-exact", () => {
  const byId = new Map(report.steadyState.map((s) => [s.id, s]));
  assert.equal(byId.get("legacy-p2pk-schnorr").at100PctBlock.txPerBlock, 596);
  assert.equal(byId.get("legacy-p2pk-schnorr").at100PctBlock.bottleneck, "cost");

  assert.equal(byId.get("layer0-slhdsa-pure-1in").at100PctBlock.txPerBlock, 76);
  assert.equal(byId.get("layer0-slhdsa-pure-1in").at100PctBlock.bottleneck, "cost");

  assert.equal(byId.get("layer0-slhdsa-hybrid-mode0").at100PctBlock.txPerBlock, 75);
  assert.equal(byId.get("layer0-slhdsa-hybrid-mode0").at100PctBlock.bottleneck, "cost");

  assert.equal(byId.get("layer0-slhdsa-pure-batch40").at100PctBlock.txPerBlock, 16);
  assert.equal(byId.get("layer0-slhdsa-pure-batch40").utxosPerBlockAt100Pct, 640);
  assert.equal(byId.get("layer0-slhdsa-pure-batch40").at100PctBlock.bottleneck, "size");

  assert.equal(byId.get("layer2-native-0xba").at100PctBlock.txPerBlock, 156);
  assert.equal(byId.get("layer2-native-0xba").at100PctBlock.bottleneck, "size");

  assert.equal(byId.get("experimental-shrincs-leaf0").at100PctBlock.txPerBlock, 280);
  assert.equal(byId.get("experimental-shrincs-stateless").at100PctBlock.txPerBlock, 101);
});

// 2b. Reference-miner cost reserve (ergo-6.0.8.jar CandidateGenerator.scala:750-769): exact 500,000 math,
//     additive to the consensus-ceiling fields above (which must stay unchanged)
check("candidate-generator-cost-reserve-exact", () => {
  assert.equal(ERGO_MAINNET_PARAMS.maxBlockCost, 8_001_091);
  assert.equal(ERGO_MAINNET_PARAMS.candidateGeneratorCostReserve, 500_000);
  assert.equal(ERGO_MAINNET_PARAMS.effectiveBlockCostAfterReserve, 7_501_091);
  assert.equal(
    ERGO_MAINNET_PARAMS.effectiveBlockCostAfterReserve,
    ERGO_MAINNET_PARAMS.maxBlockCost - ERGO_MAINNET_PARAMS.candidateGeneratorCostReserve
  );

  // Legacy P2PK 1in/2out (13,406 cost): 596 at the consensus ceiling vs 559 after the reserve
  const p2pk = computeBlockCapacity(253, 13_406, 1.0);
  assert.equal(p2pk.txPerBlock, 596);
  assert.equal(p2pk.maxByCost, 596);
  assert.equal(p2pk.effectiveTxPerBlockAfterReserve, 559);
  assert.equal(p2pk.maxByCostAfterReserve, 559);
  assert.equal(p2pk.bottleneckAfterReserve, "cost");
  assert.equal(Math.floor(8_001_091 / 13_406), 596);
  assert.equal(Math.floor(7_501_091 / 13_406), 559);
  assert.ok(559 * 13_406 <= 7_501_091 && 560 * 13_406 > 7_501_091, "559 is the last P2PK tx fitting 7,501,091");
  assert.ok(596 * 13_406 <= 8_001_091 && 597 * 13_406 > 8_001_091, "596 is the last P2PK tx fitting 8,001,091");

  // Every steady-state profile: [consensus ceiling, after 500k reserve] at 100% block
  const expected = {
    "legacy-p2pk-schnorr": [596, 559],
    "layer0-slhdsa-pure-1in": [76, 71],
    "layer0-slhdsa-hybrid-mode0": [75, 70],
    "layer0-slhdsa-pure-batch40": [16, 16], // size-bound: reserve does not bind
    "layer2-native-0xba": [156, 156], // size-bound: reserve does not bind
    "experimental-shrincs-leaf0": [280, 263],
    "experimental-shrincs-stateless": [101, 94],
    "layer0-p2mr-v2-leaf0": [550, 516],
    "layer0-slhdsa-variant-b-hoisted": [95, 89],
    "layer0-p2mr-v2-crossaddr-batch": [8, 7],
    "layer0-quantum-airlock-solo": [521, 488],
    "layer0-w1shot-c-p2mr": [402, 377],
    "layer0-w1shot-c-inline": [439, 412],
    "layer0-wkshot-c-h10-p2mr": [385, 361],
    "layer0-burn-on-expire-reveal": [543, 509],
    "layer0-w1shot-c-p2mr-zerocopy": [448, 420],
    "layer0-w1shot-c-inline-zerocopy": [492, 461],
    "layer0-wkshot-c-h10-p2mr-zerocopy": [425, 398],
    "layer0-w1shot-c-w16-352-inline-zerocopy": [505, 473],
  };
  assert.equal(STEADY_STATE_PROFILES.length, 19);
  assert.equal(report.steadyState.length, Object.keys(expected).length);
  for (const s of report.steadyState) {
    const [ceiling, afterReserve] = expected[s.id];
    assert.equal(s.at100PctBlock.txPerBlock, ceiling, `${s.id} consensus ceiling`);
    assert.equal(s.at100PctBlock.effectiveTxPerBlockAfterReserve, afterReserve, `${s.id} after reserve`);
    assert.equal(s.effectiveTxPerBlockAfterReserve, afterReserve, `${s.id} report field`);
    assert.equal(s.utxosPerBlockAt100PctAfterReserve, afterReserve * s.utxosPerTx);
    // Independent recomputation of the documented formula
    const byCost = Math.floor((8_001_091 - 500_000) / s.nodeCost);
    const bySize = Math.floor(1_271_009 / s.txBytes);
    assert.equal(afterReserve, Math.min(bySize, byCost), `${s.id} formula`);
    for (let pct = 5; pct <= 100; pct += 5) {
      const c = computeBlockCapacity(s.txBytes, s.nodeCost, pct / 100);
      assert.ok(c.effectiveTxPerBlockAfterReserve <= c.txPerBlock, `${s.id} @ ${pct}%: reserve can only lower capacity`);
      assert.equal(
        c.effectiveTxPerBlockAfterReserve,
        Math.min(c.maxBySize, Math.floor(((8_001_091 - 500_000) * (pct / 100)) / s.nodeCost)),
        `${s.id} @ ${pct}%: share-scaled formula`
      );
    }
  }
  assert.equal(report.steadyState.find((s) => s.id === "layer0-slhdsa-pure-batch40").utxosPerBlockAt100PctAfterReserve, 640);

  // 25% share spot values and custom params without a reserve (falls back to the consensus ceiling)
  const p2pk25 = computeBlockCapacity(253, 13_406, 0.25);
  assert.equal(p2pk25.txPerBlock, 149);
  assert.equal(p2pk25.effectiveTxPerBlockAfterReserve, 139);
  const { candidateGeneratorCostReserve: _noReserve, ...paramsNoReserve } = ERGO_MAINNET_PARAMS;
  const noReserve = computeBlockCapacity(253, 13_406, 1.0, paramsNoReserve);
  assert.equal(noReserve.effectiveTxPerBlockAfterReserve, 596);
  assert.equal(noReserve.txPerBlock, 596);

  // Markdown steady-state table shows both columns, the exact P2PK row and the explanatory note
  const md = formatMarkdownReport(report);
  assert.ok(md.includes("| After 500k Reserve (Tx/Blk, 100%) | Consensus Ceiling (Tx/Blk, 100%) |"), "Markdown must show both capacity columns");
  assert.ok(md.includes("| Legacy P2PK Schnorr (Baseline) | 253 B | 13,406 | 559 | 596 | cost |"), "Markdown P2PK row must read 559 after reserve vs 596 ceiling");
  assert.ok(md.includes("| Layer 0 Pure SLH-DSA (64 B stub, 1in/2out) | 9,724 B | 104,400 | 71 | 76 | cost |"), "Markdown Layer 0 Pure row must read 71 vs 76");
  assert.ok(md.includes("| Layer 0 Hybrid SLH-DSA Mode 0 (64 B stub, 1in/2out) | 9,919 B | 106,569 | 70 | 75 | cost |"), "Markdown Layer 0 Hybrid row must read 70 vs 75");
  for (const mustHave of ["CandidateGenerator.scala:750-769", "`7,501,091`", "`8,001,091 - 500,000`", "not a consensus rule"]) {
    assert.ok(md.includes(mustHave), `Markdown reserve note missing: ${mustHave}`);
  }
  const jsonReport = JSON.parse(JSON.stringify(report));
  assert.equal(jsonReport.mainnetParams.candidateGeneratorCostReserve, 500_000);
  assert.equal(jsonReport.mainnetParams.effectiveBlockCostAfterReserve, 7_501_091);
});

// 2c. Exact CandidateGenerator.collectTxs full-block law (candidate-block-assembly-608.log): the reserved budget also
//     pays the emission tx (14,059 / 424 B) and the fee-collection tx (10,298 + 2,496 per user tx), strict limits
check("candidate-generator-full-block-law-exact", () => {
  const P = ERGO_MAINNET_PARAMS;
  assert.equal(P.collectFeesBaseCost, 10_298);
  assert.equal(P.collectFeesPerTxCost, 2_496);
  assert.equal(P.collectEmissionCost, 14_059);
  assert.equal(P.collectEmissionTxBytes, 424);
  assert.equal(P.maxTransactionCostMainnet, 4_900_000);
  assert.equal(P.maxTransactionCostBaseDefault, 1_000_000);
  assert.equal(P.paramVotingStepPct, 1);
  assert.equal(P.paramVotingEpochBlocks, 1_024);
  assert.equal(P.paramVotingDoubleEpochs, 70);
  assert.equal(P.reg01MaxWritesAt145kEmptyRegMiner, 46);
  // Measured fee-collection tx costs reproduce the linear law exactly (k = 1, 2, 3, 10, 50)
  for (const [k, cost] of [[1, 12_794], [2, 15_290], [3, 17_786], [10, 35_258], [50, 135_098]]) {
    assert.equal(P.collectFeesBaseCost + P.collectFeesPerTxCost * k, cost, `fee tx cost k=${k}`);
  }

  // Legacy P2PK: 470 real candidate vs 559 reserve-only vs 596 consensus ceiling
  const p2pk = computeBlockCapacity(253, 13_406, 1.0);
  assert.equal(p2pk.effectiveCandidateTxPerBlock, 470);
  assert.equal(p2pk.fullCandByCost, 470);
  assert.equal(p2pk.fullCandBySize, 5_022);
  assert.equal(p2pk.bottleneckCandidate, "cost");
  assert.equal(p2pk.effectiveTxPerBlockAfterReserve, 559, "reserve-only field unchanged");
  assert.equal(p2pk.txPerBlock, 596, "consensus ceiling unchanged");
  // Measured block 470: user 6,300,820 + fee tx 1,183,418 + emission 14,059 = 7,498,297 < 7,501,091; 471 overflows
  assert.equal(470 * 13_406 + 10_298 + 2_496 * 470 + 14_059, 7_498_297);
  assert.ok(471 * 13_406 + 10_298 + 2_496 * 471 + 14_059 >= 7_501_091, "N + 1 = 471 must break the strict cost limit");

  // Other collectTxs fixtures from the log (closed form == measured, emission = yes, reserve = 500,000)
  assert.equal(computeBlockCapacity(1_992, 66_796, 1.0).effectiveCandidateTxPerBlock, 107); // (b) 20-in consolidation
  assert.equal(computeBlockCapacity(3_792, 122_996, 1.0).effectiveCandidateTxPerBlock, 59); // (c) 40-in consolidation
  assert.equal(computeBlockCapacity(329, 13_797, 1.0).effectiveCandidateTxPerBlock, 458); // (e) P2MR-PQ leaf 0
  // Reserve 0 ceiling (collectTxs with the full 8,001,091): 501 for plain P2PK
  const { candidateGeneratorCostReserve: _r, ...paramsNoReserve } = P;
  assert.equal(computeBlockCapacity(253, 13_406, 1.0, paramsNoReserve).effectiveCandidateTxPerBlock, 501);
  // Params without the collect* keys fall back to the reserve-only cost division (minus the strict 1)
  const { collectFeesBaseCost: _a, collectFeesPerTxCost: _b, collectEmissionCost: _c, collectEmissionTxBytes: _d, ...legacyParams } = P;
  assert.equal(computeBlockCapacity(253, 13_406, 1.0, legacyParams).effectiveCandidateTxPerBlock, 559);

  // Every steady-state profile at 100% block
  const expectedCandidate = {
    "legacy-p2pk-schnorr": 470,
    "layer0-slhdsa-pure-1in": 69,
    "layer0-slhdsa-hybrid-mode0": 68,
    "layer0-slhdsa-pure-batch40": 16, // size-bound
    "layer2-native-0xba": 156, // size-bound
    "experimental-shrincs-leaf0": 241,
    "experimental-shrincs-stateless": 91,
    "layer0-p2mr-v2-leaf0": 439,
    "layer0-slhdsa-variant-b-hoisted": 86,
    "layer0-p2mr-v2-crossaddr-batch": 7,
    "layer0-quantum-airlock-solo": 419,
    "layer0-w1shot-c-p2mr": 334,
    "layer0-w1shot-c-inline": 361,
    "layer0-wkshot-c-h10-p2mr": 321,
    "layer0-burn-on-expire-reveal": 434,
    "layer0-w1shot-c-p2mr-zerocopy": 367,
    "layer0-w1shot-c-inline-zerocopy": 399,
    "layer0-wkshot-c-h10-p2mr-zerocopy": 350,
    "layer0-w1shot-c-w16-352-inline-zerocopy": 407,
  };
  assert.equal(report.steadyState.length, 19);
  assert.equal(report.steadyState.length, Object.keys(expectedCandidate).length);
  assert.equal(report.steadyState.length, STEADY_STATE_PROFILES.length);
  for (const s of report.steadyState) {
    const want = expectedCandidate[s.id];
    assert.equal(s.effectiveCandidateTxPerBlock, want, `${s.id} real candidate`);
    assert.equal(s.at100PctBlock.effectiveCandidateTxPerBlock, want, `${s.id} capacity field`);
    assert.equal(s.utxosPerBlockAt100PctCandidate, want * s.utxosPerTx, `${s.id} candidate UTXOs/blk`);
    assert.ok(want <= s.at100PctBlock.effectiveTxPerBlockAfterReserve, `${s.id}: fee + emission can only lower capacity`);
    // Independent recomputation of the documented closed form
    const byCost = Math.floor((8_001_091 - 500_000 - 1 - 10_298 - 14_059) / (s.nodeCost + 2_496));
    const bySize = Math.floor((1_271_009 - 1 - 424) / s.txBytes);
    assert.equal(want, Math.min(byCost, bySize), `${s.id} closed form`);
    // The chosen N must satisfy the strict cost limit, N + 1 must not (cost-bound) or be size-blocked
    assert.ok(want * (s.nodeCost + 2_496) + 10_298 + 14_059 < 7_501_091, `${s.id} N fits`);
    // Size sanity including a conservative fee-tx byte bound (<= 100 + 35 B per collected fee box)
    assert.ok(want * s.txBytes + 424 + 100 + 35 * want < 1_271_009, `${s.id} N fits by size with fee tx bytes`);
    // Share scaling: floor(fullBlock * share), never above the reserve-only value at the same share
    for (let pct = 5; pct <= 100; pct += 5) {
      const c = computeBlockCapacity(s.txBytes, s.nodeCost, pct / 100);
      assert.equal(c.effectiveCandidateTxPerBlock, Math.floor(want * (pct / 100)), `${s.id} @ ${pct}%`);
      assert.ok(c.effectiveCandidateTxPerBlock <= c.effectiveTxPerBlockAfterReserve + 1, `${s.id} @ ${pct}% bounded`);
    }
  }

  // Promoted zero-fork profiles pinned to promoted-hardened-608.log
  const byId = new Map(report.steadyState.map((s) => [s.id, s]));
  const v2 = byId.get("layer0-p2mr-v2-leaf0");
  assert.deepEqual([v2.txBytes, v2.nodeCost, v2.utxosPerTx, v2.forkRequired], [364, 14_524, 1, "None (v3 offline-tested, unaudited)"]);
  const vb = byId.get("layer0-slhdsa-variant-b-hoisted");
  assert.deepEqual([vb.txBytes, vb.nodeCost, vb.utxosPerTx], [9_760, 83_536, 1]);
  assert.equal(byId.get("layer0-slhdsa-pure-1in").nodeCost - vb.nodeCost, 20_864, "Variant B saves 20,864 vs 104,400");
  const xa = byId.get("layer0-p2mr-v2-crossaddr-batch");
  assert.deepEqual([xa.txBytes, xa.nodeCost, xa.utxosPerTx], [39_202, 998_409, 260]);
  assert.ok(xa.nodeCost < P.maxTransactionCostBaseDefault, "cross-address sweep stays under the 1,000,000 base cost");
  assert.ok(xa.txBytes <= P.maxP2pRelayTxBytes);
  assert.equal(xa.utxosPerBlockAt100PctCandidate, 1_820);
  const al = byId.get("layer0-quantum-airlock-solo");
  assert.deepEqual([al.txBytes, al.nodeCost, al.utxosPerTx], [635, 15_348, 1]);

  assert.ok(byId.get("layer0-wkshot-c-h10-p2mr").notes.includes("(21.8 ms h=10 keygen, promoted wave4-promoted-608 timing)"), "W_Kshot-C h=10 keygen must cite the promoted 21.8 ms timing");
  for (const w4 of ["layer0-w1shot-c-p2mr", "layer0-w1shot-c-inline", "layer0-wkshot-c-h10-p2mr"]) {
    assert.ok(byId.get(w4).basis.includes("wave4-promoted-608.log fe928868"), `${w4} basis must cite refreshed wave4-promoted-608.log fe928868`);
  }
  // Wave 4 zero-fork profiles pinned to wave4-promoted-608.log (fe928868) & wave4-burn-and-zerojoin-608.log (be27b3b6)
  const wave4Expected = [
    {
      id: "layer0-w1shot-c-p2mr",
      label: "Layer 0 W_1shot-C Blake2b 528 B (138 B P2MR, S=320, offline-tested, unaudited)",
      txBytes: 1_365,
      nodeCost: 19_866,
      ceiling: 402,
      afterReserve: 377,
      candGen: 334,
      candGenNoReserve: 356,
    },
    {
      id: "layer0-w1shot-c-inline",
      label: "Layer 0 W_1shot-C Blake2b 528 B (Inline P2S, S=320, offline-tested, unaudited)",
      txBytes: 729,
      nodeCost: 18_188,
      ceiling: 439,
      afterReserve: 412,
      candGen: 361,
      candGenNoReserve: 385,
    },
    {
      id: "layer0-wkshot-c-h10-p2mr",
      label: "Layer 0 Zero-Fork SHRINCS W_Kshot-C h=10 (1,024 spends, 138 B P2MR, offline-tested, unaudited)",
      txBytes: 1_726,
      nodeCost: 20_761,
      ceiling: 385,
      afterReserve: 361,
      candGen: 321,
      candGenNoReserve: 342,
    },
    {
      id: "layer0-burn-on-expire-reveal",
      label: "Layer 0 Burn-On-Expire Reveal (32 B witness, 138 B P2MR, offline-tested, unaudited)",
      txBytes: 883,
      nodeCost: 14_727,
      ceiling: 543,
      afterReserve: 509,
      candGen: 434,
      candGenNoReserve: 463,
    },
  ];
  for (const w of wave4Expected) {
    const p = byId.get(w.id);
    assert.ok(p, `Missing Wave 4 profile: ${w.id}`);
    assert.equal(p.label, w.label);
    assert.ok(p.label.includes("offline-tested, unaudited"), `${w.id} label must include offline-tested, unaudited`);
    assert.deepEqual(
      [p.layer, p.forkRequired, p.quantumSafe, p.txBytes, p.nodeCost, p.utxosPerTx],
      ["Layer 0", "None (v3 offline-tested, unaudited)", true, w.txBytes, w.nodeCost, 1]
    );
    assert.equal(p.at100PctBlock.txPerBlock, w.ceiling, `${w.id} consensus ceiling`);
    assert.equal(p.at100PctBlock.bottleneck, "cost", `${w.id} bottleneck`);
    assert.equal(p.at100PctBlock.effectiveTxPerBlockAfterReserve, w.afterReserve, `${w.id} after 500k reserve`);
    assert.equal(p.effectiveCandidateTxPerBlock, w.candGen, `${w.id} real CandGen`);
    assert.equal(
      computeBlockCapacity(w.txBytes, w.nodeCost, 1.0, paramsNoReserve).effectiveCandidateTxPerBlock,
      w.candGenNoReserve,
      `${w.id} CandGen at 0 reserve`
    );
    assert.ok(w.candGen * (w.nodeCost + 2_496) + 10_298 + 14_059 < 7_501_091, `${w.id} CandGen N fits`);
    assert.ok((w.candGen + 1) * (w.nodeCost + 2_496) + 10_298 + 14_059 >= 7_501_091, `${w.id} CandGen N+1 overflows`);
  }

  // Wave 5 zero-fork Zero-Copy WOTS+C & Pareto profiles pinned to wave5-wv2c-pareto-608.log (SHA-256 6512481a)
  const wave5Expected = [
    {
      id: "layer0-w1shot-c-p2mr-zerocopy",
      label: "Layer 0 Zero-Copy W_1shot-C (138 B P2MR, 528 B Blake2b WOTS+C S=320, 1in/2out, offline-tested, unaudited)",
      txBytes: 1_304,
      nodeCost: 17_856,
      ceiling: 448,
      afterReserve: 420,
      candGen: 367,
      candGenNoReserve: 391,
    },
    {
      id: "layer0-w1shot-c-inline-zerocopy",
      label: "Layer 0 Zero-Copy W_1shot-C (Direct Inline P2S, 528 B Blake2b WOTS+C S=320, 1in/2out, offline-tested, unaudited)",
      txBytes: 729,
      nodeCost: 16_237,
      ceiling: 492,
      afterReserve: 461,
      candGen: 399,
      candGenNoReserve: 425,
    },
    {
      id: "layer0-wkshot-c-h10-p2mr-zerocopy",
      label: "Layer 0 Zero-Copy W_Kshot-C h=10 (1,024 spends, 138 B P2MR, 1in/2out, offline-tested, unaudited)",
      txBytes: 1_674,
      nodeCost: 18_823,
      ceiling: 425,
      afterReserve: 398,
      candGen: 350,
      candGenNoReserve: 374,
    },
    {
      id: "layer0-w1shot-c-w16-352-inline-zerocopy",
      label: "Layer 0 Zero-Copy W_1shot-C Pareto w=16 S=352 (Direct Inline P2S, 528 B, 128 hashes, ~204 ms med sign, 1in/2out, offline-tested, unaudited)",
      txBytes: 729,
      nodeCost: 15_837,
      ceiling: 505,
      afterReserve: 473,
      candGen: 407,
      candGenNoReserve: 435,
    },
  ];
  for (const w of wave5Expected) {
    const p = byId.get(w.id);
    assert.ok(p, `Missing Wave 5 profile: ${w.id}`);
    assert.equal(p.label, w.label);
    assert.ok(p.label.includes("offline-tested, unaudited"), `${w.id} label must include offline-tested, unaudited`);
    assert.ok(p.basis.includes("wave5-wv2c-pareto-608.log 6512481a"), `${w.id} basis must cite wave5-wv2c-pareto-608.log 6512481a`);
    assert.deepEqual(
      [p.layer, p.forkRequired, p.quantumSafe, p.txBytes, p.nodeCost, p.utxosPerTx],
      ["Layer 0", "None (v3 offline-tested, unaudited)", true, w.txBytes, w.nodeCost, 1]
    );
    assert.equal(p.at100PctBlock.txPerBlock, w.ceiling, `${w.id} consensus ceiling`);
    assert.equal(p.at100PctBlock.bottleneck, "cost", `${w.id} bottleneck`);
    assert.equal(p.at100PctBlock.effectiveTxPerBlockAfterReserve, w.afterReserve, `${w.id} after 500k reserve`);
    assert.equal(p.effectiveCandidateTxPerBlock, w.candGen, `${w.id} real CandGen`);
    assert.equal(
      computeBlockCapacity(w.txBytes, w.nodeCost, 1.0, paramsNoReserve).effectiveCandidateTxPerBlock,
      w.candGenNoReserve,
      `${w.id} CandGen at 0 reserve`
    );
    assert.ok(w.candGen * (w.nodeCost + 2_496) + 10_298 + 14_059 < 7_501_091, `${w.id} CandGen N fits`);
    assert.ok((w.candGen + 1) * (w.nodeCost + 2_496) + 10_298 + 14_059 >= 7_501_091, `${w.id} CandGen N+1 overflows`);
  }
  assert.equal(((407 * 100) / 470).toFixed(1), "86.6", "Pareto w=16 S=352 reaches 86.6% of classical 470 P2PK");

  // Independent check of the Wave 5 Zero-Copy P2MR (1,304 B / 17,856 block cost) mixed-cost 0xBA fallback parity cutoff
  function mixedMaxTx(fallbacks, fastBytes, fastCost, fbBytes, fbCost) {
    const costBudget = P.maxBlockCost - P.candidateGeneratorCostReserve - 1 - P.collectFeesBaseCost - P.collectEmissionCost;
    const sizeBudget = P.maxBlockSizeBytes - 1 - P.collectEmissionTxBytes;
    let total = fallbacks;
    while (true) {
      const fast = total + 1 - fallbacks;
      const totCost = fast * (fastCost + P.collectFeesPerTxCost) + fallbacks * (fbCost + P.collectFeesPerTxCost);
      const totBytes = fast * fastBytes + fallbacks * fbBytes;
      if (totCost <= costBudget && totBytes <= sizeBudget) total += 1;
      else break;
    }
    return total;
  }
  assert.equal(mixedMaxTx(116, 1_304, 17_856, 8_106, 18_036), 366, "Zero-Copy P2MR mixed parity holds at 116 fallbacks");
  assert.equal(mixedMaxTx(116, 1_304, 17_856, 3_020, 18_036), 366, "Zero-Copy P2MR compact fallback gives 366 at 116 fallbacks");
  assert.equal(((116 * 100) / 366).toFixed(2), "31.69");
  assert.equal(mixedMaxTx(117, 1_304, 17_856, 8_106, 18_036), 364, "Zero-Copy P2MR first differs at 117 fallbacks (364 vs 366)");
  assert.equal(mixedMaxTx(117, 1_304, 17_856, 3_020, 18_036), 366, "Zero-Copy P2MR compact stays 366 at 117 fallbacks");

  for (const s of report.steadyState) {
    assert.ok(s.nodeCost < P.maxTransactionCostMainnet, `${s.id} under the 4.9M Mainnet tx cost`);
  }

  // Markdown: new column appended last, exact rows, note text
  const md = formatMarkdownReport(report);
  assert.ok(md.includes("| Free Cost % @ 25% | Real Candidate (Fee+Emis) (Tx/Blk, 100%) |"), "Markdown must append the Real Candidate column");
  assert.ok(md.includes("| Legacy P2PK Schnorr (Baseline) | 253 B | 13,406 | 559 | 596 | cost |"));
  assert.ok(/\| Legacy P2PK Schnorr \(Baseline\) \| 253 B \| 13,406 \| 559 \| 596 \| cost \| [\d,]+ \| [\d.]+% \| 470 \|/.test(md), "Markdown P2PK row must end with 470");
  assert.ok(md.includes("| Selected Batch `W_max = 46` (45..48) (Writes/Blk, Blocks) |"), "Markdown must use Selected Batch W_max = 46 (45..48) header");
  assert.ok(md.includes("| Layer 0 Variant B Hoisted SLH-DSA (64 B stub, 1in/2out, offline-tested, unaudited) | 9,760 B | 83,536 | 89 | 95 | cost |"));
  assert.ok(/Variant B Hoisted[^\n]*\| 86 \|\n/.test(md), "Markdown Variant B row must end with 86");
  assert.ok(/\| Layer 0 W_1shot-C Blake2b 528 B \(138 B P2MR, S=320, offline-tested, unaudited\) \| 1,365 B \| 19,866 \| 377 \| 402 \| cost \| [\d,]+ \| [\d.]+% \| 334 \|/.test(md), "Markdown W_1shot-C P2MR row must match");
  assert.ok(/\| Layer 0 W_1shot-C Blake2b 528 B \(Inline P2S, S=320, offline-tested, unaudited\) \| 729 B \| 18,188 \| 412 \| 439 \| cost \| [\d,]+ \| [\d.]+% \| 361 \|/.test(md), "Markdown W_1shot-C Inline row must match");
  assert.ok(/\| Layer 0 Zero-Fork SHRINCS W_Kshot-C h=10 \(1,024 spends, 138 B P2MR, offline-tested, unaudited\) \| 1,726 B \| 20,761 \| 361 \| 385 \| cost \| [\d,]+ \| [\d.]+% \| 321 \|/.test(md), "Markdown W_Kshot-C h=10 row must match");
  assert.ok(/\| Layer 0 Burn-On-Expire Reveal \(32 B witness, 138 B P2MR, offline-tested, unaudited\) \| 883 B \| 14,727 \| 509 \| 543 \| cost \| [\d,]+ \| [\d.]+% \| 434 \|/.test(md), "Markdown Burn-On-Expire Reveal row must match");
  assert.ok(/\| Layer 0 Zero-Copy W_1shot-C \(138 B P2MR, 528 B Blake2b WOTS\+C S=320, 1in\/2out, offline-tested, unaudited\) \| 1,304 B \| 17,856 \| 420 \| 448 \| cost \| [\d,]+ \| [\d.]+% \| 367 \|/.test(md), "Markdown Zero-Copy W_1shot-C P2MR row must match");
  assert.ok(/\| Layer 0 Zero-Copy W_1shot-C \(Direct Inline P2S, 528 B Blake2b WOTS\+C S=320, 1in\/2out, offline-tested, unaudited\) \| 729 B \| 16,237 \| 461 \| 492 \| cost \| [\d,]+ \| [\d.]+% \| 399 \|/.test(md), "Markdown Zero-Copy W_1shot-C Inline row must match");
  assert.ok(/\| Layer 0 Zero-Copy W_Kshot-C h=10 \(1,024 spends, 138 B P2MR, 1in\/2out, offline-tested, unaudited\) \| 1,674 B \| 18,823 \| 398 \| 425 \| cost \| [\d,]+ \| [\d.]+% \| 350 \|/.test(md), "Markdown Zero-Copy W_Kshot-C h=10 row must match");
  assert.ok(/\| Layer 0 Zero-Copy W_1shot-C Pareto w=16 S=352 \(Direct Inline P2S, 528 B, 128 hashes, ~204 ms med sign, 1in\/2out, offline-tested, unaudited\) \| 729 B \| 15,837 \| 473 \| 505 \| cost \| [\d,]+ \| [\d.]+% \| 407 \|/.test(md), "Markdown Zero-Copy W_1shot-C Pareto w=16 S=352 row must match");
  for (const mustHave of [
    "CandidateGenerator.collectTxs",
    "`10,298 + 2,496`",
    "`14,059`",
    "**`470`**",
    "`maxTransactionCost = 4,900,000`",
    "`1,000,000`",
    "`+1%/epoch`",
    "`+10%` in `10` epochs (`14.2 d`)",
    "`70` epochs (`71,680` blocks, `~99.6 d`)",
    "pre-positioning tool, not a crisis lever",
    'mempoolSorting = "random"',
    "`FeePerByte` and `FeePerCycle`",
    "Lean 4.24.0",
    "formal/Wave4Theorems.lean",
    "`118/344 = 34.30%` Wave 4 baseline P2MR",
    "Wave 5 Zero-Copy P2MR at `116/366 = 31.69%`",
    "`131/381 = 34.38%` modeled Native",
    "`7,856 B`",
    "`2,754 B`",
    "yields zero extra tx/blk below `34.30%` (Wave 4 baseline P2MR) or `31.69%` (Wave 5 Zero-Copy P2MR, `116/366`; first differs at `117` fallbacks, `364` vs `366` tx/blk) fallback traffic",
    "(`0xBA`, `8,106 B` tx) to `2,754 B` (`3,020 B` / `3,004 B` tx)",
    "the `1,365 B` Wave 4 P2MR mix first differs at `119` fallbacks (`343` vs `344` tx/blk)",
    "(a) equal per-tx verification cost (`18,036` block cost units, the projected `0xBA` cost) for both fallback sizes",
    "(b) the native `0xBA` soft-fork fallback, not the zero-fork Leaf 1 (`9,499 B`, `~81k-82k` block cost units, cost-bound at `~88-90` tx/blk)",
    "lowers the Wave 4 P2MR mixed maximum from `334` to `331`",
    "Wave 5 Zero-Copy, `W_v2-C`, and Mode J3 breakthroughs",
    "`wave5-wv2c-pareto-608.log` `6512481a` (Zero-Copy and `W_v2-C`)",
    "`wave5-zerojoin-j3-608.log` `ecb1c303` (Mode J3)",
    "Zero-Fork `W_v2-C` single-sig HD consolidation",
    "hardened `var(127)` leader-age guard",
    "beats classical `40`-in P2PK at `500k` reserve (`2,520-2,808` vs `2,360` UTXOs/blk)",
    "plain baseline `M=40` ties classical `2,360`",
    "`M=40` Zero-Copy anchor reaches `2,520` (`+6.8%`)",
    "`M=200` Zero-Copy anchor reaches `2,800` (`+18.6%`)",
    "`M=1,404` Baseline reaches `2,808` (`+19.0%`, `70.0 B/UTXO`; requires `4.9M` tx cost policy; `2,618` at `M=374` under `1M`)",
    "separately at `0` reserve, `W_v2-C` Zero-Copy anchor reaches `2,720-3,000` vs classical `2,520` (`2,720` at `M=40`, `3,000` at `M=200`)",
    "Zero-Copy P2MR (`1,304 B` / `17,856` block cost) Lean 4.24.0 mixed-cost `0xBA` fallback parity cutoff is `116/366` (`31.69%`; first diff `364` vs `366` at `117` fallbacks)",
    "under both explicit assumptions: (a) equal `18,036` block cost units for both fallback sizes, and (b) native `0xBA` soft-fork fallback, not zero-fork Leaf 1",
    "Mode J3 true `O(k)` unlinkable PQ-ZeroJoin reaches `k_max = 125` (`138/125` cost/size under `1M` `application.conf`; size-capped at `<= 96 KiB`), `467,957` block cost at `k=64`, and `960-1,056` anonymous participants/blk across separate joins (`k <= 125` per anonymity set; `960` at `k = 32`, `500k` reserve; `1,056` at `k = 32`, `0` reserve)",
  ]) {
    assert.ok(md.includes(mustHave), `Markdown candidate/voting/wave4/wave5 note missing: ${mustHave}`);
  }
  const jsonReport = JSON.parse(JSON.stringify(report));
  assert.equal(jsonReport.mainnetParams.collectFeesPerTxCost, 2_496);
  assert.equal(jsonReport.mempoolSorting, "random");
});

// 2d. Dynamic parameter-voting envelope (Parameters.updateParams) and measured reg01 saturation floor
check("param-voting-envelope-and-reg01-floor", () => {
  const pv = simulateParamVotingEnvelope();
  assert.deepEqual(report.paramVotingEnvelope, pv);
  assert.equal(pv.plus10Pct.epochs, 10);
  assert.equal(pv.plus10Pct.blocks, 10_240);
  assert.equal(pv.plus10Pct.days, 14.2);
  assert.equal(pv.double.epochs, ERGO_MAINNET_PARAMS.paramVotingDoubleEpochs);
  assert.equal(pv.double.blocks, 71_680);
  assert.equal(pv.double.days, 99.6);
  assert.equal(pv.double.valueReached, 16_056_250, "log: 70 epochs -> 16,056,250");
  // Independent replay of the log anchors: first step +80,010; 7 epochs -> 8,578,250; 23 epochs -> 10,058,664
  let v = 8_001_091;
  const reached = {};
  for (let e = 1; e <= 70; e += 1) {
    v += Math.floor(v / 100);
    reached[e] = v;
  }
  assert.equal(reached[1], 8_081_101);
  assert.equal(reached[7], 8_578_250);
  assert.ok(reached[6] < 8_500_000);
  assert.equal(reached[23], 10_058_664);
  assert.ok(reached[22] < 10_000_000);
  assert.equal(reached[70], 16_056_250);
  assert.ok(reached[69] < 16_002_182);

  // reg01 measured floor: additive fields, existing optimistic 64-write fields unchanged
  const full = simulateLayer1PeacetimeEnrollment({ cohort: cohorts.all, blockShare: 1.0 });
  assert.equal(full.enrollmentsPerBlock, 64);
  assert.equal(full.blocks, 2_268);
  assert.equal(full.measuredReg01WmaxAt145kEmptyRegMiner, 46);
  assert.equal(full.measuredReg01WritesPerBlock, 46);
  assert.equal(full.measuredReg01Blocks, 3_155);
  assert.equal(full.measuredReg01Days, 4.38);
  const whalesQ = simulateLayer1PeacetimeEnrollment({ cohort: cohorts.whales9922, blockShare: 0.25 });
  assert.equal(whalesQ.measuredReg01WritesPerBlock, 11);
  assert.equal(whalesQ.measuredReg01Blocks, 902);
  const { reg01MaxWritesAt145kEmptyRegMiner: _w, ...noReg01 } = ERGO_MAINNET_PARAMS;
  const legacy = simulateLayer1PeacetimeEnrollment({ cohort: cohorts.all, blockShare: 1.0, params: noReg01 });
  assert.equal(legacy.measuredReg01WritesPerBlock, null);
  assert.equal(legacy.measuredReg01Blocks, null);
  assert.equal(legacy.enrollmentsPerBlock, 64);
  const md = formatMarkdownReport(report);
  for (const mustHave of ["`13,520` entries", "`W_max = 46`", "`31` with `1,000`", "`24` with `26,560`", "| 46 (3,155 blks) |"]) {
    assert.ok(md.includes(mustHave), `Markdown reg01 note missing: ${mustHave}`);
  }
});

// 3. Proactive migration invariants, monotonicity across shares & UTXO counts, and headroom conservation
check("proactive-migration-monotone-and-exact", () => {
  const shares = [0.1, 0.25, 0.5, 1.0];
  let prevBlocks = Infinity;
  for (const s of shares) {
    const r = simulateProactiveMigration({ cohort: cohorts.whales9922, utxosPerAddress: 1, blockShare: s });
    assert.ok(r.blocks < prevBlocks, `blocks must decrease as share rises (${s})`);
    prevBlocks = r.blocks;
    // Free-headroom conservation on single-chunk sweep
    const b0 = r.breakdown[0];
    const usedCost = (b0.txPerBlock * b0.nodeCost * 100) / ERGO_MAINNET_PARAMS.maxBlockCost;
    const usedSize = (b0.txPerBlock * b0.txBytes * 100) / ERGO_MAINNET_PARAMS.maxBlockSizeBytes;
    assert.ok(Math.abs(usedCost + r.remainingFreeCostPct - 100) < 0.02);
    assert.ok(Math.abs(usedSize + r.remainingFreeSizePct - 100) < 0.02);
  }

  let prevUtxoBlocks = 0;
  for (const u of [1, 4, 20, 65]) {
    const r = simulateProactiveMigration({ cohort: cohorts.all, utxosPerAddress: u, blockShare: 0.25 });
    assert.ok(r.blocks > prevUtxoBlocks, `blocks must rise with UTXOs/addr (${u})`);
    prevUtxoBlocks = r.blocks;
  }

  const whales10 = simulateProactiveMigration({ cohort: cohorts.whales9922, utxosPerAddress: 1, blockShare: 0.1 });
  const all10 = simulateProactiveMigration({ cohort: cohorts.all, utxosPerAddress: 1, blockShare: 0.1 });
  assert.equal(whales10.txPerBlock, 59);
  assert.equal(whales10.blocks, 169);
  assert.equal(whales10.totalFeesNanoErg, String(9_922n * 1_100_000n));
  assert.equal(all10.blocks, 2_460);

  const whalesL2 = simulateProactiveMigration({
    cohort: cohorts.whales9922,
    utxosPerAddress: 1,
    target: "layer2-0xba",
    blockShare: 0.1,
  });
  assert.equal(whalesL2.txPerBlock, whales10.txPerBlock);
  assert.equal(whalesL2.blocks, whales10.blocks);
  assert.equal(whalesL2.breakdown[0].txBytes - whales10.breakdown[0].txBytes, 40); // 104B - 64B = 40B
});

// 4. Multi-chunk consolidation & minimum-across-groups headroom reporting
check("proactive-multi-chunk-min-headroom", () => {
  const heavy = simulateProactiveMigration({
    cohort: cohorts.top100,
    utxosPerAddress: 65,
    maxInputsPerTx: 40,
    blockShare: 0.95,
  });
  assert.equal(heavy.breakdown.length, 2);
  assert.equal(heavy.breakdown[0].inputsPerTx, 40);
  assert.equal(heavy.breakdown[1].inputsPerTx, 25);
  assert.equal(heavy.totalTxs, 200);
  assert.equal(heavy.totalUtxos, 6_500);
  assert.equal(heavy.blocks, heavy.breakdown[0].blocks + heavy.breakdown[1].blocks);
  assert.equal(heavy.breakdown[0].remainingFreeCostPct, 6.23);
  assert.equal(heavy.breakdown[1].remainingFreeCostPct, 5.02);
  assert.equal(heavy.remainingFreeCostPct, 5.02, "Must report minimum free cost headroom across chunks");
  assert.equal(
    heavy.remainingFreeSizePct,
    Math.min(heavy.breakdown[0].remainingFreeSizePct, heavy.breakdown[1].remainingFreeSizePct)
  );
});

// 5. Peacetime Layer 1 0x01 enrollment respects 64 writes/block cap & fails closed at 1% share
check("layer1-enrollment-cap", () => {
  const full = simulateLayer1PeacetimeEnrollment({ cohort: cohorts.whales9922, blockShare: 1.0 });
  const quarter = simulateLayer1PeacetimeEnrollment({ cohort: cohorts.whales9922, blockShare: 0.25 });
  assert.equal(full.enrollmentsPerBlock, 64);
  assert.equal(full.bottleneck, "registry-64-writes-cap");
  assert.equal(full.blocks, 156);
  assert.equal(quarter.enrollmentsPerBlock, 16);
  assert.equal(quarter.blocks, 621);
  assert.equal(quarter.totalFeesNanoErg, String(9_922n * 2_000_000n));
});

// 6. Emergency lanes: dedicated Lane 1 ceiling, Turnstile parity, Lane 4 exact math & zero-capacity null handling
check("emergency-lanes-and-zero-capacity", () => {
  const e100 = simulateEmergencyLanes(census, 1.0);
  assert.equal(e100.lane1PreEnrolledStatus.dedicatedProfileAvailable, false);
  assert.equal(e100.lane1PreEnrolledStatus.minPayloadBytesBeforeFramingAndProofs, 8_209);
  assert.equal(e100.lane1PreEnrolledStatus.strictWireCeilingTxPerBlock, 154);

  const byId = new Map(e100.lane3OptionalStarkTurnstile.map((s) => [s.id, s]));
  assert.equal(byId.get("whales-m1").blocks, 1_985);
  assert.equal(byId.get("whales-m16").blocks, 156);
  assert.equal(byId.get("all-seed-m32").blocks, 996);
  assert.equal(byId.get("all-seed-m64-atmost").blocks, 664);

  assert.equal(e100.lane4DecliningDrip.gatePeriods, 52_896);
  assert.equal(e100.lane4DecliningDrip.gateYears, 145.8);
  assert.equal(e100.lane4DecliningDrip.kucoinFirstPeriodConvexCeilingErg, 40_608.35);
  assert.equal(e100.lane4DecliningDrip.kucoinFirstPeriodConvexCeilingPct, 1.64);

  // Small 1% share: floor(64 * 0.01) = 0 -> returns 0 / null cleanly (never Infinity or fake 1)
  const e01 = simulateEmergencyLanes(census, 0.01);
  assert.equal(e01.lane2CommitRevealFloor.commitsPerBlock, 0);
  assert.equal(e01.lane2CommitRevealFloor.whalesMinCommitBlocks, null);
  assert.equal(e01.lane2CommitRevealFloor.allP2pkMinCommitBlocks, null);
  assert.ok(!JSON.stringify(e01).includes("Infinity"));
});

// 7. Markdown output hygiene & custom fee header parity
check("markdown-report-hygiene-and-custom-fee", () => {
  const md = formatMarkdownReport(report);
  assert.ok(md.includes("Block #1,931,740"));
  assert.ok(md.includes("52,896"));
  assert.ok(md.includes("40,608.35"));
  assert.ok(md.includes("Est. Fees (`0.0011 ERG/tx`)"));
  assert.ok(md.includes("Optimistic Pre-AVL-Proof Upper Bound"), "Markdown report must label L1 0x01 enrollment as an optimistic pre-AVL-proof upper bound");
  assert.ok(md.includes("24,576 B") && md.includes("26,560"), "Markdown report must note Rev 5 Extension framing saturation caveat (26,560 markers)");
  assert.ok(!/[\u2013\u2014]/.test(md), "Markdown report must not contain em/en dashes");

  const customReport = buildFullSimulationReport({ feeErg: 0.01 });
  const customMd = formatMarkdownReport(customReport);
  assert.ok(customMd.includes("Est. Fees (`0.01 ERG/tx`)"), "Markdown heading must reflect custom --fee-erg");
  assert.ok(customMd.includes("99.22 ERG"), "Whales row must reflect custom 0.01 ERG/tx fee");
});

// 8. Negative input guards
let negativeGuards = 0;
function expectThrow(fn, msg) {
  assert.throws(fn, RangeError, msg);
  negativeGuards += 1;
}
expectThrow(() => computeBlockCapacity(0, 1000, 1.0), "zero txBytes");
expectThrow(() => computeBlockCapacity(250, -1, 1.0), "negative nodeCost");
expectThrow(() => computeBlockCapacity(250, 1000, 0), "zero blockShare");
expectThrow(() => computeBlockCapacity(250, 1000, 1.05), "blockShare > 1");
expectThrow(
  () => simulateProactiveMigration({ cohort: cohorts.all, utxosPerAddress: 0 }),
  "zero utxosPerAddress"
);
expectThrow(
  () => simulateProactiveMigration({ cohort: cohorts.all, target: "unknown-target" }),
  "unknown migration target"
);
expectThrow(
  () => simulateProactiveMigration({ cohort: cohorts.all, blockShare: 0.0001 }),
  "blockShare too small for 1 tx"
);
expectThrow(
  () => simulateLayer1PeacetimeEnrollment({ cohort: { addresses: 0 } }),
  "zero cohort addresses"
);
expectThrow(
  () => simulateLayer1PeacetimeEnrollment({ cohort: cohorts.whales9922, blockShare: 0.01 }),
  "1% share yields floor(64 * 0.01) = 0 writes and must fail closed"
);
expectThrow(
  () => {
    assert.throws(
      () => buildFullSimulationReport({ feeErg: 0.0011000000005 }),
      RangeError,
      "sub-nanoERG perturbation must fail closed in report header"
    );
    simulateProactiveMigration({ cohort: cohorts.all, feeErgPerTx: 0.0011000004 });
  },
  "fractional nanoERG feeErgPerTx must fail closed"
);

// 9. Executable HTML parity test across ALL 1,440 selector combinations via node:vm DOM stub
let htmlCombosChecked = 0;
check("interactive-html-executable-1440-parity", () => {
  const htmlPath = path.join(repoRoot, "docs", "migration-simulator.html");
  assert.ok(fs.existsSync(htmlPath), "Missing docs/migration-simulator.html");
  const html = fs.readFileSync(htmlPath, "utf8").replace(/\r\n/g, "\n");
  assert.ok(!html.includes(".innerHTML"), "HTML must not use dynamic innerHTML");
  assert.ok(!/[\u2013\u2014]/.test(html), "HTML must not contain em/en dashes");
  assert.ok(!/[\u2013\u2014]/.test(fs.readFileSync(path.join(repoRoot, "scripts", "ergo-pq-migration-simulator.mjs"), "utf8")), "Simulator script must not contain em/en dashes");
  assert.ok(!/[\u2013\u2014]/.test(fs.readFileSync(path.join(repoRoot, "scripts", "test-migration-simulator.mjs"), "utf8")), "Test script must not contain em/en dashes");
  assert.ok(!html.includes("64 (L2) / 131 (L0)"), "HTML must not claim unmodeled 64/131 Lane 1 blocks");
  for (const mustHave of ["1,931,740", "145,091", "1,271,009", "8,001,091", "52,896", "145.8", "40,608.35", "156", "664", "8,209", "Optimistic Pre-AVL Upper Bound", "24,576 B", "26,560", "After 500k Reserve (Tx/Blk)", "Consensus Ceiling (Tx/Blk)", "CandidateGenerator.scala:750-769", "7,501,091", "8,001,091 - 500,000", "candidateGeneratorCostReserve: 500000", "effectiveBlockCostAfterReserve: 7501091", "<code>559</code> vs <code>596</code>", "<code>71</code> vs <code>76</code>", "<code>70</code> vs <code>75</code>", "not a consensus rule", "Real Candidate (Fee+Emis) (Tx/Blk)", "CandidateGenerator.collectTxs", "<code>470</code> tx/blk", "<code>86</code>", "<code>maxTransactionCost = 4,900,000</code>", "<code>+1%/epoch</code>", "<code>14.2 d</code>", "<code>~99.6 d</code>", "<code>71,680</code>", "not a crisis lever", "mempoolSorting = \"random\"", "13,520 entries", "W_max = 46", "31 with 1,000 markers", "24 with 26,560 markers", "Lean 4.24.0", "formal/Wave4Theorems.lean", "<code>118/344 = 34.30%</code> Wave 4 baseline P2MR", "<code>116/366 = 31.69%</code>", "<code>131/381 = 34.38%</code>", "<code>7,856 B</code>", "<code>2,754 B</code>", "below <code>34.30%</code> (Wave 4 baseline P2MR) or <code>31.69%</code>", "(<code>3,020 B</code> / <code>3,004 B</code> tx)", "<code>119</code> fallbacks", "(<code>343</code> vs <code>344</code> tx/blk)", "(<code>18,036</code> block cost units, the projected <code>0xBA</code> cost)", "(<code>9,499 B</code>, <code>~81k-82k</code> block cost units, cost-bound", "<code>334</code> to <code>331</code>", "wave5-wv2c-pareto-608.log", "6512481a", "wave5-zerojoin-j3-608.log", "ecb1c303", "<code>W_v2-C</code>", "<code>var(127)</code>", "<code>2,520-2,808</code> vs <code>2,360</code> UTXOs/blk", "plain baseline", "Zero-Copy anchor", "<code>+6.8%</code>", "<code>2,800</code>", "<code>+18.6%</code>", "<code>2,808</code>", "<code>+19.0%</code>", "<code>70.0 B/UTXO</code>", "<code>2,720-3,000</code> vs classical <code>2,520</code>", "<code>1,304 B</code> / <code>17,856</code> block cost", "<code>116/366</code>", "<code>31.69%</code>", "<code>364</code>", "<code>366</code>", "<code>117</code> fallbacks", "<code>k_max = 125</code>", "<code>138/125</code> cost/size", "<code>467,957</code> block cost", "<code>960-1,056</code>", "across separate joins"]) {
    assert.ok(html.includes(mustHave), `HTML missing expected static value: ${mustHave}`);
  }

  // Exact plain-text parity between Markdown Wave 5 note and HTML #wave5Note
  const md = formatMarkdownReport(report);
  const mdWave5Line = md.split("\n").find((l) => l.startsWith("**Wave 5 Zero-Copy, `W_v2-C`, and Mode J3 breakthroughs"));
  assert.ok(mdWave5Line, "Missing Wave 5 note in Markdown report");
  const htmlWave5Match = /<div class="kpi-sub" id="wave5Note">([\s\S]*?)<\/div>/.exec(html);
  assert.ok(htmlWave5Match, "Missing #wave5Note in docs/migration-simulator.html");
  const mdWave5Plain = mdWave5Line.replace(/\*\*|`/g, "").replace(/\s+/g, " ").trim();
  const htmlWave5Plain = htmlWave5Match[1].replace(/<[^>]+>/g, "").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s+/g, " ").trim();
  assert.equal(htmlWave5Plain, mdWave5Plain, "HTML #wave5Note must match Markdown Wave 5 note word-for-word");

  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch, "Missing inline <script> in docs/migration-simulator.html");

  // PARAMS mirror: every HTML key must equal the CLI value; every CandidateGenerator/voting/reg01 key must be mirrored
  const paramsMatch = /var PARAMS = (\{[\s\S]*?\});/.exec(scriptMatch[1]);
  assert.ok(paramsMatch, "Missing PARAMS object in HTML script");
  const htmlParams = vm.runInNewContext(`(${paramsMatch[1]})`);
  for (const [k, v] of Object.entries(htmlParams)) {
    assert.equal(v, ERGO_MAINNET_PARAMS[k], `HTML PARAMS.${k} must mirror the CLI value`);
  }
  for (const k of ["collectFeesBaseCost", "collectFeesPerTxCost", "collectEmissionCost", "collectEmissionTxBytes", "maxTransactionCostMainnet", "maxTransactionCostBaseDefault", "paramVotingStepPct", "paramVotingEpochBlocks", "paramVotingDoubleEpochs", "reg01MaxWritesAt145kEmptyRegMiner", "candidateGeneratorCostReserve", "maxBlockCost", "maxBlockSizeBytes"]) {
    assert.ok(Object.hasOwn(htmlParams, k), `HTML PARAMS missing ${k}`);
  }
  // Boundary differential: run the HTML cap() itself against the CLI on exact-divisor inputs where dropping the
  // strict "- 1" (correctLimits needs total < limit) would change the integer result
  const capMatch = /function cap\(txBytes, nodeCost, share\) \{[\s\S]*?\r?\n      \}\r?\n/.exec(scriptMatch[1]);
  assert.ok(capMatch, "Missing cap() in HTML script");
  const htmlCap = vm.runInNewContext(`var PARAMS = ${paramsMatch[1]};\n${capMatch[0]}\ncap;`, { Math, Number });
  const costNumer = 8_001_091 - 500_000 - 10_298 - 14_059; // 7,476,734 before the strict - 1
  const sizeNumer = 1_271_009 - 424; // 1,270,585 before the strict - 1
  const costDivisors = [];
  for (let d = 2_497; d <= 200_000; d += 1) if (costNumer % d === 0) costDivisors.push(d);
  const sizeDivisors = [];
  for (let d = 100; d <= 98_304; d += 1) if (sizeNumer % d === 0) sizeDivisors.push(d);
  assert.ok(costDivisors.length > 0 && sizeDivisors.length > 0, "boundary divisors must exist");
  let boundaryCases = 0;
  for (const d of costDivisors) {
    const nodeCost = d - 2_496;
    const cli = computeBlockCapacity(100, nodeCost, 1.0);
    assert.equal(cli.fullCandByCost, costNumer / d - 1, `strict cost limit at nodeCost=${nodeCost}`);
    assert.equal(htmlCap(100, nodeCost, 1.0).effectiveCandidateTxPerBlock, cli.effectiveCandidateTxPerBlock, `HTML cap() cost boundary ${nodeCost}`);
    boundaryCases += 1;
  }
  for (const txBytes of sizeDivisors) {
    const cli = computeBlockCapacity(txBytes, 1, 1.0);
    assert.equal(cli.fullCandBySize, sizeNumer / txBytes - 1, `strict size limit at txBytes=${txBytes}`);
    assert.equal(htmlCap(txBytes, 1, 1.0).effectiveCandidateTxPerBlock, cli.effectiveCandidateTxPerBlock, `HTML cap() size boundary ${txBytes}`);
    boundaryCases += 1;
  }
  assert.ok(boundaryCases >= 2);

  // STEADY mirror: same order, bytes and cost as STEADY_STATE_PROFILES
  const steadyMatch = /var STEADY = (\[[\s\S]*?\]);/.exec(scriptMatch[1]);
  assert.ok(steadyMatch, "Missing STEADY array in HTML script");
  const htmlSteady = vm.runInNewContext(`(${steadyMatch[1]})`);
  assert.equal(htmlSteady.length, STEADY_STATE_PROFILES.length);
  htmlSteady.forEach((h, i) => {
    assert.equal(h.txBytes, STEADY_STATE_PROFILES[i].txBytes, `HTML STEADY[${i}] txBytes`);
    assert.equal(h.nodeCost, STEADY_STATE_PROFILES[i].nodeCost, `HTML STEADY[${i}] nodeCost`);
    if (STEADY_STATE_PROFILES[i].forkRequired.includes("offline-tested, unaudited")) {
      assert.ok(h.label.includes("offline-tested, unaudited"), `HTML STEADY[${i}] must preserve offline-tested, unaudited qualifier`);
    }
    if (
      [
        "layer0-w1shot-c-p2mr",
        "layer0-w1shot-c-inline",
        "layer0-wkshot-c-h10-p2mr",
        "layer0-burn-on-expire-reveal",
        "layer0-w1shot-c-p2mr-zerocopy",
        "layer0-w1shot-c-inline-zerocopy",
        "layer0-wkshot-c-h10-p2mr-zerocopy",
        "layer0-w1shot-c-w16-352-inline-zerocopy",
      ].includes(STEADY_STATE_PROFILES[i].id)
    ) {
      assert.equal(h.label, STEADY_STATE_PROFILES[i].label, `HTML STEADY[${i}] Wave 4/5 exact label parity`);
    }
  });

  function makeEl(id, initialVal = "") {
    return {
      id,
      value: initialVal,
      textContent: "",
      className: "",
      children: [],
      listeners: {},
      get firstChild() {
        return this.children[0] || null;
      },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
      },
      appendChild(c) {
        this.children.push(c);
        return c;
      },
      addEventListener(ev, fn) {
        this.listeners[ev] = fn;
      },
    };
  }

  const ids = [
    "cohortSel",
    "shareSlider",
    "utxoSel",
    "targetSel",
    "shareLabel",
    "kpiTime",
    "kpiBlocks",
    "kpiFree",
    "kpiTxBlk",
    "kpiFees",
    "kpiData",
    "kpiEnroll",
    "kpiEnrollSub",
    "steadyBody",
  ];
  const els = Object.fromEntries(ids.map((id) => [id, makeEl(id)]));
  els.cohortSel.value = "whales9922";
  els.shareSlider.value = "10";
  els.utxoSel.value = "1";
  els.targetSel.value = "layer0-stub64";

  const mockDoc = {
    getElementById: (id) => {
      if (!els[id]) throw new Error(`Unexpected element ID requested by HTML script: ${id}`);
      return els[id];
    },
    createElement: (tag) => makeEl(tag),
  };

  vm.runInNewContext(scriptMatch[1], { document: mockDoc, Number, Math, String });

  const cohortKeys = ["top100", "top1000", "whales9922", "ge10", "ge1", "all"];
  const utxoOpts = [1, 2, 4, 10, 20, 65];
  const targetOpts = ["layer0-stub64", "layer2-0xba"];

  for (const ck of cohortKeys) {
    for (let sharePct = 5; sharePct <= 100; sharePct += 5) {
      for (const u of utxoOpts) {
        for (const t of targetOpts) {
          els.cohortSel.value = ck;
          els.shareSlider.value = String(sharePct);
          els.utxoSel.value = String(u);
          els.targetSel.value = t;
          els.cohortSel.listeners.change();

          const share = sharePct / 100;
          const pro = simulateProactiveMigration({
            cohort: cohorts[ck],
            utxosPerAddress: u,
            target: t,
            blockShare: share,
          });
          const enr = simulateLayer1PeacetimeEnrollment({
            cohort: cohorts[ck],
            blockShare: share,
          });

          const expBlocksPrefix = `${pro.blocks.toLocaleString("en-US")} blocks`;
          assert.ok(
            els.kpiBlocks.textContent.startsWith(expBlocksPrefix),
            `HTML blocks mismatch (${ck}/${sharePct}%/${u}/${t}): got '${els.kpiBlocks.textContent}', want prefix '${expBlocksPrefix}'`
          );
          const expFree = `${pro.remainingFreeCostPct.toFixed(2)}% cost / ${pro.remainingFreeSizePct.toFixed(2)}% size`;
          assert.equal(
            els.kpiFree.textContent,
            expFree,
            `HTML min-headroom mismatch (${ck}/${sharePct}%/${u}/${t})`
          );
          assert.equal(
            els.kpiFees.textContent,
            `${pro.totalFeesErg.toFixed(2)} ERG`,
            `HTML fees mismatch (${ck}/${sharePct}%/${u}/${t})`
          );
          const expEnrollSub = `${enr.enrollmentsPerBlock} writes/blk (${enr.blocks.toLocaleString("en-US")} blks, ${enr.totalFeesErg.toFixed(2)} ERG @ 0.002/tx)`;
          assert.equal(
            els.kpiEnrollSub.textContent,
            expEnrollSub,
            `HTML enrollment mismatch (${ck}/${sharePct}%/${u}/${t})`
          );
          assert.equal(els.steadyBody.children.length, report.steadyState.length);
          for (let rIdx = 0; rIdx < report.steadyState.length; rIdx += 1) {
            const s = report.steadyState[rIdx];
            const rowCells = els.steadyBody.children[rIdx].children.map((c) => c.textContent);
            const cSel = computeBlockCapacity(s.txBytes, s.nodeCost, share);
            assert.equal(rowCells[0], htmlSteady[rIdx].label);
            assert.ok(rowCells[0].length > 0);
            assert.equal(rowCells[1], `${s.txBytes.toLocaleString("en-US")} B`);
            assert.equal(rowCells[2], s.nodeCost.toLocaleString("en-US"));
            assert.equal(rowCells[3], String(s.at100PctBlock.txPerBlock));
            assert.equal(rowCells[4], s.at100PctBlock.bottleneck);
            assert.equal(rowCells[5], cSel.txPerDay.toLocaleString("en-US"));
            assert.equal(rowCells[6], `${cSel.remainingFreeCostPct.toFixed(2)}%`);
            assert.equal(rowCells.length, 9);
            assert.equal(rowCells[7], String(s.at100PctBlock.effectiveTxPerBlockAfterReserve));
            assert.equal(rowCells[8], String(s.effectiveCandidateTxPerBlock));
          }
          // Legacy P2PK row: 596 consensus ceiling vs 559 after the 500,000 reserve, at every selector combo
          const p2pkCells = els.steadyBody.children[0].children.map((c) => c.textContent);
          assert.equal(p2pkCells[3], "596");
          assert.equal(p2pkCells[7], "559");
          assert.equal(p2pkCells[8], "470");
          // Variant B Hoisted row: 95 ceiling / 89 after reserve / 86 real candidate
          const vbIdx = report.steadyState.findIndex((s) => s.id === "layer0-slhdsa-variant-b-hoisted");
          const vbCells = els.steadyBody.children[vbIdx].children.map((c) => c.textContent);
          assert.deepEqual([vbCells[3], vbCells[7], vbCells[8]], ["95", "89", "86"]);
          // Wave 4 & Wave 5 zero-fork rows: exact [ceiling, afterReserve, realCandGen] at every selector combo
          for (const [id, want] of [
            ["layer0-w1shot-c-p2mr", ["402", "377", "334"]],
            ["layer0-w1shot-c-inline", ["439", "412", "361"]],
            ["layer0-wkshot-c-h10-p2mr", ["385", "361", "321"]],
            ["layer0-burn-on-expire-reveal", ["543", "509", "434"]],
            ["layer0-w1shot-c-p2mr-zerocopy", ["448", "420", "367"]],
            ["layer0-w1shot-c-inline-zerocopy", ["492", "461", "399"]],
            ["layer0-wkshot-c-h10-p2mr-zerocopy", ["425", "398", "350"]],
            ["layer0-w1shot-c-w16-352-inline-zerocopy", ["505", "473", "407"]],
          ]) {
            const idx = report.steadyState.findIndex((s) => s.id === id);
            const cells = els.steadyBody.children[idx].children.map((c) => c.textContent);
            assert.deepEqual([cells[3], cells[7], cells[8]], want, `HTML ${id} row parity`);
          }
          htmlCombosChecked += 1;
        }
      }
    }
  }
  assert.equal(htmlCombosChecked, 1_440);
});

console.log(
  `MIGRATION_SIMULATOR_TESTS=PASS (checks=${checksPassed} negativeGuards=${negativeGuards} htmlParityCombos=${htmlCombosChecked} censusHeight=${ERGO_MAINNET_PARAMS.blocksPerDay === 720 ? census.snapshot.ergoWatchSyncHeight : 0})`
);
