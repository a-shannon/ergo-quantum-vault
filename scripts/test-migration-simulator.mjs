#!/usr/bin/env node
/**
 * Automated verification suite for `scripts/ergo-pq-migration-simulator.mjs` and `docs/migration-simulator.html`.
 *
 * Verifies:
 *   1. Exact Block #1,931,740 census ingestion (`145,091` P2PK addrs, `77,810,269.12 ERG`, `9,922` whales).
 *   2. Exact steady-state block capacities & bottlenecks (Legacy P2PK `596`, Layer 0 Pure `76`,
 *      Layer 0 Hybrid `75`, Layer 0 Mode 2 `40`-UTXO batch `16` = `640` UTXOs/blk, Layer 2 Native `0xBA`
 *      `156`, SHRINCS `280` / `101`).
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
  buildFullSimulationReport,
  computeBlockCapacity,
  formatMarkdownReport,
  loadMainnetCensus,
  simulateEmergencyLanes,
  simulateLayer1PeacetimeEnrollment,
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
  const html = fs.readFileSync(htmlPath, "utf8");
  assert.ok(!html.includes(".innerHTML"), "HTML must not use dynamic innerHTML");
  assert.ok(!/[\u2013\u2014]/.test(html), "HTML must not contain em/en dashes");
  assert.ok(!html.includes("64 (L2) / 131 (L0)"), "HTML must not claim unmodeled 64/131 Lane 1 blocks");
  for (const mustHave of ["1,931,740", "145,091", "1,271,009", "8,001,091", "52,896", "145.8", "40,608.35", "156", "664", "8,209", "Optimistic Pre-AVL Upper Bound", "24,576 B", "26,560"]) {
    assert.ok(html.includes(mustHave), `HTML missing expected static value: ${mustHave}`);
  }

  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch, "Missing inline <script> in docs/migration-simulator.html");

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
            assert.equal(rowCells[3], String(s.at100PctBlock.txPerBlock));
            assert.equal(rowCells[4], s.at100PctBlock.bottleneck);
            assert.equal(rowCells[5], cSel.txPerDay.toLocaleString("en-US"));
            assert.equal(rowCells[6], `${cSel.remainingFreeCostPct.toFixed(2)}%`);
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
