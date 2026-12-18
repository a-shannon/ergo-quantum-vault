#!/usr/bin/env node
/**
 * test-pq-readiness-scorecard.mjs
 *
 * Deterministic offline tests for ergo-pq-readiness-scorecard.mjs. No network access: live mode is
 * exercised through an injected fetch stub and a fake clock.
 *
 *   node test-pq-readiness-scorecard.mjs
 *
 * Fixture profiles:
 *   1. exposed P2PK whale
 *   2. multi-token P2PK wallet with boxes above the ergo#2251 size bounds
 *   3. P2SH address (192-bit commitment warning)
 *   4. wallet already resting on the 64 B Pure SLH-DSA stub
 *   5. malformed input (negative guards)
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ERGO_PARAMS,
  KNOWN_TEMPLATES,
  PQ_PATHS,
  base58Decode,
  base58Encode,
  blake2b256,
  buildScorecard,
  bytesToHex,
  classifyP2sTree,
  decodeErgoAddress,
  encodeErgoAddress,
  estimateMigration,
  fetchWalletSnapshot,
  hexToBytes,
  LIVE_SCAN_HEIGHT_RETRIES,
  main,
  measureBox,
  minBlocksLowerBound,
  normalizeSnapshot,
  parseArgs,
  renderMarkdown,
  renderText,
  vlqEncode,
  vlqLen,
} from "./ergo-pq-readiness-scorecard.mjs";

// --------------------------------------------------------------------------------------------
// Harness
// --------------------------------------------------------------------------------------------

let passed = 0;
let failed = 0;
const pending = [];

function test(name, fn) {
  pending.push(async () => {
    try {
      await fn();
      passed++;
      console.log(`[PASS] ${name}`);
    } catch (e) {
      failed++;
      console.log(`[FAIL] ${name}: ${e && e.message ? e.message : e}`);
    }
  });
}

function eq(actual, expected, label) {
  const a = JSON.stringify(actual);
  const b = JSON.stringify(expected);
  if (a !== b) throw new Error(`${label}: expected ${b}, got ${a}`);
}
function ok(cond, label) {
  if (!cond) throw new Error(label);
}
function throws(fn, pattern, label) {
  try {
    fn();
  } catch (e) {
    if (!pattern.test(e.message)) throw new Error(`${label}: wrong error "${e.message}"`);
    return;
  }
  throw new Error(`${label}: did not throw`);
}
async function rejects(fn, pattern, label) {
  try {
    await fn();
  } catch (e) {
    if (!pattern.test(e.message)) throw new Error(`${label}: wrong error "${e.message}"`);
    return;
  }
  throw new Error(`${label}: did not reject`);
}

// --------------------------------------------------------------------------------------------
// Deterministic fixture builders
// --------------------------------------------------------------------------------------------

const ascii = (s) => Uint8Array.from([...s].map((c) => c.charCodeAt(0)));
const hashHex = (label) => bytesToHex(blake2b256(ascii(label)));
const tokenId = (i) => hashHex(`fixture-token-${i}`);
const ERG = 1_000_000_000n;
const HEIGHT = 1_940_080;

// secp256k1 generator point: a neutral, well-known public key.
const G_PK = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const G_ADDRESS = "9fSgJ7BmUxBQJ454prQDQ7fQMBkXPLaAmDnimgTtjym6FYPHjAV";
const G_TREE = "0008cd" + G_PK;

const P2SH_ADDRESS = "8UApt8czfFVuTgQmMwtsRBZ4nfWquNiSwCWUjMg";
const P2SH_HASH = "d62151f990f191c102a6fe995b89ed3d0f343a96f13789a3";
const P2SH_TREE = "00ea02d193b4cbe4e3010e040004300e18" + P2SH_HASH + "d40801";

const PURE_STUB_TREE =
  "1b3e020e20185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf60100d801d601e3070e95ede6720193cbe472017300d40807d17301";
const PURE_STUB_ADDRESS = "2o3LeikNyRC2sTFHTgCHZXQhDF6baFTdNzf8H65oeykCYyBCT2WyVm7RCpPpELQ3zMcuv6fDQvwpBsSArM3L5PSAqrukn6";

/** Build a box with a recomputed, self-consistent box id. */
function mkBox(tree, seed, { value, creationHeight, assets = [], registers = {}, index = 0 }) {
  const transactionId = hashHex(`fixture-tx-${seed}`);
  const regs = ["R4", "R5", "R6", "R7", "R8", "R9"].filter((k) => registers[k] !== undefined).map((k) => registers[k]);
  const m = measureBox({ value, ergoTree: tree, creationHeight, assets, registers: regs, transactionId, index });
  return {
    boxId: m.boxId,
    transactionId,
    index,
    value: value.toString(),
    ergoTree: tree,
    creationHeight,
    assets: assets.map((a) => ({ tokenId: a.tokenId, amount: a.amount.toString() })),
    additionalRegisters: registers,
  };
}

function whaleFixture() {
  return {
    address: G_ADDRESS,
    network: "mainnet",
    height: HEIGHT,
    boxes: [
      mkBox(G_TREE, "whale-0", { value: 40_000n * ERG, creationHeight: 1_900_000 }),
      mkBox(G_TREE, "whale-1", { value: 20_000n * ERG, creationHeight: 1_000_000 }),
      mkBox(G_TREE, "whale-2", { value: 1_234_500_000_000n, creationHeight: 880_000 }),
    ],
  };
}

function multiTokenFixture() {
  const tokens = (from, n) => Array.from({ length: n }, (_, i) => ({ tokenId: tokenId(from + i), amount: 1n }));
  return {
    address: G_ADDRESS,
    network: "mainnet",
    height: HEIGHT,
    boxes: [
      mkBox(G_TREE, "tok-0", { value: ERG, creationHeight: 1_900_000, assets: tokens(0, 30) }),
      mkBox(G_TREE, "tok-1", { value: ERG, creationHeight: 1_900_000, assets: tokens(30, 60) }),
      mkBox(G_TREE, "tok-2", { value: ERG / 2n, creationHeight: 1_900_000 }),
    ],
  };
}

function p2shFixture() {
  return {
    address: P2SH_ADDRESS,
    network: "mainnet",
    height: HEIGHT,
    boxes: [
      mkBox(P2SH_TREE, "p2sh-0", { value: 300n * ERG, creationHeight: 1_930_000 }),
      mkBox(P2SH_TREE, "p2sh-1", { value: 200n * ERG, creationHeight: 1_935_000 }),
    ],
  };
}

function stubFixture() {
  return {
    address: PURE_STUB_ADDRESS,
    network: "mainnet",
    height: HEIGHT,
    boxes: [
      mkBox(PURE_STUB_TREE, "stub-0", { value: 2_500n * ERG, creationHeight: 1_938_000 }),
      mkBox(PURE_STUB_TREE, "stub-1", { value: 10n * ERG, creationHeight: 1_939_000 }),
    ],
  };
}

function plainBoxes(n, valueNano = ERG, creationHeight = 1_939_000) {
  return Array.from({ length: n }, (_, i) => mkBox(G_TREE, `plain-${i}`, { value: valueNano, creationHeight }));
}

const findingIds = (sc) => sc.findings.map((f) => f.id);
const severityOf = (sc, id) => (sc.findings.find((f) => f.id === id) || {}).severity;

// --------------------------------------------------------------------------------------------
// A. Primitives against external vectors
// --------------------------------------------------------------------------------------------

test("A1 blake2b256 known answers (empty, abc, 363 B and 459 B multi-block)", () => {
  eq(bytesToHex(blake2b256(ascii(""))), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8", "empty");
  eq(bytesToHex(blake2b256(ascii("abc"))), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319", "abc");
  // Template digests published by the ergo-6.0.8 verification run (commitment zeroed).
  const pins = {
    "p2mr-pq-v2": [459, "7b4368d2fcf34372db3221a18c8bd7a945816b3d1ed02f207d2517b855ffb9f0"],
    "p2mr-pq-pure": [363, "3f6b633c1997cb20ced6d55f50ba3694b15fe25977e231c45fe7c52c03444e49"],
  };
  eq(KNOWN_TEMPLATES.length, 2, "template count");
  for (const t of KNOWN_TEMPLATES) {
    const [bytes, digest] = pins[t.id];
    const raw = hexToBytes(t.maskedHex);
    eq(raw.length, bytes, `${t.id} length`);
    eq(t.treeBytes, bytes, `${t.id} treeBytes`);
    eq(bytesToHex(blake2b256(raw)), digest, `${t.id} digest`);
    eq(t.commitmentOffset, 11, `${t.id} offset`);
  }
});

test("A2 address vectors decode, verify and re-encode (P2PK, P2SH, P2S on mainnet and testnet)", () => {
  const vectors = [
    ["9fRAWhdxEsTcdb8PhGNrZfwqa65zfkuYHAMmkQLcic1gdLSV5vA", "mainnet", "P2PK", 33],
    ["8UApt8czfFVuTgQmMwtsRBZ4nfWquNiSwCWUjMg", "mainnet", "P2SH", 24],
    ["4MQyML64GnzMxZgm", "mainnet", "P2S", 7],
    ["3WvsT2Gm4EpsM9Pg18PdY6XyhNNMqXDsvJTbbf6ihLvAmSb7u5RN", "testnet", "P2PK", 33],
    ["rbcrmKEYduUvADj9Ts3dSVSG27h54pgrq5fPuwB", "testnet", "P2SH", 24],
    ["Ms7smJwLGbUAjuWQ", "testnet", "P2S", 7],
  ];
  for (const [a, network, type, len] of vectors) {
    const d = decodeErgoAddress(a);
    eq([d.network, d.type, d.contentBytes], [network, type, len], a);
    eq(encodeErgoAddress(d.network, d.type, d.contentHex), a, `${a} round trip`);
  }
  eq(decodeErgoAddress("8UApt8czfFVuTgQmMwtsRBZ4nfWquNiSwCWUjMg").contentHex, P2SH_HASH, "P2SH hash");
  eq(decodeErgoAddress("4MQyML64GnzMxZgm").contentHex, "10010101d17300", "P2S tree");
  eq(encodeErgoAddress("mainnet", "P2PK", G_PK), G_ADDRESS, "generator point address");
  eq(encodeErgoAddress("mainnet", "P2S", PURE_STUB_TREE), PURE_STUB_ADDRESS, "stub address");
  eq(PURE_STUB_ADDRESS.length, 94, "64 B stub address length");
  eq(base58Encode(base58Decode("111Ab")), "111Ab", "leading zeros");
});

test("A3 VLQ encoding", () => {
  eq([vlqLen(0), vlqLen(127), vlqLen(128), vlqLen(16383), vlqLen(16384), vlqLen(ERG), vlqLen((1n << 63n) - 1n)], [1, 1, 2, 2, 3, 5, 9], "lengths");
  eq(bytesToHex(vlqEncode(300)), "ac02", "300");
  eq(bytesToHex(vlqEncode(1_999_990)), "f6887a", "1,999,990");
  throws(() => vlqEncode(-1), /negative/, "negative");
});

test("A4 box id golden vector produced by an independent implementation", () => {
  const tree = "1b3e020e20b79bc5b8f082e65f70ae054625e567f75cccf76b93fa08d6bdedd4d65b2403170100d801d601e3070e95ede6720193cbe472017300d40807d17301";
  const box = {
    boxId: "97ac3a94bf72e6812b6af97940c1e854760f6433e730a97665c311524cb59be5",
    transactionId: "e95d8c97bd7c2e4e978aaaff74173c57dca83d45ebcad7991e78f7d387336f27",
    index: 0,
    value: 10000000000,
    ergoTree: tree,
    creationHeight: 1999990,
    assets: [],
    additionalRegisters: {},
  };
  const m = measureBox({ value: 10000000000n, ergoTree: tree, creationHeight: 1999990, assets: [], registers: [], transactionId: box.transactionId, index: 0 });
  eq(m.boxId, box.boxId, "box id");
  eq(m.bytes, 107, "box bytes");
  const address = encodeErgoAddress("mainnet", "P2S", tree);
  const sc = buildScorecard({ address, network: "mainnet", height: 2_000_000, boxes: [box] });
  eq(sc.inventory.boxIdsVerified, 1, "verified");
  eq(sc.status, "PQ_COMMITMENT_AT_REST", "status");
  throws(() => buildScorecard({ address, height: 2_000_000, boxes: [{ ...box, value: 10000000001 }] }), /does not match the id recomputed/, "tampered value");
  throws(() => buildScorecard({ address, height: 2_000_000, boxes: [{ ...box, creationHeight: 1999991 }] }), /does not match the id recomputed/, "tampered height");
  throws(() => buildScorecard({ address, height: 2_000_000, boxes: [{ ...box, index: 1 }] }), /does not match the id recomputed/, "tampered index");
});

// --------------------------------------------------------------------------------------------
// B. The five fixture profiles
// --------------------------------------------------------------------------------------------

test("B1 profile 1: exposed P2PK whale", () => {
  const sc = buildScorecard(whaleFixture());
  eq(sc.mode, "wallet", "mode");
  eq(sc.status, "EXPOSED_AT_REST", "status");
  eq(sc.classification.type, "P2PK", "type");
  eq(sc.classification.publicKeyHex, G_PK, "public key");
  eq(severityOf(sc, "P2PK_KEY_EXPOSED_AT_REST"), "critical", "exposure finding");
  eq([sc.inventory.utxoCount, sc.inventory.totalErg, sc.inventory.totalNanoErg, sc.inventory.distinctTokens], [3, "61234.5", "61234500000000", 0], "inventory");
  eq(sc.inventory.boxIdsVerified, 3, "box ids verified");
  eq(sc.inventory.boxSizeCaps.boxesOverConservative.length, 0, "no oversized box");
  const r = sc.inventory.storageRent;
  eq([r.oldestBoxAgeBlocks, r.newestBoxAgeBlocks], [1_060_080, 40_080], "ages");
  eq([r.boxesAtRefreshAge, r.boxesWithin180DaysOfRent, r.boxesRentEligible], [2, 2, 1], "rent tiers");
  eq([r.blocksUntilFirstRent, r.daysUntilFirstRent], [0, 0], "rent due");
  ok(findingIds(sc).includes("STORAGE_RENT_ELIGIBLE") && findingIds(sc).includes("STORAGE_RENT_WITHIN_180_DAYS"), "rent findings");
  eq([sc.recommendation.profile, sc.recommendation.primaryPath.id, sc.recommendation.alternativePath.id], ["vault", "arm-then-finalize", "pure-slh-dsa"], "recommendation");
  ok(sc.recommendation.primaryPath.summary.includes("R5 inside [H+720, H+725]"), "R5 window");
  ok(/Airlock veto/.test(sc.recommendation.primaryPath.summary) && /SLH-DSA veto/.test(sc.recommendation.primaryPath.summary), "veto paths");
  const m = sc.migration;
  // 253 + (459 - 36) + 2 * 90 = 856 B; 13,406 + 2 * 2,810 = 19,026 cost.
  eq([m.applicable, m.txCount, m.totalBytes, m.totalCost, m.destinationTreeBytes], [true, 1, 856, 19_026, 459], "migration");
  eq([m.estimatedFeeNanoErg, m.estimatedFeeErg, m.minBlocksLowerBound, m.ergSufficient], ["1100000", "0.0011", 1, true], "fee");
  eq(m.blockBudget, { maxBlockCost: 8_001_091, candidateGeneratorCostReserve: 500_000, effectiveBlockCost: 7_501_091, feeCollectionBaseCost: 10_298, feeCollectionCostPerTx: 2_496, emissionTxCost: 14_059 }, "block budget");
  eq([m.limits.maxRelayTxBytes, m.limits.maxTxCost, m.limits.mainnetDefaultMaxTxCost, m.limits.outputBoxCapBytes], [98_304, 1_000_000, 4_900_000, 858], "limits");
  ok(m.notes.some((n) => n.includes("CandidateGenerator") && n.includes("500,000 reserve") && n.includes("fee-collection") && n.includes("10,298 plus 2,496")), "reserve and fee-collection note");
});

test("B2 profile 2: multi-token P2PK wallet with ergo#2251-oversized boxes", () => {
  const sc = buildScorecard(multiTokenFixture());
  eq(sc.status, "EXPOSED_AT_REST", "status");
  eq([sc.inventory.utxoCount, sc.inventory.totalErg, sc.inventory.distinctTokens, sc.inventory.tokenEntries], [3, "2.5", 90, 90], "inventory");
  const caps = sc.inventory.boxSizeCaps;
  eq([caps.conservativeBytes, caps.currentBytes], [858, 1_717], "caps");
  // 5 B value + 36 B script + 3 B height + 1 B + 33 B per token + 1 B + 32 B tx id + 1 B index.
  eq(caps.boxesOverConservative.map((b) => [b.bytes, b.tokens]), [[2_059, 60], [1_069, 30]], "over 858 B");
  eq(caps.boxesOverCurrent.map((b) => [b.bytes, b.tokens]), [[2_059, 60]], "over 1,717 B");
  eq(sc.inventory.largestBoxBytes, 2_059, "largest box");
  eq([severityOf(sc, "BOX_OVER_1717_BYTES"), severityOf(sc, "BOX_OVER_858_BYTES")], ["warning", "warning"], "size findings");
  eq([sc.recommendation.profile, sc.recommendation.primaryPath.id, sc.recommendation.alternativePath.id], ["hot", "p2mr-pq-v2", "quantum-airlock"], "recommendation");
  ok(sc.recommendation.primaryPath.summary.includes("364 B") && sc.recommendation.primaryPath.summary.includes("125.5 B per UTXO"), "P2MR-PQ figures");
  const m = sc.migration;
  eq([m.txCount, m.transactions[0].inputs, m.transactions[0].destinationOutputs, m.transactions[0].distinctTokens], [1, 3, 9, 90], "token packing");
  // 459 B script + 49 B overhead + 10 tokens * 33 B = 838 B per destination box.
  eq(m.transactions[0].largestOutputBoxBytes, 838, "largest destination box");
  ok(m.transactions[0].largestOutputBoxBytes <= ERGO_PARAMS.boxBytesCapConservative, "destination boxes within 858 B");
  // 253 + 423 + 2 * 90 + 8 * (459 + 12) + 90 * 32 + 90 * 2 = 7,684 B
  // 13,406 + 2 * 2,810 + 8 * 298 + (90 + 3 * 90) * 100 = 57,410 cost
  eq([m.totalBytes, m.totalCost], [7_684, 57_410], "size and cost");
  eq(m.minOutputValueNanoErg, String(9 * 838 * 360), "box minimums");
  eq(m.ergSufficient, true, "ERG sufficient");
});

test("B3 profile 3: P2SH address carries the 192-bit collision warning", () => {
  const sc = buildScorecard(p2shFixture());
  eq(sc.status, "HASH_COMMITMENT_192_BIT", "status");
  eq([sc.classification.type, sc.classification.scriptHashHex], ["P2SH", P2SH_HASH], "classification");
  eq([sc.classification.quantumCollisionWorkLog2, sc.classification.quantumPreimageWorkLog2], [64, 96], "bounds");
  eq(severityOf(sc, "P2SH_192_BIT_COMMITMENT"), "warning", "finding");
  ok(sc.findings[0].message.includes("2^64") && sc.findings[0].message.includes("192-bit"), "finding text");
  ok(!findingIds(sc).includes("P2PK_KEY_EXPOSED_AT_REST"), "no P2PK finding");
  eq([sc.inventory.utxoCount, sc.inventory.totalErg], [2, "500"], "inventory");
  eq(sc.migration.applicable, false, "no size estimate without the redeem script");
  eq(sc.recommendation.profile, "hot", "profile");
  ok(renderText(sc).includes("about 2^64 (Brassard-Hoyer-Tapp)"), "text report");
});

test("B4 profile 4: wallet already on the 64 B Pure SLH-DSA stub", () => {
  const sc = buildScorecard(stubFixture());
  eq(sc.status, "PQ_COMMITMENT_AT_REST", "status");
  const p = sc.classification.p2s;
  eq([p.kind, p.treeBytes, p.verifierVarId, p.pqAtRest], ["layer0-stub64", 64, 7, true], "stub");
  eq(p.commitmentHex, "185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf6", "verifier hash");
  eq(findingIds(sc), ["PQ_STUB_AT_REST", "STUB_VERIFIER_BACKUP"], "findings");
  ok(sc.findings.every((f) => f.severity === "ok" || f.severity === "info"), "no warning");
  eq([sc.inventory.utxoCount, sc.inventory.totalErg], [2, "2510"], "inventory");
  // 6 B value + 64 B script + 3 B height + 1 B + 1 B + 32 B tx id + 1 B index = 108 B at most.
  ok(sc.inventory.largestBoxBytes <= 110, "stub boxes stay small");
  eq(sc.migration.applicable, false, "nothing to migrate");
  ok(sc.recommendation.headline.startsWith("No migration needed"), "headline");
  eq(sc.recommendation.profile, "cold", "profile");
});

test("B5 profile 5: malformed input is rejected (negative guards)", () => {
  const good = whaleFixture();
  const withBox = (patch) => ({ ...good, boxes: [{ ...good.boxes[0], ...patch }, ...good.boxes.slice(1)] });
  const flip = (s, i) => s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1);

  throws(() => buildScorecard(null), /not a JSON object/, "null snapshot");
  throws(() => buildScorecard([]), /not a JSON object/, "array snapshot");
  throws(() => buildScorecard({ ...good, address: flip(G_ADDRESS, 20) }), /checksum mismatch/, "bad checksum");
  throws(() => buildScorecard({ ...good, address: G_ADDRESS.slice(0, -1) }), /checksum mismatch|too short/, "truncated address");
  throws(() => buildScorecard({ ...good, address: "9fSgJ7Bm0OIl" }), /Base58 alphabet/, "non-Base58 characters");
  throws(() => buildScorecard({ ...good, address: "" }), /empty/, "empty address");
  throws(() => buildScorecard({ ...good, address: 42 }), /must be a string/, "numeric address");
  throws(() => buildScorecard({ ...good, address: "1".repeat(9000) }), /too long/, "oversized address");
  // Valid checksum, unknown type nibble 4 and unknown network nibble 0x20.
  const forge = (head) => {
    const body = Uint8Array.from([head, ...hexToBytes(G_PK)]);
    return base58Encode(Uint8Array.from([...body, ...blake2b256(body).subarray(0, 4)]));
  };
  throws(() => decodeErgoAddress(forge(0x04)), /unknown address type/, "unknown type");
  throws(() => decodeErgoAddress(forge(0x21)), /unknown network/, "unknown network");
  throws(() => decodeErgoAddress(encodeErgoAddress("mainnet", "P2PK", "04" + G_PK.slice(2))), /compressed secp256k1/, "bad point prefix");
  throws(() => decodeErgoAddress(encodeErgoAddress("mainnet", "P2SH", P2SH_HASH + "00")), /24-byte/, "bad P2SH length");

  throws(() => buildScorecard({ ...good, network: "testnet" }), /does not match the address network/, "network mismatch");
  throws(() => buildScorecard({ ...good, height: 0 }), /positive block height/, "zero height");
  throws(() => buildScorecard({ ...good, height: "1940080" }), /positive block height/, "string height");
  throws(() => buildScorecard({ ...good, boxes: {} }), /not an array/, "boxes not an array");
  throws(() => buildScorecard({ ...good, boxes: [null] }), /not an object/, "null box");
  throws(() => buildScorecard(withBox({ boxId: "xyz" })), /32-byte hex id/, "bad box id");
  throws(() => buildScorecard({ ...good, boxes: [good.boxes[0], good.boxes[0]] }), /duplicate box/, "duplicate box");
  throws(() => buildScorecard(withBox({ value: -5 })), /non-negative integer/, "negative value");
  throws(() => buildScorecard(withBox({ value: 1.5 })), /non-negative integer/, "fractional value");
  throws(() => buildScorecard(withBox({ value: "0" })), /out of range/, "zero value");
  throws(() => buildScorecard(withBox({ value: "9223372036854775808" })), /out of range/, "value above Long.MaxValue");
  throws(() => buildScorecard(withBox({ value: 2 ** 60 })), /safe non-negative integer/, "unsafe number");
  throws(() => buildScorecard(withBox({ value: "1e9" })), /non-negative integer/, "exponent notation");
  throws(() => buildScorecard(withBox({ ergoTree: "zz" })), /not hex/, "non-hex script");
  throws(() => buildScorecard(withBox({ ergoTree: "0008cd" + "03" + G_PK.slice(2) })), /does not belong to the address/, "box of another key");
  throws(() => buildScorecard(withBox({ address: "9fRAWhdxEsTcdb8PhGNrZfwqa65zfkuYHAMmkQLcic1gdLSV5vA" })), /another address/, "box labelled with another address");
  throws(() => buildScorecard(withBox({ creationHeight: HEIGHT + 1 })), /above the snapshot height/, "box from the future");
  throws(() => buildScorecard(withBox({ creationHeight: -1 })), /not a block height/, "negative creation height");
  throws(() => buildScorecard(withBox({ assets: [{ tokenId: "ab", amount: 1 }] })), /tokenId/, "bad token id");
  throws(() => buildScorecard(withBox({ assets: [{ tokenId: tokenId(0), amount: 0 }] })), /out of range/, "zero token amount");
  throws(() => buildScorecard(withBox({ assets: Array.from({ length: 256 }, (_, i) => ({ tokenId: tokenId(i), amount: 1 })) })), /more than 255 tokens/, "256 tokens");
  throws(() => buildScorecard(withBox({ additionalRegisters: { R5: "0402" } })), /not consecutive/, "register gap");
  throws(() => buildScorecard(withBox({ additionalRegisters: { R3: "0402" } })), /unknown register/, "unknown register");
  throws(() => buildScorecard(withBox({ additionalRegisters: { R4: "04zz" } })), /not hex/, "non-hex register");
  throws(() => buildScorecard(withBox({ index: 70000 })), /output index/, "index out of range");
  throws(() => buildScorecard(withBox({ index: null })), /transactionId given without index/, "transaction id without index");
  throws(() => buildScorecard(withBox({ transactionId: hashHex("other-tx") })), /does not match the id recomputed/, "wrong transaction id");
  throws(() => buildScorecard(withBox({ value: "40000000000001" })), /does not match the id recomputed/, "altered value");
  throws(() => buildScorecard(withBox({ additionalRegisters: { R4: "0402" } })), /does not match the id recomputed/, "injected register");
  throws(() => buildScorecard(good, { profile: "custody" }), /unknown value/, "unknown profile");
  throws(() => buildScorecard(good, { feeNano: 999_999n }), /minimal relay fee/, "fee below minimum");
  // A P2SH snapshot must carry the script hash of the address.
  const p2sh = p2shFixture();
  throws(() => buildScorecard({ ...p2sh, boxes: [mkBox(G_TREE, "x", { value: ERG, creationHeight: 1_900_000 })] }), /does not belong to the address/, "foreign box in a P2SH snapshot");
});

// --------------------------------------------------------------------------------------------
// C. Recognition, boundaries, packing
// --------------------------------------------------------------------------------------------

test("C1 P2S recognition: P2MR-PQ wrappers, stub variants and custom contracts", () => {
  const root = "a1".repeat(32);
  for (const t of KNOWN_TEMPLATES) {
    const tree = t.maskedHex.slice(0, 22) + root + t.maskedHex.slice(86);
    const c = classifyP2sTree(tree);
    eq([c.kind, c.treeBytes, c.commitmentHex, c.pqAtRest], [t.id, t.treeBytes, root, true], t.id);
    eq(classifyP2sTree(tree.toUpperCase()).kind, t.id, `${t.id} upper case`);
    // One altered byte outside the commitment must not match.
    const mutated = tree.slice(0, 200) + (tree[200] === "0" ? "1" : "0") + tree.slice(201);
    eq(classifyP2sTree(mutated).kind, "custom-contract", `${t.id} mutated`);
    eq(classifyP2sTree(tree + "00").kind, "custom-contract", `${t.id} extended`);
  }
  const wrapper = KNOWN_TEMPLATES[0];
  const tree = wrapper.maskedHex.slice(0, 22) + root + wrapper.maskedHex.slice(86);
  const address = encodeErgoAddress("mainnet", "P2S", tree);
  const sc = buildScorecard({ address, height: HEIGHT, boxes: [mkBox(tree, "wrap-0", { value: ERG, creationHeight: 1_939_000 })] });
  eq([sc.status, sc.classification.p2s.kind], ["PQ_COMMITMENT_AT_REST", "p2mr-pq-v2"], "wrapper wallet");
  eq(findingIds(sc), ["PQ_WRAPPER_AT_REST", "TEMPLATE_PRE_AUDIT"], "wrapper findings");
  // 5 B value + 459 B script + 3 B height + 1 B + 1 B + 32 B tx id + 1 B index.
  eq(sc.inventory.largestBoxBytes, 502, "502 B resting box");
  eq(sc.migration.applicable, false, "wrapper needs no migration");

  eq(classifyP2sTree(PURE_STUB_TREE.replace("e3070e", "e3080e").replace("d40807", "d40808")).verifierVarId, 8, "stub with variable 8");
  eq(classifyP2sTree(PURE_STUB_TREE.replace("d40807", "d40808")).kind, "custom-contract", "stub with mismatched variable ids");
  eq(classifyP2sTree(PURE_STUB_TREE.replace("e3070e", "e3030e").replace("d40807", "d40803")).kind, "custom-contract", "stub variable below 4");
  eq(classifyP2sTree(PURE_STUB_TREE.replace("e3070e", "e37f0e").replace("d40807", "d4087f")).kind, "custom-contract", "stub variable above 126");
  eq(classifyP2sTree(PURE_STUB_TREE + "00").kind, "custom-contract", "stub with trailing byte");

  const custom = buildScorecard({ address: "4MQyML64GnzMxZgm", height: HEIGHT, boxes: [mkBox("10010101d17300", "c-0", { value: ERG, creationHeight: 1_900_000 })] });
  eq([custom.status, custom.classification.p2s.kind, custom.migration.applicable], ["CUSTOM_CONTRACT_NOT_ASSESSED", "custom-contract", false], "custom contract");
  eq(findingIds(custom), ["CUSTOM_CONTRACT_NOT_ASSESSED"], "custom finding");
});

test("C2 profile selection and --profile override", () => {
  const mk = (erg, creationHeight = 1_939_000) => ({ address: G_ADDRESS, height: HEIGHT, boxes: [mkBox(G_TREE, `p-${erg}-${creationHeight}`, { value: erg, creationHeight })] });
  const prof = (snap, o) => {
    const r = buildScorecard(snap, o).recommendation;
    return [r.profile, r.primaryPath.id, r.alternativePath.id];
  };
  eq(prof(mk(999n * ERG + 999_999_999n)), ["hot", "p2mr-pq-v2", "quantum-airlock"], "just below 1,000 ERG");
  eq(prof(mk(1_000n * ERG)), ["cold", "pure-slh-dsa", "hybrid-slh-dsa"], "1,000 ERG");
  eq(prof(mk(50_000n * ERG - 1n)), ["cold", "pure-slh-dsa", "hybrid-slh-dsa"], "just below 50,000 ERG");
  eq(prof(mk(50_000n * ERG)), ["vault", "arm-then-finalize", "pure-slh-dsa"], "50,000 ERG");
  eq(prof(mk(5n * ERG, HEIGHT - 525_600)), ["cold", "pure-slh-dsa", "hybrid-slh-dsa"], "dormant for 2 years");
  eq(prof(mk(5n * ERG, HEIGHT - 525_599)), ["hot", "p2mr-pq-v2", "quantum-airlock"], "one block short of dormant");
  eq(prof(mk(5n * ERG), { profile: "vault" }), ["vault", "arm-then-finalize", "pure-slh-dsa"], "override");
  const sc = buildScorecard(mk(5n * ERG), { profile: "cold" });
  ok(sc.recommendation.profileReason.startsWith("set by --profile"), "override reason");
  // Destination script size follows the chosen path: 64 B stub instead of the 459 B wrapper.
  eq([sc.migration.destinationTreeBytes, sc.migration.totalBytes], [64, 253 + 28], "64 B destination");
  const empty = buildScorecard({ address: G_ADDRESS, height: HEIGHT, boxes: [] });
  eq([empty.inventory.utxoCount, empty.inventory.totalErg, empty.migration.applicable, empty.recommendation.profile], [0, "0", false, "hot"], "empty wallet");
  ok(PQ_PATHS["pure-slh-dsa"].summary.includes("9,724 B"), "path figures");
  // Zero-fork path figures pinned to the promoted hardened ergo-6.0.8 run (default var(7) = d10100 filler).
  const figures = {
    "p2mr-pq-v2": [
      "459 B script, 502 B resting box",
      "364 B at 14,524 cost",
      "783 of your addresses in a single 98,301 B transaction at 2,843,389 cost",
      "260 addresses under a 1,000,000 cost limit (39,202 B at 998,409 cost)",
      "var(7) = d10100",
      "the 3-byte sigmaProp(false) filler accepted by both sigma-state and unmodified sigma-rust@e8689340",
      "Addresses are unlinkable at rest; a joint sweep links the inputs it spends on chain",
    ],
    "quantum-airlock": ["635 B at 15,348 cost for an ERG-only rescue", "670 B at 15,751 cost with tokens"],
    "arm-then-finalize": [
      "arm: 1,338 B at 16,177 cost",
      "630 B Armed Box",
      "at or below 825 B",
      "at least 4,000,000 nanoERG",
      "R5 inside [H+720, H+725]",
      "R5 + 21,600",
      "finalize (243 B at 14,790 cost)",
      "Airlock veto (306 B at 14,866 cost)",
      "post-quantum vault D_A (9,504 B at 85,887 cost)",
    ],
  };
  for (const [id, parts] of Object.entries(figures)) {
    for (const part of parts) ok(PQ_PATHS[id].summary.includes(part), `${id} summary pins "${part}"`);
  }
  // Figures of the pre-hardening and pre-ArmFinalizeMaxDelay runs must not survive in any path summary.
  const stale = [
    "624 B",
    "15,290",
    "659 B",
    "15,693",
    "1,276 B",
    "16,133",
    "237 B",
    "14,667",
    "300 B",
    "14,721",
    "9,899 B",
    "85,637",
    "1,319 B",
    "14,749",
    "14,836",
    "88,077",
  ];
  for (const p of Object.values(PQ_PATHS)) {
    for (const old of stale) ok(!p.summary.includes(old), `${p.id} summary still cites ${old}`);
  }
});

test("C3 consolidation packing under 96 KiB and 1,000,000 cost, measured block budget", () => {
  const snap = (n) => normalizeSnapshot({ address: G_ADDRESS, height: HEIGHT, boxes: plainBoxes(n) });
  const m400 = estimateMigration(snap(400), "p2mr-pq-v2");
  eq(m400.limits.maxP2pkInputsPerTokenFreeTx, 352, "max inputs per transaction");
  eq(m400.transactions.map((t) => t.inputs), [352, 48], "400 boxes");
  // 13,406 + 351 * 2,810 = 999,716; 253 + 423 + 351 * 90 + 1 B longer input count = 32,267
  eq([m400.transactions[0].cost, m400.transactions[0].bytes], [999_716, 32_267], "full transaction");
  eq([m400.transactions[1].cost, m400.transactions[1].bytes], [145_476, 4_906], "remainder transaction");
  eq([m400.estimatedFeeErg, m400.minBlocksLowerBound], ["0.0022", 1], "fee and blocks");
  eq(estimateMigration(snap(352), "p2mr-pq-v2").txCount, 1, "352 boxes fit one transaction");
  eq(estimateMigration(snap(353), "p2mr-pq-v2").txCount, 2, "353 boxes need two");
  const m3520 = estimateMigration(snap(3_520), "p2mr-pq-v2");
  // Each full transaction uses 999,716 + 2,496 of the block budget: 7 fit, the 8th does not.
  eq([m3520.txCount, m3520.minBlocksLowerBound, m3520.estimatedFeeErg], [10, 2, "0.011"], "3,520 boxes");
  for (const t of m3520.transactions) ok(t.bytes <= 98_304 && t.cost <= 1_000_000, "limits respected");
  const txsOf = (n, cost, bytes = 253) => Array.from({ length: n }, () => ({ cost, bytes }));
  // Measured on ergo-6.0.8 block assembly: 470 plain P2PK transactions (13,406 cost) fill a candidate block.
  // floor((7,501,091 - 1 - 10,298 - 14,059) / (13,406 + 2,496)) = 470.
  eq([minBlocksLowerBound([]), minBlocksLowerBound(txsOf(470, 13_406)), minBlocksLowerBound(txsOf(471, 13_406))], [0, 1, 2], "470 P2PK transactions per block");
  // Same closed form for the measured 66,796 and 122,996 cost profiles: 107 and 59 per block.
  eq([minBlocksLowerBound(txsOf(107, 66_796)), minBlocksLowerBound(txsOf(108, 66_796))], [1, 2], "107 per block at 66,796 cost");
  eq([minBlocksLowerBound(txsOf(59, 122_996)), minBlocksLowerBound(txsOf(60, 122_996))], [1, 2], "59 per block at 122,996 cost");
  // Strict cost limit: user cost plus 2,496 per transaction may reach 7,476,733 (7,501,091 - 1 - 10,298 - 14,059).
  // 3,735,870 + 3,735,871 + 2 * 2,496 = 7,476,733 fits; one unit more does not.
  eq([minBlocksLowerBound([{ cost: 3_735_870, bytes: 253 }, { cost: 3_735_871, bytes: 253 }]), minBlocksLowerBound(txsOf(2, 3_735_871))], [1, 2], "strict cost limit");
  // Block size: 1,271,009 B limit, strict, less the 424 B emission transaction.
  eq([minBlocksLowerBound(txsOf(12, 10_000, 98_304)), minBlocksLowerBound(txsOf(13, 10_000, 98_304))], [1, 2], "block size limit");
  eq([minBlocksLowerBound(txsOf(2, 10_000, 635_292)), minBlocksLowerBound([{ cost: 10_000, bytes: 635_292 }, { cost: 10_000, bytes: 635_293 }])], [1, 2], "strict size limit with the emission transaction");
  eq(estimateMigration(snap(3), "p2mr-pq-v2", 2_000_000n).estimatedFeeErg, "0.002", "custom fee");
  // Dust wallet: ERG does not cover the fee plus the destination box minimum.
  const dust = estimateMigration(normalizeSnapshot({ address: G_ADDRESS, height: HEIGHT, boxes: plainBoxes(1, 1_000_000n) }), "p2mr-pq-v2");
  eq(dust.ergSufficient, false, "dust wallet");
  // Token-heavy wallet: the size limit binds and every destination box stays within 858 B.
  const heavy = Array.from({ length: 40 }, (_, i) =>
    mkBox(G_TREE, `heavy-${i}`, { value: ERG, creationHeight: 1_939_000, assets: Array.from({ length: 100 }, (_, j) => ({ tokenId: tokenId(i * 100 + j), amount: 1_000_000n })) })
  );
  const mh = estimateMigration(normalizeSnapshot({ address: G_ADDRESS, height: HEIGHT, boxes: heavy }), "p2mr-pq-v2");
  ok(mh.txCount > 1, "token-heavy wallet needs several transactions");
  eq(mh.transactions.reduce((s, t) => s + t.inputs, 0), 40, "every box is spent once");
  for (const t of mh.transactions) ok(t.bytes <= 98_304 && t.cost <= 1_000_000 && t.largestOutputBoxBytes <= 858, "limits respected with tokens");
});

test("C4 storage-rent tiers at their exact boundaries", () => {
  const tiers = (age) => {
    const r = buildScorecard({ address: G_ADDRESS, height: 2_000_000, boxes: [mkBox(G_TREE, `age-${age}`, { value: ERG, creationHeight: 2_000_000 - age })] }).inventory.storageRent;
    return [r.boxesAtRefreshAge, r.boxesWithin180DaysOfRent, r.boxesRentEligible];
  };
  eq(tiers(788_399), [0, 0, 0], "below refresh age");
  eq(tiers(788_400), [1, 0, 0], "refresh age");
  eq(tiers(921_599), [1, 0, 0], "181 days before rent");
  eq(tiers(921_600), [1, 1, 0], "180 days before rent");
  eq(tiers(1_051_199), [1, 1, 0], "one block before rent");
  eq(tiers(1_051_200), [1, 1, 1], "rent eligible");
  eq([ERGO_PARAMS.storagePeriodBlocks - ERGO_PARAMS.rentWarningWindowBlocks, ERGO_PARAMS.rentWarningWindowBlocks / ERGO_PARAMS.blocksPerDay], [921_600, 180], "180 day window");
  const r = buildScorecard({ address: G_ADDRESS, height: 2_000_000, boxes: [mkBox(G_TREE, "age-x", { value: ERG, creationHeight: 1_000_000 })] }).inventory.storageRent;
  eq([r.blocksUntilFirstRent, r.daysUntilFirstRent], [51_200, 71], "countdown");
});

test("C5 ergo#2251 box-size bounds at their exact boundaries", () => {
  eq([ERGO_PARAMS.boxBytesCapConservative, ERGO_PARAMS.boxBytesCapCurrent], [858, 1_717], "caps");
  ok(858 * 2_500_000 <= 2_147_483_647 && 859 * 2_500_000 > 2_147_483_647, "858 B is the last safe size at factor 2,500,000");
  ok(1_717 * 1_250_000 <= 2_147_483_647 && 1_718 * 1_250_000 > 2_147_483_647, "1,717 B is the last safe size at factor 1,250,000");
  // A token-free P2PK box is 79 B; a register of n bytes adds n bytes.
  const sized = (bytes) => {
    const reg = "0e" + "00".repeat(bytes - 79 - 1); // not parsed, only measured
    const sc = buildScorecard({ address: G_ADDRESS, height: HEIGHT, boxes: [mkBox(G_TREE, `size-${bytes}`, { value: ERG, creationHeight: 1_900_000, registers: { R4: reg } })] });
    eq(sc.inventory.largestBoxBytes, bytes, `size ${bytes}`);
    return [sc.inventory.boxSizeCaps.boxesOverConservative.length, sc.inventory.boxSizeCaps.boxesOverCurrent.length];
  };
  eq(sized(858), [0, 0], "858 B");
  eq(sized(859), [1, 0], "859 B");
  eq(sized(1_717), [1, 0], "1,717 B");
  eq(sized(1_718), [1, 1], "1,718 B");
  const base = buildScorecard({ address: G_ADDRESS, height: HEIGHT, boxes: plainBoxes(1) });
  eq(base.inventory.largestBoxBytes, 79, "token-free P2PK box");
  // Explorer-style register objects are accepted.
  const b = mkBox(G_TREE, "reg-obj", { value: ERG, creationHeight: 1_900_000, registers: { R4: "0402", R5: "0e0101" } });
  const explorerStyle = { ...b, additionalRegisters: { R4: { serializedValue: "0402", sigmaType: "SInt", renderedValue: "1" }, R5: { serializedValue: "0e0101" } } };
  eq(buildScorecard({ address: G_ADDRESS, height: HEIGHT, boxes: [explorerStyle] }).inventory.boxIdsVerified, 1, "explorer-style registers");
  // Without transactionId and index the size is still measured and the id is not claimed as verified.
  const { transactionId, index, ...noRef } = plainBoxes(1)[0];
  const sc = buildScorecard({ address: G_ADDRESS, height: HEIGHT, boxes: [noRef] });
  eq([sc.inventory.largestBoxBytes, sc.inventory.boxIdsVerified], [79, 0], "box without reference");
});

// --------------------------------------------------------------------------------------------
// D. Live mode through a stubbed fetch and a fake clock (no network)
// --------------------------------------------------------------------------------------------

function fakeNet(routes) {
  const calls = [];
  let clock = 1_000_000;
  const sleeps = [];
  const net = {
    calls,
    sleeps,
    fetchImpl: async (url, init) => {
      calls.push({ url, at: clock, method: (init && init.method) || "GET", body: init && init.body, redirect: init && init.redirect, signal: init && init.signal });
      const r = await routes(url, init, calls.length);
      if (r instanceof Error) throw r;
      const status = r.status ?? 200;
      return { status, ok: status >= 200 && status < 300, text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)) };
    },
    sleepImpl: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
    nowImpl: () => clock,
    makeSignal: (ms) => ({ timeoutMs: ms }),
  };
  return net;
}

const nodeBox = (b) => ({ ...b, value: Number(b.value), assets: b.assets.map((a) => ({ tokenId: a.tokenId, amount: Number(a.amount) })), address: G_ADDRESS, inclusionHeight: b.creationHeight + 2, globalIndex: 1, spentTransactionId: null });

test("D1 live node mode: one address, sequential paging, pacing of at least 250 ms", async () => {
  const boxes = plainBoxes(203);
  const net = fakeNet((url, init) => {
    const u = new URL(url);
    if (u.pathname === "/info") return { body: { fullHeight: HEIGHT, headersHeight: HEIGHT } };
    if (u.pathname === "/blockchain/box/unspent/byAddress") {
      const offset = Number(u.searchParams.get("offset"));
      const limit = Number(u.searchParams.get("limit"));
      return { body: boxes.slice(offset, offset + limit).map(nodeBox) };
    }
    return { status: 404, body: {} };
  });
  const snap = await fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053/", ...net });
  eq([snap.source, snap.height, snap.boxes.length, snap.fetch.requests], ["node", HEIGHT, 203, 5], "snapshot");
  eq(net.calls.map((c) => `${c.method} ${new URL(c.url).pathname}${new URL(c.url).search}`), [
    "GET /info",
    "POST /blockchain/box/unspent/byAddress?offset=0&limit=100",
    "POST /blockchain/box/unspent/byAddress?offset=100&limit=100",
    "POST /blockchain/box/unspent/byAddress?offset=200&limit=100",
    "GET /info",
  ], "request sequence");
  ok(net.calls.every((c) => c.url.startsWith("http://node.example:9053/")), "single host");
  ok(net.calls.filter((c) => c.method === "POST").every((c) => c.body === G_ADDRESS), "only the requested address is queried");
  ok(net.calls.every((c) => c.redirect === "error" && c.signal.timeoutMs === 30_000), "redirects refused, timeout set");
  for (let i = 1; i < net.calls.length; i++) ok(net.calls[i].at - net.calls[i - 1].at >= 250, "requests spaced by at least 250 ms");
  const sc = buildScorecard(snap, { source: snap.source });
  eq([sc.source, sc.inventory.utxoCount, sc.inventory.boxIdsVerified, sc.inventory.totalErg], ["node", 203, 203, "203"], "scorecard from live data");
});

test("D2 live explorer mode: response shape, large amounts kept exact", async () => {
  const big = mkBox(G_TREE, "big", { value: 9_007_199_254_740_993n, creationHeight: 1_900_000, assets: [{ tokenId: tokenId(1), amount: 9_223_372_036_854_775_807n }] });
  const rawBig = JSON.stringify({ ...big, address: G_ADDRESS }).replace(`"value":"${big.value}"`, `"value":${big.value}`).replace(`"amount":"9223372036854775807"`, `"amount":9223372036854775807`);
  const net = fakeNet((url) => {
    const u = new URL(url);
    if (u.pathname === "/api/v1/networkState") return { body: { height: HEIGHT } };
    if (u.pathname === `/api/v1/boxes/unspent/byAddress/${G_ADDRESS}`) return { body: `{"items":[${rawBig}],"total":1}` };
    return { status: 404, body: {} };
  });
  const snap = await fetchWalletSnapshot(G_ADDRESS, net);
  eq(snap.source, "explorer", "source");
  ok(net.calls.every((c) => c.url.startsWith("https://api.ergoplatform.com/") && c.method === "GET"), "default explorer, GET only");
  const sc = buildScorecard(snap, { source: snap.source });
  eq([sc.inventory.totalNanoErg, sc.inventory.tokens[0].amount, sc.inventory.boxIdsVerified], ["9007199254740993", "9223372036854775807", 1], "exact 64-bit amounts");
});

test("D3 live mode guards: retries, backoff, hard failures, limits, endpoint validation", async () => {
  // 503 twice, then success: retried with exponential backoff.
  let n = 0;
  const flaky = fakeNet((url) => {
    const u = new URL(url);
    if (u.pathname === "/info") return ++n <= 2 ? { status: 503, body: {} } : { body: { fullHeight: HEIGHT } };
    return { body: [] };
  });
  const snap = await fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...flaky });
  eq([snap.boxes.length, snap.fetch.requests], [0, 5], "retried");
  ok(flaky.sleeps.includes(2_000) && flaky.sleeps.includes(4_000), "exponential backoff");

  // 400 is not retried.
  const hard = fakeNet(() => ({ status: 400, body: {} }));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...hard }), /request failed \(\/info\): HTTP 400/, "hard failure");
  eq(hard.calls.length, 1, "no retry on 400");

  // Persistent network failure: bounded attempts (1 + 3 retries), address never echoed in the error.
  const down = fakeNet(() => new Error("connect ECONNREFUSED"));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, down), /request failed \(\/api\/v1\/networkState\): connect ECONNREFUSED/, "network down");
  eq(down.calls.length, 4, "bounded retries");

  const full = fakeNet((url) => (new URL(url).pathname === "/info" ? { body: { fullHeight: HEIGHT } } : { body: plainBoxes(100).map(nodeBox) }));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", maxBoxes: 200, ...full }), /more than 200 boxes/, "box cap");
  eq(full.calls.filter((c) => c.method === "POST").length, 2, "paging stops at the cap");

  const idle = fakeNet(() => ({ body: {} }));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { paceMs: 100, ...idle }), /250 ms is the minimum/, "pacing floor");
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { timeoutMs: 500, ...idle }), /timeout/, "timeout floor");
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "ftp://node.example", ...idle }), /only http and https/, "protocol");
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://user:pw@node.example", ...idle }), /credentials/, "credentials in URL");
  await rejects(() => fetchWalletSnapshot("not-an-address!", idle), /Base58 alphabet/, "address validated before any request");
  await rejects(() => fetchWalletSnapshot("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN", idle), /testnet address/, "testnet needs an explicit endpoint");
  eq(idle.calls.length, 0, "no request was sent by any rejected call");

  const syncing = fakeNet(() => ({ body: { fullHeight: null } }));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...syncing }), /no full height/, "syncing node");
  const odd = fakeNet((url) => (new URL(url).pathname === "/info" ? { body: { fullHeight: HEIGHT } } : { body: { error: 1 } }));
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...odd }), /unexpected response shape/, "bad shape");

  // A node that returns a box of another address is caught by the scorecard.
  const foreign = mkBox("0008cd03" + G_PK.slice(2), "foreign", { value: ERG, creationHeight: 1_900_000 });
  const lying = fakeNet((url) => (new URL(url).pathname === "/info" ? { body: { fullHeight: HEIGHT } } : { body: [{ ...foreign, address: G_ADDRESS }] }));
  const bad = await fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...lying });
  throws(() => buildScorecard(bad), /does not belong to the address/, "foreign box from the endpoint");
});

test("D4 live mode height consistency: mid-scan height change is rescanned, persistent drift fails closed", async () => {
  eq(LIVE_SCAN_HEIGHT_RETRIES, 2, "bounded rescans");
  const boxes = plainBoxes(150);
  // heights[i] is returned by the i-th /info call; a scan reads /info before page 0 and after the last page
  const heightNet = (heights) => {
    let infoCalls = 0;
    let scans = 0;
    const net = fakeNet((url) => {
      const u = new URL(url);
      if (u.pathname === "/info") {
        const h = heights[Math.min(infoCalls, heights.length - 1)];
        infoCalls++;
        return { body: { fullHeight: h, headersHeight: h } };
      }
      if (u.pathname === "/blockchain/box/unspent/byAddress") {
        const offset = Number(u.searchParams.get("offset"));
        const limit = Number(u.searchParams.get("limit"));
        if (offset === 0) scans++;
        // during the first (inconsistent) scan, page 1 has shifted: one box vanished, so 49 boxes come back
        const shifted = scans === 1 && heights[0] !== heights[1];
        const page = boxes.slice(offset, offset + limit).map(nodeBox);
        return { body: shifted && offset > 0 ? page.slice(1) : page };
      }
      return { status: 404, body: {} };
    });
    return { net, infoCalls: () => infoCalls, scans: () => scans };
  };

  // one block lands mid-scan, the rescan is consistent: clean success at the new height
  const once = heightNet([HEIGHT, HEIGHT + 1, HEIGHT + 1, HEIGHT + 1]);
  const snap = await fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...once.net });
  eq([snap.height, snap.boxes.length, snap.fetch.heightBefore, snap.fetch.heightAfter, snap.fetch.scanAttempts], [HEIGHT + 1, 150, HEIGHT + 1, HEIGHT + 1, 2], "rescanned snapshot");
  eq([once.infoCalls(), once.scans(), snap.fetch.requests], [4, 2, 8], "two full scans, each bracketed by a height read");
  eq(snap.boxes.map((b) => b.boxId), boxes.map((b) => b.boxId), "snapshot comes from the consistent scan only");
  eq(buildScorecard(snap, { source: snap.source }).inventory.utxoCount, 150, "scorecard from the consistent scan");

  // drift on the first two scans, stable on the last allowed one: still succeeds (boundary of the retry budget)
  const twice = heightNet([HEIGHT, HEIGHT + 1, HEIGHT + 1, HEIGHT + 2, HEIGHT + 2, HEIGHT + 2]);
  const snap2 = await fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...twice.net });
  eq([snap2.height, snap2.boxes.length, snap2.fetch.scanAttempts, twice.scans()], [HEIGHT + 2, 150, 3, 3], "third scan succeeds");

  // the height keeps moving across every scan: bounded (3 scans) and fail closed, no snapshot
  const drifting = heightNet(Array.from({ length: 20 }, (_, i) => HEIGHT + i));
  await rejects(
    () => fetchWalletSnapshot(G_ADDRESS, { nodeUrl: "http://node.example:9053", ...drifting.net }),
    new RegExp(`chain height moved during each of 3 paginated scans \\(${HEIGHT}->${HEIGHT + 1}, ${HEIGHT + 2}->${HEIGHT + 3}, ${HEIGHT + 4}->${HEIGHT + 5}\\)`),
    "persistent drift"
  );
  eq([drifting.infoCalls(), drifting.scans()], [6, 3], "bounded: 3 scans, 6 height reads, then stop");

  // explorer mode is guarded the same way
  let st = 0;
  const exp = fakeNet((url) => {
    const u = new URL(url);
    if (u.pathname === "/api/v1/networkState") return { body: { height: HEIGHT + st++ } };
    return { body: { items: [], total: 0 } };
  });
  await rejects(() => fetchWalletSnapshot(G_ADDRESS, exp), /chain height moved during each of 3 paginated scans/, "explorer persistent drift");
});

// --------------------------------------------------------------------------------------------
// E. Command line, rendering and output hygiene
// --------------------------------------------------------------------------------------------

async function runCli(argv, env = {}) {
  let out = "";
  let err = "";
  const code = await main(argv, env, { out: (s) => (out += s), err: (s) => (err += s) });
  return { code, out, err };
}

test("E1 argument parsing", () => {
  eq(parseArgs(["--fixture", "a.json"]).format, "text", "default format");
  eq(parseArgs(["--fixture", "a.json", "--json"]).format, "json", "json");
  const a = parseArgs(["--address", G_ADDRESS, "--markdown", "--profile", "cold", "--fee-nano", "2000000"]);
  eq([a.format, a.profile, a.feeNano.toString(), a.address, a.fixture], ["markdown", "cold", "2000000", G_ADDRESS, undefined], "fields");
  throws(() => parseArgs([]), /one of --fixture or --address/, "no mode");
  throws(() => parseArgs(["--fixture", "a", "--address", "b"]), /mutually exclusive/, "both modes");
  throws(() => parseArgs(["--fixture"]), /missing value/, "missing value");
  throws(() => parseArgs(["--fixture", "a", "--json", "--markdown"]), /choose one/, "two formats");
  throws(() => parseArgs(["--fixture", "a", "--profile", "protocol"]), /unknown value/, "unknown profile");
  throws(() => parseArgs(["--fixture", "a", "--fee-nano", "-1"]), /missing value|non-negative/, "bad fee");
  throws(() => parseArgs(["--fixture", "a", "--custody-trace"]), /unknown argument/, "no protocol custody-trace mode");
  throws(() => parseArgs(["--fixture", "a", "--token", "x"]), /unknown argument/, "no token-tracing option");
});

test("E2 command line on fixture files: text, Markdown, JSON, exit codes, determinism", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-scorecard-test-"));
  try {
    const files = {};
    for (const [name, fx] of Object.entries({ whale: whaleFixture(), tokens: multiTokenFixture(), p2sh: p2shFixture(), stub: stubFixture() })) {
      files[name] = path.join(dir, `${name}.json`);
      fs.writeFileSync(files[name], JSON.stringify(fx, null, 2));
    }
    const hygiene = (s, label) => {
      ok(/^[\x09\x0a\x20-\x7e]*$/.test(s), `${label}: output is plain ASCII`);
      ok(!s.includes("undefined") && !s.includes("NaN") && !s.includes("[object"), `${label}: no rendering defect`);
    };
    for (const name of Object.keys(files)) {
      const text = await runCli(["--fixture", files[name]]);
      const md = await runCli(["--fixture", files[name], "--markdown"]);
      const json = await runCli(["--fixture", files[name], "--json"]);
      eq([text.code, md.code, json.code, text.err + md.err + json.err], [0, 0, 0, ""], `${name} exit codes`);
      hygiene(text.out, `${name} text`);
      hygiene(md.out, `${name} markdown`);
      hygiene(json.out, `${name} json`);
      const parsed = JSON.parse(json.out);
      eq([parsed.schema, parsed.schemaVersion, parsed.mode, parsed.source], ["ergo-pq-readiness-scorecard", 1, "wallet", "fixture"], `${name} schema`);
      eq(JSON.stringify(parsed), JSON.stringify(buildScorecard(JSON.parse(fs.readFileSync(files[name], "utf8")))), `${name} JSON equals the library result`);
      eq((await runCli(["--fixture", files[name], "--json"])).out, json.out, `${name} deterministic JSON`);
      eq((await runCli(["--fixture", files[name]])).out, text.out, `${name} deterministic text`);
      ok(text.out.startsWith("Ergo PQ readiness scorecard (wallet mode)\n"), `${name} text title`);
      ok(md.out.startsWith("# Ergo PQ readiness scorecard (wallet mode)\n"), `${name} markdown title`);
      for (const h of ["Address", "Box inventory", "Findings", "Migration estimate", "Recommended zero-fork path"]) {
        ok(text.out.includes(`\n${h}\n`) && md.out.includes(`\n## ${h}\n`), `${name} section ${h}`);
      }
      ok(md.out.includes("| Item | Value |"), `${name} markdown table`);
    }
    const whale = (await runCli(["--fixture", files.whale])).out;
    for (const s of [
      "Type: P2PK: raw 33 B public key exposed at rest",
      "Unspent boxes: 3",
      "Total ERG: 61,234.5",
      "Boxes over 858 B (ergo#2251, 2.5M factor): 0",
      "Boxes over 1,717 B (ergo#2251, 1.25M factor): 0",
      "Boxes within 180 days of rent (>= 921,600): 2",
      "Boxes at refresh age (>= 788,400): 2",
      "Consolidation transactions: 1",
      "Estimated fee: 0.0011 ERG (1 x 0.0011 ERG)",
      "Per-transaction limits: 98,304 B relay, 1,000,000 cost (base default; Mainnet default 4,900,000)",
      "Arm-Then-Finalize Timelock with instant veto",
      "[CRITICAL] P2PK_KEY_EXPOSED_AT_REST",
    ]) ok(whale.includes(s), `whale text contains "${s}"`);
    const tokens = (await runCli(["--fixture", files.tokens])).out;
    ok(tokens.includes("Boxes over 858 B (ergo#2251, 2.5M factor): 2") && tokens.includes("Boxes over 1,717 B (ergo#2251, 1.25M factor): 1"), "token wallet size rows");
    ok(tokens.includes("Distinct tokens: 90") && tokens.includes("P2MR-PQ v2 (single-copy cross-address wrapper)"), "token wallet rows");
    const stub = (await runCli(["--fixture", files.stub])).out;
    ok(stub.includes("Type: P2S: Canonical 64 B Layer 0 stub (64 B script)") && stub.includes("No migration needed"), "stub text");
    const cold = await runCli(["--fixture", files.tokens, "--profile", "cold", "--fee-nano", "2000000", "--json"]);
    const coldJson = JSON.parse(cold.out);
    eq([coldJson.recommendation.profile, coldJson.migration.destinationTreeBytes, coldJson.migration.estimatedFeeErg], ["cold", 64, "0.002"], "profile and fee options");

    const help = await runCli(["--help"]);
    eq([help.code, help.out.startsWith("Usage:")], [0, true], "help");
    eq((await runCli([])).code, 2, "usage error exit code");
    eq((await runCli(["--bogus"])).code, 2, "unknown option exit code");
    const missing = await runCli(["--fixture", path.join(dir, "absent.json")]);
    eq([missing.code, missing.out, missing.err], [1, "", "error: fixture: file cannot be read\n"], "missing file");
    fs.writeFileSync(path.join(dir, "broken.json"), "{ not json");
    eq((await runCli(["--fixture", path.join(dir, "broken.json")])).err, "error: fixture: not valid JSON\n", "broken JSON");
    fs.writeFileSync(path.join(dir, "bad.json"), JSON.stringify({ ...whaleFixture(), network: "testnet" }));
    const bad = await runCli(["--fixture", path.join(dir, "bad.json"), "--json"]);
    eq([bad.code, bad.out], [1, ""], "invalid snapshot prints no partial report");
    const envBad = await runCli(["--address", G_ADDRESS], { ERGO_PACE_MS: "50" });
    eq([envBad.code, envBad.err], [1, "error: pacing: 250 ms is the minimum spacing between requests\n"], "ERGO_PACE_MS floor is enforced before any request");
    const envBad2 = await runCli(["--address", G_ADDRESS], { ERGO_TIMEOUT_MS: "abc" });
    eq(envBad2.code, 1, "non-numeric ERGO_TIMEOUT_MS");
    const addrBad = await runCli(["--address", "9fSgJ7BmUxBQJ454prQDQ7fQMBkXPLaAmDnimgTtjym6FYPHjAW"]);
    eq([addrBad.code, addrBad.err], [1, "error: address: checksum mismatch\n"], "bad address is rejected before any request");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("E3 report rendering is consistent across formats", () => {
  for (const fx of [whaleFixture(), multiTokenFixture(), p2shFixture(), stubFixture()]) {
    const sc = buildScorecard(fx);
    const text = renderText(sc);
    const md = renderMarkdown(sc);
    for (const f of sc.findings) ok(text.includes(f.id) && md.includes(f.id), `finding ${f.id} rendered`);
    ok(text.includes(sc.address) && md.includes(sc.address), "address rendered");
    ok(text.includes(sc.recommendation.maturity) && md.includes(sc.recommendation.maturity), "maturity caveat rendered");
    ok(text.includes(sc.scopeNote), "scope note rendered");
    eq(JSON.parse(JSON.stringify(sc)), sc, "scorecard is plain JSON");
  }
});

// --------------------------------------------------------------------------------------------

for (const run of pending) await run();
const total = passed + failed;
console.log("");
console.log(`PQ_READINESS_SCORECARD_TESTS=${failed === 0 ? "PASS" : "FAIL"} (${passed}/${total} passed, ${failed} failed)`);
process.exitCode = failed === 0 ? 0 : 1;
