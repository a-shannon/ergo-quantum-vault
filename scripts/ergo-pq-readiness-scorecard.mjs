#!/usr/bin/env node
/**
 * ergo-pq-readiness-scorecard.mjs
 *
 * Wallet-mode post-quantum readiness scorecard for ONE Ergo address.
 *
 * It answers four questions about that address and nothing else:
 *   1. What does the address publish at rest (P2PK key, 192-bit P2SH commitment, P2S script)?
 *   2. What does it hold (boxes, ERG, tokens, oversized boxes, storage-rent age)?
 *   3. What would a consolidation into post-quantum custody cost (transactions, bytes, fee)?
 *   4. Which zero-fork path fits its balance and activity profile?
 *
 * Two input modes:
 *   --fixture <jsonPath>   offline and deterministic: { address, network, height, boxes: [...] }
 *   --address <address>    live and read-only: queries that single address on an indexed node
 *                          (ERGO_NODE_URL) or a block explorer (ERGO_EXPLORER_URL), paced and timed out.
 *
 * Scope: wallet mode only. The tool never follows tokens to other addresses, never inspects
 * third-party contracts, never asks for keys or seeds, and never builds or signs a transaction.
 *
 * Zero dependencies (Node.js 18 or later, ESM).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// ============================================================================================
// 1. Constants
// ============================================================================================

const INT32_MAX = 2_147_483_647;
export const NANO_PER_ERG = 1_000_000_000n;

/** Mainnet parameters and measured spend profiles used by the estimates (ergo-6.0.8, epoch 1,934,336). */
export const ERGO_PARAMS = Object.freeze({
  blocksPerDay: 720,
  storagePeriodBlocks: 1_051_200, // 4 years: storage rent applies from this box age
  rentRefreshAgeBlocks: 788_400, // 3 years: standard refresh age, 365 days before rent
  rentWarningWindowBlocks: 129_600, // 180 days
  storageFeeFactorCurrent: 1_250_000,
  storageFeeFactorMax: 2_500_000,
  // ergo#2251: a signed 32-bit multiplication in the storage-rent check overflows for boxes larger than
  // floor(2,147,483,647 / storageFeeFactor) bytes.
  boxBytesCapConservative: Math.floor(INT32_MAX / 2_500_000), // 858 B at the governance maximum factor
  boxBytesCapCurrent: Math.floor(INT32_MAX / 1_250_000), // 1,717 B at the current factor
  minValuePerByte: 360,
  maxTokensPerBox: 255,
  maxBlockCost: 8_001_091,
  maxBlockSizeBytes: 1_271_009,
  candidateGeneratorCostReserve: 500_000, // reference miner assembles against maxBlockCost - 500,000
  // Measured block assembly on ergo-6.0.8: the same reduced budget pays the emission transaction and the miner
  // fee-collection transaction, which costs 10,298 plus 2,496 for each fee box it collects (one per user transaction).
  feeCollectionBaseCost: 10_298,
  feeCollectionCostPerTx: 2_496,
  emissionTxCost: 14_059,
  emissionTxBytes: 424,
  inputCost: 2_407,
  outputCost: 298,
  tokenAccessCost: 100,
  // Measured 1-input, 2-output P2PK Schnorr transaction (recipient + fee): 253 B, 13,406 cost.
  p2pk1In2OutBytes: 253,
  p2pk1In2OutCost: 13_406,
  p2pkTreeBytes: 36,
  p2pkExtraInputBytes: 90, // 32 B box id + 1 B proof length + 56 B Schnorr proof + 1 B extension count
  p2pkExtraInputCost: 2_810, // 2,407 inputCost + 403 proveDlog
  maxRelayTxBytes: 98_304, // 96 KiB P2P relay limit
  // Per-transaction cost limit of the node: 1,000,000 is the base default, the Mainnet configuration raises it to
  // 4,900,000. Estimates plan against the lower value so that every node accepts the transactions.
  conservativeMaxTxCost: 1_000_000,
  mainnetDefaultMaxTxCost: 4_900_000,
  defaultFeeNano: 1_100_000n, // 0.0011 ERG, the usual wallet fee
  minFeeNano: 1_000_000n, // default minimal relay fee
});

/** Profile thresholds. */
export const PROFILE_RULES = Object.freeze({
  vaultMinErg: 50_000,
  coldMinErg: 1_000,
  dormantBlocks: 525_600, // 2 years without a newly created box
});

const MATURITY_NOTE =
  "Measured on an unmodified ergo-6.0.8 node jar. Research prototypes: not audited, no production wallet support yet. Do not move funds on the strength of this report alone.";

/** Zero-fork custody paths (work on Mainnet today, no protocol change). */
export const PQ_PATHS = Object.freeze({
  "p2mr-pq-v2": Object.freeze({
    id: "p2mr-pq-v2",
    name: "P2MR-PQ v2 (single-copy cross-address wrapper)",
    restingTreeBytes: 459,
    summary:
      "459 B script, 502 B resting box, no secp256k1 key at rest. Addresses are unlinkable at rest; a joint sweep links the inputs it spends on chain. " +
      "Everyday spends use the classical leaf: 364 B at 14,524 cost. " +
      "If elliptic curves fall, one SLH-DSA signature sweeps up to 783 of your addresses in a single 98,301 B transaction at 2,843,389 cost " +
      "(about 125.5 B per UTXO), or 260 addresses under a 1,000,000 cost limit (39,202 B at 998,409 cost). " +
      "Both figures use the default var(7) = d10100 on every follower input: the 3-byte sigmaProp(false) filler accepted by both sigma-state and unmodified sigma-rust@e8689340.",
  }),
  "quantum-airlock": Object.freeze({
    id: "quantum-airlock",
    name: "Quantum Airlock (pre-authorised rescue leaf)",
    restingTreeBytes: 459,
    summary:
      "A watchtower can push the funds into your own post-quantum vault without holding spending authority and without an SLH-DSA signature " +
      "at rescue time: 635 B at 15,348 cost for an ERG-only rescue, 670 B at 15,751 cost with tokens.",
  }),
  "pure-slh-dsa": Object.freeze({
    id: "pure-slh-dsa",
    name: "Pure SLH-DSA (64 B stub, Scheme 2)",
    restingTreeBytes: 64,
    summary:
      "Stateless FIPS 205 SLH-DSA-SHA2-128s from a single seed, no elliptic-curve key anywhere. A 1-input, 2-output spend is 9,724 B at 104,400 cost. " +
      "Keep the off-chain backup of the 1,660 B verifier script: the 64 B stub only commits to its hash.",
  }),
  "hybrid-slh-dsa": Object.freeze({
    id: "hybrid-slh-dsa",
    name: "Hybrid SLH-DSA (64 B stub, Scheme 101)",
    restingTreeBytes: 64,
    summary:
      "SLH-DSA plus a Schnorr co-signature, with an escape path under a separate cold seed. A 1-input, 2-output spend is 9,919 B at 106,569 cost.",
  }),
  "arm-then-finalize": Object.freeze({
    id: "arm-then-finalize",
    name: "Arm-Then-Finalize Timelock with instant veto",
    restingTreeBytes: 459,
    summary:
      "A withdrawal is announced first (arm: 1,338 B at 16,177 cost, measured at the 4,000,000 nanoERG floor; 630 B Armed Box). The armed box must stay at or below 825 B, " +
      "hold at least 4,000,000 nanoERG and set R5 inside [H+720, H+725], about one day ahead. " +
      "Between R5 and R5 + 21,600 (ArmFinalizeMaxDelay = 21,600, about 30 days) a signature-free finalize (243 B at 14,790 cost) releases it. At any time (including after R5 + 21,600) an Airlock veto (306 B at 14,866 cost) " +
      "or an SLH-DSA veto that sends the funds to your post-quantum vault D_A (9,504 B at 85,887 cost) cancels it at once.",
  }),
});

/**
 * Pinned P2S templates. `maskedHex` is the full tree with the per-wallet 32-byte commitment zeroed.
 * W_v2 and W_pure are the templates verified on ergo-6.0.8 (blake2b256 of the masked bytes is pinned in the tests).
 */
export const KNOWN_TEMPLATES = Object.freeze([
  Object.freeze({
    id: "p2mr-pq-v2",
    label: "P2MR-PQ v2 wrapper (W_v2)",
    treeBytes: 459,
    commitmentOffset: 11,
    commitmentBytes: 32,
    status: "draft template, pre-audit",
    maskedHex:
      "1bc8031f02ff0e01020e2000000000000000000000000000000000000000000000000000000000000000000e010104400440020a0e0100010002000100020204000300020003000207040404000416040004160456045604000480a980010300027f020001000100d807d601e3080ed602e30a0ed603e30002d60495e67203e472037300d6057301d6067302d607730395ededede67201e6720293b1e47201730493b1e472027305d802d608e47202d609e47201959372047306d801d60ae3070e95ede6720a93cbb3b37205cbb3b373077208e4720a72097206d40807d17308959372047309d801d60ae3070e95ede6720a93cbb3b372057209cbb3b372077208cbe4720a7206d40807d1730a95937204730bd806d60ab2a4730c00d60bc2720ad60cc2a7d60d8cc7720a01d60edc650cfe02730d730e02d60fdc650cfe02730f73100ed1edededededededededededed92b1a4731194c5720ac5a793b1720bb1720c93b4720b73127313b4720c73147315d801d610b1720c93b4720b73167210b4720c7317721092720d731892a3720d8f99a3720d7319efe6dc650cfe02731a731b03e6720ee6720f93e4720e731c93cbb3b372057209cbb3b372077208cbe4720f7206d1731dd1731e",
  }),
  Object.freeze({
    id: "p2mr-pq-pure",
    label: "P2MR-PQ pure wrapper (W_pure, no classical leaf)",
    treeBytes: 363,
    commitmentOffset: 11,
    commitmentBytes: 32,
    status: "draft template, pre-audit",
    maskedHex:
      "1be8021a02ff0e01030e200000000000000000000000000000000000000000000000000000000000000000044002000100020204000300020003000207040404000416040004160456045604000480a980010300027f020001000100d805d601e30a0ed602e30002d60395e67202e472027300d6047301d605730295ede6720193b1e472017303d801d606e47201959372037304d801d607e3070e95ede6720793cbb3b372047206cbe472077205d40807d17305959372037306d806d607b2a4730700d608c27207d609c2a7d60a8cc7720701d60bdc650cfe027308730902d60cdc650cfe02730a730b0ed1edededededededededededed92b1a4730c94c57207c5a793b17208b1720993b47208730d730eb47209730f7310d801d60db1720993b472087311720db472097312720d92720a731392a3720a8f99a3720a7314efe6dc650cfe027315731603e6720be6720c93e4720b731793cbb3b372047206cbe4720c7205d17318d17319",
  }),
]);

// Canonical 64-byte Layer 0 stub (ErgoTree v3): hash-pinned verifier supplied in context variable `varId`.
const STUB64_RE = /^1b3e020e20([0-9a-f]{64})0100d801d601e3([0-9a-f]{2})0e95ede6720193cbe472017300d408([0-9a-f]{2})d17301$/;

// ============================================================================================
// 2. Byte helpers, BLAKE2b-256, Base58, VLQ
// ============================================================================================

const HEX_RE = /^(?:[0-9a-f]{2})*$/;

export function hexToBytes(hex, label = "hex") {
  if (typeof hex !== "string" || !HEX_RE.test(hex.toLowerCase())) throw new Error(`${label}: not a hex string`);
  const h = hex.toLowerCase();
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

const MASK64 = (1n << 64n) - 1n;
const B2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];
const rotr64 = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & MASK64;

function b2bCompress(h, block, t, last) {
  const m = new Array(16);
  for (let i = 0; i < 16; i++) {
    let w = 0n;
    for (let j = 7; j >= 0; j--) w = (w << 8n) | BigInt(block[i * 8 + j]);
    m[i] = w;
  }
  const v = [...h, ...B2B_IV];
  v[12] ^= t & MASK64;
  v[13] ^= (t >> 64n) & MASK64;
  if (last) v[14] ^= MASK64;
  const G = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63);
  };
  for (let r = 0; r < 12; r++) {
    const s = B2B_SIGMA[r];
    G(0, 4, 8, 12, m[s[0]], m[s[1]]);
    G(1, 5, 9, 13, m[s[2]], m[s[3]]);
    G(2, 6, 10, 14, m[s[4]], m[s[5]]);
    G(3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(0, 5, 10, 15, m[s[8]], m[s[9]]);
    G(1, 6, 11, 12, m[s[10]], m[s[11]]);
    G(2, 7, 8, 13, m[s[12]], m[s[13]]);
    G(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

/** Unkeyed BLAKE2b with a 32-byte digest (RFC 7693). */
export function blake2b256(data) {
  const h = [...B2B_IV];
  h[0] ^= 0x01010000n ^ 32n;
  const len = data.length;
  let off = 0;
  while (len - off > 128) {
    b2bCompress(h, data.subarray(off, off + 128), BigInt(off + 128), false);
    off += 128;
  }
  const lastBlock = new Uint8Array(128);
  lastBlock.set(data.subarray(off));
  b2bCompress(h, lastBlock, BigInt(len), true);
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let w = h[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(w & 0xffn);
      w >>= 8n;
    }
  }
  return out;
}

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_INDEX = new Map([...B58_ALPHABET].map((c, i) => [c, i]));

export function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) throw new Error("address: empty or not a string");
  let n = 0n;
  for (const c of str) {
    const d = B58_INDEX.get(c);
    if (d === undefined) throw new Error("address: character outside the Base58 alphabet");
    n = n * 58n + BigInt(d);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.push(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const c of str) {
    if (c !== "1") break;
    bytes.push(0);
  }
  return Uint8Array.from(bytes.reverse());
}

export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) {
    s = B58_ALPHABET[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = "1" + s;
  }
  return s;
}

/** Length in bytes of the unsigned VLQ encoding of a non-negative integer. */
export function vlqLen(value) {
  let v = BigInt(value);
  if (v < 0n) throw new RangeError("vlq: negative value");
  let n = 1;
  while (v >= 0x80n) {
    v >>= 7n;
    n++;
  }
  return n;
}

export function vlqEncode(value) {
  let v = BigInt(value);
  if (v < 0n) throw new RangeError("vlq: negative value");
  const out = [];
  while (v >= 0x80n) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return Uint8Array.from(out);
}

// ============================================================================================
// 3. Address decoding and P2S template recognition
// ============================================================================================

const ADDRESS_TYPES = { 1: "P2PK", 2: "P2SH", 3: "P2S" };
const NETWORKS = { 0x00: "mainnet", 0x10: "testnet" };
const MAX_ADDRESS_CHARS = 8192;

/** Decode and checksum-verify an Ergo address. Throws on any malformation. */
export function decodeErgoAddress(address) {
  if (typeof address !== "string") throw new Error("address: must be a string");
  if (address.length > MAX_ADDRESS_CHARS) throw new Error("address: too long");
  const raw = base58Decode(address);
  if (raw.length < 1 + 1 + 4) throw new Error("address: too short");
  const body = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  const expected = blake2b256(body).subarray(0, 4);
  if (bytesToHex(checksum) !== bytesToHex(expected)) throw new Error("address: checksum mismatch");
  const head = body[0];
  const network = NETWORKS[head & 0xf0];
  const type = ADDRESS_TYPES[head & 0x0f];
  if (!network) throw new Error(`address: unknown network prefix 0x${(head & 0xf0).toString(16)}`);
  if (!type) throw new Error(`address: unknown address type ${head & 0x0f}`);
  const content = body.subarray(1);
  if (type === "P2PK") {
    if (content.length !== 33 || (content[0] !== 0x02 && content[0] !== 0x03)) {
      throw new Error("address: P2PK content is not a 33-byte compressed secp256k1 point");
    }
  } else if (type === "P2SH") {
    if (content.length !== 24) throw new Error("address: P2SH content is not a 24-byte script hash");
  }
  return { address, network, type, contentHex: bytesToHex(content), contentBytes: content.length };
}

export function encodeErgoAddress(network, type, contentHex) {
  const net = network === "mainnet" ? 0x00 : network === "testnet" ? 0x10 : null;
  const t = { P2PK: 1, P2SH: 2, P2S: 3 }[type];
  if (net === null || !t) throw new Error("encodeErgoAddress: bad network or type");
  const content = hexToBytes(contentHex, "content");
  const body = new Uint8Array(1 + content.length);
  body[0] = net | t;
  body.set(content, 1);
  const out = new Uint8Array(body.length + 4);
  out.set(body);
  out.set(blake2b256(body).subarray(0, 4), body.length);
  return base58Encode(out);
}

/** Recognise a P2S ErgoTree: canonical 64 B Layer 0 stub, a pinned P2MR-PQ wrapper, or a custom contract. */
export function classifyP2sTree(treeHex) {
  const hex = treeHex.toLowerCase();
  const stub = STUB64_RE.exec(hex);
  if (stub && stub[2] === stub[3]) {
    const varId = parseInt(stub[2], 16);
    if (varId >= 4 && varId <= 126) {
      return {
        kind: "layer0-stub64",
        label: "Canonical 64 B Layer 0 stub",
        treeBytes: 64,
        commitmentHex: stub[1],
        verifierVarId: varId,
        pqAtRest: true,
      };
    }
  }
  for (const t of KNOWN_TEMPLATES) {
    if (hex.length !== t.treeBytes * 2) continue;
    const a = t.commitmentOffset * 2;
    const b = a + t.commitmentBytes * 2;
    const masked = hex.slice(0, a) + "0".repeat(b - a) + hex.slice(b);
    if (masked === t.maskedHex) {
      return { kind: t.id, label: t.label, treeBytes: t.treeBytes, commitmentHex: hex.slice(a, b), templateStatus: t.status, pqAtRest: true };
    }
  }
  return { kind: "custom-contract", label: "Custom contract", treeBytes: hex.length / 2, pqAtRest: null };
}

// ============================================================================================
// 4. Snapshot validation and box inventory
// ============================================================================================

const HEX32_RE = /^[0-9a-f]{64}$/;
const DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const MAX_LONG = (1n << 63n) - 1n;

function toBigIntStrict(v, label) {
  if (typeof v === "bigint") return v;
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error(`${label}: not a safe non-negative integer (use a decimal string for large amounts)`);
    return BigInt(v);
  }
  if (typeof v === "string" && DEC_RE.test(v)) return BigInt(v);
  throw new Error(`${label}: not a non-negative integer`);
}

function isPlainObject(x) {
  return x !== null && typeof x === "object" && !Array.isArray(x);
}

function normalizeRegisters(regs, label) {
  if (regs === undefined || regs === null) return [];
  if (!isPlainObject(regs)) throw new Error(`${label}.additionalRegisters: not an object`);
  const names = ["R4", "R5", "R6", "R7", "R8", "R9"];
  for (const k of Object.keys(regs)) if (!names.includes(k)) throw new Error(`${label}.additionalRegisters: unknown register ${k}`);
  const out = [];
  let ended = false;
  for (const name of names) {
    const raw = regs[name];
    if (raw === undefined || raw === null) {
      ended = true;
      continue;
    }
    if (ended) throw new Error(`${label}.additionalRegisters: registers are not consecutive from R4`);
    const hex = isPlainObject(raw) ? raw.serializedValue : raw;
    if (typeof hex !== "string" || hex.length === 0 || !HEX_RE.test(hex.toLowerCase())) throw new Error(`${label}.additionalRegisters.${name}: not hex`);
    out.push(hex.toLowerCase());
  }
  return out;
}

/** Serialized size of a box in bytes and, when transactionId and index are given, its recomputed box id. */
export function measureBox(box) {
  const tree = hexToBytes(box.ergoTree, "ergoTree");
  const parts = [vlqEncode(box.value), tree, vlqEncode(box.creationHeight), Uint8Array.of(box.assets.length)];
  for (const a of box.assets) {
    parts.push(hexToBytes(a.tokenId, "tokenId"), vlqEncode(a.amount));
  }
  parts.push(Uint8Array.of(box.registers.length));
  for (const r of box.registers) parts.push(hexToBytes(r, "register"));
  const hasRef = box.transactionId !== null && box.index !== null;
  if (hasRef) {
    parts.push(hexToBytes(box.transactionId, "transactionId"), vlqEncode(box.index));
  }
  const total = parts.reduce((s, p) => s + p.length, 0);
  if (!hasRef) {
    // Reference part not supplied: 32 B transaction id + VLQ output index (1 B below index 128).
    return { bytes: total + 32 + (box.index === null ? 1 : vlqLen(box.index)), boxId: null };
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  return { bytes: total, boxId: bytesToHex(blake2b256(buf)) };
}

/**
 * Validate a wallet snapshot `{ address, network, height, boxes }` and normalise its boxes.
 * Fails closed: any box that does not belong to the address, any malformed field or any box id
 * that does not match its recomputed value rejects the whole snapshot.
 */
export function normalizeSnapshot(snapshot) {
  if (!isPlainObject(snapshot)) throw new Error("snapshot: not a JSON object");
  const addr = decodeErgoAddress(snapshot.address);
  if (snapshot.network !== undefined && snapshot.network !== addr.network) {
    throw new Error(`snapshot.network: does not match the address network "${addr.network}"`);
  }
  const height = snapshot.height;
  if (!Number.isInteger(height) || height <= 0 || height > INT32_MAX) throw new Error("snapshot.height: not a positive block height");
  if (!Array.isArray(snapshot.boxes)) throw new Error("snapshot.boxes: not an array");

  const expectedTree =
    addr.type === "P2PK" ? "0008cd" + addr.contentHex : addr.type === "P2S" ? addr.contentHex : null;
  const seen = new Set();
  const boxes = snapshot.boxes.map((b, i) => {
    const label = `boxes[${i}]`;
    if (!isPlainObject(b)) throw new Error(`${label}: not an object`);
    if (typeof b.boxId !== "string" || !HEX32_RE.test(b.boxId.toLowerCase())) throw new Error(`${label}.boxId: not a 32-byte hex id`);
    const boxId = b.boxId.toLowerCase();
    if (seen.has(boxId)) throw new Error(`${label}.boxId: duplicate box ${boxId.slice(0, 8)}`);
    seen.add(boxId);
    const value = toBigIntStrict(b.value, `${label}.value`);
    if (value <= 0n || value > MAX_LONG) throw new Error(`${label}.value: out of range`);
    if (typeof b.ergoTree !== "string" || b.ergoTree.length === 0 || !HEX_RE.test(b.ergoTree.toLowerCase())) {
      throw new Error(`${label}.ergoTree: not hex`);
    }
    const ergoTree = b.ergoTree.toLowerCase();
    if (expectedTree !== null ? ergoTree !== expectedTree : !ergoTree.includes(addr.contentHex)) {
      throw new Error(`${label}.ergoTree: box does not belong to the address`);
    }
    if (b.address !== undefined && b.address !== addr.address) throw new Error(`${label}.address: box belongs to another address`);
    const creationHeight = b.creationHeight;
    if (!Number.isInteger(creationHeight) || creationHeight < 0) throw new Error(`${label}.creationHeight: not a block height`);
    if (creationHeight > height) throw new Error(`${label}.creationHeight: ${creationHeight} is above the snapshot height ${height}`);
    const rawAssets = b.assets ?? [];
    if (!Array.isArray(rawAssets)) throw new Error(`${label}.assets: not an array`);
    if (rawAssets.length > ERGO_PARAMS.maxTokensPerBox) throw new Error(`${label}.assets: more than 255 tokens`);
    const assets = rawAssets.map((a, j) => {
      if (!isPlainObject(a)) throw new Error(`${label}.assets[${j}]: not an object`);
      if (typeof a.tokenId !== "string" || !HEX32_RE.test(a.tokenId.toLowerCase())) throw new Error(`${label}.assets[${j}].tokenId: not a 32-byte hex id`);
      const amount = toBigIntStrict(a.amount, `${label}.assets[${j}].amount`);
      if (amount <= 0n || amount > MAX_LONG) throw new Error(`${label}.assets[${j}].amount: out of range`);
      return { tokenId: a.tokenId.toLowerCase(), amount };
    });
    const registers = normalizeRegisters(b.additionalRegisters, label);
    let transactionId = null;
    let index = null;
    if (b.transactionId !== undefined && b.transactionId !== null) {
      if (typeof b.transactionId !== "string" || !HEX32_RE.test(b.transactionId.toLowerCase())) throw new Error(`${label}.transactionId: not a 32-byte hex id`);
      transactionId = b.transactionId.toLowerCase();
    }
    if (b.index !== undefined && b.index !== null) {
      if (!Number.isInteger(b.index) || b.index < 0 || b.index > 0xffff) throw new Error(`${label}.index: not an output index`);
      index = b.index;
    }
    if (transactionId !== null && index === null) throw new Error(`${label}: transactionId given without index`);
    const box = { boxId, value, ergoTree, creationHeight, assets, registers, transactionId, index };
    const m = measureBox(box);
    if (m.boxId !== null && m.boxId !== boxId) {
      throw new Error(`${label}.boxId: does not match the id recomputed from the box contents (untrusted or altered box data)`);
    }
    return { ...box, bytes: m.bytes, boxIdVerified: m.boxId !== null, age: height - creationHeight };
  });
  return { address: addr, height, boxes };
}

function nanoToErg(nano) {
  const s = BigInt(nano).toString().padStart(10, "0");
  const frac = s.slice(-9).replace(/0+$/, "");
  return s.slice(0, -9) + (frac ? "." + frac : "");
}

export function buildInventory(norm) {
  const P = ERGO_PARAMS;
  const tokens = new Map();
  let total = 0n;
  let tokenEntries = 0;
  for (const b of norm.boxes) {
    total += b.value;
    for (const a of b.assets) {
      tokens.set(a.tokenId, (tokens.get(a.tokenId) ?? 0n) + a.amount);
      tokenEntries++;
    }
  }
  const over = (cap) =>
    norm.boxes
      .filter((b) => b.bytes > cap)
      .map((b) => ({ boxId: b.boxId, bytes: b.bytes, tokens: b.assets.length }))
      .sort((x, y) => y.bytes - x.bytes || (x.boxId < y.boxId ? -1 : 1));
  const ages = norm.boxes.map((b) => b.age);
  const oldest = ages.length ? Math.max(...ages) : null;
  const newest = ages.length ? Math.min(...ages) : null;
  const count = (pred) => norm.boxes.filter(pred).length;
  const imminentAge = P.storagePeriodBlocks - P.rentWarningWindowBlocks;
  return {
    utxoCount: norm.boxes.length,
    totalNanoErg: total.toString(),
    totalErg: nanoToErg(total),
    distinctTokens: tokens.size,
    tokenEntries,
    tokens: [...tokens.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([tokenId, amount]) => ({ tokenId, amount: amount.toString() })),
    boxIdsVerified: count((b) => b.boxIdVerified),
    largestBoxBytes: norm.boxes.length ? Math.max(...norm.boxes.map((b) => b.bytes)) : null,
    boxSizeCaps: {
      conservativeBytes: P.boxBytesCapConservative,
      currentBytes: P.boxBytesCapCurrent,
      boxesOverConservative: over(P.boxBytesCapConservative),
      boxesOverCurrent: over(P.boxBytesCapCurrent),
    },
    storageRent: {
      storagePeriodBlocks: P.storagePeriodBlocks,
      refreshAgeBlocks: P.rentRefreshAgeBlocks,
      warningAgeBlocks: imminentAge,
      oldestBoxAgeBlocks: oldest,
      newestBoxAgeBlocks: newest,
      blocksUntilFirstRent: oldest === null ? null : Math.max(0, P.storagePeriodBlocks - oldest),
      daysUntilFirstRent: oldest === null ? null : Math.max(0, Math.floor((P.storagePeriodBlocks - oldest) / P.blocksPerDay)),
      boxesAtRefreshAge: count((b) => b.age >= P.rentRefreshAgeBlocks),
      boxesWithin180DaysOfRent: count((b) => b.age >= imminentAge),
      boxesRentEligible: count((b) => b.age >= P.storagePeriodBlocks),
    },
  };
}

// ============================================================================================
// 5. Profile, migration estimate, findings
// ============================================================================================

export function chooseProfile(inventory, override = "auto") {
  if (!["auto", "hot", "cold", "vault"].includes(override)) throw new Error(`profile: unknown value "${override}"`);
  const total = BigInt(inventory.totalNanoErg);
  const R = PROFILE_RULES;
  const newest = inventory.storageRent.newestBoxAgeBlocks;
  let profile;
  let reason;
  if (total >= BigInt(R.vaultMinErg) * NANO_PER_ERG) {
    profile = "vault";
    reason = `balance is at least ${R.vaultMinErg.toLocaleString("en-US")} ERG`;
  } else if (total >= BigInt(R.coldMinErg) * NANO_PER_ERG) {
    profile = "cold";
    reason = `balance is at least ${R.coldMinErg.toLocaleString("en-US")} ERG`;
  } else if (newest !== null && newest >= R.dormantBlocks) {
    profile = "cold";
    reason = `no box was created in the last ${R.dormantBlocks.toLocaleString("en-US")} blocks (about 2 years)`;
  } else {
    profile = "hot";
    reason = `balance is below ${R.coldMinErg.toLocaleString("en-US")} ERG and the address is active`;
  }
  if (override !== "auto" && override !== profile) {
    return { profile: override, reason: `set by --profile (automatic choice was "${profile}": ${reason})`, automatic: profile };
  }
  return { profile, reason, automatic: profile };
}

const PROFILE_PATHS = {
  hot: { label: "Daily, hot or retail address", primary: "p2mr-pq-v2", alternative: "quantum-airlock" },
  cold: { label: "Long-term cold storage", primary: "pure-slh-dsa", alternative: "hybrid-slh-dsa" },
  vault: { label: "Whale, exchange or HSM vault", primary: "arm-then-finalize", alternative: "pure-slh-dsa" },
};

// Fixed per-output overhead around the script and the tokens: 9 B value + 4 B creation height + 1 B token
// count + 1 B register count + 32 B transaction id + 2 B output index.
const OUTPUT_BOX_OVERHEAD_BYTES = 49;
// Wire overhead of one more token-free output in a transaction: 5 B value + 4 B height + 1 B + 1 B + 1 B slack.
const OUTPUT_WIRE_OVERHEAD_BYTES = 12;

function packTokenOutputs(tokens, destTreeBytes) {
  const cap = ERGO_PARAMS.boxBytesCapConservative;
  const base = destTreeBytes + OUTPUT_BOX_OVERHEAD_BYTES;
  const outputs = [];
  let cur = { boxBytes: base, tokens: 0 };
  for (const t of tokens) {
    const entry = 32 + vlqLen(t.amount);
    if (cur.tokens > 0 && (cur.boxBytes + entry > cap || cur.tokens >= ERGO_PARAMS.maxTokensPerBox)) {
      outputs.push(cur);
      cur = { boxBytes: base, tokens: 0 };
    }
    cur.boxBytes += entry;
    cur.tokens++;
  }
  outputs.push(cur);
  return outputs;
}

function estimateTx(inputCount, inTokenEntries, tokenTotals, destTreeBytes) {
  const P = ERGO_PARAMS;
  const tokens = [...tokenTotals.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([tokenId, amount]) => ({ tokenId, amount }));
  const outs = packTokenOutputs(tokens, destTreeBytes);
  const distinct = tokens.length;
  const indexLen = distinct < 128 ? 1 : 2;
  const tokenWire = distinct * 32 + tokens.reduce((s, t) => s + indexLen + vlqLen(t.amount), 0);
  const destOutputs = outs.length;
  const bytes =
    P.p2pk1In2OutBytes +
    (destTreeBytes - P.p2pkTreeBytes) +
    (inputCount - 1) * P.p2pkExtraInputBytes +
    (destOutputs - 1) * (destTreeBytes + OUTPUT_WIRE_OVERHEAD_BYTES) +
    tokenWire +
    (vlqLen(inputCount) - 1) +
    (vlqLen(destOutputs + 1) - 1) +
    (vlqLen(distinct) - 1);
  const cost =
    P.p2pk1In2OutCost +
    (inputCount - 1) * P.p2pkExtraInputCost +
    (destOutputs - 1) * P.outputCost +
    (inTokenEntries + distinct + distinct + distinct) * P.tokenAccessCost;
  const minValueNano = outs.reduce((s, o) => s + BigInt(o.boxBytes) * BigInt(P.minValuePerByte), 0n);
  return { inputs: inputCount, destinationOutputs: destOutputs, distinctTokens: distinct, bytes, cost, largestOutputBoxBytes: Math.max(...outs.map((o) => o.boxBytes)), minValueNano };
}

/**
 * Blocks needed if the wallet had otherwise empty blocks to itself. Transactions are placed in order under the
 * reference miner budget: maxBlockCost minus the 500,000 reserve, which also pays the emission transaction
 * (14,059) and the fee-collection transaction (10,298 plus 2,496 per collected fee box). Both limits are strict.
 * Fee-collection transaction bytes are not modeled.
 */
export function minBlocksLowerBound(txs) {
  const P = ERGO_PARAMS;
  const costBudget = P.maxBlockCost - P.candidateGeneratorCostReserve - 1 - P.feeCollectionBaseCost - P.emissionTxCost;
  const sizeBudget = P.maxBlockSizeBytes - 1 - P.emissionTxBytes;
  let blocks = txs.length ? 1 : 0;
  let usedCost = 0;
  let usedBytes = 0;
  for (const t of txs) {
    const c = t.cost + P.feeCollectionCostPerTx;
    if (usedCost + c > costBudget || usedBytes + t.bytes > sizeBudget) {
      blocks++;
      usedCost = 0;
      usedBytes = 0;
    }
    usedCost += c;
    usedBytes += t.bytes;
  }
  return blocks;
}

/**
 * Consolidation estimate for a P2PK address: every box is spent with a Schnorr proof into token-packed
 * outputs of the destination script plus one fee output. Deterministic greedy packing under the
 * 96 KiB relay limit and a 1,000,000 per-transaction cost limit.
 */
export function estimateMigration(norm, destPathId, feeNano = ERGO_PARAMS.defaultFeeNano) {
  const P = ERGO_PARAMS;
  const dest = PQ_PATHS[destPathId];
  if (!dest) throw new Error(`unknown destination path ${destPathId}`);
  const fee = BigInt(feeNano);
  if (fee < P.minFeeNano) throw new Error(`fee: below the ${P.minFeeNano} nanoERG minimal relay fee`);
  const D = dest.restingTreeBytes;
  const boxes = [...norm.boxes].sort((a, b) => a.creationHeight - b.creationHeight || (a.boxId < b.boxId ? -1 : 1));
  const txs = [];
  let cur = null;
  const fits = (e) => e.bytes <= P.maxRelayTxBytes && e.cost <= P.conservativeMaxTxCost;
  for (const b of boxes) {
    const tryTotals = new Map(cur ? cur.totals : []);
    for (const a of b.assets) tryTotals.set(a.tokenId, (tryTotals.get(a.tokenId) ?? 0n) + a.amount);
    const n = (cur ? cur.n : 0) + 1;
    const entries = (cur ? cur.entries : 0) + b.assets.length;
    const est = estimateTx(n, entries, tryTotals, D);
    if (cur && !fits(est)) {
      txs.push(cur.est);
      const own = new Map();
      for (const a of b.assets) own.set(a.tokenId, (own.get(a.tokenId) ?? 0n) + a.amount);
      cur = { n: 1, entries: b.assets.length, totals: own, est: estimateTx(1, b.assets.length, own, D) };
    } else {
      cur = { n, entries, totals: tryTotals, est };
    }
    if (!fits(cur.est)) throw new Error(`box ${b.boxId.slice(0, 8)} cannot be spent within the relay size and cost limits`);
  }
  if (cur) txs.push(cur.est);

  const totalBytes = txs.reduce((s, t) => s + t.bytes, 0);
  const totalCost = txs.reduce((s, t) => s + t.cost, 0);
  const totalFee = fee * BigInt(txs.length);
  const minOutputValue = txs.reduce((s, t) => s + t.minValueNano, 0n);
  const totalNano = norm.boxes.reduce((s, b) => s + b.value, 0n);

  const costBudget = P.maxBlockCost - P.candidateGeneratorCostReserve;
  const blocks = minBlocksLowerBound(txs);

  return {
    applicable: true,
    model: "P2PK inputs (Schnorr) swept into the destination script, one fee output per transaction",
    destinationPath: dest.id,
    destinationTreeBytes: D,
    txCount: txs.length,
    transactions: txs.map((t, i) => ({
      tx: i + 1,
      inputs: t.inputs,
      destinationOutputs: t.destinationOutputs,
      distinctTokens: t.distinctTokens,
      bytes: t.bytes,
      cost: t.cost,
      largestOutputBoxBytes: t.largestOutputBoxBytes,
    })),
    totalBytes,
    totalCost,
    limits: {
      maxRelayTxBytes: P.maxRelayTxBytes,
      maxTxCost: P.conservativeMaxTxCost,
      mainnetDefaultMaxTxCost: P.mainnetDefaultMaxTxCost,
      maxP2pkInputsPerTokenFreeTx: 1 + Math.floor((P.conservativeMaxTxCost - P.p2pk1In2OutCost) / P.p2pkExtraInputCost),
      outputBoxCapBytes: P.boxBytesCapConservative,
    },
    feeNanoPerTx: fee.toString(),
    estimatedFeeNanoErg: totalFee.toString(),
    estimatedFeeErg: nanoToErg(totalFee),
    minOutputValueNanoErg: minOutputValue.toString(),
    ergSufficient: totalNano >= totalFee + minOutputValue,
    minBlocksLowerBound: blocks,
    blockBudget: {
      maxBlockCost: P.maxBlockCost,
      candidateGeneratorCostReserve: P.candidateGeneratorCostReserve,
      effectiveBlockCost: costBudget,
      feeCollectionBaseCost: P.feeCollectionBaseCost,
      feeCollectionCostPerTx: P.feeCollectionCostPerTx,
      emissionTxCost: P.emissionTxCost,
    },
    notes: [
      "Sizes and costs are modeled from the measured 1-input, 2-output P2PK transaction (253 B, 13,406 cost) plus 90 B and 2,810 cost per extra input; token costs use the consensus token access cost. Treat them as estimates.",
      "Per-transaction limits are node policy, not consensus rules: 98,304 B is the relay size limit; 1,000,000 is the base default cost limit, which the Mainnet configuration raises to 4,900,000. The estimate plans against 1,000,000 so that every node accepts the transactions.",
      "The reference miner (CandidateGenerator) assembles block candidates against maxBlockCost minus a 500,000 reserve (7,501,091). That budget also pays the emission transaction (14,059) and the fee-collection transaction, which costs 10,298 plus 2,496 for each fee box it collects, one per user transaction. minBlocksLowerBound applies these measured figures and assumes blocks that are otherwise empty.",
      "Destination outputs are packed so that every new box stays at or below 858 B (ergo#2251, conservative cap).",
    ],
  };
}

function buildFindings(addr, p2s, inv) {
  const f = [];
  const add = (id, severity, message) => f.push({ id, severity, message });
  const P = ERGO_PARAMS;
  if (addr.type === "P2PK") {
    add(
      "P2PK_KEY_EXPOSED_AT_REST",
      "critical",
      "The address is the raw 33-byte secp256k1 public key. Every box publishes it at rest, whether or not the address has ever spent. A discrete-log break exposes all funds here."
    );
  } else if (addr.type === "P2SH") {
    add(
      "P2SH_192_BIT_COMMITMENT",
      "warning",
      "The address commits to its script with a 192-bit hash, which caps collision resistance at the 2^96 classical birthday bound. Generic quantum collision search (Brassard-Hoyer-Tapp) needs about 2^64 evaluations and about as much memory, and a Grover preimage search about 2^96. The collision bound matters when another party helped build the script. The script and any key in it are published on first spend."
    );
  } else if (p2s.kind === "layer0-stub64") {
    add(
      "PQ_STUB_AT_REST",
      "ok",
      "The boxes publish only a 256-bit hash of the verifier script (no secp256k1 key exposed at rest). Because the on-chain stub hides its verifier AST, proving that the committed hash is a post-quantum Pure (Scheme 2) or Hybrid (Scheme 101) template rather than a classical script requires verifying the off-chain verifier AST against an authenticated EIP-0055 descriptor."
    );
    add("STUB_VERIFIER_BACKUP", "info", "Spending needs the full verifier script that hashes to the committed value. Check that its off-chain backup exists, is authenticated against your descriptor, and is restorable.");
  } else if (p2s.pqAtRest) {
    add("PQ_WRAPPER_AT_REST", "ok", "The boxes publish only a 32-byte Merkle commitment and no secp256k1 key. A classical leaf key, if the wallet has one, is revealed only when that leaf is spent.");
    add("TEMPLATE_PRE_AUDIT", "info", "This script matches a draft template that has been verified on ergo-6.0.8 but is not audited.");
  } else {
    add("CUSTOM_CONTRACT_NOT_ASSESSED", "info", "The address is a custom contract. Wallet mode does not analyse contract logic or the custody of tokens it trusts, so no exposure verdict is given.");
  }
  const oc = inv.boxSizeCaps.boxesOverCurrent.length;
  const ov = inv.boxSizeCaps.boxesOverConservative.length;
  if (oc > 0) {
    add("BOX_OVER_1717_BYTES", "warning", `${oc} box(es) exceed ${P.boxBytesCapCurrent.toLocaleString("en-US")} B, the ergo#2251 storage-rent overflow bound at the current storage fee factor (1,250,000). Split their tokens across smaller boxes.`);
  }
  if (ov > 0) {
    add("BOX_OVER_858_BYTES", ov > oc ? "warning" : "info", `${ov} box(es) exceed ${P.boxBytesCapConservative} B, the ergo#2251 bound at the governance maximum storage fee factor (2,500,000). Keep every new box at or below ${P.boxBytesCapConservative} B.`);
  }
  const r = inv.storageRent;
  if (r.boxesRentEligible > 0) add("STORAGE_RENT_ELIGIBLE", "warning", `${r.boxesRentEligible} box(es) are ${P.storagePeriodBlocks.toLocaleString("en-US")} blocks old or more: miners can already collect storage rent from them.`);
  if (r.boxesWithin180DaysOfRent > r.boxesRentEligible) {
    add("STORAGE_RENT_WITHIN_180_DAYS", "warning", `${r.boxesWithin180DaysOfRent - r.boxesRentEligible} box(es) reach storage rent within 180 days (age of ${r.warningAgeBlocks.toLocaleString("en-US")} blocks or more).`);
  }
  if (r.boxesAtRefreshAge > r.boxesWithin180DaysOfRent) {
    add("STORAGE_RENT_REFRESH_AGE", "info", `${r.boxesAtRefreshAge - r.boxesWithin180DaysOfRent} box(es) are past the 3-year refresh age (${P.rentRefreshAgeBlocks.toLocaleString("en-US")} blocks), within 365 days of storage rent.`);
  }
  return f;
}

/** Build the full scorecard from a wallet snapshot. Pure and deterministic. */
export function buildScorecard(snapshot, options = {}) {
  const norm = normalizeSnapshot(snapshot);
  const addr = norm.address;
  const p2s = addr.type === "P2S" ? classifyP2sTree(addr.contentHex) : null;
  const inventory = buildInventory(norm);
  const profile = chooseProfile(inventory, options.profile ?? "auto");
  const paths = PROFILE_PATHS[profile.profile];
  const feeNano = options.feeNano ?? ERGO_PARAMS.defaultFeeNano;

  let status;
  let classification;
  if (addr.type === "P2PK") {
    status = "EXPOSED_AT_REST";
    classification = { type: "P2PK", atRest: "raw 33-byte secp256k1 public key", publicKeyHex: addr.contentHex, ergoTreeBytes: 36 };
  } else if (addr.type === "P2SH") {
    status = "HASH_COMMITMENT_192_BIT";
    classification = { type: "P2SH", atRest: "192-bit script hash", scriptHashHex: addr.contentHex, quantumCollisionWorkLog2: 64, quantumPreimageWorkLog2: 96 };
  } else {
    status = p2s.pqAtRest ? "PQ_COMMITMENT_AT_REST" : "CUSTOM_CONTRACT_NOT_ASSESSED";
    classification = { type: "P2S", atRest: p2s.pqAtRest ? "hash commitment to a post-quantum verifier" : "custom script", p2s };
  }

  let migration;
  let headline;
  if (addr.type === "P2PK") {
    migration = inventory.utxoCount > 0 ? estimateMigration(norm, paths.primary, feeNano) : { applicable: false, reason: "The address holds no boxes." };
    headline = `Move to ${PQ_PATHS[paths.primary].name}.`;
  } else if (addr.type === "P2SH") {
    migration = { applicable: false, reason: "The spend size of a P2SH box depends on its redeem script, which the address does not reveal." };
    headline = `Plan a move to ${PQ_PATHS[paths.primary].name}; no key is published until the first spend.`;
  } else if (p2s.pqAtRest) {
    migration = { applicable: false, reason: "The address already rests on a post-quantum commitment." };
    headline = "No migration needed. Keep the verifier backup, box sizes and storage-rent age in check.";
  } else {
    migration = { applicable: false, reason: "Custom contracts are outside wallet mode." };
    headline = "Not assessed: review the contract with its authors.";
  }

  const recommendation = {
    profile: profile.profile,
    profileLabel: paths.label,
    profileReason: profile.reason,
    headline,
    primaryPath: PQ_PATHS[paths.primary],
    alternativePath: PQ_PATHS[paths.alternative],
    forkRequired: "none (works on Mainnet today)",
    maturity: MATURITY_NOTE,
  };

  return {
    schema: "ergo-pq-readiness-scorecard",
    schemaVersion: 1,
    mode: "wallet",
    address: addr.address,
    network: addr.network,
    height: norm.height,
    source: options.source ?? "fixture",
    status,
    classification,
    inventory,
    findings: buildFindings(addr, p2s, inventory),
    migration,
    recommendation,
    scopeNote: "Wallet mode covers this single address only. Unconfirmed transactions, other addresses of the same wallet and third-party contracts are not inspected.",
  };
}

// ============================================================================================
// 6. Rendering
// ============================================================================================

const fmt = (n) => Number(n).toLocaleString("en-US");
function fmtErg(decimal) {
  const [i, f] = String(decimal).split(".");
  return BigInt(i).toLocaleString("en-US") + (f ? "." + f : "");
}

function reportLines(sc) {
  const inv = sc.inventory;
  const r = inv.storageRent;
  const c = sc.classification;
  const L = [];
  const section = (t) => L.push({ h: t });
  const row = (k, v) => L.push({ k, v: String(v) });
  const text = (t) => L.push({ t });

  section("Address");
  row("Address", sc.address);
  row("Network", sc.network);
  row("Snapshot height", fmt(sc.height));
  row("Status", sc.status);
  if (c.type === "P2PK") {
    row("Type", "P2PK: raw 33 B public key exposed at rest");
    row("Public key", c.publicKeyHex);
  } else if (c.type === "P2SH") {
    row("Type", "P2SH: 192-bit script commitment");
    row("Collision bound", "2^96 classical (birthday); quantum about 2^64 (Brassard-Hoyer-Tapp) with about as much memory; Grover preimage about 2^96");
  } else {
    row("Type", `P2S: ${c.p2s.label} (${fmt(c.p2s.treeBytes)} B script)`);
    if (c.p2s.commitmentHex) row("Commitment", c.p2s.commitmentHex);
    if (c.p2s.templateStatus) row("Template status", c.p2s.templateStatus);
  }

  section("Box inventory");
  row("Unspent boxes", fmt(inv.utxoCount));
  row("Total ERG", fmtErg(inv.totalErg));
  row("Distinct tokens", fmt(inv.distinctTokens));
  row("Box ids recomputed", `${fmt(inv.boxIdsVerified)} of ${fmt(inv.utxoCount)}`);
  row("Largest box", inv.largestBoxBytes === null ? "n/a" : `${fmt(inv.largestBoxBytes)} B`);
  row(`Boxes over ${inv.boxSizeCaps.conservativeBytes} B (ergo#2251, 2.5M factor)`, fmt(inv.boxSizeCaps.boxesOverConservative.length));
  row(`Boxes over ${fmt(inv.boxSizeCaps.currentBytes)} B (ergo#2251, 1.25M factor)`, fmt(inv.boxSizeCaps.boxesOverCurrent.length));
  row("Oldest box age", r.oldestBoxAgeBlocks === null ? "n/a" : `${fmt(r.oldestBoxAgeBlocks)} blocks`);
  row("First storage rent in", r.blocksUntilFirstRent === null ? "n/a" : `${fmt(r.blocksUntilFirstRent)} blocks (about ${fmt(r.daysUntilFirstRent)} days)`);
  row(`Boxes at refresh age (>= ${fmt(r.refreshAgeBlocks)})`, fmt(r.boxesAtRefreshAge));
  row(`Boxes within 180 days of rent (>= ${fmt(r.warningAgeBlocks)})`, fmt(r.boxesWithin180DaysOfRent));
  row(`Boxes rent-eligible (>= ${fmt(r.storagePeriodBlocks)})`, fmt(r.boxesRentEligible));

  section("Findings");
  for (const f of sc.findings) text(`[${f.severity.toUpperCase()}] ${f.id}: ${f.message}`);

  section("Migration estimate");
  const m = sc.migration;
  if (!m.applicable) {
    text(m.reason);
  } else {
    row("Destination", `${sc.recommendation.primaryPath.name} (${fmt(m.destinationTreeBytes)} B script)`);
    row("Consolidation transactions", fmt(m.txCount));
    row("Total size", `${fmt(m.totalBytes)} B`);
    row("Total cost", fmt(m.totalCost));
    row("Estimated fee", `${fmtErg(m.estimatedFeeErg)} ERG (${fmt(m.txCount)} x ${fmtErg(nanoToErg(m.feeNanoPerTx))} ERG)`);
    row("Blocks needed (lower bound)", fmt(m.minBlocksLowerBound));
    row("ERG covers fee and box minimums", m.ergSufficient ? "yes" : "no");
    row("Per-transaction limits", `${fmt(m.limits.maxRelayTxBytes)} B relay, ${fmt(m.limits.maxTxCost)} cost (base default; Mainnet default ${fmt(m.limits.mainnetDefaultMaxTxCost)})`);
    for (const n of m.notes) text(`Note: ${n}`);
  }

  section("Recommended zero-fork path");
  const rec = sc.recommendation;
  row("Profile", `${rec.profileLabel} (${rec.profileReason})`);
  row("Recommendation", rec.headline);
  row("Primary", `${rec.primaryPath.name}. ${rec.primaryPath.summary}`);
  row("Alternative", `${rec.alternativePath.name}. ${rec.alternativePath.summary}`);
  row("Fork required", rec.forkRequired);
  text(rec.maturity);
  text(sc.scopeNote);
  return L;
}

export function renderText(sc) {
  const out = ["Ergo PQ readiness scorecard (wallet mode)", "=========================================="];
  for (const l of reportLines(sc)) {
    if (l.h) out.push("", l.h, "-".repeat(l.h.length));
    else if (l.k) out.push(`${l.k}: ${l.v}`);
    else out.push(l.t);
  }
  return out.join("\n") + "\n";
}

export function renderMarkdown(sc) {
  const esc = (s) => String(s).replace(/\|/g, "\\|");
  const out = ["# Ergo PQ readiness scorecard (wallet mode)"];
  let inTable = false;
  for (const l of reportLines(sc)) {
    if (l.h) {
      out.push("", `## ${l.h}`, "");
      inTable = false;
    } else if (l.k) {
      if (!inTable) {
        out.push("| Item | Value |", "| :--- | :--- |");
        inTable = true;
      }
      out.push(`| ${esc(l.k)} | ${esc(l.v)} |`);
    } else {
      if (inTable) out.push("");
      inTable = false;
      out.push(`- ${l.t}`);
    }
  }
  return out.join("\n") + "\n";
}

// ============================================================================================
// 7. Live read-only fetch (single address, paced, timed out)
// ============================================================================================

export const LIVE_DEFAULTS = Object.freeze({
  explorerUrl: "https://api.ergoplatform.com",
  paceMs: 250,
  minPaceMs: 250,
  timeoutMs: 30_000,
  retries: 3,
  backoffMs: 2_000,
  pageSize: 100,
  maxBoxes: 5_000,
});

/** Bounded rescans when the chain height moves between page 0 and the last page (1 scan + this many retries). */
export const LIVE_SCAN_HEIGHT_RETRIES = 2;

function checkBaseUrl(url, label) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`${label}: not a valid URL`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error(`${label}: only http and https are supported`);
  if (u.username || u.password) throw new Error(`${label}: credentials in the URL are not supported`);
  return url.replace(/\/+$/, "");
}

// Amounts above 2^53 would be rounded by JSON.parse; turn long integers of value and amount into strings first.
const bigSafeParse = (text) => JSON.parse(text.replace(/"(value|amount)"\s*:\s*(\d{16,})/g, '"$1":"$2"'));

/**
 * Fetch `{ address, network, height, boxes, source }` for one address.
 * Uses the indexed node when `nodeUrl` is set, otherwise the explorer.
 * Requests are sequential, spaced by at least `paceMs`, bounded by `timeoutMs` and retried with backoff.
 */
export async function fetchWalletSnapshot(address, opts = {}) {
  const addr = decodeErgoAddress(address);
  const o = { ...LIVE_DEFAULTS, ...Object.fromEntries(Object.entries(opts).filter(([, v]) => v !== undefined)) };
  const fetchImpl = o.fetchImpl ?? globalThis.fetch;
  const sleep = o.sleepImpl ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const now = o.nowImpl ?? (() => Date.now());
  const makeSignal = o.makeSignal ?? ((ms) => AbortSignal.timeout(ms));
  if (typeof fetchImpl !== "function") throw new Error("live mode needs fetch (Node.js 18 or later)");
  if (!Number.isInteger(o.paceMs) || o.paceMs < o.minPaceMs) throw new Error(`pacing: ${o.minPaceMs} ms is the minimum spacing between requests`);
  if (!Number.isInteger(o.timeoutMs) || o.timeoutMs < 1_000 || o.timeoutMs > 120_000) throw new Error("timeout: must be between 1,000 and 120,000 ms");
  if (!Number.isInteger(o.maxBoxes) || o.maxBoxes < 1 || o.maxBoxes > 100_000) throw new Error("maxBoxes: must be between 1 and 100,000");
  if (!Number.isInteger(o.retries) || o.retries < 0 || o.retries > 6) throw new Error("retries: must be between 0 and 6");

  const useNode = Boolean(o.nodeUrl);
  if (addr.network !== "mainnet" && !useNode && !opts.explorerUrl) {
    throw new Error("testnet address: set ERGO_NODE_URL or ERGO_EXPLORER_URL to a testnet endpoint");
  }
  const base = useNode ? checkBaseUrl(o.nodeUrl, "ERGO_NODE_URL") : checkBaseUrl(o.explorerUrl, "ERGO_EXPLORER_URL");

  let lastAt = null;
  let requests = 0;
  async function getJson(pathAndQuery, init) {
    let lastErr;
    for (let attempt = 0; attempt <= o.retries; attempt++) {
      if (lastAt !== null) {
        const wait = lastAt + o.paceMs - now();
        if (wait > 0) await sleep(wait);
      }
      lastAt = now();
      requests++;
      try {
        const res = await fetchImpl(base + pathAndQuery, { ...init, redirect: "error", signal: makeSignal(o.timeoutMs) });
        if (res.status === 429 || res.status >= 500) throw Object.assign(new Error(`HTTP ${res.status}`), { retryable: true });
        if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { retryable: false });
        return bigSafeParse(await res.text());
      } catch (e) {
        lastErr = e;
        if (e && e.retryable === false) break;
        if (attempt < o.retries) await sleep(o.backoffMs * 2 ** attempt);
      }
    }
    throw new Error(`request failed (${pathAndQuery.split("?")[0].replace(address, "<address>")}): ${lastErr && lastErr.message ? lastErr.message : lastErr}`);
  }

  async function readHeight() {
    if (useNode) {
      const info = await getJson("/info");
      if (!Number.isInteger(info.fullHeight)) throw new Error("node reports no full height (still syncing?)");
      return info.fullHeight;
    }
    const st = await getJson("/api/v1/networkState");
    if (!Number.isInteger(st.height)) throw new Error("explorer reports no height");
    return st.height;
  }

  async function scanPages() {
    const boxes = [];
    for (let offset = 0; ; offset += o.pageSize) {
      let page;
      if (useNode) {
        page = await getJson(`/blockchain/box/unspent/byAddress?offset=${offset}&limit=${o.pageSize}`, {
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: address,
        });
      } else {
        const res = await getJson(`/api/v1/boxes/unspent/byAddress/${address}?offset=${offset}&limit=${o.pageSize}`);
        page = res && res.items;
      }
      if (!Array.isArray(page)) throw new Error("unexpected response shape for unspent boxes");
      for (const b of page) boxes.push(b);
      if (page.length < o.pageSize) return { boxes, truncated: false };
      if (boxes.length >= o.maxBoxes) return { boxes, truncated: true };
    }
  }

  // Offset paging is only consistent if no block lands between page 0 and the last page: read the height before
  // page 0 and after the last page, and rescan (bounded) when it moved. A chain that keeps moving fails closed.
  const drift = [];
  let scan = null;
  let heightBefore;
  let heightAfter;
  for (let attempt = 0; attempt <= LIVE_SCAN_HEIGHT_RETRIES; attempt++) {
    heightBefore = await readHeight();
    const pages = await scanPages();
    heightAfter = await readHeight();
    if (pages.truncated) throw new Error(`the address holds more than ${o.maxBoxes} boxes; raise ERGO_MAX_BOXES to read all of them`);
    if (heightBefore === heightAfter) {
      scan = pages;
      break;
    }
    drift.push(`${heightBefore}->${heightAfter}`);
  }
  if (scan === null) {
    throw new Error(
      `chain height moved during each of ${LIVE_SCAN_HEIGHT_RETRIES + 1} paginated scans (${drift.join(", ")}); ` +
        "the unspent box set may be inconsistent across pages, so no snapshot is returned. Retry later"
    );
  }
  const boxes = scan.boxes;

  return {
    address,
    network: addr.network,
    height: heightAfter,
    boxes: boxes.map((b) => ({
      boxId: b.boxId,
      transactionId: b.transactionId,
      index: b.index,
      value: b.value,
      ergoTree: b.ergoTree,
      creationHeight: b.creationHeight,
      assets: (b.assets ?? []).map((a) => ({ tokenId: a.tokenId, amount: a.amount })),
      additionalRegisters: b.additionalRegisters ?? {},
      ...(typeof b.address === "string" ? { address: b.address } : {}),
    })),
    source: useNode ? "node" : "explorer",
    fetch: { requests, heightBefore, heightAfter, scanAttempts: drift.length + 1 },
  };
}

// ============================================================================================
// 8. Command line
// ============================================================================================

export const USAGE = `Usage:
  node ergo-pq-readiness-scorecard.mjs --fixture <jsonPath> [--json | --markdown] [--profile auto|hot|cold|vault] [--fee-nano <n>]
  node ergo-pq-readiness-scorecard.mjs --address <ergoAddress> [--json | --markdown] [--profile ...] [--fee-nano <n>]

Modes:
  --fixture <jsonPath>   Offline. Reads a wallet snapshot:
                           { "address": "...", "network": "mainnet", "height": 1940080,
                             "boxes": [ { "boxId": "<64 hex>", "value": "1000000000", "ergoTree": "<hex>",
                                          "creationHeight": 1900000,
                                          "assets": [ { "tokenId": "<64 hex>", "amount": "1" } ],
                                          "additionalRegisters": { "R4": "<hex>" },
                                          "transactionId": "<64 hex>", "index": 0 } ] }
                         transactionId and index are optional; when present the box id is recomputed and checked.
  --address <address>    Live, read-only, one address. Environment:
                           ERGO_NODE_URL      indexed node base URL (used when set)
                           ERGO_EXPLORER_URL  explorer base URL (default https://api.ergoplatform.com)
                           ERGO_PACE_MS       spacing between requests, minimum and default 250
                           ERGO_TIMEOUT_MS    per-request timeout, default 30000
                           ERGO_MAX_BOXES     stop above this many boxes, default 5000

Output:
  default text, --markdown for a Markdown report, --json for the full machine-readable scorecard.

The tool is read-only. It never asks for a seed or key and never builds a transaction.
`;

export function parseArgs(argv) {
  const out = { format: "text", profile: "auto", feeNano: undefined, fixture: undefined, address: undefined, help: false };
  const formats = new Set();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) throw new Error(`${a}: missing value`);
      return v;
    };
    if (a === "--help" || a === "-h") out.help = true;
    else if (a === "--json") formats.add("json");
    else if (a === "--markdown") formats.add("markdown");
    else if (a === "--text") formats.add("text");
    else if (a === "--fixture") out.fixture = value();
    else if (a === "--address") out.address = value();
    else if (a === "--profile") out.profile = value();
    else if (a === "--fee-nano") {
      const v = value();
      if (!DEC_RE.test(v)) throw new Error("--fee-nano: not a non-negative integer");
      out.feeNano = BigInt(v);
    } else throw new Error(`unknown argument: ${a}`);
  }
  if (formats.size > 1) throw new Error("choose one of --json, --markdown, --text");
  if (formats.size === 1) out.format = [...formats][0];
  if (!out.help) {
    if (out.fixture !== undefined && out.address !== undefined) throw new Error("--fixture and --address are mutually exclusive");
    if (out.fixture === undefined && out.address === undefined) throw new Error("one of --fixture or --address is required");
    if (!["auto", "hot", "cold", "vault"].includes(out.profile)) throw new Error(`--profile: unknown value "${out.profile}"`);
  }
  return out;
}

function envInt(env, name) {
  const v = env[name];
  if (v === undefined || v === "") return undefined;
  if (!DEC_RE.test(v)) throw new Error(`${name}: not a non-negative integer`);
  return Number(v);
}

export async function main(argv = process.argv.slice(2), env = process.env, io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) }) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    io.err(`error: ${e.message}\n\n${USAGE}`);
    return 2;
  }
  if (args.help) {
    io.out(USAGE);
    return 0;
  }
  try {
    let snapshot;
    if (args.fixture !== undefined) {
      let raw;
      try {
        raw = fs.readFileSync(args.fixture, "utf8");
      } catch {
        throw new Error("fixture: file cannot be read");
      }
      try {
        snapshot = JSON.parse(raw);
      } catch {
        throw new Error("fixture: not valid JSON");
      }
    } else {
      snapshot = await fetchWalletSnapshot(args.address, {
        nodeUrl: env.ERGO_NODE_URL || undefined,
        explorerUrl: env.ERGO_EXPLORER_URL || undefined,
        paceMs: envInt(env, "ERGO_PACE_MS"),
        timeoutMs: envInt(env, "ERGO_TIMEOUT_MS"),
        maxBoxes: envInt(env, "ERGO_MAX_BOXES"),
      });
    }
    const sc = buildScorecard(snapshot, { profile: args.profile, feeNano: args.feeNano, source: args.fixture !== undefined ? "fixture" : snapshot.source });
    io.out(args.format === "json" ? JSON.stringify(sc, null, 2) + "\n" : args.format === "markdown" ? renderMarkdown(sc) : renderText(sc));
    return 0;
  } catch (e) {
    io.err(`error: ${e.message}\n`);
    return 1;
  }
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (invokedDirectly) {
  main().then((code) => {
    process.exitCode = code;
  });
}
