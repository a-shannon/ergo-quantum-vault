/**
 * Zero-Dependency Pure-JS NIST FIPS 205 `SLH-DSA-SHA2-128s` (Pure Mode, empty context)
 * Signer/Verifier and Ergo Zero-Fork Stateless Vault Transaction Builder SDK.
 *
 * Covers the two flagship zero-fork stateless Ergo Sigma v6 (`treeVersion = 3`) vaults
 * behind the canonical `64 B` EIP-0055 Section 7 Rule 2 stub wrapper (`executeFromVar(7)`):
 *   - `StatelessSlhDsaPureVault`   (EIP-0055 Scheme `2`,   template `ergo-slhdsa-pure-v1`,   `1,660 B` AST)
 *   - `StatelessSlhDsaHybridVault` (Experimental Scheme `101`, template `ergo-slhdsa-hybrid-v1`, `1,799 B` AST)
 *
 * Modes implemented with fail-closed wallet invariants:
 *   - Pure Mode `0` (+ Mode `2` multi-UTXO batch delegation): `0 B` Schnorr spend
 *   - Hybrid Mode `0` (+ Mode `2` batch): SLH-DSA primary signature + EIP-12/Node unsigned envelope for Schnorr co-sign
 *   - Hybrid Mode `1` (+ Mode `2` batch): hidden Q-Day separate-cold-seed escape (`0 B` Schnorr)
 *   - Pure / Hybrid Mode `3`: solo 3-year storage-rent refresh (`INPUTS.size == 1`, `R4..R9` empty, canonical fee)
 *
 * Every builder recomputes the consensus `ErgoBox.id` of every input from its full fields
 * (`transactionId`, `index`, value, tokens, registers) before signing, so a stale or malicious
 * indexer cannot hide a token (and trick the wallet into burning it) behind a genuine `boxId`.
 * Offline helpers: `estimateStatelessSlhDsaFee`, `verifyStatelessSlhDsaTx` and
 * `assertEip12CosignExtensionParity`.
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */

import crypto from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isUint8Array } from "node:util/types";

import {
  STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
  STATELESS_SLHDSA_PURE_TEMPLATE_ID,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaPureAstHex,
  buildStubErgoTreeHex,
  encodeP2SAddress,
  fromHexStrict,
  isValidCompressedSecp256k1Hex,
  parseStatelessSlhDsaVerifierAst,
} from "./ergo-pq-rule-b.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const repoRoot = path.resolve(__dirname, "..");
const pq = require(path.join(repoRoot, "docs/ergo-pq-blake2b.js"));
const txSdk = require(path.join(repoRoot, "docs/ergo-pq-tx-sdk.js"));

// --- FIPS 205 SLH-DSA-SHA2-128s Exact Constants ---
export const SLHDSA_N = 16;
export const SLHDSA_H = 63;
export const SLHDSA_D = 7;
export const SLHDSA_H_PRIME = 9;
export const SLHDSA_A = 12;
export const SLHDSA_K = 14;
export const SLHDSA_W = 16;
export const SLHDSA_LEN1 = 32;
export const SLHDSA_LEN2 = 3;
export const SLHDSA_LEN = 35;
export const SLHDSA_M = 30;
export const SLHDSA_PK_BYTES = 32;
export const SLHDSA_SEED_BYTES = 48;
export const SLHDSA_SIG_BYTES = 7856;

const TYPE_WOTS_HASH = 0;
const TYPE_WOTS_PK = 1;
const TYPE_TREE = 2;
const TYPE_FORS_TREE = 3;
const TYPE_FORS_ROOTS = 4;
const TYPE_WOTS_PRF = 5;
const TYPE_FORS_PRF = 6;

// --- Ergo Stateless Vault Consensus Constants ---
export const CONSENSUS_STORAGE_PERIOD = 1_051_200;
export const DEFAULT_STORAGE_RENT_REFRESH_AGE = 788_400;
export const MIN_REFRESH_BOX_VALUE_NANO = 2_000_000n;
export const MAX_REFRESH_FEE_NANO = 2_000_000n;
export const MIN_FEE_BOX_VALUE_NANO = 1_000_000n;
export const DEFAULT_MAX_OWN_STUB_BOX_BYTES = 858;
/** Ergo consensus `MaxBoxSize` (full serialized box, including the 32 B txId and VLQ output index); never overridable. */
export const CONSENSUS_MAX_BOX_SIZE_BYTES = 4096;
export const VERIFIER_VAR_ID = 7;
export const MINER_FEE_ERGO_TREE_HEX = txSdk.MINER_FEE_ERGO_TREE_HEX;
/** Default wallet-side cap on the total miner fee of one spend (`0.1 ERG`); override with `maxFeeNano` or `allowHighFee`. */
export const DEFAULT_MAX_FEE_NANO = 100_000_000n;
/** Recommended `minAnchorRemainingBlocks` for Mode 2 batches (about one day of blocks before `INPUTS(0)` expiry). */
export const RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS = 720;
export const DEFAULT_FEE_PER_BYTE_NANO = 150n;
/** Largest transaction which a node takes from its API or from a peer by default (`maxTransactionSize`). */
export const P2P_RELAY_TX_CAP_BYTES = 98_304;
// Measured 1-input / 2-output signed wire sizes on `ergo-6.0.8.jar` (Pure Mode 0, Hybrid Mode 0 incl. 56 B Schnorr, Hybrid Mode 1).
const MEASURED_BASE_TX_BYTES = Object.freeze({ pure: Object.freeze({ 0: 9724 }), hybrid: Object.freeze({ 0: 9919, 1: 9898 }) });
const FEE_ESTIMATE_EXTRA_INPUT_OVERHEAD_BYTES = 48; // boxId + extension header + mode var + AST var framing (conservative)
const FEE_ESTIMATE_EXTRA_OUTPUT_BYTES = 128; // token-free P2PK / stub output (conservative; add token/register bytes via extraBytes)
const FEE_ESTIMATE_MODE3_OVERHEAD_BYTES = 400; // 1 input + up to 2 outputs around the AST (conservative)

export const PURE_DOMAIN_MAINNET = "ergo-slhdsa-pure-vault/v1/mainnet";
export const PURE_DOMAIN_TESTNET = "ergo-slhdsa-pure-vault/v1/testnet";
export const HYBRID_DOMAIN_MAINNET = "ergo-slhdsa-hybrid-vault/v1/mainnet";
export const HYBRID_DOMAIN_TESTNET = "ergo-slhdsa-hybrid-vault/v1/testnet";

// --- FIPS 180-4 SHA-256 (32-bit JIT-friendly + pkSeed midstate caching per FIPS 205 Sec. 11.2.1) ---
const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256CompressBlock(state, block, offset, w) {
  for (let i = 0; i < 16; i++) {
    const o = offset + (i << 2);
    w[i] =
      ((block[o] << 24) |
        (block[o + 1] << 16) |
        (block[o + 2] << 8) |
        block[o + 3]) |
      0;
  }
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15];
    const y = w[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = state[0] | 0;
  let b = state[1] | 0;
  let c = state[2] | 0;
  let d = state[3] | 0;
  let e = state[4] | 0;
  let f = state[5] | 0;
  let g = state[6] | 0;
  let h = state[7] | 0;
  for (let i = 0; i < 64; i++) {
    const S1 =
      ((e >>> 6) | (e << 26)) ^
      ((e >>> 11) | (e << 21)) ^
      ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
    const S0 =
      ((a >>> 2) | (a << 30)) ^
      ((a >>> 13) | (a << 19)) ^
      ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) | 0;
    h = g;
    g = f;
    f = e;
    e = (d + temp1) | 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) | 0;
  }
  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

function writeState16(state, out, offset) {
  for (let i = 0; i < 4; i++) {
    const v = state[i];
    const o = offset + (i << 2);
    out[o] = (v >>> 24) & 0xff;
    out[o + 1] = (v >>> 16) & 0xff;
    out[o + 2] = (v >>> 8) & 0xff;
    out[o + 3] = v & 0xff;
  }
}

function writeU32BE(buf, offset, val) {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function writeU64BEBigInt(buf, offset, valBig) {
  let v = BigInt.asUintN(64, valBig);
  for (let i = 7; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function makePkSeedMidstateEngine(pkSeed16) {
  const w = new Int32Array(64);
  const midstate = new Uint32Array(SHA256_IV);
  const firstBlock = new Uint8Array(64);
  firstBlock.set(pkSeed16, 0);
  sha256CompressBlock(midstate, firstBlock, 0, w);

  const state = new Uint32Array(8);

  const blk16 = new Uint8Array(64);
  blk16[38] = 0x80;
  blk16[62] = 0x03;
  blk16[63] = 0x30;

  const blk32 = new Uint8Array(64);
  blk32[54] = 0x80;
  blk32[62] = 0x03;
  blk32[63] = 0xb0;

  const tlForsBuf = new Uint8Array(256);
  tlForsBuf[246] = 0x80;
  tlForsBuf[254] = 0x09;
  tlForsBuf[255] = 0xb0;

  const tlWotsBuf = new Uint8Array(640);
  tlWotsBuf[582] = 0x80;
  tlWotsBuf[638] = 0x14;
  tlWotsBuf[639] = 0x30;

  function tweak16(adrs22, body16, out, outOff) {
    blk16.set(adrs22, 0);
    blk16.set(body16, 22);
    state.set(midstate);
    sha256CompressBlock(state, blk16, 0, w);
    writeState16(state, out, outOff);
  }

  function tweak32(adrs22, left16, right16, out, outOff) {
    blk32.set(adrs22, 0);
    blk32.set(left16, 22);
    blk32.set(right16, 38);
    state.set(midstate);
    sha256CompressBlock(state, blk32, 0, w);
    writeState16(state, out, outOff);
  }

  function tweakTl(adrs22, body, out, outOff) {
    if (body.length === 224) {
      tlForsBuf.set(adrs22, 0);
      tlForsBuf.set(body, 22);
      state.set(midstate);
      for (let off = 0; off < 256; off += 64) {
        sha256CompressBlock(state, tlForsBuf, off, w);
      }
      writeState16(state, out, outOff);
    } else if (body.length === 560) {
      tlWotsBuf.set(adrs22, 0);
      tlWotsBuf.set(body, 22);
      state.set(midstate);
      for (let off = 0; off < 640; off += 64) {
        sha256CompressBlock(state, tlWotsBuf, off, w);
      }
      writeState16(state, out, outOff);
    } else {
      throw new Error(`Unsupported T_l body length: ${body.length}`);
    }
  }

  return { tweak16, tweak32, tweakTl };
}

function makeAdrs(layer, treeBig, typeByte, keyPair = 0) {
  const a = new Uint8Array(22);
  a[0] = layer & 0xff;
  writeU64BEBigInt(a, 1, treeBig);
  a[9] = typeByte & 0xff;
  writeU32BE(a, 10, keyPair >>> 0);
  return a;
}

function base2bWots(msg16) {
  const out = new Int32Array(SLHDSA_LEN);
  let csum = 0;
  for (let i = 0; i < SLHDSA_N; i++) {
    const b = msg16[i];
    const hi = (b >>> 4) & 0x0f;
    const lo = b & 0x0f;
    out[2 * i] = hi;
    out[2 * i + 1] = lo;
    csum += 30 - hi - lo;
  }
  out[32] = (csum >>> 8) & 0x0f;
  out[33] = (csum >>> 4) & 0x0f;
  out[34] = csum & 0x0f;
  return out;
}

function forsIndices(mdBytes21) {
  const out = new Int32Array(SLHDSA_K);
  for (let i = 0; i < SLHDSA_K; i++) {
    const bOff = (i >> 1) * 3;
    if ((i & 1) === 0) {
      out[i] = (mdBytes21[bOff] << 4) | (mdBytes21[bOff + 1] >>> 4);
    } else {
      out[i] = ((mdBytes21[bOff + 1] & 0x0f) << 8) | mdBytes21[bOff + 2];
    }
  }
  return out;
}

function hMsg(r16, pkSeed16, pkRoot16, msgBytes) {
  const inner = crypto
    .createHash("sha256")
    .update(r16)
    .update(pkSeed16)
    .update(pkRoot16)
    .update(Uint8Array.of(0, 0))
    .update(msgBytes)
    .digest();
  return crypto
    .createHash("sha256")
    .update(r16)
    .update(pkSeed16)
    .update(inner)
    .update(Uint8Array.of(0, 0, 0, 0))
    .digest()
    .subarray(0, SLHDSA_M);
}

function prfMsg(skPrf16, optRand16, msgBytes) {
  return crypto
    .createHmac("sha256", skPrf16)
    .update(optRand16)
    .update(Uint8Array.of(0, 0))
    .update(msgBytes)
    .digest()
    .subarray(0, SLHDSA_N);
}

function parseDigestIndices(digest30) {
  const mdBytes = digest30.subarray(0, 21);
  let rawTree = 0n;
  for (let i = 21; i < 28; i++) {
    rawTree = (rawTree << 8n) | BigInt(digest30[i]);
  }
  const idxTree = rawTree & ((1n << 54n) - 1n);
  const idxLeaf = ((digest30[28] << 8) | digest30[29]) & 0x1ff;
  return { mdBytes, idxTree, idxLeaf };
}

function wotsPkGenInto(eng, skSeed16, layer, treeBig, kp, out, outOff) {
  const skAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_PRF, kp);
  const hashAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_HASH, kp);
  const pkAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_PK, kp);
  const pkParts = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const tmp = new Uint8Array(SLHDSA_N);

  for (let c = 0; c < SLHDSA_LEN; c++) {
    writeU32BE(skAdrs, 14, c);
    writeU32BE(skAdrs, 18, 0);
    eng.tweak16(skAdrs, skSeed16, tmp, 0);
    writeU32BE(hashAdrs, 14, c);
    for (let s = 0; s < 15; s++) {
      writeU32BE(hashAdrs, 18, s);
      eng.tweak16(hashAdrs, tmp, tmp, 0);
    }
    pkParts.set(tmp, c * SLHDSA_N);
  }
  eng.tweakTl(pkAdrs, pkParts, out, outOff);
}

function buildXmssTreeAndSign(eng, skSeed16, layer, treeBig, leafIdx, msg16, sigOut, sigOff) {
  const numLeaves = 1 << SLHDSA_H_PRIME;
  const digits = base2bWots(msg16);

  let level = new Uint8Array(numLeaves * SLHDSA_N);
  const skAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_PRF, 0);
  const hashAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_HASH, 0);
  const pkAdrs = makeAdrs(layer, treeBig, TYPE_WOTS_PK, 0);
  const pkParts = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const tmp = new Uint8Array(SLHDSA_N);

  for (let kp = 0; kp < numLeaves; kp++) {
    writeU32BE(skAdrs, 10, kp);
    writeU32BE(hashAdrs, 10, kp);
    writeU32BE(pkAdrs, 10, kp);
    const isTarget = kp === leafIdx;
    for (let c = 0; c < SLHDSA_LEN; c++) {
      writeU32BE(skAdrs, 14, c);
      writeU32BE(skAdrs, 18, 0);
      eng.tweak16(skAdrs, skSeed16, tmp, 0);
      writeU32BE(hashAdrs, 14, c);
      const sigStep = isTarget ? digits[c] : -1;
      if (isTarget && sigStep === 0) {
        sigOut.set(tmp, sigOff + c * SLHDSA_N);
      }
      for (let s = 0; s < 15; s++) {
        writeU32BE(hashAdrs, 18, s);
        eng.tweak16(hashAdrs, tmp, tmp, 0);
        if (isTarget && s + 1 === sigStep) {
          sigOut.set(tmp, sigOff + c * SLHDSA_N);
        }
      }
      pkParts.set(tmp, c * SLHDSA_N);
    }
    eng.tweakTl(pkAdrs, pkParts, level, kp * SLHDSA_N);
  }

  const treeAdrs = makeAdrs(layer, treeBig, TYPE_TREE, 0);
  let curIdx = leafIdx;
  let count = numLeaves;
  for (let h = 0; h < SLHDSA_H_PRIME; h++) {
    const sib = curIdx ^ 1;
    sigOut.set(
      level.subarray(sib * SLHDSA_N, (sib + 1) * SLHDSA_N),
      sigOff + (SLHDSA_LEN + h) * SLHDSA_N
    );
    writeU32BE(treeAdrs, 14, h + 1);
    const nextCount = count >> 1;
    const nextLevel = new Uint8Array(nextCount * SLHDSA_N);
    for (let j = 0; j < nextCount; j++) {
      writeU32BE(treeAdrs, 18, j);
      const off = j * 32;
      eng.tweak32(
        treeAdrs,
        level.subarray(off, off + 16),
        level.subarray(off + 16, off + 32),
        nextLevel,
        j * SLHDSA_N
      );
    }
    level = nextLevel;
    count = nextCount;
    curIdx >>= 1;
  }
  return level.subarray(0, SLHDSA_N);
}

function buildForsSignAndPk(eng, skSeed16, treeBig, keyPair, mdBytes21, sigOut, sigOff) {
  const indices = forsIndices(mdBytes21);
  const treeLeaves = 1 << SLHDSA_A;
  const roots = new Uint8Array(SLHDSA_K * SLHDSA_N);

  const skAdrs = makeAdrs(0, treeBig, TYPE_FORS_PRF, keyPair);
  const nodeAdrs = makeAdrs(0, treeBig, TYPE_FORS_TREE, keyPair);
  const tmpSk = new Uint8Array(SLHDSA_N);

  let pos = sigOff;
  for (let i = 0; i < SLHDSA_K; i++) {
    const targetIdx = indices[i];
    const base = i * treeLeaves;
    let level = new Uint8Array(treeLeaves * SLHDSA_N);

    writeU32BE(skAdrs, 14, 0);
    writeU32BE(nodeAdrs, 14, 0);
    for (let j = 0; j < treeLeaves; j++) {
      const globalIdx = base + j;
      writeU32BE(skAdrs, 18, globalIdx);
      eng.tweak16(skAdrs, skSeed16, tmpSk, 0);
      if (j === targetIdx) {
        sigOut.set(tmpSk, pos);
      }
      writeU32BE(nodeAdrs, 18, globalIdx);
      eng.tweak16(nodeAdrs, tmpSk, level, j * SLHDSA_N);
    }
    pos += SLHDSA_N;

    let curIdx = targetIdx;
    let count = treeLeaves;
    for (let h = 0; h < SLHDSA_A; h++) {
      const sib = curIdx ^ 1;
      sigOut.set(level.subarray(sib * SLHDSA_N, (sib + 1) * SLHDSA_N), pos);
      pos += SLHDSA_N;

      writeU32BE(nodeAdrs, 14, h + 1);
      const nextCount = count >> 1;
      const nextLevel = new Uint8Array(nextCount * SLHDSA_N);
      const baseParent = base >>> (h + 1);
      for (let j = 0; j < nextCount; j++) {
        writeU32BE(nodeAdrs, 18, baseParent + j);
        const off = j * 32;
        eng.tweak32(
          nodeAdrs,
          level.subarray(off, off + 16),
          level.subarray(off + 16, off + 32),
          nextLevel,
          j * SLHDSA_N
        );
      }
      level = nextLevel;
      count = nextCount;
      curIdx >>= 1;
    }
    roots.set(level.subarray(0, SLHDSA_N), i * SLHDSA_N);
  }

  const rAdrs = makeAdrs(0, treeBig, TYPE_FORS_ROOTS, keyPair);
  const forsPk = new Uint8Array(SLHDSA_N);
  eng.tweakTl(rAdrs, roots, forsPk, 0);
  return forsPk;
}

/** Bytes or hex to a `Uint8Array` of this realm. A foreign-realm array fails `instanceof Uint8Array`. */
function bytesFrom(bytesOrHex, label) {
  if (!isUint8Array(bytesOrHex)) return fromHexStrict(bytesOrHex, label);
  return bytesOrHex instanceof Uint8Array ? bytesOrHex : Uint8Array.from(bytesOrHex);
}

/**
 * Derive full FIPS 205 `SLH-DSA-SHA2-128s` keypair from a 48-byte seed (`SK.seed || SK.prf || PK.seed`).
 * Note: the returned object contains secret material (`skSeed`, `skPrf`, `seed48`); keep it inside the
 * signer boundary and never serialize it into UI/log/descriptor outputs.
 */
export function keygenSlhDsaSha2_128s(seed48) {
  const s = bytesFrom(seed48, "seed48");
  if (s.length !== SLHDSA_SEED_BYTES) {
    throw new Error(`Expected 48-byte SLH-DSA-SHA2-128s seed, got ${s.length}`);
  }
  const skSeed = Uint8Array.from(s.subarray(0, 16));
  const skPrf = Uint8Array.from(s.subarray(16, 32));
  const pkSeed = Uint8Array.from(s.subarray(32, 48));
  const eng = makePkSeedMidstateEngine(pkSeed);

  const numLeaves = 1 << SLHDSA_H_PRIME;
  let level = new Uint8Array(numLeaves * SLHDSA_N);
  for (let kp = 0; kp < numLeaves; kp++) {
    wotsPkGenInto(eng, skSeed, SLHDSA_D - 1, 0n, kp, level, kp * SLHDSA_N);
  }
  const treeAdrs = makeAdrs(SLHDSA_D - 1, 0n, TYPE_TREE, 0);
  let count = numLeaves;
  for (let h = 1; h <= SLHDSA_H_PRIME; h++) {
    writeU32BE(treeAdrs, 14, h);
    const nextCount = count >> 1;
    const nextLevel = new Uint8Array(nextCount * SLHDSA_N);
    for (let j = 0; j < nextCount; j++) {
      writeU32BE(treeAdrs, 18, j);
      const off = j * 32;
      eng.tweak32(
        treeAdrs,
        level.subarray(off, off + 16),
        level.subarray(off + 16, off + 32),
        nextLevel,
        j * SLHDSA_N
      );
    }
    level = nextLevel;
    count = nextCount;
  }
  const pkRoot = Uint8Array.from(level.subarray(0, SLHDSA_N));
  const pkBytes = new Uint8Array(SLHDSA_PK_BYTES);
  pkBytes.set(pkSeed, 0);
  pkBytes.set(pkRoot, 16);
  return {
    seed48: Uint8Array.from(s),
    skSeed,
    skPrf,
    pkSeed,
    pkRoot,
    pkBytes,
    publicKeyHex: Buffer.from(pkBytes).toString("hex"),
  };
}

function parseMsgBytes(msg, label = "msg") {
  if (typeof msg === "string" && msg.length === 0) return new Uint8Array(0);
  return bytesFrom(msg, label);
}

function validateKeyPair(kp) {
  if (
    !kp ||
    !isUint8Array(kp.skSeed) || kp.skSeed.length !== SLHDSA_N ||
    !isUint8Array(kp.skPrf) || kp.skPrf.length !== SLHDSA_N ||
    !isUint8Array(kp.pkSeed) || kp.pkSeed.length !== SLHDSA_N ||
    !isUint8Array(kp.pkRoot) || kp.pkRoot.length !== SLHDSA_N ||
    !isUint8Array(kp.pkBytes) || kp.pkBytes.length !== SLHDSA_PK_BYTES
  ) {
    throw new Error("Invalid SlhDsaKeyPair: expected 16-byte skSeed/skPrf/pkSeed/pkRoot and 32-byte pkBytes");
  }
}

/**
 * Sign a message with FIPS 205 `SLH-DSA-SHA2-128s` Pure Mode (empty context `0x00 || 0x00 || msg`).
 *
 * Defaults to hedged signing (`optRand = crypto.randomBytes(16)` per FIPS 205 Section 10.2).
 * Pass `{ deterministic: true }` (setting `optRand = PK.seed`) for reproducible CI vectors,
 * or pass an explicit 16-byte `optRand` buffer.
 *
 * Fault-attack countermeasure: by default (`verifySelf !== false`) the fresh signature is verified
 * against `kp.pkBytes` before it is returned, so a computation fault (glitch, bit flip, corrupted
 * subtree cache or mismatched key pair) throws instead of releasing a faulty signature. A faulty
 * SLH-DSA signature can leak WOTS+/FORS secret values and enable forgeries; only disable the check
 * when the caller re-verifies every signature itself before release.
 */
export function signSlhDsaSha2_128s(seed48OrKp, msg, options = {}) {
  const kp =
    seed48OrKp && typeof seed48OrKp === "object" && !isUint8Array(seed48OrKp)
      ? seed48OrKp
      : keygenSlhDsaSha2_128s(seed48OrKp);
  validateKeyPair(kp);
  const msgBytes = parseMsgBytes(msg, "msg");

  let optRand;
  if (options.optRand !== undefined) {
    optRand = bytesFrom(options.optRand, "optRand");
    if (optRand.length !== SLHDSA_N) {
      throw new Error(`optRand must be 16 bytes, got ${optRand.length}`);
    }
  } else if (options.deterministic === true) {
    optRand = kp.pkSeed;
  } else {
    optRand = Uint8Array.from(crypto.randomBytes(SLHDSA_N));
  }

  const r = prfMsg(kp.skPrf, optRand, msgBytes);
  const digest = hMsg(r, kp.pkSeed, kp.pkRoot, msgBytes);
  const { mdBytes, idxTree, idxLeaf } = parseDigestIndices(digest);

  const eng = makePkSeedMidstateEngine(kp.pkSeed);
  const sig = new Uint8Array(SLHDSA_SIG_BYTES);
  sig.set(r, 0);

  let root = buildForsSignAndPk(eng, kp.skSeed, idxTree, idxLeaf, mdBytes, sig, SLHDSA_N);
  let pos = SLHDSA_N + SLHDSA_K * (1 + SLHDSA_A) * SLHDSA_N;
  let curTree = idxTree;
  let curLeaf = idxLeaf;

  for (let layer = 0; layer < SLHDSA_D; layer++) {
    root = buildXmssTreeAndSign(eng, kp.skSeed, layer, curTree, curLeaf, root, sig, pos);
    pos += (SLHDSA_LEN + SLHDSA_H_PRIME) * SLHDSA_N;
    curLeaf = Number(curTree & 0x1ffn);
    curTree >>= 9n;
  }
  if (pos !== SLHDSA_SIG_BYTES) {
    throw new Error(`Internal SLH-DSA signature length mismatch: ${pos}`);
  }
  if (options.verifySelf !== false && !verifySlhDsaSha2_128s(kp.pkBytes, msgBytes, sig)) {
    throw new Error(
      "SLH-DSA self-verification failed: signature does not verify against kp.pkBytes (possible fault or corrupted key material); signature withheld"
    );
  }
  return sig;
}

/** Verify a FIPS 205 `SLH-DSA-SHA2-128s` Pure Mode (empty context) signature. Returns `false` on malformed inputs. */
export function verifySlhDsaSha2_128s(pk32, msg, sig7856) {
  let pk;
  let sig;
  let msgBytes;
  try {
    pk = bytesFrom(pk32, "pk32");
    sig = bytesFrom(sig7856, "sig7856");
    msgBytes = parseMsgBytes(msg, "msg");
  } catch {
    return false;
  }
  if (pk.length !== SLHDSA_PK_BYTES || sig.length !== SLHDSA_SIG_BYTES) {
    return false;
  }

  const pkSeed = pk.subarray(0, 16);
  const pkRoot = pk.subarray(16, 32);
  const r = sig.subarray(0, 16);
  const digest = hMsg(r, pkSeed, pkRoot, msgBytes);
  const { mdBytes, idxTree, idxLeaf } = parseDigestIndices(digest);
  const eng = makePkSeedMidstateEngine(pkSeed);

  const fIndices = forsIndices(mdBytes);
  const forsRoots = new Uint8Array(SLHDSA_K * SLHDSA_N);
  const forsAdrs = makeAdrs(0, idxTree, TYPE_FORS_TREE, idxLeaf);
  const node = new Uint8Array(SLHDSA_N);
  let pos = SLHDSA_N;

  for (let i = 0; i < SLHDSA_K; i++) {
    const idx = fIndices[i];
    const base = i * (1 << SLHDSA_A);
    const sk = sig.subarray(pos, pos + SLHDSA_N);
    pos += SLHDSA_N;
    writeU32BE(forsAdrs, 14, 0);
    writeU32BE(forsAdrs, 18, base + idx);
    eng.tweak16(forsAdrs, sk, node, 0);
    for (let j = 0; j < SLHDSA_A; j++) {
      const auth = sig.subarray(pos, pos + SLHDSA_N);
      pos += SLHDSA_N;
      writeU32BE(forsAdrs, 14, j + 1);
      writeU32BE(forsAdrs, 18, (base + idx) >>> (j + 1));
      if (((idx >>> j) & 1) === 0) {
        eng.tweak32(forsAdrs, node, auth, node, 0);
      } else {
        eng.tweak32(forsAdrs, auth, node, node, 0);
      }
    }
    forsRoots.set(node, i * SLHDSA_N);
  }
  const rAdrs = makeAdrs(0, idxTree, TYPE_FORS_ROOTS, idxLeaf);
  eng.tweakTl(rAdrs, forsRoots, node, 0);

  let curTree = idxTree;
  let curLeaf = idxLeaf;
  const wotsPkParts = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const tmp = new Uint8Array(SLHDSA_N);

  for (let layer = 0; layer < SLHDSA_D; layer++) {
    const digits = base2bWots(node);
    const hashAdrs = makeAdrs(layer, curTree, TYPE_WOTS_HASH, curLeaf);
    for (let c = 0; c < SLHDSA_LEN; c++) {
      tmp.set(sig.subarray(pos + c * SLHDSA_N, pos + (c + 1) * SLHDSA_N));
      writeU32BE(hashAdrs, 14, c);
      for (let s = digits[c]; s < 15; s++) {
        writeU32BE(hashAdrs, 18, s);
        eng.tweak16(hashAdrs, tmp, tmp, 0);
      }
      wotsPkParts.set(tmp, c * SLHDSA_N);
    }
    const pkAdrs = makeAdrs(layer, curTree, TYPE_WOTS_PK, curLeaf);
    eng.tweakTl(pkAdrs, wotsPkParts, node, 0);

    const treeAdrs = makeAdrs(layer, curTree, TYPE_TREE, 0);
    const authBase = pos + SLHDSA_LEN * SLHDSA_N;
    for (let k = 0; k < SLHDSA_H_PRIME; k++) {
      const auth = sig.subarray(authBase + k * SLHDSA_N, authBase + (k + 1) * SLHDSA_N);
      writeU32BE(treeAdrs, 14, k + 1);
      writeU32BE(treeAdrs, 18, curLeaf >>> (k + 1));
      if (((curLeaf >>> k) & 1) === 0) {
        eng.tweak32(treeAdrs, node, auth, node, 0);
      } else {
        eng.tweak32(treeAdrs, auth, node, node, 0);
      }
    }
    pos += (SLHDSA_LEN + SLHDSA_H_PRIME) * SLHDSA_N;
    curLeaf = Number(curTree & 0x1ffn);
    curTree >>= 9n;
  }

  let diff = 0;
  for (let i = 0; i < SLHDSA_N; i++) diff |= node[i] ^ pkRoot[i];
  return diff === 0;
}

// --- Ergo Sigma v6 Consensus Box Serialization & Stateless Vault Helpers ---

function putULongVlq(val) {
  let x = BigInt(val);
  if (x < 0n) throw new RangeError(`Negative unsigned VLQ value: ${val}`);
  const out = [];
  while (true) {
    if ((x & ~0x7fn) === 0n) {
      out.push(Number(x));
      break;
    } else {
      out.push(Number((x & 0x7fn) | 0x80n));
      x >>= 7n;
    }
  }
  return new Uint8Array(out);
}

function be4(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0x7fffffff) {
    throw new Error(`Expected non-negative 32-bit int, got ${n}`);
  }
  const b = new Uint8Array(4);
  writeU32BE(b, 0, n);
  return b;
}

function concatUint8(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function assertBoxIdHex(hex, label) {
  if (typeof hex !== "string" || !/^[0-9a-f]{64}$/i.test(hex)) {
    throw new Error(`${label} must be a string of 64 hex characters (32-byte box ID)`);
  }
  return hex.toLowerCase();
}

function parseStrictSafeInt(val, label, minValue) {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < minValue) {
    const shown = typeof val === "string" ? JSON.stringify(val) : String(val);
    throw new RangeError(`${label} must be a safe integer number >= ${minValue}, got ${shown} (${typeof val})`);
  }
  return val;
}

/**
 * Recompute the consensus `ErgoBox.id` of a full input box from its own fields and require equality with
 * the claimed `boxId`. Blocks an indexer that drops a token (or alters value/registers) while keeping the
 * genuine `boxId`, which would otherwise make the wallet sign a transaction that burns that token.
 */
function assertConsensusInputBox(box, label) {
  if (!box || typeof box !== "object") {
    throw new TypeError(`${label} must be a full box object`);
  }
  const boxId = assertBoxIdHex(box.boxId, `${label}.boxId`);
  const txId = assertBoxIdHex(box.transactionId, `${label}.transactionId (required to recompute consensus ErgoBox.id)`);
  if (!Number.isInteger(box.index) || box.index < 0 || box.index > MAX_BOX_INDEX) {
    throw new RangeError(`${label}.index must be an integer in 0..${MAX_BOX_INDEX} (required to recompute consensus ErgoBox.id)`);
  }
  assertHeight(box.creationHeight, `${label}.creationHeight`);
  const derived = computeErgoBoxIdHex(box, txId, box.index);
  if (derived !== boxId) {
    throw new Error(
      `${label}.boxId (${boxId}) does not match consensus ErgoBox.id (${derived}) recomputed from its fields; refusing to trust indexer-supplied value/tokens/registers`
    );
  }
  return boxId;
}

function resolveVaultDomainBytes(vaultKind, network) {
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid network: ${network}`);
  }
  if (vaultKind === "pure") {
    return Buffer.from(network === "mainnet" ? PURE_DOMAIN_MAINNET : PURE_DOMAIN_TESTNET, "ascii");
  }
  if (vaultKind === "hybrid") {
    return Buffer.from(network === "mainnet" ? HYBRID_DOMAIN_MAINNET : HYBRID_DOMAIN_TESTNET, "ascii");
  }
  throw new Error(`Invalid vaultKind '${vaultKind}' (expected 'pure' or 'hybrid')`);
}

const DECIMAL = /^(?:0|[1-9][0-9]*)$/; // a node refuses a leading zero
const MAX_LONG = 0x7fffffffffffffffn;
const MAX_TX_ITEMS = 32_767; // inputs, data inputs or outputs of one transaction
const MAX_BOX_INDEX = MAX_TX_ITEMS - 1;
const MAX_HEIGHT = 0x7fffffff;
const MAX_PROOF_BYTES = 0xffff;
const SCHNORR_PROOF_BYTES = 56; // the proof of a public key, which another signer adds

function assertHeight(height, label) {
  if (!Number.isInteger(height) || height < 0 || height > MAX_HEIGHT) {
    throw new Error(`${label} must be an integer in 0..${MAX_HEIGHT}, got ${height}`);
  }
}

function parseNonNegativeBigInt(val, label) {
  if (typeof val === "bigint") {
    if (val < 0n) throw new RangeError(`${label} must be non-negative: ${val}`);
    return val;
  }
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new RangeError(
        `${label} must be a non-negative safe integer (pass a bigint or decimal string above 2^53 - 1): ${val}`
      );
    }
    return BigInt(val);
  }
  if (typeof val === "string") {
    if (!DECIMAL.test(val)) {
      throw new RangeError(`${label} decimal string must contain digits only, without a leading zero: ${val}`);
    }
    return BigInt(val);
  }
  throw new TypeError(`${label} must be bigint, safe integer, or decimal string`);
}

function parseStrictCreationHeight(val) {
  if (typeof val === "number") {
    if (!Number.isInteger(val) || val < 0 || val > 0x7fffffff) {
      throw new RangeError(`Invalid creationHeight: ${val}`);
    }
    return val;
  }
  if (typeof val === "string") {
    if (!DECIMAL.test(val)) {
      throw new RangeError(`Invalid creationHeight: ${val}`);
    }
    const n = Number(val);
    if (!Number.isInteger(n) || n < 0 || n > 0x7fffffff) {
      throw new RangeError(`Invalid creationHeight: ${val}`);
    }
    return n;
  }
  throw new RangeError(`Invalid creationHeight: ${val}`);
}

// --- Strict single-constant validation of `R4..R9` register bytes ---
//
// Mirrors sigma-state `TypeSerializer`, `CoreDataSerializer`, `SigmaBoolean.serializer`,
// `GroupElementSerializer` and `AvlTreeData.serializer`. A register must hold exactly one constant in its
// canonical encoding: the node re-serializes parsed boxes before hashing `ErgoBox.id`, so a redundant
// VLQ group, a non-minimal `BigInt`, a generic type prefix or a non-zero padding bit would make the
// wallet-side `bytesWithoutRef` (and therefore `txDigest` / `boxId`) differ from consensus.
//
// Supported: SBoolean, SByte, SShort, SInt, SLong, SBigInt, SGroupElement, SSigmaProp, SUnit, SAvlTree,
// Coll[T] at any nesting, and tuples of those. Everything else fails closed (Option, SString, SAny, SBox,
// SContext, SGlobal, SHeader, SPreHeader, SUnsignedBigInt, type variables, functions).

// Nesting limits of a node: `MaxTypeDepth` (8), and `MaxTreeDepth` (110), of which the register itself takes two.
const SIGMA_TYPE_MAX_DEPTH = 8;
const SIGMA_DATA_MAX_DEPTH = 108;
const SIGMA_PRIM_BOOLEAN = 1;
const SIGMA_PRIM_BYTE = 2;
const SIGMA_PRIM_SHORT = 3;
const SIGMA_PRIM_INT = 4;
const SIGMA_PRIM_LONG = 5;
const SIGMA_PRIM_BIGINT = 6;
const SIGMA_PRIM_GROUP_ELEMENT = 7;
const SIGMA_PRIM_SIGMA_PROP = 8;
const SIGMA_PRIM_RANGE = 12; // SPrimType.PrimRange
const SIGMA_TUPLE_TYPE_CODE = 96;
const SIGMA_UNIT_TYPE_CODE = 98;
const SIGMA_AVL_TREE_TYPE_CODE = 100;
const SIGMA_GROUP_ELEMENT_BYTES = 33;
const SIGMA_BIGINT_MAX_BYTES = 32;

function hex2(b) {
  return "0x" + b.toString(16).padStart(2, "0");
}

function makeSigmaConstReader(bytes, label) {
  let pos = 0;
  const fail = (msg) => {
    throw new Error(`${label}: invalid Sigma register constant: ${msg}`);
  };
  const u8 = (what) => {
    if (pos >= bytes.length) fail(`truncated ${what} (no byte left at offset ${pos})`);
    return bytes[pos++];
  };
  return {
    fail,
    u8,
    pos: () => pos,
    remaining: () => bytes.length - pos,
    take(n, what) {
      if (bytes.length - pos < n) {
        fail(`truncated ${what} (need ${n} B at offset ${pos}, only ${bytes.length - pos} B left)`);
      }
      const slice = bytes.subarray(pos, pos + n);
      pos += n;
      return slice;
    },
    /** Canonical unsigned VLQ (no redundant trailing zero group), bounded by `maxValue`. */
    vlq(maxValue, what) {
      let x = 0n;
      for (let i = 0; i < 10; i++) {
        const b = u8(what);
        x |= BigInt(b & 0x7f) << BigInt(7 * i);
        if ((b & 0x80) === 0) {
          if (i > 0 && b === 0) fail(`non-canonical VLQ encoding of ${what}`);
          if (x > maxValue) fail(`${what} out of range (${x} > ${maxValue})`);
          return x;
        }
      }
      return fail(`VLQ encoding of ${what} exceeds 10 bytes`);
    },
  };
}

function sigmaEmbeddableType(r, code) {
  if (code < SIGMA_PRIM_BOOLEAN || code > SIGMA_PRIM_SIGMA_PROP) {
    r.fail(`unsupported embeddable type code ${code}`);
  }
  return { k: "prim", code };
}

function readSigmaType(r, depth) {
  if (depth > SIGMA_TYPE_MAX_DEPTH) r.fail(`type nesting deeper than ${SIGMA_TYPE_MAX_DEPTH}`);
  const c = r.u8("type code");
  if (c === 0) r.fail("invalid type code 0x00");
  const next = () => readSigmaType(r, depth + 1);
  if (c < SIGMA_TUPLE_TYPE_CODE) {
    const constrId = Math.floor(c / SIGMA_PRIM_RANGE);
    const primId = c % SIGMA_PRIM_RANGE;
    const arg = () => (primId === 0 ? next() : sigmaEmbeddableType(r, primId));
    switch (constrId) {
      case 0:
        return sigmaEmbeddableType(r, c);
      case 1: // Coll[_]
        return { k: "coll", elem: arg() };
      case 2: // Coll[Coll[_]]
        return { k: "coll", elem: { k: "coll", elem: arg() } };
      case 5: // (prim, _) or generic pair
        return primId === 0
          ? { k: "tuple", items: [next(), next()] }
          : { k: "tuple", items: [sigmaEmbeddableType(r, primId), next()] };
      case 6: {
        // (_, prim) or triple
        if (primId === 0) return { k: "tuple", items: [next(), next(), next()] };
        const t2 = sigmaEmbeddableType(r, primId);
        return { k: "tuple", items: [next(), t2] };
      }
      case 7: {
        // (prim, prim) or quadruple
        if (primId === 0) return { k: "tuple", items: [next(), next(), next(), next()] };
        const t = sigmaEmbeddableType(r, primId);
        return { k: "tuple", items: [t, t] };
      }
      default: // 3: Option[_], 4: Option[Coll[_]]
        return r.fail(`unsupported Option type code ${hex2(c)}`);
    }
  }
  if (c === SIGMA_TUPLE_TYPE_CODE) {
    const len = r.u8("tuple arity");
    if (len < 2) r.fail(`invalid tuple arity ${len}`);
    const items = [];
    for (let i = 0; i < len; i++) items.push(next());
    return { k: "tuple", items };
  }
  if (c === SIGMA_UNIT_TYPE_CODE) return { k: "unit" };
  if (c === SIGMA_AVL_TREE_TYPE_CODE) return { k: "avl" };
  return r.fail(`unsupported type code ${hex2(c)}`);
}

/** Canonical `TypeSerializer.serialize` encoding of a parsed type (appended to `out`). */
function encodeSigmaTypeCanonical(t, out) {
  if (t.k === "prim") {
    out.push(t.code);
  } else if (t.k === "unit") {
    out.push(SIGMA_UNIT_TYPE_CODE);
  } else if (t.k === "avl") {
    out.push(SIGMA_AVL_TREE_TYPE_CODE);
  } else if (t.k === "coll") {
    const e = t.elem;
    if (e.k === "prim") {
      out.push(SIGMA_PRIM_RANGE + e.code);
    } else if (e.k === "coll" && e.elem.k === "prim") {
      out.push(2 * SIGMA_PRIM_RANGE + e.elem.code);
    } else {
      out.push(SIGMA_PRIM_RANGE);
      encodeSigmaTypeCanonical(e, out);
    }
  } else {
    const items = t.items;
    if (items.length === 2) {
      const [t1, t2] = items;
      if (t1.k === "prim" && t2.k === "prim" && t1.code === t2.code) {
        out.push(7 * SIGMA_PRIM_RANGE + t1.code);
      } else if (t1.k === "prim") {
        out.push(5 * SIGMA_PRIM_RANGE + t1.code);
        encodeSigmaTypeCanonical(t2, out);
      } else if (t2.k === "prim") {
        out.push(6 * SIGMA_PRIM_RANGE + t2.code);
        encodeSigmaTypeCanonical(t1, out);
      } else {
        out.push(5 * SIGMA_PRIM_RANGE);
        encodeSigmaTypeCanonical(t1, out);
        encodeSigmaTypeCanonical(t2, out);
      }
    } else {
      if (items.length === 3) out.push(6 * SIGMA_PRIM_RANGE);
      else if (items.length === 4) out.push(7 * SIGMA_PRIM_RANGE);
      else out.push(SIGMA_TUPLE_TYPE_CODE, items.length);
      for (const it of items) encodeSigmaTypeCanonical(it, out);
    }
  }
}

function isZeroWidthSigmaType(t) {
  if (t.k === "unit") return true;
  if (t.k === "coll") return isZeroWidthSigmaType(t.elem);
  if (t.k === "tuple") return t.items.every(isZeroWidthSigmaType);
  return false;
}

function readSigmaGroupElement(r, what) {
  const enc = r.take(SIGMA_GROUP_ELEMENT_BYTES, what);
  if (enc[0] === 0) {
    for (let i = 1; i < enc.length; i++) {
      if (enc[i] !== 0) r.fail(`${what} has a non-canonical identity encoding (expected 33 zero bytes)`);
    }
    return;
  }
  if (!isValidCompressedSecp256k1Hex(Buffer.from(enc).toString("hex"))) {
    r.fail(`${what} is not a valid compressed secp256k1 point (02/03 prefix, on-curve)`);
  }
}

const SIGMA_CONJECTURE_MIN_CHILDREN = 1;
const SIGMA_CONJECTURE_MAX_CHILDREN = 255;

function readSigmaBoolean(r, depth) {
  if (depth > SIGMA_DATA_MAX_DEPTH) r.fail(`SigmaProp nesting deeper than ${SIGMA_DATA_MAX_DEPTH}`);
  const op = r.u8("SigmaProp opcode");
  switch (op) {
    case 0xcd: // ProveDlog
      readSigmaGroupElement(r, "ProveDlog public key");
      return;
    case 0xce: // ProveDHTuple (g, h, u, v)
      for (const name of ["g", "h", "u", "v"]) readSigmaGroupElement(r, `ProveDHTuple ${name}`);
      return;
    case 0xd2: // TrivialProp false
    case 0xd3: // TrivialProp true
      return;
    case 0x96: // CAND
    case 0x97: // COR
    case 0x98: {
      // CTHRESHOLD: k, then children. Consensus bounds (sigma-state SigmaBoolean serializer, sigma-rust
      // BoundedVec<T, 1, 255>): 1 <= children <= 255 for CAND / COR / CTHRESHOLD, and 0 <= k <= children.
      const name = op === 0x96 ? "CAND" : op === 0x97 ? "COR" : "CTHRESHOLD";
      const k = op === 0x98 ? Number(r.vlq(0xffffn, "CTHRESHOLD k")) : null;
      const n = Number(r.vlq(0xffffn, `${name} child count`));
      if (n < SIGMA_CONJECTURE_MIN_CHILDREN || n > SIGMA_CONJECTURE_MAX_CHILDREN) {
        r.fail(`${name} child count ${n} outside the consensus range [${SIGMA_CONJECTURE_MIN_CHILDREN}, ${SIGMA_CONJECTURE_MAX_CHILDREN}]`);
      }
      if (k !== null && k > n) r.fail(`CTHRESHOLD k ${k} exceeds its child count ${n} (consensus requires 0 <= k <= children)`);
      for (let i = 0; i < n; i++) readSigmaBoolean(r, depth + 1);
      return;
    }
    default:
      r.fail(`unsupported SigmaProp opcode ${hex2(op)}`);
  }
}

function readSigmaData(r, t, depth) {
  if (depth > SIGMA_DATA_MAX_DEPTH) r.fail(`data nesting deeper than ${SIGMA_DATA_MAX_DEPTH}`);
  if (t.k === "unit") return;
  if (t.k === "avl") {
    r.take(33, "AvlTree digest");
    const flags = r.u8("AvlTree flags");
    if (flags > 0x07) r.fail(`non-canonical AvlTree flags ${hex2(flags)}`);
    r.vlq(0x7fffffffn, "AvlTree keyLength");
    const tag = r.u8("AvlTree valueLength option tag");
    if (tag > 1) r.fail(`non-canonical AvlTree valueLength option tag ${hex2(tag)}`);
    if (tag === 1) r.vlq(0x7fffffffn, "AvlTree valueLength");
    return;
  }
  if (t.k === "tuple") {
    for (const it of t.items) readSigmaData(r, it, depth + 1);
    return;
  }
  if (t.k === "coll") {
    const len = Number(r.vlq(0xffffn, "collection length"));
    const e = t.elem;
    if (isZeroWidthSigmaType(e)) r.fail("collection of zero-width elements");
    if (e.k === "prim" && e.code === SIGMA_PRIM_BOOLEAN) {
      const nBytes = (len + 7) >> 3;
      const bits = r.take(nBytes, "Coll[Boolean] bit payload");
      if (len % 8 !== 0 && bits[nBytes - 1] >> (len % 8) !== 0) {
        r.fail("Coll[Boolean] has non-zero padding bits");
      }
      return;
    }
    if (e.k === "prim" && e.code === SIGMA_PRIM_BYTE) {
      r.take(len, "Coll[Byte] payload");
      return;
    }
    for (let i = 0; i < len; i++) readSigmaData(r, e, depth + 1);
    return;
  }
  switch (t.code) {
    case SIGMA_PRIM_BOOLEAN: {
      const b = r.u8("SBoolean value");
      if (b > 1) r.fail(`non-canonical SBoolean value ${hex2(b)} (expected 0x00 or 0x01)`);
      return;
    }
    case SIGMA_PRIM_BYTE:
      r.u8("SByte value");
      return;
    case SIGMA_PRIM_SHORT:
      r.vlq(0xffffn, "SShort ZigZag VLQ");
      return;
    case SIGMA_PRIM_INT: {
      // Scorex VLQWriter.putInt calls putUInt(encodeZigZagInt(x)) -> putULong(intVal.toLong),
      // sign-extending negative 32-bit ZigZag results into 64-bit unsigned VLQ:
      //   x in [-1073741824, +1073741823] -> 0..0x7fffffff
      //   x in [-2147483648, -1073741825] or [1073741824, 2147483647] -> 0xffffffff80000000..0xffffffffffffffff
      const zz = r.vlq(0xffffffffffffffffn, "SInt ZigZag VLQ");
      if (zz > 0x7fffffffn && zz < 0xffffffff80000000n) {
        r.fail("SInt ZigZag VLQ out of range (expected 0..0x7fffffff or sign-extended 64-bit 0xffffffff80000000..0xffffffffffffffff)");
      }
      return;
    }
    case SIGMA_PRIM_LONG:
      r.vlq(0xffffffffffffffffn, "SLong ZigZag VLQ");
      return;
    case SIGMA_PRIM_BIGINT: {
      const n = Number(r.vlq(0xffffn, "SBigInt length"));
      if (n < 1 || n > SIGMA_BIGINT_MAX_BYTES) r.fail(`SBigInt length ${n} outside 1..${SIGMA_BIGINT_MAX_BYTES}`);
      const v = r.take(n, "SBigInt payload");
      if (n >= 2 && ((v[0] === 0x00 && (v[1] & 0x80) === 0) || (v[0] === 0xff && (v[1] & 0x80) !== 0))) {
        r.fail("non-minimal SBigInt two's-complement encoding");
      }
      return;
    }
    case SIGMA_PRIM_GROUP_ELEMENT:
      readSigmaGroupElement(r, "SGroupElement");
      return;
    default: // SIGMA_PRIM_SIGMA_PROP
      readSigmaBoolean(r, depth + 1);
  }
}

/**
 * Require `regBytes` to be exactly one canonically encoded Sigma constant (type descriptor + data) with
 * zero trailing bytes and no truncated payload. Throws with `label` in the message otherwise.
 */
export function assertValidSigmaConstantBytes(regBytes, label = "register") {
  if (!isUint8Array(regBytes) || regBytes.length === 0) {
    throw new TypeError(`${label}: register constant must be a non-empty Uint8Array`);
  }
  const r = makeSigmaConstReader(regBytes, label);
  const tpe = readSigmaType(r, 0);
  const typeLen = r.pos();
  const canonical = [];
  encodeSigmaTypeCanonical(tpe, canonical);
  if (canonical.length !== typeLen || canonical.some((b, i) => b !== regBytes[i])) {
    r.fail("non-canonical type descriptor encoding");
  }
  readSigmaData(r, tpe, 0);
  if (r.remaining() !== 0) {
    r.fail(`${r.remaining()} trailing byte(s) after one constant (parsed ${r.pos()} of ${regBytes.length} B)`);
  }
}

function normalizeHex(value, label) {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})+$/i.test(value)) {
    throw new TypeError(`${label} must be a non-empty even hex string`);
  }
  return value.toLowerCase();
}

/** Script of a box, given as `ergoTree`, `ergoTreeHex` or both with the same value. */
function ergoTreeHexOf(box) {
  const { ergoTree, ergoTreeHex } = box;
  const tree = normalizeHex(ergoTree === undefined ? ergoTreeHex : ergoTree, "ergoTree");
  if (ergoTreeHex !== undefined && normalizeHex(ergoTreeHex, "ergoTreeHex") !== tree) {
    throw new Error("ergoTree and ergoTreeHex differ");
  }
  return tree;
}

function normalizeCandidateForSerializer(out) {
  if (!out || typeof out !== "object") {
    throw new TypeError("Box candidate must be an object");
  }
  const rawRegs = out.additionalRegisters || {};
  // a key such as "__proto__" would be lost in the copy
  if (Object.prototype.toString.call(rawRegs) !== "[object Object]" || Object.keys(rawRegs).some((k) => !/^R[4-9]$/.test(k))) {
    throw new Error("additionalRegisters must be an object with no other keys than R4 to R9");
  }
  const normalizedRegs = {};
  for (const k of Object.keys(rawRegs).sort()) {
    normalizedRegs[k] = normalizeHex(rawRegs[k], `additionalRegisters.${k}`);
  }
  return {
    value: parseNonNegativeBigInt(out.value, "box.value"),
    ergoTreeHex: ergoTreeHexOf(out),
    creationHeight: parseStrictCreationHeight(out.creationHeight),
    assets: (out.assets || []).map((a, idx) => ({
      tokenId: normalizeHex(a.tokenId, `assets[${idx}].tokenId`),
      amount: parseNonNegativeBigInt(a.amount, `assets[${idx}].amount`),
    })),
    additionalRegisters: normalizedRegs,
  };
}

/**
 * Consensus-exact `ErgoBoxCandidate.bytesWithNoRef` serializer for digest computation
 * (accepts any positive 64-bit box value, without wallet-level 0.001 ERG dust caps).
 * Every `R4..R9` value must be exactly one canonical Sigma constant (see `assertValidSigmaConstantBytes`).
 */
export function serializeBoxCandidateBytesWithoutRefForDigest(out) {
  return boxBytesWithoutRef(out, assertValidSigmaConstantBytes);
}

/** Bytes of a box without its reference. `checkRegister` gets the bytes and the name of each register of a new box. */
function boxBytesWithoutRef(out, checkRegister = () => {}) {
  const box = normalizeCandidateForSerializer(out);
  if (box.value <= 0n || box.value > MAX_LONG) {
    throw new RangeError(`Invalid box value for consensus serialization: ${box.value}`);
  }
  if (!Number.isInteger(box.creationHeight) || box.creationHeight < 0 || box.creationHeight > 0x7fffffff) {
    throw new RangeError(`Invalid creationHeight: ${box.creationHeight}`);
  }
  const treeBytes = fromHexStrict(box.ergoTreeHex, "ergoTreeHex");

  const parts = [putULongVlq(box.value), treeBytes, putULongVlq(box.creationHeight)];

  if (!Array.isArray(box.assets) || box.assets.length > 255) {
    throw new RangeError("Too many assets (> 255)");
  }
  parts.push(new Uint8Array([box.assets.length]));
  for (const a of box.assets) {
    const tid = fromHexStrict(a.tokenId, "tokenId");
    if (tid.length !== 32) throw new Error("TokenId must be 32 bytes");
    if (a.amount <= 0n || a.amount > MAX_LONG) {
      throw new RangeError(`Invalid asset amount: ${a.amount}`);
    }
    parts.push(tid, putULongVlq(a.amount));
  }

  const regs = box.additionalRegisters || {};
  const regKeys = Object.keys(regs).sort();
  if (regKeys.length > 6 || regKeys.some((key, i) => key !== "R" + (4 + i))) {
    throw new Error("Additional registers must be dense from R4");
  }
  parts.push(new Uint8Array([regKeys.length]));
  for (const k of regKeys) {
    const regBytes = fromHexStrict(regs[k], `additionalRegisters.${k}`);
    checkRegister(regBytes, `additionalRegisters.${k}`);
    parts.push(regBytes);
  }
  return concatUint8(...parts);
}

/** Size of the full box: `bytesWithoutRef`, 32 B transaction id and VLQ output index (1 B below 128, 2 B below 16,384, else 3 B). */
function fullBoxSize(bytesWithoutRef, index) {
  return bytesWithoutRef.length + 32 + putULongVlq(index).length;
}

/**
 * Compute exact Ergo consensus `ErgoBox.id` (`blake2b256(bytesWithoutRef || txId || vlq(u16(index)))`).
 * The registers are hashed as given: anyone can send a box with a register of a type which this library does not read,
 * and the box can still be spent. If the id is the one on chain, the bytes are too.
 */
export function computeErgoBoxIdHex(candidate, transactionIdHex, index) {
  const bwr = boxBytesWithoutRef(candidate);
  const txIdBytes = fromHexStrict(assertBoxIdHex(transactionIdHex, "transactionIdHex"), "transactionIdHex");
  if (!Number.isInteger(index) || index < 0 || index > MAX_BOX_INDEX) {
    throw new RangeError(`Box index must be in 0..${MAX_BOX_INDEX}, got ${index}`);
  }
  const idxBytes = putULongVlq(index);
  return pq.toHex(pq.blake2b256(concatUint8(bwr, txIdBytes, idxBytes)));
}

/** Size of a signed transaction as nodes send it: each token id is written once, and the outputs refer to it by its number. */
function transactionSize({ inputs, dataInputs, outputs }) {
  const vlqSize = (n) => putULongVlq(n).length;
  let size = vlqSize(inputs.length) + vlqSize(dataInputs.length) + 32 * dataInputs.length + vlqSize(outputs.length);
  for (const { spendingProof: { proofBytes, extension } } of inputs) {
    size += 32 + vlqSize(proofBytes.length / 2) + proofBytes.length / 2 + 1;
    for (const value of Object.values(extension)) size += 1 + value.length / 2;
  }
  const tokenNumbers = new Map();
  for (const output of outputs) {
    size += boxBytesWithoutRef(output).length;
    for (const { tokenId } of normalizeCandidateForSerializer(output).assets) {
      if (!tokenNumbers.has(tokenId)) tokenNumbers.set(tokenId, tokenNumbers.size);
      size += vlqSize(tokenNumbers.get(tokenId)) - 32;
    }
  }
  return size + vlqSize(tokenNumbers.size) + 32 * tokenNumbers.size;
}

function assertRelayableSize(size, label) {
  if (size > P2P_RELAY_TX_CAP_BYTES) {
    throw new Error(`${label}: the transaction has ${size} B, more than the ${P2P_RELAY_TX_CAP_BYTES} B which a node takes by default`);
  }
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

function formatAmount(bigVal, amountFormat, label) {
  if (amountFormat === "string") return bigVal.toString();
  if (amountFormat !== "number") {
    throw new Error(`Invalid amountFormat '${amountFormat}' (expected 'number' or 'string')`);
  }
  if (bigVal > MAX_SAFE_BIGINT) {
    throw new RangeError(
      `${label} (${bigVal}) exceeds Number.MAX_SAFE_INTEGER (2^53 - 1); pass amountFormat: "string" for lossless >2^53 serialization`
    );
  }
  return Number(bigVal);
}

function formatNodeOutput(out, amountFormat = "number") {
  const c = normalizeCandidateForSerializer(out);
  return {
    value: formatAmount(c.value, amountFormat, "output.value"),
    ergoTree: c.ergoTreeHex,
    creationHeight: c.creationHeight,
    assets: c.assets.map((a, idx) => ({
      tokenId: a.tokenId,
      amount: formatAmount(a.amount, amountFormat, `output.assets[${idx}].amount`),
    })),
    additionalRegisters: c.additionalRegisters,
  };
}

function formatEip12InputBox(box, extension, idx) {
  const boxId = assertBoxIdHex(box.boxId, `vaultInputs[${idx}].boxId`);
  const txId = assertBoxIdHex(box.transactionId, `vaultInputs[${idx}].transactionId (required for EIP-12 unsignedTx)`);
  if (!Number.isInteger(box.index) || box.index < 0 || box.index > MAX_BOX_INDEX) {
    throw new RangeError(`vaultInputs[${idx}].index must be an integer in 0..${MAX_BOX_INDEX} for EIP-12 unsignedTx`);
  }
  const c = normalizeCandidateForSerializer(box);
  const derivedBoxId = computeErgoBoxIdHex(box, txId, box.index);
  if (derivedBoxId !== boxId) {
    throw new Error(
      `vaultInputs[${idx}].boxId (${boxId}) does not match consensus ErgoBox.id (${derivedBoxId}) derived from its EIP-12 fields`
    );
  }
  return {
    boxId,
    transactionId: txId,
    index: box.index,
    value: c.value.toString(),
    ergoTree: c.ergoTreeHex,
    creationHeight: c.creationHeight,
    assets: c.assets.map((a) => ({ tokenId: a.tokenId, amount: a.amount.toString() })),
    additionalRegisters: c.additionalRegisters,
    extension,
  };
}

function formatEip12DataInput(item, idx, height) {
  if (typeof item === "string") {
    return { boxId: assertBoxIdHex(item, `dataInputs[${idx}]`) };
  }
  if (!item || typeof item !== "object") {
    throw new TypeError(`dataInputs[${idx}] must be a 64-hex boxId string or EIP-12 box object`);
  }
  const boxId = assertBoxIdHex(item.boxId, `dataInputs[${idx}].boxId`);
  const hasFullFields =
    item.transactionId !== undefined ||
    item.index !== undefined ||
    item.ergoTree !== undefined ||
    item.ergoTreeHex !== undefined ||
    item.value !== undefined;
  if (hasFullFields) {
    assertDataInputBox(item, `dataInputs[${idx}]`, height);
    const c = normalizeCandidateForSerializer(item);
    return {
      boxId,
      transactionId: item.transactionId.toLowerCase(),
      index: item.index,
      value: c.value.toString(),
      ergoTree: c.ergoTreeHex,
      creationHeight: c.creationHeight,
      assets: c.assets.map((a) => ({ tokenId: a.tokenId, amount: a.amount.toString() })),
      additionalRegisters: c.additionalRegisters,
    };
  }
  return { boxId };
}

/** The checks of a full input box. Its height can not be above the one of the transaction, as the box is already on chain. */
function assertDataInputBox(box, label, height) {
  const boxId = assertConsensusInputBox(box, label);
  if (box.creationHeight > height) throw new Error(`${label}.creationHeight ${box.creationHeight} invalid at height ${height}`);
  return boxId;
}

function formatEip12DataInputs(dataInputs, label, height) {
  const items = (dataInputs || []).map((d, i) => formatEip12DataInput(d, i, height));
  assertDataInputIds(items.map((d) => d.boxId), label);
  return items;
}

/** A node refuses more than one pair of equal data inputs, and one pair has no use. */
function assertDataInputIds(ids, label) {
  if (ids.length > MAX_TX_ITEMS) throw new Error(`${label}: more than ${MAX_TX_ITEMS} data inputs`);
  if (new Set(ids).size !== ids.length) throw new Error(`${label}: duplicate data input`);
}

/** Totals of normalized boxes. A node refuses a total above the largest signed 64-bit integer. */
function totalsOf(boxes, label) {
  const add = (total, amount, what) => {
    if (total + amount > MAX_LONG) throw new RangeError(`${label}: the total of ${what} exceeds ${MAX_LONG}`);
    return total + amount;
  };
  const tokens = new Map();
  let erg = 0n;
  for (const box of boxes) {
    erg = add(erg, box.value, "nanoERG");
    for (const { tokenId, amount } of box.assets) {
      tokens.set(tokenId, add(tokens.get(tokenId) || 0n, amount, `token ${tokenId}`));
    }
  }
  return { erg, tokens };
}

/**
 * Compute the exact 32-byte `txDigest` signed by `StatelessSlhDsaPureVault` (Scheme 2) and
 * `StatelessSlhDsaHybridVault` (Scheme 101), bit-for-bit identical to
 * `StatelessSlhDsaVaults.computeTxDigest`.
 *
 * Strictly accepts signing digest modes `0` (Mode 0 primary) or `1` (Mode 1 cold escape).
 * Mode 2 inputs delegate to `INPUTS(0)`'s digest (`0` or `1`); Mode 3 has no signature digest.
 */
export function computeStatelessSlhDsaTxDigest({
  vaultKind,
  network,
  mode,
  selfBoxIdHex,
  selfErgoTreeHex,
  inputBoxIdsHex,
  dataInputBoxIdsHex = [],
  outputs,
}) {
  if (mode !== 0 && mode !== 1) {
    throw new Error(`txDigest mode must be 0 or 1 (Mode 2 delegates to INPUTS(0) mode 0/1; Mode 3 is unsigned), got ${mode}`);
  }
  if (!Array.isArray(inputBoxIdsHex) || inputBoxIdsHex.length === 0) {
    throw new Error("inputBoxIdsHex must be a non-empty array");
  }
  if (!Array.isArray(outputs) || outputs.length === 0) {
    throw new Error("outputs must be a non-empty array");
  }
  const domBytes = resolveVaultDomainBytes(vaultKind, network);
  const selfId = fromHexStrict(assertBoxIdHex(selfBoxIdHex, "selfBoxIdHex"), "selfBoxIdHex");
  const selfProp = fromHexStrict(selfErgoTreeHex, "selfErgoTreeHex");

  let acc = pq.blake2b256(
    concatUint8(
      domBytes,
      Uint8Array.of(mode),
      selfId,
      selfProp,
      be4(inputBoxIdsHex.length),
      be4(dataInputBoxIdsHex.length),
      be4(outputs.length)
    )
  );
  for (let i = 0; i < inputBoxIdsHex.length; i++) {
    const id = fromHexStrict(assertBoxIdHex(inputBoxIdsHex[i], `inputBoxIdsHex[${i}]`), "inputId");
    acc = pq.blake2b256(concatUint8(acc, id));
  }
  for (let i = 0; i < dataInputBoxIdsHex.length; i++) {
    const id = fromHexStrict(
      assertBoxIdHex(dataInputBoxIdsHex[i], `dataInputBoxIdsHex[${i}]`),
      "dataInputId"
    );
    acc = pq.blake2b256(concatUint8(acc, id));
  }
  for (let i = 0; i < outputs.length; i++) {
    const bwr = serializeBoxCandidateBytesWithoutRefForDigest(outputs[i]);
    acc = pq.blake2b256(concatUint8(acc, bwr));
  }
  return acc;
}

function encodeSigmaByte(b) {
  return pq.toHex(txSdk.encodeByteConst(b));
}

function encodeSigmaBytes(bytesOrHex) {
  return pq.toHex(txSdk.encodeByteArrayConst(bytesFrom(bytesOrHex, "bytes")));
}

function validateVaultBatchInputs(vaultInputs, expectedStubHex, height, modeLabel, minAnchorRemainingBlocks = 0) {
  if (!Array.isArray(vaultInputs) || vaultInputs.length === 0) {
    throw new Error(`${modeLabel}: vaultInputs must be a non-empty array`);
  }
  assertHeight(height, `${modeLabel}: height`);
  const minAnchor = parseStrictSafeInt(minAnchorRemainingBlocks, `${modeLabel}: minAnchorRemainingBlocks`, 0);
  const seen = new Set();
  for (let i = 0; i < vaultInputs.length; i++) {
    const b = vaultInputs[i];
    const boxId = assertConsensusInputBox(b, `${modeLabel}: vaultInputs[${i}]`);
    if (seen.has(boxId)) throw new Error(`${modeLabel}: duplicate input boxId ${boxId}`);
    seen.add(boxId);
    const tree = ergoTreeHexOf(b);
    if (tree !== expectedStubHex) {
      throw new Error(`${modeLabel}: input[${i}] ergoTree does not match expected 64 B stub vault`);
    }
    if (!Number.isInteger(b.creationHeight) || b.creationHeight < 0 || b.creationHeight > height) {
      throw new Error(`${modeLabel}: input[${i}] invalid creationHeight ${b.creationHeight} at height ${height}`);
    }
  }
  let anchorRemainingBlocks = null;
  if (vaultInputs.length >= 2) {
    const age0 = height - vaultInputs[0].creationHeight;
    if (age0 >= CONSENSUS_STORAGE_PERIOD) {
      throw new Error(
        `${modeLabel}: INPUTS(0) age (${age0}) >= ${CONSENSUS_STORAGE_PERIOD}; Mode 2 delegation requires non-expired INPUTS(0). Sort the youngest box first.`
      );
    }
    anchorRemainingBlocks = CONSENSUS_STORAGE_PERIOD - age0;
    if (anchorRemainingBlocks < minAnchor) {
      throw new Error(
        `${modeLabel}: INPUTS(0) anchor has only ${anchorRemainingBlocks} blocks left before Mode 2 expiry, below minAnchorRemainingBlocks (${minAnchor}); sort a younger box first or refresh the anchor`
      );
    }
  }
  return { anchorRemainingBlocks };
}

const CONSENSUS_MIN_VALUE_PER_BYTE_NANO = 360n;

function assertAllowedOptionKeys(obj, allowedSet, label) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new TypeError(`${label}: parameters must be a plain object`);
  }
  for (const k of Object.keys(obj)) {
    if (!allowedSet.has(k)) {
      throw new Error(`${label}: unrecognized option key '${k}'`);
    }
  }
}

const PURE_SPEND_ALLOWED_KEYS = new Set([
  "seed48", "network", "height", "vaultInputs", "externalInputs", "dataInputs", "outputs",
  "deterministic", "optRand", "amountFormat", "allowTokenBurn", "maxOwnStubOutputBytes",
  "allowOversizedStub", "requireFeeOutput", "minFeeNano", "allowExternalFunding",
  "maxFeeNano", "allowHighFee", "minAnchorRemainingBlocks",
]);

const HYBRID_MODE0_ALLOWED_KEYS = new Set([
  "primarySeed48", "classicalPkHex", "escapePqPkHashHex", "network", "height", "vaultInputs",
  "externalInputs", "dataInputs", "outputs", "deterministic", "optRand", "allowTokenBurn",
  "maxOwnStubOutputBytes", "allowOversizedStub", "requireFeeOutput", "minFeeNano",
  "allowExternalFunding", "maxFeeNano", "allowHighFee", "minAnchorRemainingBlocks",
]);

const HYBRID_ESCAPE_ALLOWED_KEYS = new Set([
  "escapeColdSeed48", "classicalPkHex", "primaryPqPkHex", "escapeKeyCustody", "network",
  "height", "vaultInputs", "externalInputs", "dataInputs", "outputs", "deterministic",
  "optRand", "amountFormat", "allowTokenBurn", "maxOwnStubOutputBytes", "allowOversizedStub",
  "requireFeeOutput", "minFeeNano", "allowExternalFunding", "maxFeeNano", "allowHighFee",
  "minAnchorRemainingBlocks",
]);

const RENT_REFRESH_ALLOWED_KEYS = new Set([
  "vaultKind", "network", "height", "vaultBox", "verifierAstBytesHex", "feeNano", "amountFormat",
]);

const VERIFY_TX_ALLOWED_KEYS = new Set([
  "signedTx", "inputBoxes", "dataInputBoxes", "height", "vaultKind", "network",
]);

function validateSpendOutputsAndConservation(
  vaultInputs,
  outputs,
  expectedStubHex,
  height,
  modeLabel,
  {
    externalInputs = [],
    allowTokenBurn = [],
    maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
    allowOversizedStub = false,
    requireFeeOutput = true,
    minFeeNano = MIN_FEE_BOX_VALUE_NANO,
    allowExternalFunding = false,
    maxFeeNano = DEFAULT_MAX_FEE_NANO,
    allowHighFee = false,
  } = {}
) {
  if (!Array.isArray(outputs) || outputs.length === 0) {
    throw new Error(`${modeLabel}: outputs must be a non-empty array`);
  }
  if (!Array.isArray(externalInputs)) {
    throw new TypeError(`${modeLabel}: externalInputs must be an array`);
  }
  if (outputs.length > MAX_TX_ITEMS || vaultInputs.length + externalInputs.length > MAX_TX_ITEMS) {
    throw new Error(`${modeLabel}: a transaction has at most ${MAX_TX_ITEMS} inputs and ${MAX_TX_ITEMS} outputs`);
  }
  if (typeof requireFeeOutput !== "boolean") {
    throw new TypeError(`${modeLabel}: requireFeeOutput must be a boolean`);
  }
  const stubCap = parseStrictSafeInt(maxOwnStubOutputBytes, `${modeLabel}: maxOwnStubOutputBytes`, 1);
  if (typeof allowOversizedStub !== "boolean") {
    throw new TypeError(`${modeLabel}: allowOversizedStub must be a boolean`);
  }
  if (stubCap > DEFAULT_MAX_OWN_STUB_BOX_BYTES && !allowOversizedStub) {
    throw new Error(
      `${modeLabel}: maxOwnStubOutputBytes (${stubCap} B) exceeds the ergo#2251 safety cap (${DEFAULT_MAX_OWN_STUB_BOX_BYTES} B); a larger own-stub box can become unspendable. Pass allowOversizedStub: true to opt in`
    );
  }
  if (stubCap > CONSENSUS_MAX_BOX_SIZE_BYTES) {
    throw new Error(
      `${modeLabel}: maxOwnStubOutputBytes (${stubCap} B) exceeds the Ergo consensus MaxBoxSize (${CONSENSUS_MAX_BOX_SIZE_BYTES} B); allowOversizedStub only permits ${DEFAULT_MAX_OWN_STUB_BOX_BYTES + 1}..${CONSENSUS_MAX_BOX_SIZE_BYTES} B`
    );
  }
  if (typeof allowExternalFunding !== "boolean") {
    throw new TypeError(`${modeLabel}: allowExternalFunding must be a boolean`);
  }
  if (externalInputs.length > 0 && !allowExternalFunding) {
    throw new Error(`${modeLabel}: externalInputs requires allowExternalFunding: true`);
  }
  if (typeof allowHighFee !== "boolean") {
    throw new TypeError(`${modeLabel}: allowHighFee must be a boolean`);
  }
  const maxFee = parseNonNegativeBigInt(maxFeeNano, "maxFeeNano");
  const allowBurnSet = new Set(allowTokenBurn.map((t) => assertBoxIdHex(t, "allowTokenBurn[]")));
  const minFee = parseNonNegativeBigInt(minFeeNano, "minFeeNano");
  const firstInputId = assertBoxIdHex(vaultInputs[0].boxId, "vaultInputs[0].boxId");

  let maxInputCreationHeight = 0;
  const inBoxes = [];
  const seenBoxIds = new Set();
  for (let i = 0; i < vaultInputs.length; i++) {
    seenBoxIds.add(assertBoxIdHex(vaultInputs[i].boxId, `vaultInputs[${i}].boxId`));
    const c = normalizeCandidateForSerializer(vaultInputs[i]);
    if (c.creationHeight > maxInputCreationHeight) maxInputCreationHeight = c.creationHeight;
    inBoxes.push(c);
  }
  const { erg: inErg } = totalsOf(inBoxes, `${modeLabel}: vaultInputs`);
  for (let i = 0; i < externalInputs.length; i++) {
    const extId = assertConsensusInputBox(externalInputs[i], `externalInputs[${i}]`);
    if (seenBoxIds.has(extId)) {
      throw new Error(`${modeLabel}: duplicate input boxId ${extId} in externalInputs`);
    }
    seenBoxIds.add(extId);
    const c = normalizeCandidateForSerializer(externalInputs[i]);
    if (c.ergoTreeHex === expectedStubHex) {
      throw new Error(
        `${modeLabel}: externalInputs[${i}] matches this vault's 64 B stub script; pass vault boxes in vaultInputs so Mode 2 delegation and var 7 AST are attached`
      );
    }
    if (c.creationHeight > height) {
      throw new Error(`${modeLabel}: externalInputs[${i}].creationHeight (${c.creationHeight}) exceeds height (${height})`);
    }
    if (c.creationHeight > maxInputCreationHeight) maxInputCreationHeight = c.creationHeight;
    inBoxes.push(c);
  }
  const { erg: totalInErg, tokens: inTokens } = totalsOf(inBoxes, `${modeLabel}: inputs`);

  const outBoxes = [];
  let hasCanonicalFee = false;
  let totalFee = 0n;

  for (let i = 0; i < outputs.length; i++) {
    const c = normalizeCandidateForSerializer(outputs[i]);
    txSdk.assertErgoTree(c.ergoTreeHex, `${modeLabel}: output[${i}].ergoTree`);
    const bwr = serializeBoxCandidateBytesWithoutRefForDigest(outputs[i]);
    const exactBoxBytes = fullBoxSize(bwr, i);
    if (exactBoxBytes > CONSENSUS_MAX_BOX_SIZE_BYTES) {
      throw new Error(
        `${modeLabel}: output[${i}] is ${exactBoxBytes} B (bwr=${bwr.length} B + txId + index), exceeding the Ergo consensus MaxBoxSize (${CONSENSUS_MAX_BOX_SIZE_BYTES} B)`
      );
    }
    const minDustValue = BigInt(exactBoxBytes) * CONSENSUS_MIN_VALUE_PER_BYTE_NANO;
    if (c.value < minDustValue) {
      throw new Error(
        `${modeLabel}: output[${i}].value (${c.value} nanoERG) is below Ergo consensus minValuePerByte dust floor (${minDustValue} nanoERG for ${exactBoxBytes} B box)`
      );
    }
    if (c.creationHeight > height) {
      throw new Error(`${modeLabel}: output[${i}].creationHeight (${c.creationHeight}) exceeds height (${height})`);
    }
    if (c.creationHeight < maxInputCreationHeight) {
      throw new Error(
        `${modeLabel}: output[${i}].creationHeight (${c.creationHeight}) precedes max input creationHeight (${maxInputCreationHeight})`
      );
    }
    if (c.ergoTreeHex === MINER_FEE_ERGO_TREE_HEX) {
      if (c.assets.length > 0) {
        throw new Error(`${modeLabel}: miner fee output[${i}] must not carry tokens`);
      }
      if (c.value >= minFee) hasCanonicalFee = true;
      totalFee += c.value;
    }
    if (c.ergoTreeHex === expectedStubHex) {
      const fullBoxBytes = Math.max(exactBoxBytes, bwr.length + 34); // counts at least 2 B for the output index
      if (fullBoxBytes > stubCap) {
        throw new Error(
          `${modeLabel}: output[${i}] to own 64 B stub is ${fullBoxBytes} B (bwr=${bwr.length} B + ${fullBoxBytes - bwr.length} B ref), exceeding maxOwnStubOutputBytes (${stubCap} B, ergo#2251 safety cap)`
        );
      }
    }
    outBoxes.push(c);
  }
  const { erg: outErg, tokens: outTokens } = totalsOf(outBoxes, `${modeLabel}: outputs`);

  if (requireFeeOutput && !hasCanonicalFee) {
    throw new Error(
      `${modeLabel}: missing canonical token-free miner fee output (>= ${minFee} nanoERG)`
    );
  }
  if (!allowHighFee && totalFee > maxFee) {
    throw new Error(
      `${modeLabel}: total miner fee (${totalFee} nanoERG) exceeds maxFeeNano (${maxFee} nanoERG); likely a change-output bug. Pass a higher maxFeeNano or allowHighFee: true to opt in`
    );
  }
  if (!allowExternalFunding && outErg !== inErg) {
    throw new Error(
      `${modeLabel}: ERG conservation mismatch (inputs=${inErg} nanoERG, outputs=${outErg} nanoERG)`
    );
  }
  if (allowExternalFunding) {
    if (outErg < inErg) {
      throw new Error(
        `${modeLabel}: outputs (${outErg} nanoERG) are below vault inputs (${inErg} nanoERG); allowExternalFunding only lets external inputs add value, it never permits under-conserving vault ERG`
      );
    }
    if (outErg > inErg && externalInputs.length === 0) {
      throw new Error(
        `${modeLabel}: allowExternalFunding with outputs (${outErg} nanoERG) > vaultInputs (${inErg} nanoERG) requires explicit externalInputs so every input boxId is committed in the SLH-DSA txDigest before signing`
      );
    }
    if (outErg !== totalInErg) {
      throw new Error(
        `${modeLabel}: ERG conservation mismatch with externalInputs (vault+external=${totalInErg} nanoERG, outputs=${outErg} nanoERG)`
      );
    }
  }
  for (const [tid, inAmt] of inTokens.entries()) {
    const outAmt = outTokens.get(tid) || 0n;
    if (outAmt < inAmt && !allowBurnSet.has(tid)) {
      throw new Error(
        `${modeLabel}: silent token burn blocked for tokenId ${tid} (in=${inAmt}, out=${outAmt}); pass allowTokenBurn: ["${tid}"] to opt in`
      );
    }
    if (outAmt > inAmt) {
      throw new Error(`${modeLabel}: output token ${tid} (${outAmt}) exceeds input supply (${inAmt})`);
    }
  }
  for (const [tid] of outTokens.entries()) {
    if (!inTokens.has(tid) && tid !== firstInputId) {
      throw new Error(`${modeLabel}: unexpected output tokenId ${tid} absent from inputs`);
    }
  }
}

/**
 * Build and sign a `StatelessSlhDsaPureVault` (EIP-0055 Scheme 2, 64 B stub) transaction
 * supporting 1-UTXO Mode 0 or multi-UTXO Mode 0 + Mode 2 batch consolidation (`0 B` Schnorr on all inputs).
 *
 * Enforces consensus `ErgoBox.id` recomputation on every input (and every full dataInput box),
 * fail-closed ERG/token conservation, canonical miner fee floor and `maxFeeNano` cap, monotonic output
 * `creationHeight`, `ergo#2251` `<= 858 B` own-stub box cap (raising `maxOwnStubOutputBytes` above `858`
 * additionally requires `allowOversizedStub: true`), and post-sign SLH-DSA verification.
 * `allowExternalFunding: true` only lifts the upper bounds: outputs may exceed the vault inputs, never
 * fall below them.
 */
export function buildStatelessSlhDsaPureSpendTx(params) {
  assertAllowedOptionKeys(params, PURE_SPEND_ALLOWED_KEYS, "PureMode0");
  const {
    seed48,
    network = "mainnet",
    height,
    vaultInputs,
    externalInputs = [],
    dataInputs = [],
    outputs,
    deterministic = false,
    optRand,
    amountFormat = "number",
    allowTokenBurn = [],
    maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
    allowOversizedStub = false,
    requireFeeOutput = true,
    minFeeNano = MIN_FEE_BOX_VALUE_NANO,
    allowExternalFunding = false,
    maxFeeNano = DEFAULT_MAX_FEE_NANO,
    allowHighFee = false,
    minAnchorRemainingBlocks = 0,
  } = params;
  const kp = keygenSlhDsaSha2_128s(seed48);
  const astHex = buildStatelessSlhDsaPureAstHex(kp.publicKeyHex, network);
  const astHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  const { anchorRemainingBlocks } = validateVaultBatchInputs(vaultInputs, stubHex, height, "PureMode0", minAnchorRemainingBlocks);
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "PureMode0", {
    externalInputs,
    allowTokenBurn,
    maxOwnStubOutputBytes,
    allowOversizedStub,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
    maxFeeNano,
    allowHighFee,
  });
  // Validate amountFormat and formatted outputs BEFORE expensive SLH-DSA signing
  const formattedOutputs = outputs.map((o) => formatNodeOutput(o, amountFormat));

  const vaultInputIds = vaultInputs.map((b) => assertBoxIdHex(b.boxId, "boxId"));
  const externalInputIds = externalInputs.map((b) => assertBoxIdHex(b.boxId, "externalInputs.boxId"));
  const inputIds = [...vaultInputIds, ...externalInputIds];
  const dataIds = formatEip12DataInputs(dataInputs, "PureMode0", height).map((d) => d.boxId);

  const txDigest = computeStatelessSlhDsaTxDigest({
    vaultKind: "pure",
    network,
    mode: 0,
    selfBoxIdHex: inputIds[0],
    selfErgoTreeHex: stubHex,
    inputBoxIdsHex: inputIds,
    dataInputBoxIdsHex: dataIds,
    outputs,
  });

  const sig = signSlhDsaSha2_128s(kp, txDigest, { deterministic, optRand });
  if (!verifySlhDsaSha2_128s(kp.pkBytes, txDigest, sig)) {
    throw new Error("PureMode0: post-sign SLH-DSA self-verification failed");
  }
  const astEncoded = encodeSigmaBytes(astHex);

  const inputs = [
    ...vaultInputIds.map((boxId, idx) => ({
      boxId,
      spendingProof: {
        proofBytes: "",
        extension:
          idx === 0
            ? {
                "0": encodeSigmaByte(0),
                "1": encodeSigmaBytes(sig),
                [String(VERIFIER_VAR_ID)]: astEncoded,
              }
            : {
                "0": encodeSigmaByte(2),
                [String(VERIFIER_VAR_ID)]: astEncoded,
              },
      },
    })),
    ...externalInputIds.map((boxId) => ({
      boxId,
      spendingProof: {
        proofBytes: "",
        extension: {},
      },
    })),
  ];

  const tx = { inputs, dataInputs: dataIds.map((boxId) => ({ boxId })), outputs: formattedOutputs };
  assertRelayableSize(transactionSize(tx) + externalInputs.length * SCHNORR_PROOF_BYTES, "PureMode0");

  return {
    vaultKind: "pure",
    schemeId: 2,
    templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID,
    network,
    mode: 0,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    anchorRemainingBlocks,
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: externalInputs.length > 0,
    tx,
  };
}

/**
 * Build a `StatelessSlhDsaHybridVault` (Scheme 101, 64 B stub) Mode 0 dual-signature spend
 * with the SLH-DSA primary signature attached to `INPUTS(0)` (plus Mode 2 delegation on inputs `1..k`).
 *
 * Returns a complete EIP-12 unsigned transaction envelope (`unsignedTx`, with full input boxes,
 * decimal-string amounts, and `inputs[i].extension`) ready for `ergo.sign_tx(unsignedTx)` Schnorr
 * co-signing over `INPUTS(0)`'s reduced `proveDlog(classicalPk)` leaf.
 */
export function buildStatelessSlhDsaHybridMode0Tx(params) {
  assertAllowedOptionKeys(params, HYBRID_MODE0_ALLOWED_KEYS, "HybridMode0");
  const {
    primarySeed48,
    classicalPkHex,
    escapePqPkHashHex,
    network = "mainnet",
    height,
    vaultInputs,
    externalInputs = [],
    dataInputs = [],
    outputs,
    deterministic = false,
    optRand,
    allowTokenBurn = [],
    maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
    allowOversizedStub = false,
    requireFeeOutput = true,
    minFeeNano = MIN_FEE_BOX_VALUE_NANO,
    allowExternalFunding = false,
    maxFeeNano = DEFAULT_MAX_FEE_NANO,
    allowHighFee = false,
    minAnchorRemainingBlocks = 0,
  } = params;
  if (!isValidCompressedSecp256k1Hex(classicalPkHex)) {
    throw new Error("classicalPkHex must be a valid on-curve 66-hex compressed secp256k1 point");
  }
  const kp = keygenSlhDsaSha2_128s(primarySeed48);
  const astHex = buildStatelessSlhDsaHybridAstHex(
    classicalPkHex,
    kp.publicKeyHex,
    escapePqPkHashHex,
    network
  );
  const astHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  const { anchorRemainingBlocks } = validateVaultBatchInputs(vaultInputs, stubHex, height, "HybridMode0", minAnchorRemainingBlocks);
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "HybridMode0", {
    externalInputs,
    allowTokenBurn,
    maxOwnStubOutputBytes,
    allowOversizedStub,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
    maxFeeNano,
    allowHighFee,
  });

  // Validate all EIP-12 inputs and dataInputs (including consensus ErgoBox.id recomputation) BEFORE computing SLH-DSA signature
  const preValidatedVaultInputs = vaultInputs.map((box, idx) => formatEip12InputBox(box, {}, idx));
  const preValidatedExtInputs = externalInputs.map((box, idx) => formatEip12InputBox(box, {}, vaultInputs.length + idx));
  const formattedDataInputs = formatEip12DataInputs(dataInputs, "HybridMode0", height);
  const formattedOutputs = outputs.map((o) => formatNodeOutput(o, "string"));

  const inputIds = [...preValidatedVaultInputs.map((b) => b.boxId), ...preValidatedExtInputs.map((b) => b.boxId)];
  const dataIds = formattedDataInputs.map((b) => b.boxId);

  const txDigest = computeStatelessSlhDsaTxDigest({
    vaultKind: "hybrid",
    network,
    mode: 0,
    selfBoxIdHex: inputIds[0],
    selfErgoTreeHex: stubHex,
    inputBoxIdsHex: inputIds,
    dataInputBoxIdsHex: dataIds,
    outputs,
  });

  const sig = signSlhDsaSha2_128s(kp, txDigest, { deterministic, optRand });
  if (!verifySlhDsaSha2_128s(kp.pkBytes, txDigest, sig)) {
    throw new Error("HybridMode0: post-sign SLH-DSA self-verification failed");
  }
  const astEncoded = encodeSigmaBytes(astHex);

  const unsignedInputs = [
    ...preValidatedVaultInputs.map((inp, idx) => ({
      ...inp,
      extension:
        idx === 0
          ? {
              "0": encodeSigmaByte(0),
              "1": encodeSigmaBytes(sig),
              [String(VERIFIER_VAR_ID)]: astEncoded,
            }
          : {
              "0": encodeSigmaByte(2),
              [String(VERIFIER_VAR_ID)]: astEncoded,
            },
    })),
    ...preValidatedExtInputs,
  ];

  const unprovenInputs = unsignedInputs.map(({ extension }) => ({ spendingProof: { proofBytes: "", extension } }));
  assertRelayableSize(
    transactionSize({ inputs: unprovenInputs, dataInputs: dataIds, outputs: formattedOutputs }) + (1 + externalInputs.length) * SCHNORR_PROOF_BYTES,
    "HybridMode0"
  );

  return {
    vaultKind: "hybrid",
    schemeId: 101,
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    network,
    mode: 0,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    anchorRemainingBlocks,
    classicalPkHex: classicalPkHex.toLowerCase(),
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: true,
    unsignedTx: {
      inputs: unsignedInputs,
      dataInputs: formattedDataInputs,
      outputs: formattedOutputs,
    },
  };
}

/**
 * Build and sign a `StatelessSlhDsaHybridVault` (Scheme 101, 64 B stub) Mode 1 hidden Q-Day
 * escape transaction (`0 B` Schnorr, optionally sweeping all UTXOs at that address via Mode 2).
 *
 * Enforces explicit `escapeKeyCustody: "separate-cold-seed"` opt-in, verifies that
 * `escapeColdPk != primaryPqPk`, enforces ERG/token conservation, canonical fee, `<= 858 B`
 * own-stub cap, and post-sign SLH-DSA self-verification.
 */
export function buildStatelessSlhDsaHybridEscapeTx(params) {
  assertAllowedOptionKeys(params, HYBRID_ESCAPE_ALLOWED_KEYS, "HybridMode1");
  const {
    escapeColdSeed48,
    classicalPkHex,
    primaryPqPkHex,
    escapeKeyCustody,
    network = "mainnet",
    height,
    vaultInputs,
    externalInputs = [],
    dataInputs = [],
    outputs,
    deterministic = false,
    optRand,
    amountFormat = "number",
    allowTokenBurn = [],
    maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
    allowOversizedStub = false,
    requireFeeOutput = true,
    minFeeNano = MIN_FEE_BOX_VALUE_NANO,
    allowExternalFunding = false,
    maxFeeNano = DEFAULT_MAX_FEE_NANO,
    allowHighFee = false,
    minAnchorRemainingBlocks = 0,
  } = params;
  if (escapeKeyCustody !== "separate-cold-seed") {
    throw new Error(
      "Hybrid Mode 1 requires explicit escapeKeyCustody='separate-cold-seed' (independent cold mnemonic/device)."
    );
  }
  if (!isValidCompressedSecp256k1Hex(classicalPkHex)) {
    throw new Error("classicalPkHex must be a valid on-curve 66-hex compressed secp256k1 point");
  }
  const escKp = keygenSlhDsaSha2_128s(escapeColdSeed48);
  if (escKp.publicKeyHex === String(primaryPqPkHex || "").trim().toLowerCase()) {
    throw new Error("Hybrid Mode 1 escapeColdPk must differ from primaryPqPkHex");
  }
  const escapePqPkHashHex = pq.toHex(pq.blake2b256(escKp.pkBytes));
  const astHex = buildStatelessSlhDsaHybridAstHex(
    classicalPkHex,
    primaryPqPkHex,
    escapePqPkHashHex,
    network
  );
  const astHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  const { anchorRemainingBlocks } = validateVaultBatchInputs(vaultInputs, stubHex, height, "HybridMode1", minAnchorRemainingBlocks);
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "HybridMode1", {
    externalInputs,
    allowTokenBurn,
    maxOwnStubOutputBytes,
    allowOversizedStub,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
    maxFeeNano,
    allowHighFee,
  });
  // Validate amountFormat and formatted outputs BEFORE expensive SLH-DSA signing
  const formattedOutputs = outputs.map((o) => formatNodeOutput(o, amountFormat));

  const vaultInputIds = vaultInputs.map((b) => assertBoxIdHex(b.boxId, "boxId"));
  const externalInputIds = externalInputs.map((b) => assertBoxIdHex(b.boxId, "externalInputs.boxId"));
  const inputIds = [...vaultInputIds, ...externalInputIds];
  const dataIds = formatEip12DataInputs(dataInputs, "HybridMode1", height).map((d) => d.boxId);

  const txDigest = computeStatelessSlhDsaTxDigest({
    vaultKind: "hybrid",
    network,
    mode: 1,
    selfBoxIdHex: inputIds[0],
    selfErgoTreeHex: stubHex,
    inputBoxIdsHex: inputIds,
    dataInputBoxIdsHex: dataIds,
    outputs,
  });

  const sig = signSlhDsaSha2_128s(escKp, txDigest, { deterministic, optRand });
  if (!verifySlhDsaSha2_128s(escKp.pkBytes, txDigest, sig)) {
    throw new Error("HybridMode1: post-sign SLH-DSA self-verification failed");
  }
  const astEncoded = encodeSigmaBytes(astHex);

  const inputs = [
    ...vaultInputIds.map((boxId, idx) => ({
      boxId,
      spendingProof: {
        proofBytes: "",
        extension:
          idx === 0
            ? {
                "0": encodeSigmaByte(1),
                "1": encodeSigmaBytes(sig),
                "2": encodeSigmaBytes(escKp.pkBytes),
                [String(VERIFIER_VAR_ID)]: astEncoded,
              }
            : {
                "0": encodeSigmaByte(2),
                [String(VERIFIER_VAR_ID)]: astEncoded,
              },
      },
    })),
    ...externalInputIds.map((boxId) => ({
      boxId,
      spendingProof: {
        proofBytes: "",
        extension: {},
      },
    })),
  ];

  const tx = { inputs, dataInputs: dataIds.map((boxId) => ({ boxId })), outputs: formattedOutputs };
  assertRelayableSize(transactionSize(tx) + externalInputs.length * SCHNORR_PROOF_BYTES, "HybridMode1");

  return {
    vaultKind: "hybrid",
    schemeId: 101,
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    network,
    mode: 1,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    anchorRemainingBlocks,
    escapeColdPkHex: escKp.publicKeyHex,
    escapePqPkHashHex,
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: externalInputs.length > 0,
    tx,
  };
}

/**
 * Build a Mode 3 solo 3-year storage-rent refresh transaction (`0 B` Schnorr, zero SLH-DSA signature)
 * for either `StatelessSlhDsaPureVault` or `StatelessSlhDsaHybridVault`.
 *
 * Enforces every consensus Mode 3 invariant fail-closed before emitting the transaction:
 *   - `INPUTS.size == 1`, `age >= 788,400`, on-chain fee bound `fee <= 2,000,000` (builder policy
 *     additionally restricts `feeNano` to `0` or `1,000,000..2,000,000` so a non-zero fee box is relayable),
 *   - `succ.value >= 2,000,000`, canonical `verifierAstBytesHex` template for `(vaultKind, network)`,
 *   - exact script and token preservation, empty `R4..R9` (incoming third-party `R4..R9` are stripped),
 *     canonical token-free miner fee output,
 *   - `succ.bytesWithoutRef.length <= self.bytesWithoutRef.length + 1`, and a full successor box of at most 4,096 B,
 *   - consensus `ErgoBox.id` recomputation of `vaultBox` (requires `transactionId` and `index`).
 */
export function buildStatelessSlhDsaRentRefreshTx(params) {
  assertAllowedOptionKeys(params, RENT_REFRESH_ALLOWED_KEYS, "Mode3");
  const {
    vaultKind,
    network = "mainnet",
    height,
    vaultBox,
    verifierAstBytesHex,
    feeNano = 1_000_000n,
    amountFormat = "number",
  } = params;
  if (amountFormat !== "number" && amountFormat !== "string") {
    throw new Error(`Invalid amountFormat '${amountFormat}' (expected 'number' or 'string')`);
  }
  const expectedDomainBytes = resolveVaultDomainBytes(vaultKind, network);
  assertHeight(height, "Mode 3 height");
  const astBytes = fromHexStrict(verifierAstBytesHex, "verifierAstBytesHex");
  try {
    parseStatelessSlhDsaVerifierAst(astBytes, { vaultKind, network });
  } catch (e) {
    throw new Error(`Mode 3 verifierAstBytesHex rejected (expected ${expectedDomainBytes.toString("ascii")} template): ${e.message}`);
  }
  const astHashHex = pq.toHex(pq.blake2b256(astBytes));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  const boxId = assertConsensusInputBox(vaultBox, "vaultBox");
  const boxTree = ergoTreeHexOf(vaultBox);
  if (boxTree !== stubHex) {
    throw new Error("vaultBox.ergoTree does not match 64 B stub derived from verifierAstBytesHex");
  }
  if (vaultBox.creationHeight > height) {
    throw new Error(`Invalid vaultBox.creationHeight: ${vaultBox.creationHeight} at height ${height}`);
  }
  const age = height - vaultBox.creationHeight;
  if (age < DEFAULT_STORAGE_RENT_REFRESH_AGE) {
    throw new Error(
      `Mode 3 solo refresh requires box age >= ${DEFAULT_STORAGE_RENT_REFRESH_AGE} blocks, got ${age}`
    );
  }
  const inVal = parseNonNegativeBigInt(vaultBox.value, "vaultBox.value");
  const fee = parseNonNegativeBigInt(feeNano, "feeNano");
  if (fee !== 0n && (fee < MIN_FEE_BOX_VALUE_NANO || fee > MAX_REFRESH_FEE_NANO)) {
    throw new Error(
      `Mode 3 fee must be 0 or in ${MIN_FEE_BOX_VALUE_NANO}..${MAX_REFRESH_FEE_NANO} nanoERG, got ${fee}`
    );
  }
  const succVal = inVal - fee;
  if (succVal < MIN_REFRESH_BOX_VALUE_NANO) {
    throw new Error(
      `Mode 3 refreshed value (${succVal}) below mandatory ${MIN_REFRESH_BOX_VALUE_NANO} nanoERG floor (minimum ${MIN_REFRESH_BOX_VALUE_NANO + fee} nanoERG box required for fee ${fee})`
    );
  }

  const self = normalizeCandidateForSerializer(vaultBox);
  totalsOf([self], "vaultBox");
  const succCandidate = {
    value: succVal,
    ergoTreeHex: stubHex,
    creationHeight: height,
    assets: self.assets,
    additionalRegisters: {},
  };
  const inBytesLen = boxBytesWithoutRef(vaultBox).length;
  const succBytesLen = serializeBoxCandidateBytesWithoutRefForDigest(succCandidate).length;
  if (succBytesLen > inBytesLen + 1) {
    throw new Error(
      `Mode 3 successor size (${succBytesLen} B) exceeds SELF.bytesWithoutRef.size + 1 (${inBytesLen + 1} B)`
    );
  }

  const outputs = [formatNodeOutput(succCandidate, amountFormat)];
  if (fee > 0n) {
    outputs.push({
      value: formatAmount(fee, amountFormat, "feeNano"),
      ergoTree: MINER_FEE_ERGO_TREE_HEX,
      creationHeight: height,
      assets: [],
      additionalRegisters: {},
    });
  }
  outputs.forEach((output, i) => assertConsensusOutput(output, i, height, vaultBox.creationHeight));

  return {
    vaultKind,
    network,
    mode: 3,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    requiresSchnorrCoSign: false,
    tx: {
      inputs: [
        {
          boxId,
          spendingProof: {
            proofBytes: "",
            extension: {
              "0": encodeSigmaByte(3),
              [String(VERIFIER_VAR_ID)]: encodeSigmaBytes(astBytes),
            },
          },
        },
      ],
      dataInputs: [],
      outputs,
    },
  };
}

// --- Fee estimation, EIP-12 co-sign parity and offline transaction verification ---

/**
 * Conservative fee estimate for a stateless SLH-DSA vault spend, anchored on measured signed wire sizes
 * (`9,724 B` Pure Mode 0, `9,919 B` Hybrid Mode 0 incl. Schnorr, `9,898 B` Hybrid Mode 1, all 1-in / 2-out)
 * plus `AST + 48 B` per additional Mode 2 input and `128 B` per additional token-free output. Mode 3 is
 * estimated as `AST + 400 B` and its fee is clamped to the on-chain `<= 2,000,000` nanoERG bound.
 * Each dataInput adds `32 B`; pass token (`~40 B` each) and register payload bytes through `extraBytes`.
 * Returns bigint fees.
 */
export function estimateStatelessSlhDsaFee({
  vaultKind,
  mode,
  inputCount = 1,
  outputCount = 2,
  dataInputCount = 0,
  extraBytes = 0,
  feePerByteNano = DEFAULT_FEE_PER_BYTE_NANO,
  minFeeNano = MIN_FEE_BOX_VALUE_NANO,
} = {}) {
  if (vaultKind !== "pure" && vaultKind !== "hybrid") {
    throw new Error(`Invalid vaultKind '${vaultKind}' (expected 'pure' or 'hybrid')`);
  }
  if (mode !== 0 && mode !== 1 && mode !== 3) {
    throw new Error(`mode must be 0, 1 or 3 (express Mode 2 batches as inputCount > 1 on a Mode 0/1 anchor), got ${mode}`);
  }
  if (mode === 1 && vaultKind !== "hybrid") {
    throw new Error("Mode 1 cold escape exists only for the hybrid vault");
  }
  const nIn = parseStrictSafeInt(inputCount, "inputCount", 1);
  const nOut = parseStrictSafeInt(outputCount, "outputCount", 1);
  const extra = parseStrictSafeInt(extraBytes, "extraBytes", 0) + 32 * parseStrictSafeInt(dataInputCount, "dataInputCount", 0);
  if (mode === 3 && (nIn !== 1 || nOut > 2)) {
    throw new Error("Mode 3 rent refresh requires inputCount = 1 and outputCount in 1..2");
  }
  const feePerByte = parseNonNegativeBigInt(feePerByteNano, "feePerByteNano");
  const minFee = parseNonNegativeBigInt(minFeeNano, "minFeeNano");
  const astLen = vaultKind === "pure" ? 1660 : 1799;
  let estimatedTxBytes;
  if (mode === 3) {
    estimatedTxBytes = astLen + FEE_ESTIMATE_MODE3_OVERHEAD_BYTES + extra;
  } else {
    estimatedTxBytes =
      MEASURED_BASE_TX_BYTES[vaultKind][mode] +
      (nIn - 1) * (astLen + FEE_ESTIMATE_EXTRA_INPUT_OVERHEAD_BYTES) +
      Math.max(0, nOut - 2) * FEE_ESTIMATE_EXTRA_OUTPUT_BYTES +
      extra;
  }
  if (mode === 3 && minFee > MAX_REFRESH_FEE_NANO) {
    throw new RangeError(
      `estimateStatelessSlhDsaFee: Mode 3 minFeeNano (${minFee}) exceeds consensus refresh fee cap (${MAX_REFRESH_FEE_NANO})`
    );
  }
  let recommendedFeeNano = BigInt(estimatedTxBytes) * feePerByte;
  if (recommendedFeeNano < minFee) recommendedFeeNano = minFee;
  const consensusMaxFeeNano = mode === 3 ? MAX_REFRESH_FEE_NANO : null;
  if (mode === 3 && recommendedFeeNano > MAX_REFRESH_FEE_NANO) recommendedFeeNano = MAX_REFRESH_FEE_NANO;
  return {
    vaultKind,
    mode,
    inputCount: nIn,
    outputCount: nOut,
    estimatedTxBytes,
    feePerByteNano: feePerByte,
    recommendedFeeNano,
    consensusMaxFeeNano,
    exceedsRelayCap: estimatedTxBytes > P2P_RELAY_TX_CAP_BYTES,
  };
}

/** Entries of a ContextExtension which a node can read: at most 127, with ids from 0 to 127 and one constant each (see `assertValidSigmaConstantBytes`). */
function canonicalExtensionEntries(ext, label) {
  if (!ext || typeof ext !== "object" || Array.isArray(ext)) {
    throw new Error(`${label} is missing (a connector stripped the ContextExtension); refuse to broadcast`);
  }
  const keys = Object.keys(ext).sort((a, b) => Number(a) - Number(b));
  if (keys.length > 127) throw new Error(`${label} has ${keys.length} entries, more than the 127 a node reads`);
  return keys.map((k) => {
    if (!DECIMAL.test(k) || Number(k) > 127) throw new Error(`${label} has invalid key '${k}'`);
    if (typeof ext[k] !== "string" || !/^([0-9a-f]{2})+$/i.test(ext[k])) {
      throw new Error(`${label}["${k}"] must be a non-empty even hex string`);
    }
    assertValidSigmaConstantBytes(Uint8Array.from(Buffer.from(ext[k], "hex")), `${label}["${k}"]`);
    return [k, ext[k].toLowerCase()];
  });
}

/**
 * Assert that a co-signed transaction (EIP-12 `ergo.sign_tx` / sigma-rust / node output) preserved the
 * unsigned envelope: same input order and box IDs, identical `ContextExtension` key set and byte-identical
 * values per input (JS plain objects normalize integer keys `0..127` in canonical numeric order; raw wire
 * key order is checked at the serializer boundary), same dataInput order, and byte-identical outputs.
 * Throws on any drift.
 */
export function assertEip12CosignExtensionParity(unsignedTx, signedTx) {
  if (!unsignedTx || !Array.isArray(unsignedTx.inputs) || unsignedTx.inputs.length === 0) {
    throw new TypeError("unsignedTx.inputs must be a non-empty array");
  }
  if (!signedTx || !Array.isArray(signedTx.inputs)) {
    throw new TypeError("signedTx.inputs must be an array");
  }
  if (signedTx.inputs.length !== unsignedTx.inputs.length) {
    throw new Error(`Co-sign parity: input count mismatch (unsigned=${unsignedTx.inputs.length}, signed=${signedTx.inputs.length})`);
  }
  for (let i = 0; i < unsignedTx.inputs.length; i++) {
    const u = unsignedTx.inputs[i];
    const s = signedTx.inputs[i];
    const uId = assertBoxIdHex(u && u.boxId, `unsignedTx.inputs[${i}].boxId`);
    const sId = assertBoxIdHex(s && s.boxId, `signedTx.inputs[${i}].boxId`);
    if (uId !== sId) throw new Error(`Co-sign parity: inputs[${i}] boxId reordered or replaced (${uId} -> ${sId})`);
    const uExt = canonicalExtensionEntries(u.extension, `unsignedTx.inputs[${i}].extension`);
    const sExt = canonicalExtensionEntries(
      s.spendingProof && typeof s.spendingProof === "object" ? s.spendingProof.extension : undefined,
      `signedTx.inputs[${i}].spendingProof.extension`
    );
    if (JSON.stringify(uExt) !== JSON.stringify(sExt)) {
      throw new Error(`Co-sign parity: inputs[${i}] ContextExtension changed during signing (keys/values must be preserved verbatim)`);
    }
  }
  const uData = (unsignedTx.dataInputs || []).map((d, i) => assertBoxIdHex(typeof d === "string" ? d : d && d.boxId, `unsignedTx.dataInputs[${i}]`));
  const sData = (signedTx.dataInputs || []).map((d, i) => assertBoxIdHex(typeof d === "string" ? d : d && d.boxId, `signedTx.dataInputs[${i}]`));
  if (JSON.stringify(uData) !== JSON.stringify(sData)) {
    throw new Error("Co-sign parity: dataInputs changed during signing");
  }
  if (!Array.isArray(unsignedTx.outputs) || !Array.isArray(signedTx.outputs) || unsignedTx.outputs.length !== signedTx.outputs.length) {
    throw new Error("Co-sign parity: output count mismatch");
  }
  for (let i = 0; i < unsignedTx.outputs.length; i++) {
    const a = Buffer.from(serializeBoxCandidateBytesWithoutRefForDigest(unsignedTx.outputs[i])).toString("hex");
    const b = Buffer.from(serializeBoxCandidateBytesWithoutRefForDigest(signedTx.outputs[i])).toString("hex");
    if (a !== b) throw new Error(`Co-sign parity: outputs[${i}] bytesWithoutRef changed during signing`);
  }
  return { ok: true, inputCount: unsignedTx.inputs.length, outputCount: unsignedTx.outputs.length };
}

function decodeSigmaByteHex(hex, label) {
  if (typeof hex !== "string" || !/^02[0-9a-f]{2}$/i.test(hex)) {
    throw new Error(`${label} must be a Sigma SByte constant (02xx)`);
  }
  return parseInt(hex.slice(2), 16);
}

function decodeSigmaCollByteHex(hex, label) {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})+$/i.test(hex)) {
    throw new Error(`${label} must be a Sigma Coll[Byte] constant hex string`);
  }
  const b = Buffer.from(hex, "hex");
  if (b[0] !== 0x0e) throw new Error(`${label} must start with Coll[Byte] type code 0x0e`);
  let len = 0;
  let shift = 0;
  let pos = 1;
  while (true) {
    if (pos >= b.length || shift > 28) throw new Error(`${label} has a malformed VLQ length`);
    const byte = b[pos++];
    len += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  if (pos + len !== b.length) throw new Error(`${label} length prefix (${len}) does not match payload (${b.length - pos} B)`);
  return Uint8Array.from(b.subarray(pos));
}

/** The JSON form in which a node takes a signed transaction: it refuses one without these fields, and ignores others. */
function assertNodeTransactionJson(signedTx) {
  const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const { inputs, dataInputs, outputs, id } = isObject(signedTx) ? signedTx : {};
  if (!Array.isArray(inputs) || inputs.length === 0) throw new Error("signedTx.inputs must be a non-empty array");
  if (!Array.isArray(dataInputs)) throw new Error("signedTx.dataInputs must be an array");
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error("signedTx.outputs must be a non-empty array");
  if (inputs.length > MAX_TX_ITEMS || outputs.length > MAX_TX_ITEMS) {
    throw new Error(`signedTx has more than ${MAX_TX_ITEMS} inputs or outputs`);
  }
  if (id !== undefined && id !== null && (typeof id !== "string" || !/^[0-9a-f]{64}$/i.test(id))) {
    throw new Error("signedTx.id must be a 64-character hex string when provided");
  }
  inputs.forEach((input, i) => {
    const proof = isObject(input) && isObject(input.spendingProof) ? input.spendingProof : {};
    if (typeof proof.proofBytes !== "string" || !/^(?:[0-9a-f]{2})*$/i.test(proof.proofBytes)) {
      throw new Error(`signedTx.inputs[${i}].spendingProof.proofBytes must be a hex string, which is empty without a proof`);
    }
    if (proof.proofBytes.length > 2 * MAX_PROOF_BYTES) {
      throw new Error(`signedTx.inputs[${i}].spendingProof.proofBytes has more than ${MAX_PROOF_BYTES} B`);
    }
    canonicalExtensionEntries(proof.extension, `signedTx.inputs[${i}].spendingProof.extension`);
  });
  outputs.forEach((output, i) => {
    if (!isObject(output) || typeof output.ergoTree !== "string" || !Array.isArray(output.assets) || !isObject(output.additionalRegisters)) {
      throw new Error(`signedTx.outputs[${i}] must have ergoTree, assets and additionalRegisters`);
    }
  });
}

/**
 * Offline, fail-closed verification of a stateless SLH-DSA vault transaction (as built by this SDK or
 * co-signed by a third-party prover) against the full input boxes it spends:
 *   input count/order and consensus `ErgoBox.id` of every input (and of every supplied dataInput box),
 *   canonical verifier AST template + 64 B stub on every input, per-input mode layout (`0/1` anchor,
 *   `2` delegated, `3` solo), no claim of storage rent (variable 127 without a proof) on any input, and this variable on
 *   at most one input with a proof, Mode 2 anchor non-expiry, ERG conservation and no token creation,
 *   exact size (at most 4,096 B), dust floor and `creationHeight` in `maxInputCreationHeight .. height`
 *   (consensus monotonic height) of every output,
 *   recomputed `txDigest`, and the `SLH-DSA-SHA2-128s` signature (Mode 1 also checks
 *   `blake2b256(escapeColdPk) == escapePqPkHash`), and at most 98,304 B for the whole transaction, the default
 *   `maxTransactionSize` of a node. Mode 3 checks every on-chain refresh invariant.
 *
 * `signedTx` has to be in the JSON form a node takes: `spendingProof` with `proofBytes` and `extension` on every input,
 * `dataInputs` as `{ boxId }` objects, and `ergoTree`, `assets` and `additionalRegisters` on every output.
 *
 * Input layout: the vault inputs come first, the first of them in Mode 0, 1 or 3 and the others in Mode 2, then external
 * inputs. This is what the builders make. The contracts also allow other layouts, for example a vault input in Mode 0
 * behind an external input, which this helper refuses.
 *
 * It does not check whether the boxes are on chain and unspent, whether the scripts of external inputs accept their proofs
 * and context variables, the cost of the scripts, or the rules for the re-emission tokens of mainnet (EIP-27). An entry in
 * `warnings` names each output whose script it can not read (neither a public key, nor the miner fee, nor this vault): ask
 * a node about it. Other entries name a token burn, a miner fee above 0.1 ERG, or one below the 0.001 ERG which nodes ask
 * for by default. A register of an output or a context variable of a type which `assertValidSigmaConstantBytes` leaves
 * out, such as Option, String, Box or UnsignedBigInt, is refused.
 *
 * Hybrid Mode 0 additionally requires a 56 B classical Schnorr `proofBytes` on `INPUTS(0)`; this helper
 * checks its presence only (`classicalSchnorrVerified: false`): verify it with a Sigma v6 node or
 * sigma-rust before relying on the transaction. Never throws on invalid input; returns `ok: false` and
 * a `reason` instead.
 */
export function verifyStatelessSlhDsaTx(params = {}) {
  const {
    signedTx,
    inputBoxes,
    dataInputBoxes = [],
    height,
    vaultKind,
    network = "mainnet",
  } = params || {};
  const state = {
    ok: false,
    mode: null,
    vaultKind: vaultKind === "pure" || vaultKind === "hybrid" ? vaultKind : null,
    network,
    txDigestHex: null,
    inputCount: 0,
    requiresSchnorrCoSign: false,
    classicalSchnorrVerified: false,
    anchorRemainingBlocks: null,
    sizeBytes: null,
    stubErgoTreeHex: null,
    verifierAstHashHex: null,
    warnings: [],
    reason: null,
  };
  try {
    assertAllowedOptionKeys(params, VERIFY_TX_ALLOWED_KEYS, "verifyStatelessSlhDsaTx");
    verifyStatelessSlhDsaTxInto(state, { signedTx, inputBoxes, dataInputBoxes, height, vaultKind, network });
    state.sizeBytes = transactionSize(signedTx);
    assertRelayableSize(state.sizeBytes, "signedTx");
    state.ok = true;
    state.reason = null;
  } catch (e) {
    state.ok = false;
    state.reason = e && e.message ? e.message : String(e);
  }
  return state;
}

function warnOfLowFee(state, fee) {
  if (fee < MIN_FEE_BOX_VALUE_NANO) {
    state.warnings.push(`low miner fee (${fee} nanoERG < ${MIN_FEE_BOX_VALUE_NANO} nanoERG): nodes do not relay the transaction by default`);
  }
}

function assertEmptyProof(input, message) {
  if (input.spendingProof.proofBytes !== "") throw new Error(message);
}

/** Consensus rules which every output has to follow in every mode: exact size, dust floor and creation height. */
function assertConsensusOutput(output, i, height, maxInputCreationHeight) {
  const bwr = serializeBoxCandidateBytesWithoutRefForDigest(output);
  const exactBoxBytes = fullBoxSize(bwr, i);
  if (exactBoxBytes > CONSENSUS_MAX_BOX_SIZE_BYTES) {
    throw new Error(`outputs[${i}] is ${exactBoxBytes} B, exceeding the consensus MaxBoxSize (${CONSENSUS_MAX_BOX_SIZE_BYTES} B)`);
  }
  const c = normalizeCandidateForSerializer(output);
  if (c.value < BigInt(exactBoxBytes) * CONSENSUS_MIN_VALUE_PER_BYTE_NANO) {
    throw new Error(`outputs[${i}].value (${c.value}) is below consensus minValuePerByte dust floor`);
  }
  if (c.creationHeight > height) throw new Error(`outputs[${i}].creationHeight exceeds height`);
  if (c.creationHeight < maxInputCreationHeight) {
    throw new Error(
      `outputs[${i}].creationHeight (${c.creationHeight}) precedes max input creationHeight (${maxInputCreationHeight})`
    );
  }
  return c;
}

function verifyStatelessSlhDsaTxInto(state, { signedTx, inputBoxes, dataInputBoxes, height, vaultKind, network }) {
  resolveVaultDomainBytes(vaultKind, network);
  assertHeight(height, "height");
  assertNodeTransactionJson(signedTx);
  if (!Array.isArray(inputBoxes) || inputBoxes.length !== signedTx.inputs.length) {
    throw new Error("inputBoxes must list the full box of every signed input, in the same order");
  }
  const n = signedTx.inputs.length;
  state.inputCount = n;

  const ids = [];
  const seen = new Set();
  let maxInputCreationHeight = 0;
  for (let i = 0; i < n; i++) {
    const id = assertConsensusInputBox(inputBoxes[i], `inputBoxes[${i}]`);
    const signedId = assertBoxIdHex(signedTx.inputs[i].boxId, `signedTx.inputs[${i}].boxId`);
    if (signedId !== id) throw new Error(`signedTx.inputs[${i}].boxId does not match inputBoxes[${i}] (reordered or substituted input)`);
    if (seen.has(id)) throw new Error(`duplicate input boxId ${id}`);
    seen.add(id);
    const ch = inputBoxes[i].creationHeight;
    if (!Number.isInteger(ch) || ch < 0 || ch > height) throw new Error(`inputBoxes[${i}].creationHeight ${ch} invalid at height ${height}`);
    if (ch > maxInputCreationHeight) maxInputCreationHeight = ch;
    ids.push(id);
  }

  const ext0 = signedTx.inputs[0].spendingProof.extension;
  const astBytes = decodeSigmaCollByteHex(ext0[String(VERIFIER_VAR_ID)], "signedTx.inputs[0] extension var 7 (verifier AST)");
  const astInfo = parseStatelessSlhDsaVerifierAst(astBytes, { vaultKind, network });
  const stubHex = astInfo.stubErgoTreeHex;
  state.stubErgoTreeHex = stubHex;
  state.verifierAstHashHex = astInfo.verifierAstHashHex;
  const astHexLower = Buffer.from(astBytes).toString("hex");

  const modes = [];
  let vaultInputCount = 0;
  for (let i = 0; i < n; i++) {
    const tree = ergoTreeHexOf(inputBoxes[i]);
    if (i === 0) {
      if (tree !== stubHex) throw new Error("inputBoxes[0].ergoTree is not the 64 B stub pinned by the var 7 AST");
      modes.push(decodeSigmaByteHex(ext0["0"], "signedTx.inputs[0] extension var 0 (mode)"));
      vaultInputCount = 1;
    } else if (tree === stubHex) {
      if (vaultInputCount !== i) {
        throw new Error(`signedTx.inputs[${i}] is a vault stub input placed after an external input (vault inputs must be contiguous from index 0)`);
      }
      const ext = signedTx.inputs[i].spendingProof.extension;
      const astI = decodeSigmaCollByteHex(ext[String(VERIFIER_VAR_ID)], `signedTx.inputs[${i}] extension var 7`);
      if (Buffer.from(astI).toString("hex") !== astHexLower) throw new Error(`signedTx.inputs[${i}] var 7 AST differs from INPUTS(0)`);
      modes.push(decodeSigmaByteHex(ext["0"], `signedTx.inputs[${i}] extension var 0 (mode)`));
      vaultInputCount += 1;
    }
  }
  const mode = modes[0];
  state.mode = mode;
  for (let i = 1; i < vaultInputCount; i++) {
    if (modes[i] !== 2) throw new Error(`signedTx.inputs[${i}] must use Mode 2 batch delegation, got mode ${modes[i]}`);
  }
  signedTx.inputs.forEach(({ spendingProof: { proofBytes, extension } }, i) => {
    // a node takes this as a claim of storage rent if the box is expired; on mainnet it declines the transaction by default at any age of the box
    if (proofBytes === "" && extension["127"] !== undefined) {
      throw new Error(`signedTx.inputs[${i}] claims storage rent: context variable 127 without a proof`);
    }
  });
  // also with proofs, a node refuses two inputs with the same value of this variable (rule 125, from height 1,885,000)
  if (signedTx.inputs.filter(({ spendingProof }) => spendingProof.extension["127"] !== undefined).length > 1) {
    throw new Error("signedTx.inputs: more than one input has context variable 127, which names the output of a storage rent claim");
  }

  const dataIds = signedTx.dataInputs.map((d, i) => assertBoxIdHex(d && d.boxId, `signedTx.dataInputs[${i}].boxId`));
  assertDataInputIds(dataIds, "signedTx.dataInputs");
  if (!Array.isArray(dataInputBoxes)) throw new Error("dataInputBoxes must be an array");
  if (dataInputBoxes.length > 0) {
    if (dataInputBoxes.length !== dataIds.length) throw new Error("dataInputBoxes must match signedTx.dataInputs one-to-one");
    for (let i = 0; i < dataIds.length; i++) {
      const id = assertDataInputBox(dataInputBoxes[i], `dataInputBoxes[${i}]`, height);
      if (id !== dataIds[i]) throw new Error(`dataInputBoxes[${i}] does not match signedTx.dataInputs[${i}]`);
    }
  }

  const { erg: inErg, tokens: inTokens } = totalsOf(inputBoxes.map(normalizeCandidateForSerializer), "inputBoxes");
  if (mode === 3) {
    assertEmptyProof(signedTx.inputs[0], "Mode 3 rent refresh requires empty proofBytes on INPUTS(0)");
    verifyMode3Into(state, { inputBox: inputBoxes[0], outputs: signedTx.outputs, stubHex, height, n, maxInputCreationHeight });
    return;
  }
  if (mode !== 0 && mode !== 1) throw new Error(`INPUTS(0) mode must be 0, 1 or 3, got ${mode}`);
  if (mode === 1 && vaultKind !== "hybrid") throw new Error("Mode 1 cold escape is not defined for the pure vault");

  if (vaultInputCount >= 2) {
    const age0 = height - inputBoxes[0].creationHeight;
    if (age0 >= CONSENSUS_STORAGE_PERIOD) {
      throw new Error(`Mode 2 anchor INPUTS(0) is expired (age ${age0} >= ${CONSENSUS_STORAGE_PERIOD})`);
    }
    state.anchorRemainingBlocks = CONSENSUS_STORAGE_PERIOD - age0;
  }

  let totalFee = 0n;
  const outBoxes = signedTx.outputs.map((output, i) => {
    const c = assertConsensusOutput(output, i, height, maxInputCreationHeight);
    if (c.ergoTreeHex === MINER_FEE_ERGO_TREE_HEX) {
      totalFee += c.value;
    } else if (c.ergoTreeHex !== stubHex && !txSdk.assertErgoTree(c.ergoTreeHex, `outputs[${i}].ergoTree`)) {
      state.warnings.push(`outputs[${i}] pays to a script which this library can not read: ask a node whether it takes the script, and whether the box can be spent`);
    }
    return c;
  });
  const { erg: outErg, tokens: outTokens } = totalsOf(outBoxes, "signedTx.outputs");
  if (outErg !== inErg) throw new Error(`ERG conservation mismatch (inputs=${inErg}, outputs=${outErg})`);
  if (totalFee > DEFAULT_MAX_FEE_NANO) {
    state.warnings.push(`high miner fee (${totalFee} nanoERG > ${DEFAULT_MAX_FEE_NANO} nanoERG)`);
  }
  warnOfLowFee(state, totalFee);
  for (const [tid, inAmt] of inTokens.entries()) {
    const outAmt = outTokens.get(tid) || 0n;
    if (outAmt < inAmt) {
      state.warnings.push(`token burn detected for ${tid} (in=${inAmt}, out=${outAmt})`);
    }
  }
  for (const [tid, amt] of outTokens.entries()) {
    if (amt > (inTokens.get(tid) || 0n) && tid !== ids[0]) throw new Error(`output token ${tid} exceeds input supply`);
  }

  const txDigest = computeStatelessSlhDsaTxDigest({
    vaultKind,
    network,
    mode,
    selfBoxIdHex: ids[0],
    selfErgoTreeHex: stubHex,
    inputBoxIdsHex: ids,
    dataInputBoxIdsHex: dataIds,
    outputs: signedTx.outputs,
  });
  state.txDigestHex = Buffer.from(txDigest).toString("hex");
  const sig = decodeSigmaCollByteHex(ext0["1"], "signedTx.inputs[0] extension var 1 (signature)");
  if (sig.length !== SLHDSA_SIG_BYTES) throw new Error(`SLH-DSA signature must be ${SLHDSA_SIG_BYTES} B, got ${sig.length}`);
  let pk;
  if (mode === 0) {
    pk = fromHexStrict(astInfo.primaryPqPkHex, "primaryPqPkHex");
    // the hybrid script reads variable 2 in Mode 0 as well, and fails if it has another type
    if (vaultKind === "hybrid" && ext0["2"] !== undefined) decodeSigmaCollByteHex(ext0["2"], "signedTx.inputs[0] extension var 2");
  } else {
    pk = decodeSigmaCollByteHex(ext0["2"], "signedTx.inputs[0] extension var 2 (escapeColdPk)");
    if (pk.length !== SLHDSA_PK_BYTES) throw new Error("escapeColdPk must be 32 B");
    if (pq.toHex(pq.blake2b256(pk)) !== astInfo.escapePqPkHashHex) {
      throw new Error("blake2b256(escapeColdPk) does not match the escapePqPkHash committed in the AST");
    }
  }
  if (!verifySlhDsaSha2_128s(pk, txDigest, sig)) {
    throw new Error(`SLH-DSA signature does not verify against the recomputed Mode ${mode} txDigest`);
  }
  if (vaultKind === "hybrid" && mode === 0) {
    state.requiresSchnorrCoSign = true;
    if (!/^[0-9a-f]{112}$/i.test(signedTx.inputs[0].spendingProof.proofBytes)) {
      throw new Error("Hybrid Mode 0 requires a 56 B classical Schnorr proofBytes on INPUTS(0) (presence-checked here; verify it with a Sigma v6 node or sigma-rust)");
    }
  } else {
    assertEmptyProof(signedTx.inputs[0], `Mode ${mode} (${vaultKind}) requires empty proofBytes on INPUTS(0)`);
  }
  for (let i = 1; i < vaultInputCount; i++) {
    assertEmptyProof(signedTx.inputs[i], `Mode 2 delegated vault input signedTx.inputs[${i}] requires empty proofBytes`);
  }
  if (vaultInputCount < n) {
    state.requiresSchnorrCoSign = true;
  }
}

function verifyMode3Into(state, { inputBox, outputs, stubHex, height, n, maxInputCreationHeight }) {
  if (n !== 1) throw new Error("Mode 3 rent refresh requires INPUTS.size == 1");
  if (outputs.length < 1 || outputs.length > 2) throw new Error("Mode 3 rent refresh requires 1 or 2 outputs");
  const self = normalizeCandidateForSerializer(inputBox);
  const age = height - self.creationHeight;
  if (age < DEFAULT_STORAGE_RENT_REFRESH_AGE) throw new Error(`Mode 3 requires box age >= ${DEFAULT_STORAGE_RENT_REFRESH_AGE}, got ${age}`);
  const succ = normalizeCandidateForSerializer(outputs[0]);
  if (succ.ergoTreeHex !== stubHex) throw new Error("Mode 3 successor script differs from SELF");
  if (succ.creationHeight < height - 5 || succ.creationHeight > height) {
    throw new Error("Mode 3 successor creationHeight must be within HEIGHT - 5 .. HEIGHT");
  }
  const tokSig = (c) => JSON.stringify(c.assets.map((a) => [a.tokenId, a.amount.toString()]));
  if (tokSig(succ) !== tokSig(self)) throw new Error("Mode 3 successor tokens differ from SELF (order and amounts must match)");
  if (Object.keys(succ.additionalRegisters || {}).length !== 0) throw new Error("Mode 3 successor must carry empty R4..R9");
  const minSucc = self.value - MAX_REFRESH_FEE_NANO > MIN_REFRESH_BOX_VALUE_NANO ? self.value - MAX_REFRESH_FEE_NANO : MIN_REFRESH_BOX_VALUE_NANO;
  if (succ.value < minSucc || succ.value > self.value) throw new Error("Mode 3 successor value outside [max(2,000,000, SELF.value - 2,000,000), SELF.value]");
  const selfLen = boxBytesWithoutRef(inputBox).length;
  const succLen = serializeBoxCandidateBytesWithoutRefForDigest(outputs[0]).length;
  if (succLen > selfLen + 1) throw new Error("Mode 3 successor exceeds SELF.bytesWithoutRef.size + 1");
  let outErg = succ.value;
  if (outputs.length === 2) {
    const fee = normalizeCandidateForSerializer(outputs[1]);
    if (fee.ergoTreeHex !== MINER_FEE_ERGO_TREE_HEX || fee.assets.length !== 0) {
      throw new Error("Mode 3 OUTPUTS(1) must be a token-free canonical miner fee output");
    }
    outErg += fee.value;
  }
  for (let i = 0; i < outputs.length; i++) assertConsensusOutput(outputs[i], i, height, maxInputCreationHeight);
  if (outErg !== self.value) throw new Error(`ERG conservation mismatch (input=${self.value}, outputs=${outErg})`);
  warnOfLowFee(state, self.value - succ.value);
}
