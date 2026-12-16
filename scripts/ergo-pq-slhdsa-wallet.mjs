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
 * MIT License - Copyright (c) 2026 A. Shannon
 */

import crypto from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
  STATELESS_SLHDSA_PURE_TEMPLATE_ID,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaPureAstHex,
  buildStubErgoTreeHex,
  encodeP2SAddress,
  fromHexStrict,
  isValidCompressedSecp256k1Hex,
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
export const VERIFIER_VAR_ID = 7;
export const MINER_FEE_ERGO_TREE_HEX = txSdk.MINER_FEE_ERGO_TREE_HEX;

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

/**
 * Derive full FIPS 205 `SLH-DSA-SHA2-128s` keypair from a 48-byte seed (`SK.seed || SK.prf || PK.seed`).
 * Note: the returned object contains secret material (`skSeed`, `skPrf`, `seed48`); keep it inside the
 * signer boundary and never serialize it into UI/log/descriptor outputs.
 */
export function keygenSlhDsaSha2_128s(seed48) {
  const s = seed48 instanceof Uint8Array ? seed48 : fromHexStrict(seed48, "seed48");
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
  if (msg instanceof Uint8Array) return msg;
  if (typeof msg === "string" && msg.length === 0) return new Uint8Array(0);
  return fromHexStrict(msg, label);
}

function validateKeyPair(kp) {
  if (
    !kp ||
    !(kp.skSeed instanceof Uint8Array) || kp.skSeed.length !== SLHDSA_N ||
    !(kp.skPrf instanceof Uint8Array) || kp.skPrf.length !== SLHDSA_N ||
    !(kp.pkSeed instanceof Uint8Array) || kp.pkSeed.length !== SLHDSA_N ||
    !(kp.pkRoot instanceof Uint8Array) || kp.pkRoot.length !== SLHDSA_N ||
    !(kp.pkBytes instanceof Uint8Array) || kp.pkBytes.length !== SLHDSA_PK_BYTES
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
 */
export function signSlhDsaSha2_128s(seed48OrKp, msg, options = {}) {
  const kp =
    seed48OrKp && typeof seed48OrKp === "object" && !(seed48OrKp instanceof Uint8Array)
      ? seed48OrKp
      : keygenSlhDsaSha2_128s(seed48OrKp);
  validateKeyPair(kp);
  const msgBytes = parseMsgBytes(msg, "msg");

  let optRand;
  if (options.optRand !== undefined) {
    optRand =
      options.optRand instanceof Uint8Array
        ? options.optRand
        : fromHexStrict(options.optRand, "optRand");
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
  return sig;
}

/** Verify a FIPS 205 `SLH-DSA-SHA2-128s` Pure Mode (empty context) signature. Returns `false` on malformed inputs. */
export function verifySlhDsaSha2_128s(pk32, msg, sig7856) {
  let pk;
  let sig;
  let msgBytes;
  try {
    pk = pk32 instanceof Uint8Array ? pk32 : fromHexStrict(pk32, "pk32");
    sig = sig7856 instanceof Uint8Array ? sig7856 : fromHexStrict(sig7856, "sig7856");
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
  const clean = String(hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`${label} must be 64 lowercase hex characters (32-byte box ID)`);
  }
  return clean;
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
    const clean = val.trim();
    if (!/^[0-9]+$/.test(clean)) {
      throw new RangeError(`${label} decimal string must contain digits only: ${val}`);
    }
    return BigInt(clean);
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
    const clean = val.trim();
    if (!/^[0-9]+$/.test(clean)) {
      throw new RangeError(`Invalid creationHeight: ${val}`);
    }
    const n = Number(clean);
    if (!Number.isInteger(n) || n < 0 || n > 0x7fffffff) {
      throw new RangeError(`Invalid creationHeight: ${val}`);
    }
    return n;
  }
  throw new RangeError(`Invalid creationHeight: ${val}`);
}

function normalizeCandidateForSerializer(out) {
  if (!out || typeof out !== "object") {
    throw new TypeError("Box candidate must be an object");
  }
  return {
    value: parseNonNegativeBigInt(out.value, "box.value"),
    ergoTreeHex: String(out.ergoTreeHex || out.ergoTree || "").trim().toLowerCase(),
    creationHeight: parseStrictCreationHeight(out.creationHeight),
    assets: (out.assets || []).map((a, idx) => ({
      tokenId: String(a.tokenId).trim().toLowerCase(),
      amount: parseNonNegativeBigInt(a.amount, `assets[${idx}].amount`),
    })),
    additionalRegisters: out.additionalRegisters || {},
  };
}

/**
 * Consensus-exact `ErgoBoxCandidate.bytesWithNoRef` serializer for digest computation
 * (accepts any positive 64-bit box value, without wallet-level 0.001 ERG dust caps).
 */
export function serializeBoxCandidateBytesWithoutRefForDigest(out) {
  const box = normalizeCandidateForSerializer(out);
  if (box.value <= 0n || box.value > 0x7fffffffffffffffn) {
    throw new RangeError(`Invalid box value for consensus serialization: ${box.value}`);
  }
  if (!Number.isInteger(box.creationHeight) || box.creationHeight < 0 || box.creationHeight > 0x7fffffff) {
    throw new RangeError(`Invalid creationHeight: ${box.creationHeight}`);
  }
  const treeBytes = fromHexStrict(box.ergoTreeHex, "ergoTreeHex");
  if (treeBytes.length === 0) throw new Error("ergoTreeHex must be non-empty");

  const parts = [putULongVlq(box.value), treeBytes, putULongVlq(box.creationHeight)];

  if (!Array.isArray(box.assets) || box.assets.length > 255) {
    throw new RangeError("Too many assets (> 255)");
  }
  parts.push(new Uint8Array([box.assets.length]));
  for (const a of box.assets) {
    const tid = fromHexStrict(a.tokenId, "tokenId");
    if (tid.length !== 32) throw new Error("TokenId must be 32 bytes");
    if (a.amount <= 0n || a.amount > 0x7fffffffffffffffn) {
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
    if (typeof regs[k] !== "string" || regs[k].trim().length === 0) {
      throw new Error(`additionalRegisters.${k} must be a non-empty even hex string`);
    }
    const regBytes = fromHexStrict(regs[k].trim(), `additionalRegisters.${k}`);
    if (regBytes.length === 0) {
      throw new Error(`additionalRegisters.${k} must decode to at least 1 byte`);
    }
    parts.push(regBytes);
  }
  return concatUint8(...parts);
}

/** Compute exact Ergo consensus `ErgoBox.id` (`blake2b256(bytesWithoutRef || txId || vlq(u16(index)))`). */
export function computeErgoBoxIdHex(candidate, transactionIdHex, index) {
  const bwr = serializeBoxCandidateBytesWithoutRefForDigest(candidate);
  const txIdBytes = fromHexStrict(assertBoxIdHex(transactionIdHex, "transactionIdHex"), "transactionIdHex");
  if (!Number.isInteger(index) || index < 0 || index > 0xffff) {
    throw new RangeError(`Box index must be in 0..65535, got ${index}`);
  }
  const idxBytes = putULongVlq(index);
  return pq.toHex(pq.blake2b256(concatUint8(bwr, txIdBytes, idxBytes)));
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
  if (!Number.isInteger(box.index) || box.index < 0 || box.index > 0xffff) {
    throw new RangeError(`vaultInputs[${idx}].index must be an integer in 0..65535 for EIP-12 unsignedTx`);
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

function formatEip12DataInput(item, idx) {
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
    const txId = assertBoxIdHex(item.transactionId, `dataInputs[${idx}].transactionId`);
    if (!Number.isInteger(item.index) || item.index < 0 || item.index > 0xffff) {
      throw new RangeError(`dataInputs[${idx}].index must be an integer in 0..65535`);
    }
    const c = normalizeCandidateForSerializer(item);
    const derivedBoxId = computeErgoBoxIdHex(item, txId, item.index);
    if (derivedBoxId !== boxId) {
      throw new Error(
        `dataInputs[${idx}].boxId (${boxId}) does not match consensus ErgoBox.id (${derivedBoxId}) derived from its EIP-12 fields`
      );
    }
    return {
      boxId,
      transactionId: txId,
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
  const bytes = bytesOrHex instanceof Uint8Array ? bytesOrHex : fromHexStrict(bytesOrHex, "bytes");
  return pq.toHex(txSdk.encodeByteArrayConst(bytes));
}

function validateVaultBatchInputs(vaultInputs, expectedStubHex, height, modeLabel) {
  if (!Array.isArray(vaultInputs) || vaultInputs.length === 0) {
    throw new Error(`${modeLabel}: vaultInputs must be a non-empty array`);
  }
  if (!Number.isInteger(height) || height < 0) {
    throw new Error(`${modeLabel}: height must be a non-negative integer`);
  }
  const seen = new Set();
  for (let i = 0; i < vaultInputs.length; i++) {
    const b = vaultInputs[i];
    const boxId = assertBoxIdHex(b.boxId, `vaultInputs[${i}].boxId`);
    if (seen.has(boxId)) throw new Error(`${modeLabel}: duplicate input boxId ${boxId}`);
    seen.add(boxId);
    const tree = String(b.ergoTreeHex || b.ergoTree || "").trim().toLowerCase();
    if (tree !== expectedStubHex) {
      throw new Error(`${modeLabel}: input[${i}] ergoTree does not match expected 64 B stub vault`);
    }
    if (!Number.isInteger(b.creationHeight) || b.creationHeight < 0 || b.creationHeight > height) {
      throw new Error(`${modeLabel}: input[${i}] invalid creationHeight ${b.creationHeight} at height ${height}`);
    }
  }
  if (vaultInputs.length >= 2) {
    const age0 = height - vaultInputs[0].creationHeight;
    if (age0 >= CONSENSUS_STORAGE_PERIOD) {
      throw new Error(
        `${modeLabel}: INPUTS(0) age (${age0}) >= ${CONSENSUS_STORAGE_PERIOD}; Mode 2 delegation requires non-expired INPUTS(0). Sort the youngest box first.`
      );
    }
  }
}

function validateSpendOutputsAndConservation(
  vaultInputs,
  outputs,
  expectedStubHex,
  height,
  modeLabel,
  {
    allowTokenBurn = [],
    maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
    requireFeeOutput = true,
    minFeeNano = MIN_FEE_BOX_VALUE_NANO,
    allowExternalFunding = false,
  } = {}
) {
  if (!Array.isArray(outputs) || outputs.length === 0) {
    throw new Error(`${modeLabel}: outputs must be a non-empty array`);
  }
  const allowBurnSet = new Set(allowTokenBurn.map((t) => assertBoxIdHex(t, "allowTokenBurn[]")));
  const minFee = parseNonNegativeBigInt(minFeeNano, "minFeeNano");
  const firstInputId = assertBoxIdHex(vaultInputs[0].boxId, "vaultInputs[0].boxId");

  let maxInputCreationHeight = 0;
  let inErg = 0n;
  const inTokens = new Map();
  for (let i = 0; i < vaultInputs.length; i++) {
    const c = normalizeCandidateForSerializer(vaultInputs[i]);
    if (c.creationHeight > maxInputCreationHeight) maxInputCreationHeight = c.creationHeight;
    inErg += c.value;
    for (const a of c.assets) {
      inTokens.set(a.tokenId, (inTokens.get(a.tokenId) || 0n) + a.amount);
    }
  }

  let outErg = 0n;
  const outTokens = new Map();
  let hasCanonicalFee = false;

  for (let i = 0; i < outputs.length; i++) {
    const c = normalizeCandidateForSerializer(outputs[i]);
    const bwr = serializeBoxCandidateBytesWithoutRefForDigest(outputs[i]);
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
    }
    if (c.ergoTreeHex === expectedStubHex && Number.isFinite(maxOwnStubOutputBytes)) {
      const fullBoxBytes = bwr.length + 34; // 32 B txId + worst-case 2 B VLQ output index
      if (fullBoxBytes > maxOwnStubOutputBytes) {
        throw new Error(
          `${modeLabel}: output[${i}] to own 64 B stub is ${fullBoxBytes} B (bwr=${bwr.length} B + 34 B ref), exceeding maxOwnStubOutputBytes (${maxOwnStubOutputBytes} B, ergo#2251 safety cap)`
        );
      }
    }
    outErg += c.value;
    for (const a of c.assets) {
      outTokens.set(a.tokenId, (outTokens.get(a.tokenId) || 0n) + a.amount);
    }
  }

  if (requireFeeOutput && !hasCanonicalFee) {
    throw new Error(
      `${modeLabel}: missing canonical token-free miner fee output (>= ${minFee} nanoERG)`
    );
  }
  if (!allowExternalFunding && outErg !== inErg) {
    throw new Error(
      `${modeLabel}: ERG conservation mismatch (inputs=${inErg} nanoERG, outputs=${outErg} nanoERG)`
    );
  }
  for (const [tid, inAmt] of inTokens.entries()) {
    const outAmt = outTokens.get(tid) || 0n;
    if (outAmt < inAmt && !allowBurnSet.has(tid)) {
      throw new Error(
        `${modeLabel}: silent token burn blocked for tokenId ${tid} (in=${inAmt}, out=${outAmt}); pass allowTokenBurn: ["${tid}"] to opt in`
      );
    }
    if (!allowExternalFunding && outAmt > inAmt) {
      throw new Error(`${modeLabel}: output token ${tid} (${outAmt}) exceeds input supply (${inAmt})`);
    }
  }
  if (!allowExternalFunding) {
    for (const [tid] of outTokens.entries()) {
      if (!inTokens.has(tid) && tid !== firstInputId) {
        throw new Error(`${modeLabel}: unexpected output tokenId ${tid} absent from vaultInputs`);
      }
    }
  }
}

/**
 * Build and sign a `StatelessSlhDsaPureVault` (EIP-0055 Scheme 2, 64 B stub) transaction
 * supporting 1-UTXO Mode 0 or multi-UTXO Mode 0 + Mode 2 batch consolidation (`0 B` Schnorr on all inputs).
 *
 * Enforces fail-closed ERG/token conservation, canonical miner fee floor, monotonic output
 * `creationHeight`, `ergo#2251` `<= 858 B` own-stub box cap, and post-sign SLH-DSA verification.
 */
export function buildStatelessSlhDsaPureSpendTx({
  seed48,
  network = "mainnet",
  height,
  vaultInputs,
  dataInputs = [],
  outputs,
  deterministic = false,
  optRand,
  amountFormat = "number",
  allowTokenBurn = [],
  maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
  requireFeeOutput = true,
  minFeeNano = MIN_FEE_BOX_VALUE_NANO,
  allowExternalFunding = false,
}) {
  const kp = keygenSlhDsaSha2_128s(seed48);
  const astHex = buildStatelessSlhDsaPureAstHex(kp.publicKeyHex, network);
  const astHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  validateVaultBatchInputs(vaultInputs, stubHex, height, "PureMode0");
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "PureMode0", {
    allowTokenBurn,
    maxOwnStubOutputBytes,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
  });

  const inputIds = vaultInputs.map((b) => assertBoxIdHex(b.boxId, "boxId"));
  const dataIds = dataInputs.map((b, i) => assertBoxIdHex(typeof b === "string" ? b : b.boxId, `dataInputs[${i}]`));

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

  const inputs = inputIds.map((boxId, idx) => ({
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
  }));

  return {
    vaultKind: "pure",
    schemeId: 2,
    templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID,
    network,
    mode: 0,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: false,
    tx: {
      inputs,
      dataInputs: dataIds.map((boxId) => ({ boxId })),
      outputs: outputs.map((o) => formatNodeOutput(o, amountFormat)),
    },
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
export function buildStatelessSlhDsaHybridMode0Tx({
  primarySeed48,
  classicalPkHex,
  escapePqPkHashHex,
  network = "mainnet",
  height,
  vaultInputs,
  dataInputs = [],
  outputs,
  deterministic = false,
  optRand,
  allowTokenBurn = [],
  maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
  requireFeeOutput = true,
  minFeeNano = MIN_FEE_BOX_VALUE_NANO,
  allowExternalFunding = false,
}) {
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

  validateVaultBatchInputs(vaultInputs, stubHex, height, "HybridMode0");
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "HybridMode0", {
    allowTokenBurn,
    maxOwnStubOutputBytes,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
  });

  // Validate all EIP-12 inputs and dataInputs (including consensus ErgoBox.id recomputation) BEFORE computing SLH-DSA signature
  const preValidatedInputs = vaultInputs.map((box, idx) => formatEip12InputBox(box, {}, idx));
  const formattedDataInputs = dataInputs.map((d, i) => formatEip12DataInput(d, i));

  const inputIds = preValidatedInputs.map((b) => b.boxId);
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

  const unsignedInputs = preValidatedInputs.map((inp, idx) => ({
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
  }));

  return {
    vaultKind: "hybrid",
    schemeId: 101,
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    network,
    mode: 0,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    classicalPkHex: classicalPkHex.toLowerCase(),
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: true,
    unsignedTx: {
      inputs: unsignedInputs,
      dataInputs: formattedDataInputs,
      outputs: outputs.map((o) => formatNodeOutput(o, "string")),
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
export function buildStatelessSlhDsaHybridEscapeTx({
  escapeColdSeed48,
  classicalPkHex,
  primaryPqPkHex,
  escapeKeyCustody,
  network = "mainnet",
  height,
  vaultInputs,
  dataInputs = [],
  outputs,
  deterministic = false,
  optRand,
  amountFormat = "number",
  allowTokenBurn = [],
  maxOwnStubOutputBytes = DEFAULT_MAX_OWN_STUB_BOX_BYTES,
  requireFeeOutput = true,
  minFeeNano = MIN_FEE_BOX_VALUE_NANO,
  allowExternalFunding = false,
}) {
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

  validateVaultBatchInputs(vaultInputs, stubHex, height, "HybridMode1");
  validateSpendOutputsAndConservation(vaultInputs, outputs, stubHex, height, "HybridMode1", {
    allowTokenBurn,
    maxOwnStubOutputBytes,
    requireFeeOutput,
    minFeeNano,
    allowExternalFunding,
  });

  const inputIds = vaultInputs.map((b) => assertBoxIdHex(b.boxId, "boxId"));
  const dataIds = dataInputs.map((b, i) => assertBoxIdHex(typeof b === "string" ? b : b.boxId, `dataInputs[${i}]`));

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

  const inputs = inputIds.map((boxId, idx) => ({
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
  }));

  return {
    vaultKind: "hybrid",
    schemeId: 101,
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    network,
    mode: 1,
    p2sAddress: encodeP2SAddress(stubHex, network),
    stubErgoTreeHex: stubHex,
    verifierAstHashHex: astHashHex,
    escapeColdPkHex: escKp.publicKeyHex,
    escapePqPkHashHex,
    txDigestHex: Buffer.from(txDigest).toString("hex"),
    signatureHex: Buffer.from(sig).toString("hex"),
    requiresSchnorrCoSign: false,
    tx: {
      inputs,
      dataInputs: dataIds.map((boxId) => ({ boxId })),
      outputs: outputs.map((o) => formatNodeOutput(o, amountFormat)),
    },
  };
}

/**
 * Build a Mode 3 solo 3-year storage-rent refresh transaction (`0 B` Schnorr, zero SLH-DSA signature)
 * for either `StatelessSlhDsaPureVault` or `StatelessSlhDsaHybridVault`.
 *
 * Enforces every consensus Mode 3 invariant fail-closed before emitting the transaction:
 *   - `INPUTS.size == 1`, `age >= 788,400`, `fee == 0` or `fee in [1,000,000, 2,000,000]`,
 *   - `succ.value >= 2,000,000`, `verifierAstBytesHex` length & domain-tag match `(vaultKind, network)`,
 *   - exact script and token preservation, empty `R4..R9`, canonical token-free miner fee output,
 *   - `succ.bytesWithoutRef.length <= self.bytesWithoutRef.length + 1`.
 */
export function buildStatelessSlhDsaRentRefreshTx({
  vaultKind,
  network = "mainnet",
  height,
  vaultBox,
  verifierAstBytesHex,
  feeNano = 1_000_000n,
  amountFormat = "number",
}) {
  const expectedDomainBytes = resolveVaultDomainBytes(vaultKind, network);
  if (!Number.isInteger(height) || height < 0) {
    throw new Error(`Invalid height: ${height}`);
  }
  const astBytes = fromHexStrict(verifierAstBytesHex, "verifierAstBytesHex");
  const expectedAstLen = vaultKind === "pure" ? 1660 : 1799;
  if (astBytes.length !== expectedAstLen) {
    throw new Error(
      `Mode 3 verifierAstBytesHex length (${astBytes.length} B) does not match ${vaultKind} template (${expectedAstLen} B)`
    );
  }
  if (!Buffer.from(astBytes).includes(expectedDomainBytes)) {
    throw new Error(
      `Mode 3 verifierAstBytesHex does not contain expected ${vaultKind}/${network} domain tag (${expectedDomainBytes.toString("ascii")})`
    );
  }
  const astHashHex = pq.toHex(pq.blake2b256(astBytes));
  const stubHex = buildStubErgoTreeHex(astHashHex, VERIFIER_VAR_ID);

  const boxId = assertBoxIdHex(vaultBox.boxId, "vaultBox.boxId");
  const boxTree = String(vaultBox.ergoTreeHex || vaultBox.ergoTree || "").trim().toLowerCase();
  if (boxTree !== stubHex) {
    throw new Error("vaultBox.ergoTree does not match 64 B stub derived from verifierAstBytesHex");
  }
  if (!Number.isInteger(vaultBox.creationHeight) || vaultBox.creationHeight < 0 || vaultBox.creationHeight > height) {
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

  const assets = (vaultBox.assets || []).map((a, idx) => ({
    tokenId: String(a.tokenId).trim().toLowerCase(),
    amount: parseNonNegativeBigInt(a.amount, `vaultBox.assets[${idx}].amount`),
  }));
  const inCandidate = {
    value: inVal,
    ergoTreeHex: stubHex,
    creationHeight: vaultBox.creationHeight,
    assets,
    additionalRegisters: vaultBox.additionalRegisters || {},
  };
  const succCandidate = {
    value: succVal,
    ergoTreeHex: stubHex,
    creationHeight: height,
    assets,
    additionalRegisters: {},
  };
  const inBytesLen = serializeBoxCandidateBytesWithoutRefForDigest(inCandidate).length;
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
