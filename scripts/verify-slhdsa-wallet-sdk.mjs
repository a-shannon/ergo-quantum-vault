#!/usr/bin/env node
/**
 * End-to-end verification suite for `scripts/ergo-pq-slhdsa-wallet.mjs`:
 *   1. Official NIST FIPS 205 ACVP `SLH-DSA-SHA2-128s` Pure Mode `sigVer` vectors (`4/4` cases),
 *      plus optional independent OpenSSL 3.5+ keygen/sign/verify differential when supported.
 *   2. Bit-exact parity against Scala-exported `docs/slhdsa-spend-vectors-v1.json` (`8/8` positive
 *      cases: `6/6` signature-bearing + `2/2` Mode 3 rent refresh, including `index = 128` 2-byte
 *      VLQ `box.id`, `dataInputs` + `R4`, `digestMode`, full `extensionsHex`, and `sigB64`).
 *   3. Fail-closed wallet builder & digest-serializer unit guards (sub-0.001 ERG consensus digest
 *      serialization, `> 2^53` number guard & lossless string serialization, EIP-12 full unsigned
 *      input envelope, ERG/token conservation & explicit `allowTokenBurn`, canonical fee floor,
 *      `ergo#2251` `<= 858 B` own-stub cap, monotonic output heights, `R4: ""` rejection, `digestMode`
 *      restriction `{0, 1}`, malformed hex `verifySlhDsaSha2_128s -> false`, empty `""` msg support,
 *      Mode 3 `1`-nanoERG fee & wrong-network AST rejection, 5 signature bit-flips, and zero secret
 *      fields including `leafHex`/`leaf`/`secretHex`), plus builder and verifier hardening guards: consensus
 *      `ErgoBox.id` recomputation rejecting an indexer that hides a token behind a genuine `boxId`
 *      (Pure Mode 0, Hybrid Mode 0, Hybrid Mode 1, Mode 3, full dataInputs), default `maxFeeNano` cap,
 *      strict `maxOwnStubOutputBytes` / `minAnchorRemainingBlocks` parsing, default signer
 *      self-verification, conservative fee estimation, EIP-12 co-sign extension parity, and offline
 *      `verifyStatelessSlhDsaTx` verification (incl. real upstream sigma-rust Hybrid Mode 0 bundles),
 *      strict single canonical Sigma constant per `R4..R9` register (trailing bytes, truncated payloads
 *      and unsupported types rejected), `allowOversizedStub` opt-in above `858 B`, verifier rejection of
 *      outputs below the max input `creationHeight`, and strict-boolean `allowExternalFunding` that
 *      never under-conserves vault ERG.
 *   4. Test-only FIPS 205 `mod 15` workload and SHA-256 compression oracle (`10/10` fixtures): closed-form
 *      `steps(c) = 45 + 15 * ((c >>> 4) + (c >>> 8))` over all `481` WOTS+ checksums, exact per-layer checksum
 *      reconstruction and SHA-256 call counts on all `4` ACVP and `6` SLH-DSA-bearing spend vectors, and exact
 *      midstate compression counts (`292,352` keygen, `2,218,488` 32-byte core sign) from an isolated reference
 *      that must match the SDK public key and deterministic signature bytes.
 *   5. Optional `--emit-bundle <path>` emitting a 6-case JSON transaction bundle (`5` accept + `1` reject)
 *      for direct consensus verification by Scala `SigmaPropVerifier` (`sbt "run verify-js-slhdsa-tx <path>"`).
 *
 * Usage:
 *   node scripts/verify-slhdsa-wallet-sdk.mjs [--emit-bundle <path>]
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import * as ruleBModule from "./ergo-pq-rule-b.mjs";
import * as slhDsaWalletModule from "./ergo-pq-slhdsa-wallet.mjs";
import {
  bip39Seed,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaPureAstHex,
  deriveScheme101SlhDsaColdEscape,
  deriveScheme101SlhDsaPrimary,
  deriveScheme2SlhDsaSha2_128s,
} from "./ergo-pq-rule-b.mjs";
import {
  CONSENSUS_STORAGE_PERIOD,
  DEFAULT_MAX_FEE_NANO,
  DEFAULT_MAX_OWN_STUB_BOX_BYTES,
  DEFAULT_STORAGE_RENT_REFRESH_AGE,
  HYBRID_DOMAIN_MAINNET,
  MINER_FEE_ERGO_TREE_HEX,
  PURE_DOMAIN_MAINNET,
  RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS,
  assertEip12CosignExtensionParity,
  buildStatelessSlhDsaHybridEscapeTx,
  buildStatelessSlhDsaHybridMode0Tx,
  buildStatelessSlhDsaPureSpendTx,
  buildStatelessSlhDsaRentRefreshTx,
  computeErgoBoxIdHex,
  computeStatelessSlhDsaTxDigest,
  estimateStatelessSlhDsaFee,
  keygenSlhDsaSha2_128s,
  serializeBoxCandidateBytesWithoutRefForDigest,
  signSlhDsaSha2_128s,
  verifySlhDsaSha2_128s,
  verifyStatelessSlhDsaTx,
} from "./ergo-pq-slhdsa-wallet.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const pq = require(path.join(repoRoot, "docs/ergo-pq-blake2b.js"));

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function assertNoSecretFields(obj, label) {
  const forbidden = new Set([
    "seed48",
    "seed48Hex",
    "skSeed",
    "skSeedHex",
    "skPrf",
    "skPrfHex",
    "bip39SeedHex",
    "leafHex",
    "leafHexes",
    "leaf",
    "secretHex",
    "vaultSeedHex",
    "chainCode",
    "chainCodeHex",
  ]);
  const seen = new Set();
  function walk(x, pathStr) {
    if (!x || typeof x !== "object" || seen.has(x)) return;
    seen.add(x);
    if (Array.isArray(x)) {
      for (let i = 0; i < x.length; i++) walk(x[i], `${pathStr}[${i}]`);
      return;
    }
    for (const [k, v] of Object.entries(x)) {
      if (forbidden.has(k)) {
        throw new Error(`${label}: forbidden secret field leaked at ${pathStr}.${k}`);
      }
      walk(v, `${pathStr}.${k}`);
    }
  }
  walk(obj, label);
}

function makeBox(value, ergoTreeHex, creationHeight, label, assets = [], index = 0, additionalRegisters = {}) {
  const txIdHex = pq.toHex(pq.blake2b256(Buffer.from(label, "ascii")));
  const cand = {
    value,
    ergoTree: ergoTreeHex,
    creationHeight,
    assets,
    additionalRegisters,
  };
  const boxId = computeErgoBoxIdHex(cand, txIdHex, index);
  return {
    boxId,
    transactionId: txIdHex,
    index,
    ...cand,
  };
}

// Optional independent OpenSSL 3.5+ differential check (RFC 9909 SPKI OID 2.16.840.1.101.3.4.3.20 = SLH-DSA-SHA2-128s, no NULL parameters)
function runOptionalOpenSslDifferential(kp) {
  let pair;
  try {
    pair = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
  } catch {
    return "skipped-openssl-slhdsa-unsupported";
  }
  // Once OpenSSL 3.5+ SLH-DSA support is detected, any SPKI import or verification failure MUST fail hard.
  const spkiPrefix = Buffer.from("3030300b0609608648016503040314032100", "hex");
  const spkiDer = Buffer.concat([spkiPrefix, Buffer.from(kp.pkBytes)]);
  const pubKey = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });

  const msgDet = Buffer.from("ergo-pq-openssl-differential-det", "utf8");
  const msgHedged = Buffer.from("ergo-pq-openssl-differential-hedged", "utf8");
  const sigDet = signSlhDsaSha2_128s(kp, msgDet, { deterministic: true });
  const sigHedged = signSlhDsaSha2_128s(kp, msgHedged, { deterministic: false });
  assert.equal(crypto.verify(null, msgDet, pubKey, Buffer.from(sigDet)), true, "OpenSSL failed to verify JS deterministic SLH-DSA sig");
  assert.equal(crypto.verify(null, msgHedged, pubKey, Buffer.from(sigHedged)), true, "OpenSSL failed to verify JS hedged SLH-DSA sig");
  const badJsSig = Buffer.from(sigDet);
  badJsSig[0] ^= 0x01;
  assert.equal(crypto.verify(null, msgDet, pubKey, badJsSig), false, "OpenSSL accepted tampered JS SLH-DSA sig");

  // OpenSSL keygen -> OpenSSL sign -> JS verify (positive + tampered negative)
  const rawPub = pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const osslSig = crypto.sign(null, msgDet, pair.privateKey);
  assert.equal(verifySlhDsaSha2_128s(Uint8Array.from(rawPub), Uint8Array.from(msgDet), Uint8Array.from(osslSig)), true, "JS failed to verify OpenSSL SLH-DSA sig");
  const badOsslSig = Uint8Array.from(osslSig);
  badOsslSig[0] ^= 0x01;
  assert.equal(verifySlhDsaSha2_128s(Uint8Array.from(rawPub), Uint8Array.from(msgDet), badOsslSig), false, "JS accepted tampered OpenSSL SLH-DSA sig");
  return "PASS";
}

// --- Test-only FIPS 205 `mod 15` workload and SHA-256 compression oracle ---
// Self-contained SLH-DSA-SHA2-128s reference (own FIPS 180-4 compression, own ADRSc layout) with
// isolated counters. It never touches the SDK internals: the SDK is only used as a black-box
// differential (public key and deterministic signature bytes must match exactly).
const ORACLE_SHA256_K = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const ORACLE_SHA256_IV = Uint32Array.from([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const ORACLE_ADRS = { WOTS_HASH: 0, WOTS_PK: 1, TREE: 2, FORS_TREE: 3, FORS_ROOTS: 4, WOTS_PRF: 5, FORS_PRF: 6 };

function makeOracleCounter() {
  return { compressions: 0, calls: 0, tweaks: 0 };
}

function oracleCompress(ctr, st, buf, off, w) {
  ctr.compressions += 1;
  for (let i = 0; i < 16; i++) {
    const o = off + 4 * i;
    w[i] = ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const a = w[i - 15];
    const b = w[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }
  let [a, b, c, d, e, f, g, h] = st;
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) +
      ((e & f) ^ (~e & g)) + ORACLE_SHA256_K[i] + w[i]) >>> 0;
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) +
      ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
    h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  st[0] = (st[0] + a) >>> 0; st[1] = (st[1] + b) >>> 0; st[2] = (st[2] + c) >>> 0; st[3] = (st[3] + d) >>> 0;
  st[4] = (st[4] + e) >>> 0; st[5] = (st[5] + f) >>> 0; st[6] = (st[6] + g) >>> 0; st[7] = (st[7] + h) >>> 0;
}

/** Pad `msg` (whose first `prefixBytes` were already absorbed into `st`) and finish SHA-256. */
function oracleFinish(ctr, st, msg, prefixBytes) {
  const total = prefixBytes + msg.length;
  const blocks = Math.ceil((msg.length + 9) / 64);
  const buf = new Uint8Array(blocks * 64);
  buf.set(msg, 0);
  buf[msg.length] = 0x80;
  const bits = BigInt(total) * 8n;
  for (let i = 0; i < 8; i++) buf[buf.length - 1 - i] = Number((bits >> BigInt(8 * i)) & 0xffn);
  const w = new Uint32Array(64);
  for (let off = 0; off < buf.length; off += 64) oracleCompress(ctr, st, buf, off, w);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[4 * i] = st[i] >>> 24; out[4 * i + 1] = (st[i] >>> 16) & 0xff; out[4 * i + 2] = (st[i] >>> 8) & 0xff; out[4 * i + 3] = st[i] & 0xff;
  }
  return out;
}

function oracleSha256(ctr, ...parts) {
  ctr.calls += 1;
  return oracleFinish(ctr, Uint32Array.from(ORACLE_SHA256_IV), Buffer.concat(parts.map((p) => Buffer.from(p))), 0);
}

function oracleHmacSha256(ctr, key16, ...parts) {
  const k = new Uint8Array(64);
  k.set(key16, 0);
  const ipad = k.map((x) => x ^ 0x36);
  const opad = k.map((x) => x ^ 0x5c);
  return oracleSha256(ctr, opad, oracleSha256(ctr, ipad, ...parts));
}

/** FIPS 205 Sec. 11.2.1 SHA2 tweakable hash with a once-per-key `PK.seed || 0^48` midstate. */
function makeOracleTweaker(ctr, pkSeed16) {
  const mid = Uint32Array.from(ORACLE_SHA256_IV);
  const first = new Uint8Array(64);
  first.set(pkSeed16, 0);
  oracleCompress(ctr, mid, first, 0, new Uint32Array(64));
  return function tweak(adrs22, ...bodies) {
    ctr.calls += 1;
    ctr.tweaks += 1;
    return oracleFinish(ctr, Uint32Array.from(mid), Buffer.concat([Buffer.from(adrs22), ...bodies.map((b) => Buffer.from(b))]), 64).subarray(0, 16);
  };
}

function oracleAdrs(layer, tree, type, keyPair, word2, word3) {
  const a = Buffer.alloc(22);
  a[0] = layer;
  a.writeBigUInt64BE(BigInt(tree), 1);
  a[9] = type;
  a.writeUInt32BE(keyPair >>> 0, 10);
  a.writeUInt32BE(word2 >>> 0, 14);
  a.writeUInt32BE(word3 >>> 0, 18);
  return a;
}

/** FIPS 205 Alg. 4 `base_2^b`. */
function oracleBase2b(x, b, outLen) {
  const out = [];
  let inIdx = 0;
  let bits = 0;
  let total = 0;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | x[inIdx++];
      bits += 8;
    }
    bits -= b;
    out.push((total >>> bits) & ((1 << b) - 1));
    total &= (1 << bits) - 1;
  }
  return out;
}

/** WOTS+ digits for a 16-byte message: returns the 35 digits and the checksum `c = sum(15 - d_i)`. */
function oracleWotsDigits(msg16) {
  const d = oracleBase2b(msg16, 4, 32);
  const c = d.reduce((acc, v) => acc + (15 - v), 0);
  const csumBytes = Uint8Array.of(((c << 4) >>> 8) & 0xff, (c << 4) & 0xff);
  return { digits: d.concat(oracleBase2b(csumBytes, 4, 3)), c };
}

function oracleMsgPrime(ctx, msg) {
  return Buffer.concat([Buffer.from([0x00, ctx.length]), Buffer.from(ctx), Buffer.from(msg)]);
}

function oracleHmsg(ctr, r16, pk32, mPrime) {
  const inner = oracleSha256(ctr, r16, pk32.subarray(0, 16), pk32.subarray(16, 32), mPrime);
  const md = oracleSha256(ctr, r16, pk32.subarray(0, 16), inner, Uint8Array.of(0, 0, 0, 0)).subarray(0, 30);
  let tree = 0n;
  for (let i = 21; i < 28; i++) tree = (tree << 8n) | BigInt(md[i]);
  tree &= (1n << 54n) - 1n;
  const leaf = ((md[28] << 8) | md[29]) & 0x1ff;
  return { forsIdx: oracleBase2b(md.subarray(0, 21), 12, 14), tree, leaf };
}

/** Independent FIPS 205 Pure verification; returns the verdict, the 7 layer checksums and the call counters. */
function oracleVerify(pk32, ctx, msg, sig) {
  const ctr = makeOracleCounter();
  const tweak = makeOracleTweaker(ctr, pk32.subarray(0, 16));
  const r = sig.subarray(0, 16);
  const { forsIdx, tree, leaf } = oracleHmsg(ctr, r, pk32, oracleMsgPrime(ctx, msg));
  let pos = 16;
  const roots = [];
  for (let i = 0; i < 14; i++) {
    const idx = i * 4096 + forsIdx[i];
    let node = tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_TREE, leaf, 0, idx), sig.subarray(pos, pos + 16));
    pos += 16;
    for (let j = 0; j < 12; j++) {
      const auth = sig.subarray(pos, pos + 16);
      pos += 16;
      const a = oracleAdrs(0, tree, ORACLE_ADRS.FORS_TREE, leaf, j + 1, idx >>> (j + 1));
      node = ((forsIdx[i] >>> j) & 1) === 0 ? tweak(a, node, auth) : tweak(a, auth, node);
    }
    roots.push(node);
  }
  let node = tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_ROOTS, leaf, 0, 0), ...roots);
  const checksums = [];
  let curTree = tree;
  let curLeaf = leaf;
  for (let layer = 0; layer < 7; layer++) {
    const { digits, c } = oracleWotsDigits(node);
    checksums.push(c);
    const ends = [];
    for (let ch = 0; ch < 35; ch++) {
      let t = sig.subarray(pos + 16 * ch, pos + 16 * (ch + 1));
      for (let s = digits[ch]; s < 15; s++) t = tweak(oracleAdrs(layer, curTree, ORACLE_ADRS.WOTS_HASH, curLeaf, ch, s), t);
      ends.push(t);
    }
    pos += 35 * 16;
    node = tweak(oracleAdrs(layer, curTree, ORACLE_ADRS.WOTS_PK, curLeaf, 0, 0), ...ends);
    for (let k = 0; k < 9; k++) {
      const auth = sig.subarray(pos, pos + 16);
      pos += 16;
      const a = oracleAdrs(layer, curTree, ORACLE_ADRS.TREE, 0, k + 1, curLeaf >>> (k + 1));
      node = ((curLeaf >>> k) & 1) === 0 ? tweak(a, node, auth) : tweak(a, auth, node);
    }
    curLeaf = Number(curTree & 0x1ffn);
    curTree >>= 9n;
  }
  assert.equal(pos, 7856, "oracle verifier consumed a non-canonical signature length");
  return { ok: Buffer.from(node).equals(Buffer.from(pk32.subarray(16, 32))), checksums, ctr };
}

function oracleWotsChainEnd(tweak, skSeed, layer, tree, kp, ch, stop) {
  let t = tweak(oracleAdrs(layer, tree, ORACLE_ADRS.WOTS_PRF, kp, ch, 0), skSeed);
  const at = [t];
  for (let s = 0; s < stop; s++) {
    t = tweak(oracleAdrs(layer, tree, ORACLE_ADRS.WOTS_HASH, kp, ch, s), t);
    at.push(t);
  }
  return at;
}

/** XMSS tree over all 512 leaves of (layer, tree); optionally signs `msg16` with leaf `sigLeaf`. */
function oracleXmss(tweak, skSeed, layer, tree, sigLeaf, msg16) {
  const digits = msg16 ? oracleWotsDigits(msg16).digits : null;
  let level = [];
  const sigParts = [];
  for (let kp = 0; kp < 512; kp++) {
    const ends = [];
    for (let ch = 0; ch < 35; ch++) {
      const chain = oracleWotsChainEnd(tweak, skSeed, layer, tree, kp, ch, 15);
      if (digits && kp === sigLeaf) sigParts.push(chain[digits[ch]]);
      ends.push(chain[15]);
    }
    level.push(tweak(oracleAdrs(layer, tree, ORACLE_ADRS.WOTS_PK, kp, 0, 0), ...ends));
  }
  const auth = [];
  let idx = sigLeaf;
  for (let h = 1; h <= 9; h++) {
    auth.push(level[idx ^ 1]);
    const next = [];
    for (let j = 0; j < level.length / 2; j++) next.push(tweak(oracleAdrs(layer, tree, ORACLE_ADRS.TREE, 0, h, j), level[2 * j], level[2 * j + 1]));
    level = next;
    idx >>>= 1;
  }
  return { root: level[0], sig: Buffer.concat([...sigParts, ...auth].map((x) => Buffer.from(x))) };
}

function oracleKeygen(seed48) {
  const ctr = makeOracleCounter();
  const s = Buffer.from(seed48);
  const tweak = makeOracleTweaker(ctr, s.subarray(32, 48));
  const { root } = oracleXmss(tweak, s.subarray(0, 16), 6, 0n, 0, null);
  return { pk: Buffer.concat([s.subarray(32, 48), Buffer.from(root)]), ctr };
}

/** Deterministic (`optRand = PK.seed`) FIPS 205 Pure signing with an empty context. */
function oracleSign(seed48, pk32, msg) {
  const ctr = makeOracleCounter();
  const s = Buffer.from(seed48);
  const skSeed = s.subarray(0, 16);
  const skPrf = s.subarray(16, 32);
  const pkSeed = s.subarray(32, 48);
  const mPrime = oracleMsgPrime(new Uint8Array(0), msg);
  const r = oracleHmacSha256(ctr, skPrf, pkSeed, mPrime).subarray(0, 16);
  const { forsIdx, tree, leaf } = oracleHmsg(ctr, r, pk32, mPrime);
  const tweak = makeOracleTweaker(ctr, pkSeed);
  const parts = [r];
  const roots = [];
  for (let i = 0; i < 14; i++) {
    let level = [];
    for (let j = 0; j < 4096; j++) {
      const sk = tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_PRF, leaf, 0, i * 4096 + j), skSeed);
      if (j === forsIdx[i]) parts.push(sk);
      level.push(tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_TREE, leaf, 0, i * 4096 + j), sk));
    }
    let idx = forsIdx[i];
    for (let h = 1; h <= 12; h++) {
      parts.push(level[idx ^ 1]);
      const next = [];
      const base = (i * 4096) >>> h;
      for (let j = 0; j < level.length / 2; j++) next.push(tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_TREE, leaf, h, base + j), level[2 * j], level[2 * j + 1]));
      level = next;
      idx >>>= 1;
    }
    roots.push(level[0]);
  }
  let node = tweak(oracleAdrs(0, tree, ORACLE_ADRS.FORS_ROOTS, leaf, 0, 0), ...roots);
  let curTree = tree;
  let curLeaf = leaf;
  for (let layer = 0; layer < 7; layer++) {
    const x = oracleXmss(tweak, skSeed, layer, curTree, curLeaf, node);
    parts.push(x.sig);
    node = x.root;
    curLeaf = Number(curTree & 0x1ffn);
    curTree >>= 9n;
  }
  assert.ok(Buffer.from(node).equals(Buffer.from(pk32.subarray(16, 32))), "oracle signer hypertree root mismatch");
  return { sig: Buffer.concat(parts.map((p) => Buffer.from(p))), ctr };
}

/** Checks 1-3 of the `mod 15` workload oracle; returns the number of fixtures closed (expected 10). */
function runFips205Mod15Oracle({ acvp, spendRecords, signerKp, signMsg32 }) {
  // (1) Closed-form workload over every WOTS+ checksum c in 0..480 (len1 = 32 digits of 4 bits)
  const steps = (c) => 45 + 15 * ((c >>> 4) + (c >>> 8));
  const perLayer = new Map();
  for (let c = 0; c <= 480; c++) {
    const digitSum = (c >>> 8) + ((c >>> 4) & 0xf) + (c & 0xf);
    assert.equal(steps(c), c + 45 - digitSum, `steps(${c}) closed form`);
    perLayer.set(steps(c), (perLayer.get(steps(c)) || []).concat([c]));
  }
  assert.equal(perLayer.size, 31, "31 distinct per-layer verification chain-step values");
  assert.equal(perLayer.has(285), false, "285 per-layer steps are impossible");
  assert.deepEqual(perLayer.get(510), [480], "510 per-layer steps occur only for c = 480");
  for (const v of perLayer.keys()) assert.equal(v % 15, 0);
  const FIXED_TWEAKS = 14 * (1 + 12) + 1 + 7 * (1 + 9); // FORS leaves + auth + roots, then per layer T_len + 9 auth
  assert.equal(FIXED_TWEAKS, 253);
  let sums = new Set([0]);
  for (let layer = 0; layer < 7; layer++) {
    const next = new Set();
    for (const acc of sums) for (const v of perLayer.keys()) next.add(acc + v);
    sums = next;
  }
  const totals = [...sums].map((x) => x + FIXED_TWEAKS).sort((a, b) => a - b);
  assert.equal(totals.length, 218, "7-layer sumset has 218 distinct tweakable-hash totals");
  assert.equal(totals[0], 568);
  assert.equal(totals[totals.length - 1], 3823);
  assert.ok(totals.every((t) => t % 15 === 13), "every verification tweakable-hash total is 13 mod 15");
  assert.ok(totals.every((t) => (t + 2) % 15 === 0 && t + 2 >= 570 && t + 2 <= 3825), "SHA-256 calls 570..3825 are 0 mod 15");

  // (2) Reconstruct c_0..c_6 and count actual SHA-256 calls on all 10 SLH-DSA-bearing fixtures.
  // The workload is the one the SDK boolean verifier executes: Pure mode with an empty context, so
  // M' = 0x00 || 0x00 || M even for the context-bearing ACVP tcId 258 (which the SDK must reject).
  const expectedAcvpTweaks = { 258: 2188, 266: 2128, 159: 2143, 471: 2158 };
  // Full FIPS 205 control with the vector's own context: tcId 258 verifies and its workload changes.
  const expectedAcvpContextTweaks = { 258: 2068 };
  const expectedSpendTweaks = {
    "pure-mode0-single": 2008,
    "pure-mode0-datainput-and-r4": 2098,
    "pure-mode2-multitoken-batch": 1978,
    "hybrid-mode0-dual": 2218,
    "hybrid-mode1-cold-escape": 2113,
    "hybrid-mode2-cold-batch": 2278,
  };
  const fixtures = [
    ...acvp.cases.map((tc) => ({
      label: `acvp-${tc.tcId}`,
      pk: Buffer.from(tc.pk, "hex"),
      ctx: Buffer.alloc(0),
      msg: Buffer.from(tc.message, "hex"),
      sig: Buffer.from(tc.signature, "hex"),
      expectOk: tc.testPassed && tc.context.length === 0,
      expectTweak: expectedAcvpTweaks[tc.tcId],
    })),
    ...spendRecords.map((s) => ({
      label: s.id,
      pk: Buffer.from(s.pk),
      ctx: Buffer.alloc(0),
      msg: Buffer.from(s.msg),
      sig: Buffer.from(s.sig),
      expectOk: true,
      expectTweak: expectedSpendTweaks[s.id],
    })),
  ];
  assert.equal(fixtures.length, 10);
  let closed = 0;
  for (const fx of fixtures) {
    assert.equal(Number.isInteger(fx.expectTweak), true, `${fx.label}: no pinned tweak count`);
    const res = oracleVerify(fx.pk, fx.ctx, fx.msg, fx.sig);
    assert.equal(res.ok, fx.expectOk, `${fx.label}: independent FIPS 205 verdict`);
    assert.equal(res.checksums.length, 7);
    assert.ok(res.checksums.every((c) => Number.isInteger(c) && c >= 0 && c <= 480), `${fx.label}: checksum range`);
    const tweak = FIXED_TWEAKS + res.checksums.reduce((acc, c) => acc + steps(c), 0);
    assert.equal(res.ctr.tweaks, tweak, `${fx.label}: counted tweakable hashes vs closed form`);
    assert.equal(tweak, fx.expectTweak, `${fx.label}: pinned tweakable-hash count`);
    assert.equal(res.ctr.calls, tweak + 2, `${fx.label}: observedCalls === tweak + 2 (H_msg inner + MGF1)`);
    assert.equal(tweak % 15, 13, `${fx.label}: tweak % 15`);
    assert.equal(res.ctr.calls % 15, 0, `${fx.label}: observedCalls % 15`);
    closed += 1;
  }
  let contextControls = 0;
  for (const tc of acvp.cases.filter((x) => x.context.length > 0)) {
    const res = oracleVerify(Buffer.from(tc.pk, "hex"), Buffer.from(tc.context, "hex"), Buffer.from(tc.message, "hex"), Buffer.from(tc.signature, "hex"));
    assert.equal(res.ok, tc.testPassed, `acvp-${tc.tcId}: FIPS 205 verdict with the vector context`);
    const tweak = FIXED_TWEAKS + res.checksums.reduce((acc, c) => acc + steps(c), 0);
    assert.equal(res.ctr.tweaks, tweak);
    assert.equal(tweak, expectedAcvpContextTweaks[tc.tcId], `acvp-${tc.tcId}: pinned context workload`);
    assert.equal(res.ctr.calls, tweak + 2);
    assert.equal(tweak % 15, 13);
    contextControls += 1;
  }
  assert.equal(contextControls, 1);

  // (3) Exact midstate compression counts with black-box byte parity against the SDK
  const kg = oracleKeygen(signerKp.seed48);
  assert.ok(kg.pk.equals(Buffer.from(signerKp.pkBytes)), "oracle keygen public key must match the SDK");
  assert.equal(kg.ctr.compressions, 292352, "keygen: 1 midstate + 512 x (35 x 16 + 10) + 511");
  assert.equal(signMsg32.length, 32);
  const sg = oracleSign(signerKp.seed48, kg.pk, signMsg32);
  const sdkSig = signSlhDsaSha2_128s(signerKp, signMsg32, { deterministic: true });
  assert.ok(sg.sig.equals(Buffer.from(sdkSig)), "oracle deterministic signature must match the SDK byte for byte");
  assert.equal(sg.ctr.compressions, 2218488, "32-byte core sign: 4 PRF_msg + 4 H_msg + 1 midstate + 172,022 FORS + 7 x 292,351 XMSS");
  return closed;
}

function main() {
  const args = process.argv.slice(2);
  const emitIdx = args.indexOf("--emit-bundle");
  const emitPath = emitIdx >= 0 ? args[emitIdx + 1] : null;

  // 1. Official NIST FIPS 205 ACVP pure sigVer vectors (4/4)
  const acvpPath = path.join(repoRoot, "src/test/resources/nist-acvp-slhdsa-pure-subset.json");
  const acvp = JSON.parse(fs.readFileSync(acvpPath, "utf8"));
  let acvpMatched = 0;
  for (const tc of acvp.cases) {
    const expect = tc.testPassed && tc.context.length === 0;
    const actual = verifySlhDsaSha2_128s(tc.pk, tc.message, tc.signature);
    assert.equal(actual, expect, `ACVP tcId=${tc.tcId} mismatch`);
    acvpMatched += 1;
  }
  assert.equal(acvpMatched, 4);

  // 2. Bit-exact parity against Scala-exported `docs/slhdsa-spend-vectors-v1.json` (8/8 positive cases)
  const vecPath = path.join(repoRoot, "docs/slhdsa-spend-vectors-v1.json");
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  assertNoSecretFields(vec, "slhdsa-spend-vectors-v1.json");
  const primarySeed = bip39Seed(vec.fixtures.primaryMnemonic, vec.fixtures.passphrase);
  const coldSeed = bip39Seed(vec.fixtures.coldMnemonic, vec.fixtures.passphrase);

  const pureMat = deriveScheme2SlhDsaSha2_128s(primarySeed, 0, 0);
  const hybPrimMat = deriveScheme101SlhDsaPrimary(primarySeed, 0, 0);
  const hybEscMat = deriveScheme101SlhDsaColdEscape(coldSeed, 0, 0);

  assert.equal(pureMat.publicKeyHex, vec.fixtures.pureScheme2.pkHex);
  assert.equal(hybPrimMat.publicKeyHex, vec.fixtures.hybridScheme101Isolated.primaryPqPkHex);
  assert.equal(hybEscMat.publicKeyHex, vec.fixtures.hybridScheme101Isolated.coldEscapePqPkHex);
  assert.equal(hybEscMat.publicKeyHashHex, vec.fixtures.hybridScheme101Isolated.coldEscapePqPkHashHex);

  const pureKp = keygenSlhDsaSha2_128s(pureMat.seed48Hex);
  const hybPrimKp = keygenSlhDsaSha2_128s(hybPrimMat.seed48Hex);
  const hybEscKp = keygenSlhDsaSha2_128s(hybEscMat.seed48Hex);
  assert.equal(pureKp.publicKeyHex, pureMat.publicKeyHex);
  assert.equal(hybPrimKp.publicKeyHex, hybPrimMat.publicKeyHex);
  assert.equal(hybEscKp.publicKeyHex, hybEscMat.publicKeyHex);

  const opensslDiffStatus = runOptionalOpenSslDifferential(pureKp);

  // Empty message "" round-trip & malformed hex returning false
  const emptySig = signSlhDsaSha2_128s(pureKp, "", { deterministic: true });
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "", emptySig), true, "Empty hex message must sign & verify");
  assert.equal(verifySlhDsaSha2_128s("not-hex", "", emptySig), false, "Malformed pk hex must return false");
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "zzz", emptySig), false, "Malformed msg hex must return false");
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "", "deadbeef"), false, "Short/bad sig hex must return false");

  // Byte arrays from another realm must give the same result as local ones.
  const foreignBytes = (bytes) => vm.runInNewContext("Uint8Array.from(b)", { b: bytes });
  const foreignKp = Object.fromEntries(
    Object.entries(pureKp).map(([k, v]) => [k, v instanceof Uint8Array ? foreignBytes(v) : v])
  );
  const realmMsg = Uint8Array.of(1, 2, 3);
  const realmSig = signSlhDsaSha2_128s(pureKp, realmMsg, { deterministic: true });
  assert.deepEqual(keygenSlhDsaSha2_128s(foreignBytes(pureKp.seed48)), pureKp);
  assert.deepEqual(signSlhDsaSha2_128s(foreignBytes(pureKp.seed48), realmMsg, { deterministic: true }), realmSig);
  assert.deepEqual(signSlhDsaSha2_128s(foreignKp, foreignBytes(realmMsg), { optRand: foreignBytes(pureKp.pkSeed) }), realmSig);
  assert.equal(verifySlhDsaSha2_128s(foreignBytes(pureKp.pkBytes), foreignBytes(realmMsg), foreignBytes(realmSig)), true);
  assert.equal(verifySlhDsaSha2_128s(foreignBytes(hybPrimKp.pkBytes), foreignBytes(realmMsg), foreignBytes(realmSig)), false);
  slhDsaWalletModule.assertValidSigmaConstantBytes(foreignBytes([0x04, 0x02]), "R4");

  let verifiedSpendVectors = 0;
  let verifiedSigCases = 0;
  const oracleSpendRecords = [];
  for (const c of vec.positiveCases) {
    assert.equal(c.scalaVerifiedOk, true);
    // Recompute every input and dataInput boxId from (bytesWithoutRef, transactionId, index)
    for (const inp of c.inputs) {
      assert.equal(typeof inp.transactionId, "string", `[${c.id}] missing input transactionId`);
      assert.equal(Number.isInteger(inp.index), true, `[${c.id}] missing input index`);
      const recomputedId = computeErgoBoxIdHex(inp, inp.transactionId, inp.index);
      assert.equal(recomputedId, inp.boxId, `[${c.id}] input boxId recomputation mismatch (index=${inp.index})`);
    }
    for (const dinp of c.dataInputs) {
      const recomputedId = computeErgoBoxIdHex(dinp, dinp.transactionId, dinp.index);
      assert.equal(recomputedId, dinp.boxId, `[${c.id}] dataInput boxId recomputation mismatch`);
    }
    for (const o of c.outputs) {
      const bwrHex = Buffer.from(serializeBoxCandidateBytesWithoutRefForDigest(o)).toString("hex");
      assert.equal(bwrHex, o.bytesWithoutRefHex, `[${c.id}] output bytesWithoutRef mismatch`);
    }
    const whole = verifyStatelessSlhDsaTx({
      signedTx: {
        inputs: c.inputs.map(({ boxId }, i) => ({
          boxId,
          spendingProof: { proofBytes: i === 0 && c.requiresSchnorr ? "ab".repeat(56) : "", extension: c.extensionsHex[i] },
        })),
        dataInputs: c.dataInputs.map(({ boxId }) => ({ boxId })),
        outputs: c.outputs,
      },
      inputBoxes: c.inputs,
      dataInputBoxes: c.dataInputs,
      height: c.height,
      vaultKind: c.schemeId === 2 ? "pure" : "hybrid",
    });
    assert.equal(whole.ok, true, `[${c.id}] ${whole.reason}`);
    assert.equal(whole.sizeBytes, c.scalaWireBytes, `[${c.id}] size mismatch vs Scala`);
    assert.equal(Array.isArray(c.extensionsHex) && c.extensionsHex.length === c.inputs.length, true, `[${c.id}] missing full extensionsHex`);
    if (c.txDigestHex) {
      const vaultKind = c.schemeId === 2 ? "pure" : "hybrid";
      assert.ok(c.digestMode === 0 || c.digestMode === 1, `[${c.id}] expected explicit digestMode 0 or 1`);
      const dig = computeStatelessSlhDsaTxDigest({
        vaultKind,
        network: "mainnet",
        mode: c.digestMode,
        selfBoxIdHex: c.inputs[0].boxId,
        selfErgoTreeHex: c.inputs[0].ergoTree,
        inputBoxIdsHex: c.inputs.map((x) => x.boxId),
        dataInputBoxIdsHex: c.dataInputs.map((x) => x.boxId),
        outputs: c.outputs,
      });
      assert.equal(Buffer.from(dig).toString("hex"), c.txDigestHex, `[${c.id}] txDigest mismatch`);

      const signerKp = c.schemeId === 2 ? pureKp : c.digestMode === 0 ? hybPrimKp : hybEscKp;
      const sig = signSlhDsaSha2_128s(signerKp, dig, { deterministic: true });
      assert.equal(sha256Hex(sig), c.sigSha256Hex, `[${c.id}] deterministic sig SHA-256 mismatch vs Scala`);
      assert.equal(verifySlhDsaSha2_128s(signerKp.pkBytes, dig, sig), true);
      assert.equal(typeof c.sigB64, "string", `[${c.id}] every signature-bearing positive case must export sigB64`);
      assert.equal(Buffer.from(sig).toString("base64"), c.sigB64, `[${c.id}] sigB64 mismatch vs Scala`);
      // Verify exact Sigma ByteArrayConstant prefix (0e + b0 3d VLQ for 7,856 B) in exported extensionsHex[0]["1"]
      const expectedExt1Hex = "0eb03d" + Buffer.from(sig).toString("hex");
      assert.equal(c.extensionsHex[0]["1"], expectedExt1Hex, `[${c.id}] exported extensionsHex[0]['1'] VLQ/sig mismatch`);
      oracleSpendRecords.push({ id: c.id, pk: signerKp.pkBytes, msg: dig, sig: Buffer.from(c.sigB64, "base64") });
      verifiedSigCases += 1;
    } else {
      assert.equal(c.digestMode, null);
    }
    verifiedSpendVectors += 1;
  }
  assert.equal(verifiedSpendVectors, 8);
  assert.equal(verifiedSigCases, 6);
  // Confirm every negative/behavioral control exports replayable transaction fields
  for (const ctrl of vec.negativeAndBehavioralControls) {
    assert.ok(Array.isArray(ctrl.inputs) && ctrl.inputs.length >= 1, `[${ctrl.id}] control must export replayable inputs`);
    assert.ok(Array.isArray(ctrl.outputs) && ctrl.outputs.length >= 1, `[${ctrl.id}] control must export replayable outputs`);
    assert.ok(Array.isArray(ctrl.extensionsHex) && ctrl.extensionsHex.length === ctrl.inputs.length, `[${ctrl.id}] control must export replayable extensionsHex`);
  }

  // 3. Consensus digest serializer handles sub-0.001 ERG values cleanly
  const subDustOut = {
    value: 50_000,
    ergoTree: "0008cd" + vec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex,
    creationHeight: 2_000_000,
    assets: [],
    additionalRegisters: {},
  };
  assert.ok(serializeBoxCandidateBytesWithoutRefForDigest(subDustOut).length > 36);

  // 4. Bit-flip rejection (R, FORS sk, FORS auth, WOTS chain, HT auth)
  const sampleDig = Buffer.from(vec.positiveCases[0].txDigestHex, "hex");
  const sampleSig = Buffer.from(vec.positiveCases[0].sigB64, "base64");
  for (const off of [0, 16, 1000, 3000, 7855]) {
    const bad = Uint8Array.from(sampleSig);
    bad[off] ^= 0x01;
    assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, sampleDig, bad), false, `Bit-flip at ${off} must fail`);
  }

  // 5. Build 6 real JS transactions (5 positive + 1 negative) for Scala SigmaPropVerifier cross-check
  const H = 2_000_000;
  const ERG = 1_000_000_000;
  const pureStubHex = vec.fixtures.pureScheme2.mainnetStubHex;
  const hybStubHex = vec.fixtures.hybridScheme101Isolated.mainnetStubHex;
  const classicalPkHex = vec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex;
  const payTreeHex = "0008cd" + classicalPkHex;
  const feeOut = { value: 2_000_000, ergoTree: MINER_FEE_ERGO_TREE_HEX, creationHeight: H, assets: [], additionalRegisters: {} };
  const tokA = pq.toHex(pq.blake2b256(Buffer.from("js-tok-A", "ascii")));
  const tokB = pq.toHex(pq.blake2b256(Buffer.from("js-tok-B", "ascii")));

  // Case A: Pure Mode 0 single spend
  const jsPure0 = makeBox(10 * ERG, pureStubHex, H - 10, "js_pure_m0");
  const pureSingle = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsPure0],
    outputs: [
      { value: 6 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      { value: 4 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(pureSingle, "pureSingle");

  // Case B: Pure Mode 0 + Mode 2 multi-token 3-UTXO consolidation
  const jsMt0 = makeBox(3 * ERG, pureStubHex, H - 3, "js_mt_0", [{ tokenId: tokA, amount: 100 }, { tokenId: tokB, amount: 50 }]);
  const jsMt1 = makeBox(4 * ERG, pureStubHex, H - 9, "js_mt_1", [{ tokenId: tokA, amount: 25 }]);
  const jsMt2 = makeBox(5 * ERG, pureStubHex, H - 15, "js_mt_2", [{ tokenId: tokB, amount: 30 }], 128);
  const pureBatch = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsMt0, jsMt1, jsMt2],
    outputs: [
      { value: 2 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 40 }], additionalRegisters: {} },
      { value: 10 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 85 }, { tokenId: tokB, amount: 80 }], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(pureBatch, "pureBatch");

  // Case C: Pure Mode 3 solo 3-year rent refresh with tokens
  const jsOld = makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_pure_m3", [{ tokenId: tokA, amount: 85 }, { tokenId: tokB, amount: 80 }]);
  const pureAstHex = buildStatelessSlhDsaPureAstHex(pureMat.publicKeyHex, "mainnet");
  const pureRefresh = buildStatelessSlhDsaRentRefreshTx({
    vaultKind: "pure",
    network: "mainnet",
    height: H,
    vaultBox: jsOld,
    verifierAstBytesHex: pureAstHex,
    feeNano: 2_000_000n,
  });
  assertNoSecretFields(pureRefresh, "pureRefresh");

  // Case D: Hybrid Mode 0 dual-sign (full EIP-12 unsigned envelope with decimal-string amounts & inputs[i].extension)
  const jsHyb0 = makeBox(10 * ERG, hybStubHex, H - 10, "js_hyb_m0");
  const hybMode0 = buildStatelessSlhDsaHybridMode0Tx({
    primarySeed48: hybPrimMat.seed48Hex,
    classicalPkHex,
    escapePqPkHashHex: hybEscMat.publicKeyHashHex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsHyb0],
    outputs: [
      { value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(hybMode0, "hybMode0");
  assert.equal(hybMode0.requiresSchnorrCoSign, true);
  // Verify complete EIP-12 unsignedTx input & output shape
  const eipIn0 = hybMode0.unsignedTx.inputs[0];
  assert.equal(eipIn0.transactionId, jsHyb0.transactionId);
  assert.equal(eipIn0.index, jsHyb0.index);
  assert.equal(eipIn0.value, String(10 * ERG));
  assert.equal(eipIn0.ergoTree, hybStubHex);
  assert.equal(eipIn0.creationHeight, H - 10);
  assert.ok(eipIn0.extension && typeof eipIn0.extension["1"] === "string");
  assert.equal(hybMode0.unsignedTx.outputs[0].value, String(10 * ERG - 2_000_000));

  // Case E: Hybrid Mode 1 + Mode 2 cold escape batch (2 inputs, 0 B Schnorr)
  const jsHyb1 = makeBox(15 * ERG, hybStubHex, H - 4, "js_hyb_m1_b1");
  const hybEscape = buildStatelessSlhDsaHybridEscapeTx({
    escapeColdSeed48: hybEscMat.seed48Hex,
    classicalPkHex,
    primaryPqPkHex: hybPrimMat.publicKeyHex,
    escapeKeyCustody: "separate-cold-seed",
    network: "mainnet",
    height: H,
    vaultInputs: [jsHyb1, jsHyb0],
    outputs: [
      { value: 25 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(hybEscape, "hybEscape");

  // Case F (Negative): 1-bit flipped SLH-DSA signature inside a JS-built Pure Mode 0 tx
  const tamperedTx = JSON.parse(JSON.stringify(pureSingle.tx));
  const origExt1 = tamperedTx.inputs[0].spendingProof.extension["1"];
  const flippedByte = (parseInt(origExt1.slice(-2), 16) ^ 0x01).toString(16).padStart(2, "0");
  tamperedTx.inputs[0].spendingProof.extension["1"] = origExt1.slice(0, -2) + flippedByte;

  // 6. Comprehensive negative & >2^53 builder guards (34 guards: G1-G15 baseline + G16-G27 hardening
  //    + G28-G33: strict register constants, allowOversizedStub, verifier monotonic heights, allowExternalFunding,
  //    unknown option/dust/fee-warning checks, what a node refuses (G32b), and rejecting vault stub boxes in externalInputs)
  let guardCount = 0;

  // G1: Values & token amounts > 2^53 rejected in default number mode, preserved bit-exact in string mode
  const bigVal = 100_000_000_000_000_001n;
  const bigTok = 1_152_921_504_606_846_977n;
  const bigBox = makeBox(bigVal, pureStubHex, H - 5, "js_big_u64", [{ tokenId: tokA, amount: bigTok }]);
  const bigOuts = [
    { value: bigVal - 2_000_000n, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: bigTok }], additionalRegisters: {} },
    feeOut,
  ];
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [bigBox], outputs: bigOuts, deterministic: true }),
    /MAX_SAFE_INTEGER/
  );
  const bigStrTx = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    height: H,
    vaultInputs: [bigBox],
    outputs: bigOuts,
    deterministic: true,
    amountFormat: "string",
  });
  assert.equal(bigStrTx.tx.outputs[0].value, (bigVal - 2_000_000n).toString());
  assert.equal(bigStrTx.tx.outputs[0].assets[0].amount, bigTok.toString());
  guardCount += 1;

  // G2: Expired INPUTS(0) at CONSENSUS_STORAGE_PERIOD rejected in Mode 2
  const expiredIn0 = makeBox(5 * ERG, pureStubHex, H - CONSENSUS_STORAGE_PERIOD, "js_expired");
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [expiredIn0, jsPure0], outputs: [{ value: 15 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /CONSENSUS_STORAGE_PERIOD|Mode 2 delegation requires non-expired/
  );
  guardCount += 1;

  // G3: Missing canonical miner fee output rejected
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: [{ value: 10 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }], deterministic: true }),
    /missing canonical token-free miner fee output/
  );
  guardCount += 1;

  // G4: Silent token burn blocked unless allowTokenBurn explicitly lists tokenId
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsMt0],
      outputs: [
        { value: 3 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 100 }], additionalRegisters: {} },
        feeOut,
      ],
      deterministic: true,
    }),
    /silent token burn blocked/
  );
  const explicitBurnOk = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    height: H,
    vaultInputs: [jsMt0],
    outputs: [
      { value: 3 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 100 }], additionalRegisters: {} },
      feeOut,
    ],
    allowTokenBurn: [tokB],
    deterministic: true,
  });
  assert.equal(explicitBurnOk.mode, 0);
  guardCount += 1;

  // G5: ERG conservation mismatch rejected
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 5 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /ERG conservation mismatch/
  );
  guardCount += 1;

  // G6: Own-stub output > 858 B rejected (ergo#2251 safety cap)
  const manyTokens = Array.from({ length: 24 }, (_, i) => ({
    tokenId: pq.toHex(pq.blake2b256(Buffer.from(`overflow-tok-${i}`, "ascii"))),
    amount: 1000,
  }));
  const tokRichIn = makeBox(10 * ERG, pureStubHex, H - 5, "js_rich_in", manyTokens);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [tokRichIn],
      outputs: [
        { value: 10 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: manyTokens, additionalRegisters: {} },
        feeOut,
      ],
      deterministic: true,
    }),
    /ergo#2251 safety cap/
  );
  guardCount += 1;

  // G7: Output creationHeight > height or < maxInputCreationHeight rejected (and null/"" creationHeight rejected in serializer)
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H + 1, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /exceeds height/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: jsPure0.creationHeight - 1, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /precedes max input creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: null, assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: "", assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: "0x10", assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  // Hybrid Mode 0 EIP-12 boxId mismatch (on vault input AND on full dataInput) & missing transactionId rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [jsHyb0],
      dataInputs: [{ ...jsPure0, boxId: "ee".repeat(32) }],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /dataInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [{ ...jsHyb0, boxId: "ff".repeat(32) }],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /does not match consensus ErgoBox\.id/
  );
  const { transactionId: _omittedTxId, ...hybNoTxId } = jsHyb0;
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [hybNoTxId],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /transactionId/
  );
  guardCount += 1;

  // G8: Empty register hex R4: "" rejected by consensus serializer
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: { R4: "" } }),
    /non-empty even hex/
  );
  guardCount += 1;

  // G9: computeStatelessSlhDsaTxDigest rejects mode 2 and mode 3
  assert.throws(
    () => computeStatelessSlhDsaTxDigest({ vaultKind: "pure", network: "mainnet", mode: 2, selfBoxIdHex: jsPure0.boxId, selfErgoTreeHex: pureStubHex, inputBoxIdsHex: [jsPure0.boxId], outputs: [feeOut] }),
    /txDigest mode must be 0 or 1/
  );
  assert.throws(
    () => computeStatelessSlhDsaTxDigest({ vaultKind: "pure", network: "mainnet", mode: 3, selfBoxIdHex: jsPure0.boxId, selfErgoTreeHex: pureStubHex, inputBoxIdsHex: [jsPure0.boxId], outputs: [feeOut] }),
    /txDigest mode must be 0 or 1/
  );
  guardCount += 1;

  // G10: Hybrid Mode 1 missing separate-cold-seed rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "same-seed", height: H, vaultInputs: [jsHyb0], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /separate-cold-seed/
  );
  guardCount += 1;

  // G11: Hybrid Mode 1 identical escape == primary key rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybPrimMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /must differ from primaryPqPkHex/
  );
  guardCount += 1;

  // G12: Mode 3 early age rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE + 1, "js_early"), verifierAstBytesHex: pureAstHex }),
    /age >=/
  );
  guardCount += 1;

  // G13: Mode 3 below floor rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(2_500_000, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_low"), verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /floor/
  );
  guardCount += 1;

  // G14: Mode 3 sub-min-box-value 1-nanoERG fee & wrong-network AST rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", network: "mainnet", height: H, vaultBox: jsOld, verifierAstBytesHex: pureAstHex, feeNano: 1n }),
    /Mode 3 fee must be 0 or in/
  );
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", network: "testnet", height: H, vaultBox: jsOld, verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /domain tag/
  );
  guardCount += 1;

  // G15: Mode 3 +2 B VLQ bloat rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(10 * ERG, pureStubHex, 10, "js_bloat"), verifierAstBytesHex: pureAstHex, feeNano: 0n }),
    /exceeds SELF\.bytesWithoutRef\.size \+ 1/
  );
  // Here the creationHeight of the successor takes 1 B more, so that a box of exactly 4,096 B can not be refreshed.
  const refreshOfSize = (size) => {
    const assets = Array.from({ length: 98 }, (_, i) => ({
      tokenId: pq.toHex(pq.blake2b256(Buffer.from(`refresh-tok-${i}`, "ascii"))),
      amount: i < size - 4025 ? 2n ** 62n : 2n ** 55n, // 9 B or 8 B
    }));
    const vaultBox = makeBox(4_000_000, pureStubHex, 16_000, "js_full_refresh", assets);
    assert.equal(slhDsaWalletModule.serializeBoxCandidateBytesWithoutRefForDigest(vaultBox).length + 33, size);
    return () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: 16_000 + DEFAULT_STORAGE_RENT_REFRESH_AGE, vaultBox, verifierAstBytesHex: pureAstHex, amountFormat: "string" });
  };
  assert.equal(refreshOfSize(4095)().mode, 3);
  assert.throws(refreshOfSize(4096), /outputs\[0\] is 4097 B, exceeding the consensus MaxBoxSize \(4096 B\)/);
  guardCount += 1;

  // G16-G19 (H1, critical): an indexer that omits a token from an input box JSON while keeping the genuine
  // boxId is REJECTED by consensus ErgoBox.id recomputation in Pure Mode 0, Hybrid Mode 0, Hybrid Mode 1 and Mode 3.
  const omitToken = (box, keepTokenId) => ({ ...box, assets: box.assets.filter((a) => a.tokenId === keepTokenId) });
  const omittedPure = omitToken(jsMt0, tokA); // real boxId, tokB hidden
  assert.notEqual(omittedPure.assets.length, jsMt0.assets.length);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [omittedPure],
      outputs: [
        { value: 3 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 100 }], additionalRegisters: {} },
        feeOut,
      ],
      deterministic: true,
    }),
    /PureMode0: vaultInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  const { transactionId: _pureNoTx, ...pureNoTxId } = jsPure0;
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [pureNoTxId], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /transactionId \(required to recompute consensus ErgoBox\.id\)/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [{ ...jsPure0, index: undefined }], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /index must be an integer in 0\.\.32766/
  );
  guardCount += 1;

  const jsHybTok = makeBox(10 * ERG, hybStubHex, H - 7, "js_hyb_tok", [{ tokenId: tokA, amount: 7 }, { tokenId: tokB, amount: 9 }]);
  const omittedHyb = omitToken(jsHybTok, tokA);
  const hybTokOuts = [
    { value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 7 }], additionalRegisters: {} },
    feeOut,
  ];
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [omittedHyb],
      outputs: hybTokOuts,
      deterministic: true,
    }),
    /HybridMode0: vaultInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  guardCount += 1;

  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({
      escapeColdSeed48: hybEscMat.seed48Hex,
      classicalPkHex,
      primaryPqPkHex: hybPrimMat.publicKeyHex,
      escapeKeyCustody: "separate-cold-seed",
      height: H,
      vaultInputs: [omittedHyb],
      outputs: hybTokOuts,
      deterministic: true,
    }),
    /HybridMode1: vaultInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  guardCount += 1;

  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: omitToken(jsOld, tokA), verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /vaultBox\.boxId .* does not match consensus ErgoBox\.id/
  );
  const { index: _oldNoIdx, ...oldNoIndex } = jsOld;
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: oldNoIndex, verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /vaultBox\.index must be an integer/
  );
  guardCount += 1;

  // G20: full dataInput boxes are consensus-verified in Pure Mode 0 and Hybrid Mode 1 (boxId-only strings still accepted)
  const goodData = makeBox(1 * ERG, payTreeHex, H - 30, "js_data_full");
  const pureWithData = buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], dataInputs: [goodData], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true });
  assert.deepEqual(pureWithData.tx.dataInputs, [{ boxId: goodData.boxId }]);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], dataInputs: [{ ...goodData, value: 2 * ERG }], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /dataInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], dataInputs: [{ ...goodData, value: 2 * ERG }], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /dataInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  guardCount += 1;

  // G21: default maxFeeNano (0.1 ERG) blocks change-bug fee drains; explicit maxFeeNano / allowHighFee opt in
  assert.equal(DEFAULT_MAX_FEE_NANO, 100_000_000n);
  const drainOuts = [
    { value: 10 * ERG - 200_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
    { value: 150_000_000, ergoTree: MINER_FEE_ERGO_TREE_HEX, creationHeight: H, assets: [], additionalRegisters: {} },
    { value: 50_000_000, ergoTree: MINER_FEE_ERGO_TREE_HEX, creationHeight: H, assets: [], additionalRegisters: {} },
  ];
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: drainOuts, deterministic: true }),
    /total miner fee \(200000000 nanoERG\) exceeds maxFeeNano/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], outputs: drainOuts, deterministic: true }),
    /exceeds maxFeeNano/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: drainOuts, allowHighFee: "yes", deterministic: true }),
    /allowHighFee must be a boolean/
  );
  assert.equal(buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: drainOuts, maxFeeNano: 200_000_000n, deterministic: true }).mode, 0);
  assert.equal(buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: drainOuts, allowHighFee: true, deterministic: true }).mode, 0);
  guardCount += 1;

  // G22: maxOwnStubOutputBytes is parsed strictly (a string "858", NaN, 0, negative or fractional value never disables #2251 protection)
  for (const badCap of ["858", Number.NaN, 0, -1, 858.5, Infinity, null]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: [{ value: 6 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, { value: 4 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], maxOwnStubOutputBytes: badCap, deterministic: true }),
      /maxOwnStubOutputBytes must be a safe integer number >= 1/,
      `maxOwnStubOutputBytes=${String(badCap)} must be rejected`
    );
  }
  guardCount += 1;

  // G23: minAnchorRemainingBlocks margin on the Mode 2 anchor (strict non-negative safe integer); anchorRemainingBlocks reported
  assert.equal(RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS, 720);
  assert.equal(pureBatch.anchorRemainingBlocks, CONSENSUS_STORAGE_PERIOD - 3);
  assert.equal(pureSingle.anchorRemainingBlocks, null);
  const nearExpiry = makeBox(5 * ERG, pureStubHex, H - CONSENSUS_STORAGE_PERIOD + 100, "js_near_expiry");
  const nearOuts = [{ value: 15 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut];
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [nearExpiry, jsPure0], outputs: nearOuts, minAnchorRemainingBlocks: RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS, deterministic: true }),
    /only 100 blocks left before Mode 2 expiry/
  );
  for (const badMargin of ["720", -1, 1.5, Number.NaN]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [nearExpiry, jsPure0], outputs: nearOuts, minAnchorRemainingBlocks: badMargin, deterministic: true }),
      /minAnchorRemainingBlocks must be a safe integer number >= 0/
    );
  }
  const exactBoundary = buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [nearExpiry, jsPure0], outputs: nearOuts, deterministic: true });
  assert.equal(exactBoundary.anchorRemainingBlocks, 100);
  guardCount += 1;

  // G24 (M4): signSlhDsaSha2_128s self-verifies by default and withholds a faulty signature
  const faultyKp = { ...pureKp, pkRoot: Uint8Array.from(pureKp.pkRoot), pkBytes: Uint8Array.from(pureKp.pkBytes) };
  faultyKp.pkRoot[0] ^= 0x01;
  faultyKp.pkBytes[16] ^= 0x01;
  assert.throws(() => signSlhDsaSha2_128s(faultyKp, "00", { deterministic: true }), /self-verification failed/);
  const unchecked = signSlhDsaSha2_128s(faultyKp, "00", { deterministic: true, verifySelf: false });
  assert.equal(verifySlhDsaSha2_128s(faultyKp.pkBytes, "00", unchecked), false, "verifySelf:false must return the unverified faulty signature");
  guardCount += 1;

  // G25 (M1): conservative fee estimator anchored on measured wire sizes, covering every Scala-exported spend vector
  const estPure = estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0 });
  assert.equal(estPure.estimatedTxBytes, 9724);
  assert.equal(estPure.recommendedFeeNano, 1_458_600n);
  assert.equal(estimateStatelessSlhDsaFee({ vaultKind: "hybrid", mode: 0 }).estimatedTxBytes, 9919);
  assert.equal(estimateStatelessSlhDsaFee({ vaultKind: "hybrid", mode: 1 }).estimatedTxBytes, 9898);
  const est40 = estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0, inputCount: 40 });
  assert.ok(est40.estimatedTxBytes >= 76_065 && est40.exceedsRelayCap === false, "40-UTXO Pure batch estimate must cover the measured 76,065 B");
  assert.equal(estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0, inputCount: 60 }).exceedsRelayCap, true);
  const estM3 = estimateStatelessSlhDsaFee({ vaultKind: "hybrid", mode: 3, outputCount: 2 });
  assert.equal(estM3.recommendedFeeNano, 1_000_000n);
  assert.equal(estM3.consensusMaxFeeNano, 2_000_000n);
  assert.equal(estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 3, feePerByteNano: 10_000n }).recommendedFeeNano, 2_000_000n);
  for (const c of vec.positiveCases) {
    const kind = c.schemeId === 2 ? "pure" : "hybrid";
    const est = estimateStatelessSlhDsaFee({
      vaultKind: kind,
      mode: c.digestMode === null ? 3 : c.digestMode,
      inputCount: c.inputs.length,
      outputCount: c.outputs.length,
      dataInputCount: c.dataInputs.length,
      extraBytes: c.outputs.reduce(
        (s, o) => s + 40 * (o.assets || []).length + Object.values(o.additionalRegisters || {}).reduce((r, h) => r + h.length / 2, 0),
        0
      ),
    });
    assert.ok(est.estimatedTxBytes >= c.scalaWireBytes, `[${c.id}] fee estimate ${est.estimatedTxBytes} B must be >= Scala wire ${c.scalaWireBytes} B`);
  }
  assert.throws(() => estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 1 }), /Mode 1 cold escape exists only for the hybrid vault/);
  assert.throws(() => estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 2 }), /mode must be 0, 1 or 3/);
  assert.throws(() => estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 3, inputCount: 2 }), /Mode 3 rent refresh requires inputCount = 1/);
  assert.throws(() => estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0, inputCount: "2" }), /inputCount must be a safe integer/);
  guardCount += 1;

  // G26: assertEip12CosignExtensionParity (connector stripping/altering/adding extension keys, reordering inputs, altering outputs)
  const simulateCosign = (unsignedTx) => ({
    inputs: unsignedTx.inputs.map((i, idx) => ({ boxId: i.boxId, spendingProof: { proofBytes: idx === 0 ? "ab".repeat(56) : "", extension: { ...i.extension } } })),
    dataInputs: unsignedTx.dataInputs.map((d) => ({ boxId: d.boxId })),
    outputs: unsignedTx.outputs.map((o) => ({ ...o, boxId: "cd".repeat(32) })),
  });
  const parityOk = assertEip12CosignExtensionParity(hybMode0.unsignedTx, simulateCosign(hybMode0.unsignedTx));
  assert.equal(parityOk.ok, true);
  const stripped = simulateCosign(hybMode0.unsignedTx);
  delete stripped.inputs[0].spendingProof.extension;
  assert.throws(() => assertEip12CosignExtensionParity(hybMode0.unsignedTx, stripped), /stripped the ContextExtension/);
  const altered = simulateCosign(hybMode0.unsignedTx);
  altered.inputs[0].spendingProof.extension["1"] = altered.inputs[0].spendingProof.extension["1"].slice(0, -2) + "00";
  assert.throws(() => assertEip12CosignExtensionParity(hybMode0.unsignedTx, altered), /ContextExtension changed during signing/);
  const added = simulateCosign(hybMode0.unsignedTx);
  added.inputs[0].spendingProof.extension["99"] = "0200";
  assert.throws(() => assertEip12CosignExtensionParity(hybMode0.unsignedTx, added), /ContextExtension changed during signing/);
  const outAltered = simulateCosign(hybMode0.unsignedTx);
  outAltered.outputs[0] = { ...outAltered.outputs[0], ergoTree: "0008cd" + "02".padEnd(66, "1") };
  assert.throws(() => assertEip12CosignExtensionParity(hybMode0.unsignedTx, outAltered), /outputs\[0\] bytesWithoutRef changed|Invalid|ergoTree/);
  const twoIn = buildStatelessSlhDsaHybridMode0Tx({ primarySeed48: hybPrimMat.seed48Hex, classicalPkHex, escapePqPkHashHex: hybEscMat.publicKeyHashHex, height: H, vaultInputs: [jsHyb1, jsHyb0], outputs: [{ value: 25 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true });
  assertNoSecretFields(twoIn, "hybMode0TwoIn");
  const reordered = simulateCosign(twoIn.unsignedTx);
  reordered.inputs.reverse();
  assert.throws(() => assertEip12CosignExtensionParity(twoIn.unsignedTx, reordered), /reordered or replaced/);
  const withData = { ...hybMode0.unsignedTx, dataInputs: [{ boxId: "ab".repeat(32) }] };
  assert.equal(assertEip12CosignExtensionParity(withData, simulateCosign(withData)).ok, true);
  for (const field of ["inputs", "dataInputs"]) {
    for (const change of [(id) => [id], (id) => ` ${id}`, (id) => `${id}\n`]) {
      const badId = simulateCosign(withData);
      badId[field][0].boxId = change(badId[field][0].boxId);
      assert.throws(() => assertEip12CosignExtensionParity(withData, badId), new RegExp(`signedTx\\.${field}\\[0\\].* must be a string of 64 hex characters`));
    }
  }
  guardCount += 1;

  // G27: verifyStatelessSlhDsaTx offline verification (positives across Modes 0/1/2/3 + real upstream sigma-rust co-signed Hybrid Mode 0)
  const vPure = verifyStatelessSlhDsaTx({ signedTx: pureSingle.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(vPure.ok, true, vPure.reason);
  assert.equal(vPure.mode, 0);
  assert.equal(vPure.txDigestHex, pureSingle.txDigestHex);
  const vBatch = verifyStatelessSlhDsaTx({ signedTx: pureBatch.tx, inputBoxes: [jsMt0, jsMt1, jsMt2], height: H, vaultKind: "pure" });
  assert.equal(vBatch.ok, true, vBatch.reason);
  assert.equal(vBatch.anchorRemainingBlocks, CONSENSUS_STORAGE_PERIOD - 3);
  const vRefresh = verifyStatelessSlhDsaTx({ signedTx: pureRefresh.tx, inputBoxes: [jsOld], height: H, vaultKind: "pure" });
  assert.equal(vRefresh.ok, true, vRefresh.reason);
  assert.equal(vRefresh.mode, 3);
  const vEsc = verifyStatelessSlhDsaTx({ signedTx: hybEscape.tx, inputBoxes: [jsHyb1, jsHyb0], height: H, vaultKind: "hybrid" });
  assert.equal(vEsc.ok, true, vEsc.reason);
  assert.equal(vEsc.mode, 1);
  const vData = verifyStatelessSlhDsaTx({ signedTx: pureWithData.tx, inputBoxes: [jsPure0], dataInputBoxes: [goodData], height: H, vaultKind: "pure" });
  assert.equal(vData.ok, true, vData.reason);
  const upstream = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs", "upstream-sigma-rust-hybrid-cosign-bundle-v1.json"), "utf8"));
  for (const uc of upstream.cases) {
    const vUp = verifyStatelessSlhDsaTx({ signedTx: uc.tx, inputBoxes: uc.inputBoxes, height: uc.height, vaultKind: "hybrid" });
    assert.equal(vUp.ok, true, `[${uc.id}] ${vUp.reason}`);
    assert.equal(vUp.mode, 0);
    assert.equal(vUp.requiresSchnorrCoSign, true);
    assert.equal(vUp.classicalSchnorrVerified, false);
    assertNoSecretFields(vUp, `verify-${uc.id}`);
  }
  const mustFail = (res, re, label) => {
    assert.equal(res.ok, false, `${label} must fail`);
    assert.match(res.reason, re, `${label}: unexpected reason ${res.reason}`);
  };
  mustFail(verifyStatelessSlhDsaTx({ signedTx: tamperedTx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }), /does not verify/, "bit-flipped signature");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureSingle.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure", network: "testnet" }), /domain tag/, "wrong network");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureSingle.tx, inputBoxes: [jsPure0], height: H, vaultKind: "hybrid" }), /length/, "wrong vault kind");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureBatch.tx, inputBoxes: [jsMt1, jsMt0, jsMt2], height: H, vaultKind: "pure" }), /reordered or substituted/, "reordered inputs");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureBatch.tx, inputBoxes: [omittedPure, jsMt1, jsMt2], height: H, vaultKind: "pure" }), /does not match consensus ErgoBox\.id/, "indexer token omission");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureBatch.tx, inputBoxes: [jsMt0, jsMt1, jsMt2], height: H + CONSENSUS_STORAGE_PERIOD, vaultKind: "pure" }), /expired/, "expired Mode 2 anchor");
  const upNoProof = JSON.parse(JSON.stringify(upstream.cases[0].tx));
  upNoProof.inputs[0].spendingProof.proofBytes = "";
  mustFail(verifyStatelessSlhDsaTx({ signedTx: upNoProof, inputBoxes: upstream.cases[0].inputBoxes, height: upstream.cases[0].height, vaultKind: "hybrid" }), /56 B classical Schnorr proofBytes/, "Hybrid Mode 0 without Schnorr proof");
  const outTamper = JSON.parse(JSON.stringify(pureSingle.tx));
  outTamper.outputs[0].ergoTree = "0008cd" + vec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex.replace(/^02/, "03");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: outTamper, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }), /does not verify/, "output redirection");
  const refreshWithRegs = JSON.parse(JSON.stringify(pureRefresh.tx));
  refreshWithRegs.outputs[0].additionalRegisters = { R4: "0402" };
  mustFail(verifyStatelessSlhDsaTx({ signedTx: refreshWithRegs, inputBoxes: [jsOld], height: H, vaultKind: "pure" }), /empty R4\.\.R9/, "Mode 3 successor registers");
  mustFail(verifyStatelessSlhDsaTx({ signedTx: pureRefresh.tx, inputBoxes: [jsOld], height: H - 1, vaultKind: "pure" }), /Mode 3 requires box age/, "Mode 3 early");
  const escSwap = JSON.parse(JSON.stringify(hybEscape.tx));
  escSwap.inputs[0].spendingProof.extension["2"] = "0e20" + hybPrimMat.publicKeyHex;
  mustFail(verifyStatelessSlhDsaTx({ signedTx: escSwap, inputBoxes: [jsHyb1, jsHyb0], height: H, vaultKind: "hybrid" }), /escapePqPkHash/, "Mode 1 escape key substitution");
  guardCount += 1;

  // G28: every R4..R9 value of an output must be exactly one canonical Sigma constant (zero trailing bytes, no truncated
  // payload, supported type, nesting which a node reads). The registers of an input are proven by its id.
  const pk33 = classicalPkHex;
  const identity33 = "00".repeat(33);
  const validRegisterConstants = [
    "0100", "0101", // SBoolean
    "0200", "02ff", // SByte
    "0300", "03ffff03", // SShort (ZigZag VLQ, min value)
    "0402", "04ffffffff07", "04feffffff07", "0480808080f8ffffffff01", "048080c994fdffffffff01", "04feffffffffffffffff01", "04ffffffffffffffffff01", // SInt (JVM Scorex sign-extended 64-bit ZigZag VLQ)
    "0504", "05ffffffffffffffffff01", // SLong (10-byte VLQ)
    "060101", "06020080", "0620" + "7f" + "ff".repeat(31), // SBigInt (minimal two's complement, <= 32 B)
    "07" + pk33, "07" + identity33, // SGroupElement
    "08cd" + pk33, "08ce" + pk33.repeat(4), "08d2", "08d3", // SSigmaProp: ProveDlog, ProveDHTuple, trivial
    "089602cd" + pk33 + "d3", "08980102cd" + pk33 + "cd" + pk33, // CAND, CTHRESHOLD
    "0e00", "0e03616263", // Coll[Byte]
    "0d00", "0d0305", "0d08ff", // Coll[Boolean] (bit-packed)
    "0f020204", "10020204", "11010a", // Coll[Short], Coll[Int], Coll[Long]
    "12010101", "1301" + pk33, "1401cd" + pk33, // Coll[BigInt], Coll[GroupElement], Coll[SigmaProp]
    "1a02016100", // Coll[Coll[Byte]]
    "40050204", "590204", "0c4d0e01016102", // (Int, Long), (Long, Long), Coll[(Coll[Byte], Long)]
    "64" + "ab".repeat(33) + "072000", "64" + "ab".repeat(33) + "07200108", // SAvlTree
    "62", // SUnit
    // SigmaProp conjecture bounds (R1B-M1): 1 and 255 children, CTHRESHOLD k = 0 and k = children
    "089601d3", "0897ff01" + "d3".repeat(255), "08980001d3", "08980202d3d3", "0898ff01ff01" + "d2".repeat(255),
    "0c".repeat(8) + "1a00", "08" + "9601".repeat(107) + "d3", // the deepest type and the deepest SigmaProp a node reads
  ];
  for (const hex of validRegisterConstants) {
    assert.doesNotThrow(
      () => slhDsaWalletModule.assertValidSigmaConstantBytes(Buffer.from(hex, "hex"), "R4"),
      `valid register constant ${hex} must be accepted`
    );
  }
  // SGroupElement on-curve check agrees with OpenSSL point decompression for x = 1..48 (independent oracle)
  let offCurvePointHex = null;
  let onCurveAgreements = 0;
  for (let x = 1; x <= 48; x++) {
    const cand = "02" + x.toString(16).padStart(64, "0");
    let opensslOk = true;
    try {
      crypto.ECDH.convertKey(cand, "secp256k1", "hex", "hex", "uncompressed");
    } catch {
      opensslOk = false;
    }
    let sdkOk = true;
    try {
      slhDsaWalletModule.assertValidSigmaConstantBytes(Buffer.from("07" + cand, "hex"), "R4");
    } catch {
      sdkOk = false;
    }
    assert.equal(sdkOk, opensslOk, `SGroupElement x=${x}: SDK and OpenSSL disagree`);
    if (opensslOk) onCurveAgreements += 1;
    else if (!offCurvePointHex) offCurvePointHex = cand;
  }
  assert.ok(offCurvePointHex && onCurveAgreements > 0, "expected both on-curve and off-curve x in 1..48");
  const invalidRegisterConstants = [
    ["040200", /1 trailing byte\(s\) after one constant/], // trailing garbage after SInt
    ["0e03616263ff", /1 trailing byte\(s\)/], // trailing garbage after Coll[Byte]
    ["0e0361", /truncated Coll\[Byte\] payload/], // declared 3 B, only 1 B present
    ["0e", /truncated collection length/],
    ["04", /truncated SInt ZigZag VLQ/],
    ["0480", /truncated SInt ZigZag VLQ/],
    ["0102", /non-canonical SBoolean/],
    ["048000", /non-canonical VLQ/],
    ["04ffffffff0f", /SInt ZigZag VLQ out of range/],
    ["048080c9940d", /SInt ZigZag VLQ out of range/],
    ["04ffffffff1f", /SInt ZigZag VLQ out of range/],
    ["03808004", /SShort ZigZag VLQ out of range/],
    ["0600", /SBigInt length 0 outside 1\.\.32/],
    ["0621" + "01".repeat(33), /SBigInt length 33 outside 1\.\.32/],
    ["06020001", /non-minimal SBigInt/],
    ["0602ff80", /non-minimal SBigInt/],
    ["07" + offCurvePointHex, /not a valid compressed secp256k1 point/],
    ["07" + "04" + pk33.slice(2), /not a valid compressed secp256k1 point/],
    ["07" + "00".repeat(32) + "01", /non-canonical identity/],
    ["07" + pk33.slice(0, 64), /truncated SGroupElement/],
    ["08cd" + pk33.slice(0, 64), /truncated ProveDlog public key/],
    ["08ce" + pk33.repeat(3), /truncated ProveDHTuple v/],
    ["080100", /unsupported SigmaProp opcode 0x01/], // 08 01 00 is not a Sigma encoding (trivial props are d2 / d3)
    ["0d0308", /non-zero padding bits/],
    ["1a020161", /truncated collection length/], // second inner Coll[Byte] missing
    ["0c0200", /non-canonical type descriptor/], // generic Coll prefix + Byte instead of 0e
    ["0c3c0e0501016102", /non-canonical type descriptor/], // generic pair prefix instead of 4d 0e
    ["0c6205", /zero-width/],
    ["60010402", /invalid tuple arity 1/],
    ["00", /invalid type code 0x00/],
    ["0900", /unsupported embeddable type code 9/], // SUnsignedBigInt
    ["240100", /unsupported Option type code 0x24/],
    ["61", /unsupported type code 0x61/], // SAny
    ["63", /unsupported type code 0x63/], // SBox
    ["660161", /unsupported type code 0x66/], // SString
    ["70", /unsupported type code 0x70/], // SFunc
    ["64" + "ab".repeat(33) + "082000", /non-canonical AvlTree flags/],
    ["64" + "ab".repeat(33) + "0720", /truncated AvlTree valueLength option tag/],
    // SigmaProp conjecture bounds (R1B-M1, sigma-state SigmaBoolean serializer / sigma-rust BoundedVec<T, 1, 255>)
    ["089600", /CAND child count 0 outside the consensus range \[1, 255\]/],
    ["089700", /COR child count 0 outside the consensus range \[1, 255\]/],
    ["08980000", /CTHRESHOLD child count 0 outside the consensus range \[1, 255\]/],
    ["08968002" + "d3".repeat(256), /CAND child count 256 outside the consensus range \[1, 255\]/],
    ["08978002" + "d3".repeat(256), /COR child count 256 outside the consensus range \[1, 255\]/],
    ["0898018002" + "d3".repeat(256), /CTHRESHOLD child count 256 outside the consensus range \[1, 255\]/],
    ["08980201cd" + pk33, /CTHRESHOLD k 2 exceeds its child count 1/],
    ["0898800201d3", /CTHRESHOLD k 256 exceeds its child count 1/],
    ["1401" + "9600", /CAND child count 0 outside the consensus range/], // nested inside Coll[SigmaProp]
    ["089602d3" + "9700", /COR child count 0 outside the consensus range/], // empty conjecture as a child
    ["0c".repeat(9) + "1a00", /type nesting deeper than 8/],
    ["08" + "9601".repeat(108) + "d3", /SigmaProp nesting deeper than 108/],
  ];
  for (const [hex, re] of invalidRegisterConstants) {
    assert.throws(
      () => slhDsaWalletModule.assertValidSigmaConstantBytes(Buffer.from(hex, "hex"), "additionalRegisters.R4"),
      re,
      `invalid register constant ${hex} must be rejected`
    );
  }
  assert.throws(() => slhDsaWalletModule.assertValidSigmaConstantBytes(new Uint8Array(0), "R4"), /non-empty Uint8Array/);
  const regPayOut = (regs) => ({ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: regs });
  const buildWithRegs = (regs) =>
    buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: [regPayOut(regs), feeOut], deterministic: true });
  assert.throws(() => buildWithRegs({ R4: "040200" }), /additionalRegisters\.R4: invalid Sigma register constant: 1 trailing byte\(s\)/);
  assert.throws(() => buildWithRegs({ R4: "0e0361" }), /additionalRegisters\.R4: invalid Sigma register constant: truncated Coll\[Byte\] payload/);
  assert.throws(() => buildWithRegs({ R4: "0402", R5: "0e0361" }), /additionalRegisters\.R5: invalid Sigma register constant: truncated/);
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest(regPayOut({ R4: "040200" })),
    /additionalRegisters\.R4: invalid Sigma register constant: 1 trailing byte\(s\)/
  );
  // Anyone can send a box with a register which this library does not read, and the box can still be spent
  const unreadRegisters = {
    R4: "0903010203", // UnsignedBigInt
    R5: "280402", // Option[Int]
    R6: "830101007e0402" + "05", // an expression
  };
  const thirdPartyBox = makeBox(10 * ERG, pureStubHex, H - 10, "js_unread_registers", [], 0, unreadRegisters);
  assert.throws(() => serializeBoxCandidateBytesWithoutRefForDigest(thirdPartyBox), /invalid Sigma register constant/);
  const thirdPartySpend = buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [thirdPartyBox], dataInputs: [{ ...thirdPartyBox }], outputs: [regPayOut({}), feeOut], deterministic: true });
  const vThirdParty = verifyStatelessSlhDsaTx({ signedTx: thirdPartySpend.tx, inputBoxes: [thirdPartyBox], dataInputBoxes: [thirdPartyBox], height: H, vaultKind: "pure" });
  assert.equal(vThirdParty.ok, true, vThirdParty.reason);
  const thirdPartyOld = makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_unread_old", [], 0, unreadRegisters);
  const thirdPartyRefresh = buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: thirdPartyOld, verifierAstBytesHex: pureAstHex });
  const vThirdPartyRefresh = verifyStatelessSlhDsaTx({ signedTx: thirdPartyRefresh.tx, inputBoxes: [thirdPartyOld], height: H, vaultKind: "pure" });
  assert.equal(vThirdPartyRefresh.ok, true, vThirdPartyRefresh.reason);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [{ ...thirdPartyBox, additionalRegisters: { ...unreadRegisters, R4: "0903010204" } }], outputs: [regPayOut({}), feeOut] }),
    /does not match consensus ErgoBox\.id/
  );
  const regSpend = buildWithRegs({ R4: "0402", R5: "0e03616263", R6: "08cd" + pk33 });
  const vRegSpend = verifyStatelessSlhDsaTx({ signedTx: regSpend.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(vRegSpend.ok, true, vRegSpend.reason);
  const regTamper = JSON.parse(JSON.stringify(regSpend.tx));
  regTamper.outputs[0].additionalRegisters.R4 = "040200";
  mustFail(verifyStatelessSlhDsaTx({ signedTx: regTamper, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }), /additionalRegisters\.R4: invalid Sigma register constant: 1 trailing byte\(s\)/, "trailing garbage in output R4");
  guardCount += 1;

  // G29: raising maxOwnStubOutputBytes above 858 B requires the explicit allowOversizedStub: true opt-in,
  // and never above the consensus MaxBoxSize (4096 B)
  const vlqHexForTest = (n) => { let h = ""; let v = n; do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; h += b.toString(16).padStart(2, "0"); } while (v); return h; };
  const hybM0ArgsForCap = () => ({ classicalPkHex, height: H, vaultInputs: [jsHyb0],
    outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
    deterministic: true, primarySeed48: hybPrimMat.seed48Hex, escapePqPkHashHex: hybEscMat.publicKeyHashHex });
  assert.equal(DEFAULT_MAX_OWN_STUB_BOX_BYTES, 858);
  const oversizedArgs = {
    seed48: pureMat.seed48Hex,
    height: H,
    vaultInputs: [tokRichIn],
    outputs: [
      { value: 10 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: manyTokens, additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  };
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 1717 }),
    /PureMode0: maxOwnStubOutputBytes \(1717 B\) exceeds the ergo#2251 safety cap \(858 B\).*Pass allowOversizedStub: true to opt in/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 1717, allowOversizedStub: false }),
    /Pass allowOversizedStub: true to opt in/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 859 }),
    /maxOwnStubOutputBytes \(859 B\) exceeds the ergo#2251 safety cap/
  );
  for (const badFlag of ["true", 1, 0, null, "false"]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 1717, allowOversizedStub: badFlag }),
      /allowOversizedStub must be a boolean/,
      `allowOversizedStub=${String(badFlag)} must be rejected`
    );
  }
  // The opt-in flag alone never lifts the default 858 B cap
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, allowOversizedStub: true }),
    /exceeding maxOwnStubOutputBytes \(858 B, ergo#2251 safety cap\)/
  );
  const oversizedOk = buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 1717, allowOversizedStub: true });
  assert.equal(oversizedOk.mode, 0);
  assert.equal(oversizedOk.tx.outputs[0].assets.length, 24);
  // R1B-M2: allowOversizedStub never lifts the consensus MaxBoxSize ceiling (4096 B); 859..4096 remains an explicit opt-in
  assert.equal(slhDsaWalletModule.CONSENSUS_MAX_BOX_SIZE_BYTES, 4096);
  assert.equal(buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 4096, allowOversizedStub: true }).mode, 0);
  // this 24-token own-stub output is exactly 924 B (worst-case ref): 924 accepted, 923 rejected, both via the opt-in
  assert.equal(buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 924, allowOversizedStub: true }).mode, 0);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: 923, allowOversizedStub: true }),
    /output\[0\] to own 64 B stub is 924 B .*exceeding maxOwnStubOutputBytes \(923 B/
  );
  for (const overCap of [4097, 8192, 1_000_000]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({ ...oversizedArgs, maxOwnStubOutputBytes: overCap, allowOversizedStub: true }),
      new RegExp(`PureMode0: maxOwnStubOutputBytes \\(${overCap} B\\) exceeds the Ergo consensus MaxBoxSize \\(4096 B\\)`),
      `allowOversizedStub: true with maxOwnStubOutputBytes=${overCap} must fail closed`
    );
  }
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({ ...hybM0ArgsForCap(), maxOwnStubOutputBytes: 4097, allowOversizedStub: true }),
    /HybridMode0: maxOwnStubOutputBytes \(4097 B\) exceeds the Ergo consensus MaxBoxSize \(4096 B\)/
  );
  // Any output whose exact full box size (bytesWithoutRef + 32 B txId + 1 B index) exceeds 4096 B fails closed,
  // whatever the stub opt-in; 4096 B exactly is accepted.
  const bigRegOut = (n) => ({ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [],
    additionalRegisters: { R4: "0e" + Buffer.from(vlqHexForTest(n), "hex").toString("hex") + "00".repeat(n) } });
  const bigRegBwr = (n) => serializeBoxCandidateBytesWithoutRefForDigest(bigRegOut(n)).length;
  let nAt4096 = 0;
  for (let n = 3900; n <= 4096 && !nAt4096; n++) if (bigRegBwr(n) + 33 === 4096) nAt4096 = n;
  assert.ok(nAt4096 > 0, "found an R4 length giving an exactly 4096 B output box");
  const buildBig = (n) => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0],
    outputs: [bigRegOut(n), feeOut], deterministic: true, maxOwnStubOutputBytes: 4096, allowOversizedStub: true, allowHighFee: true });
  assert.equal(buildBig(nAt4096).mode, 0, "an exactly 4096 B output box is accepted");
  assert.throws(() => buildBig(nAt4096 + 1), /PureMode0: output\[0\] is 4097 B .*exceeding the Ergo consensus MaxBoxSize \(4096 B\)/);
  // Both Hybrid builders forward the cap and the opt-in
  const hybOversizedArgs = {
    classicalPkHex,
    height: H,
    vaultInputs: [jsHyb0],
    outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
    deterministic: true,
    maxOwnStubOutputBytes: 1717,
  };
  const hybM0Args = { ...hybOversizedArgs, primarySeed48: hybPrimMat.seed48Hex, escapePqPkHashHex: hybEscMat.publicKeyHashHex };
  const hybM1Args = { ...hybOversizedArgs, escapeColdSeed48: hybEscMat.seed48Hex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed" };
  assert.throws(() => buildStatelessSlhDsaHybridMode0Tx(hybM0Args), /HybridMode0: maxOwnStubOutputBytes \(1717 B\) exceeds the ergo#2251 safety cap/);
  assert.throws(() => buildStatelessSlhDsaHybridEscapeTx(hybM1Args), /HybridMode1: maxOwnStubOutputBytes \(1717 B\) exceeds the ergo#2251 safety cap/);
  assert.equal(buildStatelessSlhDsaHybridMode0Tx({ ...hybM0Args, allowOversizedStub: true }).mode, 0);
  assert.equal(buildStatelessSlhDsaHybridEscapeTx({ ...hybM1Args, allowOversizedStub: true }).mode, 1);
  guardCount += 1;

  // G30: verifyStatelessSlhDsaTx rejects any output whose creationHeight precedes the max input
  // creationHeight (Ergo consensus monotonic height). The rejected Mode 0 transactions below carry a
  // genuine SLH-DSA signature over their own txDigest, so the height rule is their only defect.
  const pureAstConst = pureSingle.tx.inputs[0].spendingProof.extension["7"];
  const mode0Const = pureSingle.tx.inputs[0].spendingProof.extension["0"];
  const mode2Const = pureBatch.tx.inputs[1].spendingProof.extension["0"];
  const signPureTxManually = (boxes, outs) => {
    const ids = boxes.map((b) => b.boxId);
    const dig = computeStatelessSlhDsaTxDigest({
      vaultKind: "pure",
      network: "mainnet",
      mode: 0,
      selfBoxIdHex: ids[0],
      selfErgoTreeHex: pureStubHex,
      inputBoxIdsHex: ids,
      dataInputBoxIdsHex: [],
      outputs: outs,
    });
    const sig = signSlhDsaSha2_128s(pureKp, dig, { deterministic: true });
    return {
      inputs: ids.map((boxId, i) => ({
        boxId,
        spendingProof: {
          proofBytes: "",
          extension: i === 0 ? { "0": mode0Const, "1": "0eb03d" + Buffer.from(sig).toString("hex"), "7": pureAstConst } : { "0": mode2Const, "7": pureAstConst },
        },
      })),
      dataInputs: [],
      outputs: outs,
    };
  };
  const heightOuts = (payHeight, feeHeight) => [
    { value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: payHeight, assets: [], additionalRegisters: {} },
    { ...feeOut, creationHeight: feeHeight },
  ];
  const inH = jsPure0.creationHeight; // H - 10
  const vAtBoundary = verifyStatelessSlhDsaTx({ signedTx: signPureTxManually([jsPure0], heightOuts(inH, inH)), inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(vAtBoundary.ok, true, vAtBoundary.reason);
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: signPureTxManually([jsPure0], heightOuts(inH - 1, inH)), inputBoxes: [jsPure0], height: H, vaultKind: "pure" }),
    new RegExp(`outputs\\[0\\]\\.creationHeight \\(${inH - 1}\\) precedes max input creationHeight \\(${inH}\\)`),
    "output creationHeight below the input creationHeight"
  );
  const feeLow = JSON.parse(JSON.stringify(pureSingle.tx));
  feeLow.outputs[2].creationHeight = inH - 1;
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: feeLow, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }),
    new RegExp(`outputs\\[2\\]\\.creationHeight \\(${inH - 1}\\) precedes max input creationHeight \\(${inH}\\)`),
    "fee output creationHeight below the input creationHeight"
  );
  // The bound is the max over ALL inputs: INPUTS(0) is the older box (H - 9), INPUTS(1) the younger (H - 3)
  const mixedOuts = [
    { value: 7 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H - 5, assets: [{ tokenId: tokA, amount: 125 }, { tokenId: tokB, amount: 50 }], additionalRegisters: {} },
    { ...feeOut, creationHeight: H - 5 },
  ];
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: signPureTxManually([jsMt1, jsMt0], mixedOuts), inputBoxes: [jsMt1, jsMt0], height: H, vaultKind: "pure" }),
    new RegExp(`outputs\\[0\\]\\.creationHeight \\(${H - 5}\\) precedes max input creationHeight \\(${H - 3}\\)`),
    "output creationHeight between INPUTS(0) and a younger INPUTS(1)"
  );
  // Mode 3: the optional fee output is covered too (the successor is already pinned to HEIGHT - 5 .. HEIGHT)
  const m3FeeAtInput = JSON.parse(JSON.stringify(pureRefresh.tx));
  m3FeeAtInput.outputs[1].creationHeight = jsOld.creationHeight;
  const vM3Boundary = verifyStatelessSlhDsaTx({ signedTx: m3FeeAtInput, inputBoxes: [jsOld], height: H, vaultKind: "pure" });
  assert.equal(vM3Boundary.ok, true, vM3Boundary.reason);
  const m3FeeLow = JSON.parse(JSON.stringify(pureRefresh.tx));
  m3FeeLow.outputs[1].creationHeight = jsOld.creationHeight - 1;
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: m3FeeLow, inputBoxes: [jsOld], height: H, vaultKind: "pure" }),
    new RegExp(`outputs\\[1\\]\\.creationHeight \\(${jsOld.creationHeight - 1}\\) precedes max input creationHeight \\(${jsOld.creationHeight}\\)`),
    "Mode 3 fee output creationHeight below the input creationHeight"
  );
  // The other consensus rules for outputs and the shape of data inputs hold in Mode 3 as in the other modes.
  const refreshWith = (change) => {
    const tx = JSON.parse(JSON.stringify(pureRefresh.tx));
    change(tx);
    return verifyStatelessSlhDsaTx({ signedTx: tx, inputBoxes: [jsOld], height: H, vaultKind: "pure" });
  };
  const setFee = (value) => (tx) => {
    tx.outputs[0].value = Number(BigInt(tx.outputs[0].value) + BigInt(tx.outputs[1].value) - BigInt(value));
    tx.outputs[1].value = value;
  };
  for (const [change, reason, label] of [
    [setFee(0), /value/, "Mode 3 zero fee output"],
    [setFee(1), /outputs\[1\]\.value \(1\) is below consensus minValuePerByte dust floor/, "Mode 3 dust fee output"],
    [setFee(52_559), /outputs\[1\]\.value \(52559\) is below consensus minValuePerByte dust floor/, "Mode 3 fee output of 146 B just below the floor"],
    [(tx) => { tx.outputs[1].creationHeight = H + 10; }, /outputs\[1\]\.creationHeight exceeds height/, "Mode 3 fee output from the future"],
    [(tx) => { tx.outputs[1].additionalRegisters = { R4: "deadbeef" }; }, /R4/, "Mode 3 malformed fee register"],
    [(tx) => { tx.dataInputs = [{ boxId: "not-even-hex" }]; }, /signedTx\.dataInputs\[0\]\.boxId/, "Mode 3 malformed data input"],
  ]) mustFail(refreshWith(change), reason, label);
  assert.equal(refreshWith(setFee(52_560)).ok, true, refreshWith(setFee(52_560)).reason);
  // So is a value which is not plain hex or decimal text, or which is given twice with a different content.
  for (const [change, reason, label] of [
    [(tx) => { tx.outputs[0].ergoTreeHex = payTreeHex; }, /ergoTree and ergoTreeHex differ/, "two different scripts"],
    [(tx) => { tx.inputs[0].spendingProof.proofBytes = ["ab"]; }, /spendingProof\.proofBytes must be a hex string/, "Mode 3 proof in an array"],
    [(tx) => { tx.outputs[1].value = ` ${tx.outputs[1].value}`; }, /value decimal string must contain digits only/, "value with a space"],
    [(tx) => { tx.outputs[1].creationHeight = `${H}\n`; }, /Invalid creationHeight/, "creationHeight with a line end"],
  ]) mustFail(refreshWith(change), reason, label);
  const notPlainHex = [(hex) => [hex], () => "", () => null, (hex) => ` ${hex}`, (hex) => `${hex}\n`];
  for (const [set, reason] of [
    [(tx, change) => { const [out] = tx.outputs; out.ergoTreeHex = out.ergoTree; out.ergoTree = change(out.ergoTree); }, /ergoTree must be a non-empty even hex string|outputs\[0\] must have ergoTree/],
    [(tx, change) => { tx.outputs[0].ergoTreeHex = change(tx.outputs[0].ergoTree); }, /ergoTreeHex must be a non-empty even hex string/],
    [(tx, change) => { tx.outputs[0].assets[0].tokenId = change(tx.outputs[0].assets[0].tokenId); }, /assets\[0\]\.tokenId must be a non-empty even hex string/],
    [(tx, change) => { tx.outputs[1].additionalRegisters = { R4: change("0402") }; }, /additionalRegisters\.R4 must be a non-empty even hex string/],
    [(tx, change) => { tx.inputs[0].boxId = change(tx.inputs[0].boxId); }, /signedTx\.inputs\[0\]\.boxId must be a string of 64 hex characters/],
    [(tx, change) => { tx.dataInputs = [{ boxId: change(jsPure0.boxId) }]; }, /signedTx\.dataInputs\[0\]\.boxId must be a string of 64 hex characters/],
  ]) {
    for (const change of notPlainHex) mustFail(refreshWith((tx) => set(tx, change)), reason, `${set} with ${change}`);
    const upperCase = refreshWith((tx) => set(tx, (hex) => hex.toUpperCase()));
    assert.equal(upperCase.ok, true, `${set}: ${upperCase.reason}`);
  }
  // A node refuses a transaction without one of its JSON fields, and does not read the extension of an EIP-12 input.
  const withProof = (proof) => refreshWith((tx) => {
    tx.inputs[0].extension = tx.inputs[0].spendingProof.extension;
    tx.inputs[0].spendingProof = proof;
  });
  const { extension: refreshExtension } = pureRefresh.tx.inputs[0].spendingProof;
  assert.equal(withProof({ proofBytes: "", extension: refreshExtension }).ok, true);
  for (const proof of [undefined, "ab", "", ["ab"], [], null, false, true, 0, {}, { extension: refreshExtension },
    ...[null, ["ab"], "a", "zz", " "].map((proofBytes) => ({ proofBytes, extension: refreshExtension }))]) {
    mustFail(withProof(proof), /signedTx\.inputs\[0\]\.spendingProof\.proofBytes must be a hex string/, `spendingProof ${JSON.stringify(proof)}`);
  }
  for (const extension of [undefined, null, [], "00"]) {
    mustFail(withProof({ proofBytes: "", extension }), /signedTx\.inputs\[0\]\.spendingProof\.extension is missing/, `extension ${JSON.stringify(extension)}`);
  }
  for (const [change, reason] of [
    [(tx) => { tx.inputs[0] = null; }, /inputs\[0\]\.spendingProof\.proofBytes/],
    [(tx) => { tx.inputs = []; }, /signedTx\.inputs must be a non-empty array/],
    [(tx) => { delete tx.dataInputs; }, /signedTx\.dataInputs must be an array/],
    [(tx) => { tx.dataInputs = [jsPure0.boxId]; }, /signedTx\.dataInputs\[0\]\.boxId must be a string/],
    [(tx) => { tx.dataInputs = [{ boxId: jsPure0.boxId }, { boxId: jsPure0.boxId.toUpperCase() }]; }, /duplicate data input/],
    [(tx) => { tx.outputs = []; }, /signedTx\.outputs must be a non-empty array/],
    [(tx) => { tx.outputs[1] = null; }, /signedTx\.outputs\[1\] must have ergoTree, assets and additionalRegisters/],
    [(tx) => { delete tx.outputs[1].assets; }, /signedTx\.outputs\[1\] must have/],
    [(tx) => { delete tx.outputs[1].additionalRegisters; }, /signedTx\.outputs\[1\] must have/],
    [(tx) => { tx.outputs[1].additionalRegisters = null; }, /signedTx\.outputs\[1\] must have/],
    [(tx) => { tx.outputs[1].additionalRegisters = []; }, /signedTx\.outputs\[1\] must have/],
    [(tx) => { tx.outputs[1].ergoTreeHex = tx.outputs[1].ergoTree; delete tx.outputs[1].ergoTree; }, /signedTx\.outputs\[1\] must have/],
    [(tx) => { tx.outputs[1].value = `0${tx.outputs[1].value}`; }, /without a leading zero/],
    [(tx) => { tx.outputs[1].creationHeight = `0${H}`; }, /Invalid creationHeight/],
    [(tx) => { tx.outputs = Array(32_768).fill({}); }, /signedTx has more than 32767 inputs or outputs/],
    [(tx) => { tx.outputs = Array(32_767).fill({}); }, /signedTx\.outputs\[0\] must have/],
    [(tx) => { tx.inputs = Array(32_768).fill({}); }, /signedTx has more than 32767 inputs or outputs/],
    [(tx) => { tx.inputs = Array(32_767).fill({}); }, /signedTx\.inputs\[0\]\.spendingProof/],
    [(tx) => { tx.dataInputs = Array(32_768).fill({ boxId: jsPure0.boxId }); }, /more than 32767 data inputs/],
    [(tx) => { tx.dataInputs = Array(32_767).fill({ boxId: jsPure0.boxId }); }, /duplicate data input/],
  ]) mustFail(refreshWith(change), reason, String(change));
  for (const signedTx of [undefined, null, [], "tx"]) {
    mustFail(verifyStatelessSlhDsaTx({ signedTx, inputBoxes: [jsOld], height: H, vaultKind: "pure" }), /signedTx\.inputs must be a non-empty array/, `signedTx ${JSON.stringify(signedTx)}`);
  }
  for (const change of [
    (tx) => { tx.id = null; },
    (tx) => { tx.outputs[1].value = String(tx.outputs[1].value); tx.outputs[1].creationHeight = String(H); },
    (tx) => { tx.dataInputs = [{ boxId: jsPure0.boxId }, { boxId: jsHyb0.boxId }]; },
  ]) assert.equal(refreshWith(change).ok, true, refreshWith(change).reason);
  // An output of exactly 4,096 B (transaction id and 1 B index included) is accepted, one byte more is not.
  const bytesRegister = (length) => ({ R4: `0e${(length & 0x7f | 0x80).toString(16)}${(length >> 7).toString(16).padStart(2, "0")}${"00".repeat(length)}` });
  const outsOfSize = (size) => {
    const outs = heightOuts(inH, inH);
    const withRegister = (length) => ({ ...outs[0], additionalRegisters: bytesRegister(length) });
    const sizeOf = (out) => slhDsaWalletModule.serializeBoxCandidateBytesWithoutRefForDigest(out).length + 33;
    outs[0] = withRegister(3000 + size - sizeOf(withRegister(3000)));
    assert.equal(sizeOf(outs[0]), size);
    return outs;
  };
  const verifyOfSize = (size) => verifyStatelessSlhDsaTx({ signedTx: signPureTxManually([jsPure0], outsOfSize(size)), inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  const vMaxSize = verifyOfSize(4096);
  assert.equal(vMaxSize.ok, true, vMaxSize.reason);
  mustFail(verifyOfSize(4097), /outputs\[0\] is 4097 B, exceeding the consensus MaxBoxSize \(4096 B\)/, "output above the consensus box size");
  // From number 16,384 on, the index of an output takes 3 B. A node takes so many outputs only with other settings: the
  // size of the transaction is the last check here.
  const smallOut = { value: 40_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} };
  const manyOuts = (last) => [feeOut, ...Array(16_383).fill(smallOut), { ...last, value: 10 * ERG - 2_000_000 - 16_383 * 40_000 }];
  const buildMany = (last) => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: manyOuts(last), deterministic: true });
  const [largest] = outsOfSize(4094);
  assert.throws(() => buildMany(largest), /^Error: PureMode0: the transaction has 734593 B, more than the 98304 B which a node takes by default$/);
  const signedMany = signPureTxManually([jsPure0], manyOuts(largest));
  const vLargest = verifyStatelessSlhDsaTx({ signedTx: signedMany, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  mustFail(vLargest, /^signedTx: the transaction has 734593 B, more than the 98304 B which a node takes by default$/, "a transaction of 734,593 B");
  assert.equal(vLargest.sizeBytes, 734_593);
  const [tooLarge] = outsOfSize(4095);
  assert.throws(() => buildMany(tooLarge), /output\[16384\] is 4097 B \(bwr=4062 B \+ txId \+ index\), exceeding the Ergo consensus MaxBoxSize/);
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: { ...signedMany, outputs: manyOuts(tooLarge) }, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }),
    /outputs\[16384\] is 4097 B, exceeding the consensus MaxBoxSize \(4096 B\)/,
    "output 16,384 above the consensus box size"
  );
  const ownStubOfSize = (length) => ({ ...smallOut, ergoTree: pureStubHex, additionalRegisters: bytesRegister(length) });
  assert.throws(() => buildMany(ownStubOfSize(747)), /output\[16384\] to own 64 B stub is 859 B \(bwr=824 B \+ 35 B ref\), exceeding maxOwnStubOutputBytes \(858 B/);
  guardCount += 1;

  // G31: allowExternalFunding is a strict boolean and never permits under-conserving vault ERG
  const underOuts = [{ value: 5 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut];
  const overOuts = [{ value: 12 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut];
  const fundArgs = { seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], deterministic: true };
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: underOuts, allowExternalFunding: true }),
    /PureMode0: outputs \(5002000000 nanoERG\) are below vault inputs \(10000000000 nanoERG\); allowExternalFunding only lets external inputs add value/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: [{ value: 10 * ERG - 2_000_001, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], allowExternalFunding: true }),
    /outputs \(9999999999 nanoERG\) are below vault inputs \(10000000000 nanoERG\)/
  );
  for (const badFlag of ["true", "false", 1, 0, null]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts, allowExternalFunding: badFlag }),
      /PureMode0: allowExternalFunding must be a boolean/,
      `allowExternalFunding=${String(badFlag)} must be rejected`
    );
  }
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({ primarySeed48: hybPrimMat.seed48Hex, classicalPkHex, escapePqPkHashHex: hybEscMat.publicKeyHashHex, height: H, vaultInputs: [jsHyb0], outputs: underOuts, allowExternalFunding: true, deterministic: true }),
    /HybridMode0: outputs \(5002000000 nanoERG\) are below vault inputs/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], outputs: underOuts, allowExternalFunding: "true", deterministic: true }),
    /HybridMode1: allowExternalFunding must be a boolean/
  );
  // Without externalInputs, allowExternalFunding with outputs > vaultInputs is rejected (otherwise appending
  // an external input after signing breaks the SLH-DSA txDigest); with explicit externalInputs bound before
  // signing, exact conservation holds and the verifier validates the combined inputs cleanly!
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts }), /ERG conservation mismatch/);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts, allowExternalFunding: true }),
    /requires explicit externalInputs/
  );
  const extCand = { value: 2 * ERG + 2_000_000, ergoTree: payTreeHex, creationHeight: H - 10, assets: [], additionalRegisters: {} };
  const extTxId = pq.toHex(pq.blake2b256(Buffer.from("js_ext_fund_box", "ascii")));
  const extBox = { boxId: computeErgoBoxIdHex(extCand, extTxId, 0), transactionId: extTxId, index: 0, ...extCand };
  const extBuilt = buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts, allowExternalFunding: true, externalInputs: [extBox] });
  assert.equal(extBuilt.mode, 0);
  assert.equal(extBuilt.requiresSchnorrCoSign, true);
  assert.equal(extBuilt.tx.inputs.length, 2);
  assert.equal(extBuilt.tx.inputs[1].boxId, extBox.boxId);
  const extVer = verifyStatelessSlhDsaTx({ signedTx: extBuilt.tx, inputBoxes: [jsPure0, extBox], height: H, vaultKind: "pure" });
  assert.equal(extVer.ok, true, extVer.reason);
  assert.equal(extVer.requiresSchnorrCoSign, true);
  assert.equal(buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], allowExternalFunding: true }).mode, 0);
  guardCount += 1;

  // G32: Unknown option key, pre-sign amountFormat, dust floor, register normalization, and verifier warnings/proofBytes
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, netwrok: "testnet", outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut] }),
    /unrecognized option key 'netwrok'/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, amountFormat: "hex", outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut] }),
    /Invalid amountFormat/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: [{ value: 1, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, { value: 10 * ERG - 2_000_001, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut] }),
    /dust floor/
  );
  const registerTx = (R4) => buildStatelessSlhDsaPureSpendTx({
    ...fundArgs,
    outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: { R4 } }, feeOut],
  });
  const upperRegTx = registerTx("048080C994FDFFFFFFFF01");
  assert.equal(upperRegTx.tx.outputs[0].additionalRegisters.R4, "048080c994fdffffffff01");
  const upperRegVer = verifyStatelessSlhDsaTx({ signedTx: upperRegTx.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(upperRegVer.ok, true, upperRegVer.reason);
  assert.throws(() => registerTx("  048080C994FDFFFFFFFF01  "), /additionalRegisters\.R4 must be a non-empty even hex string/);
  mustFail(
    verifyStatelessSlhDsaTx({ signedTx: { ...upperRegTx.tx, id: "not-hex" }, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }),
    /signedTx\.id must be a 64-character hex string/,
    "malformed signedTx.id rejected"
  );
  mustFail(
    verifyStatelessSlhDsaTx({
      signedTx: { ...upperRegTx.tx, inputs: [{ ...upperRegTx.tx.inputs[0], spendingProof: { ...upperRegTx.tx.inputs[0].spendingProof, proofBytes: "aa" } }] },
      inputBoxes: [jsPure0],
      height: H,
      vaultKind: "pure",
    }),
    /requires empty proofBytes/,
    "stray proofBytes on Pure Mode 0 rejected"
  );
  const highFeeTx = buildStatelessSlhDsaPureSpendTx({
    ...fundArgs,
    allowHighFee: true,
    outputs: [
      { value: 1 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      { value: 9 * ERG, ergoTree: MINER_FEE_ERGO_TREE_HEX, creationHeight: H, assets: [], additionalRegisters: {} },
    ],
  });
  const highFeeVer = verifyStatelessSlhDsaTx({ signedTx: highFeeTx.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(highFeeVer.ok, true, highFeeVer.reason);
  assert.ok(highFeeVer.warnings.some((w) => /high miner fee/i.test(w)), "verifier must warn on high miner fee");
  // externalInputs boundary negatives
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts, externalInputs: [extBox] }),
    /externalInputs requires allowExternalFunding: true/
  );
  for (const badValue of [12 * ERG + 1, 12 * ERG - 1]) {
    assert.throws(
      () => buildStatelessSlhDsaPureSpendTx({
        ...fundArgs,
        outputs: [{ value: badValue, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
        allowExternalFunding: true,
        externalInputs: [extBox],
      }),
      /ERG conservation mismatch with externalInputs/
    );
  }
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: overOuts, allowExternalFunding: true, externalInputs: [extBox, extBox] }),
    /duplicate input boxId/
  );
  // verifier boundary negatives
  const stubAfterExt = makeBox(8 * ERG, pureStubHex, H - 8, "js_pure_after_ext");
  mustFail(
    verifyStatelessSlhDsaTx({
      signedTx: {
        ...extBuilt.tx,
        inputs: [
          ...extBuilt.tx.inputs,
          { boxId: stubAfterExt.boxId, spendingProof: { proofBytes: "", extension: { 0: "0202", 7: extBuilt.tx.inputs[0].spendingProof.extension["7"] } } },
        ],
      },
      inputBoxes: [jsPure0, extBox, stubAfterExt],
      height: H,
      vaultKind: "pure",
    }),
    /vault inputs must be contiguous from index 0/,
    "vault stub input after an external input"
  );
  mustFail(
    verifyStatelessSlhDsaTx({
      signedTx: { ...pureBatch.tx, inputs: pureBatch.tx.inputs.map((inp, i) => (i === 1 ? { ...inp, spendingProof: { ...inp.spendingProof, proofBytes: "aa" } } : inp)) },
      inputBoxes: [jsMt0, jsMt1, jsMt2],
      height: H,
      vaultKind: "pure",
    }),
    /Mode 2 delegated vault input signedTx\.inputs\[1\] requires empty proofBytes/,
    "stray proofBytes on Mode 2 follower"
  );
  mustFail(
    verifyStatelessSlhDsaTx({
      signedTx: { ...pureRefresh.tx, inputs: [{ ...pureRefresh.tx.inputs[0], spendingProof: { ...pureRefresh.tx.inputs[0].spendingProof, proofBytes: "aa" } }] },
      inputBoxes: [jsOld],
      height: H,
      vaultKind: "pure",
    }),
    /Mode 3 rent refresh requires empty proofBytes/,
    "stray proofBytes on Mode 3"
  );
  mustFail(
    verifyStatelessSlhDsaTx({
      signedTx: {
        ...upperRegTx.tx,
        outputs: [
          { value: 1, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
          { value: 10 * ERG - 2_000_001, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
          feeOut,
        ],
      },
      inputBoxes: [jsPure0],
      height: H,
      vaultKind: "pure",
    }),
    /below consensus minValuePerByte dust floor/,
    "dust output"
  );
  guardCount += 1;

  // G32b: what a node refuses, or can not read, is refused before signing, and by the verifier
  const payOut = (change = {}) => ({ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {}, ...change });
  const threeBuilders = [
    ["PureMode0", (args) => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], deterministic: true, ...args })],
    ["HybridMode0", (args) => buildStatelessSlhDsaHybridMode0Tx({ primarySeed48: hybPrimMat.seed48Hex, classicalPkHex, escapePqPkHashHex: hybEscMat.publicKeyHashHex, height: H, vaultInputs: [jsHyb0], deterministic: true, ...args })],
    ["HybridMode1", (args) => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], deterministic: true, ...args })],
  ];
  const twoIds = [jsPure0.boxId, jsOld.boxId.toUpperCase()];
  for (const [label, build] of threeBuilders) {
    for (const [args, reason] of [
      [{ outputs: [payOut({ ergoTree: "0008cd" + offCurvePointHex }), feeOut] }, /output\[0\]\.ergoTree is not a valid script: it does not hold exactly one public key/],
      [{ outputs: [payOut({ ergoTree: "1b0208" }), feeOut] }, /output\[0\]\.ergoTree is not a valid script: its size is not the length of its bytes/],
      [{ outputs: [payOut({ value: `0${10 * ERG - 2_000_000}` }), feeOut] }, /without a leading zero/],
      [{ outputs: [payOut({ creationHeight: `0${H}` }), feeOut] }, /Invalid creationHeight/],
      [{ outputs: Array(32_768).fill(null) }, /a transaction has at most 32767 inputs and 32767 outputs/],
      [{ outputs: Array(32_767).fill(null) }, /Box candidate must be an object/],
      [{ outputs: [payOut(), feeOut], dataInputs: [...twoIds, twoIds[0].toUpperCase()] }, /duplicate data input/],
      [{ outputs: [payOut(), feeOut], dataInputs: Array(32_768).fill(twoIds[0]) }, /more than 32767 data inputs/],
      [{ outputs: [payOut(), feeOut], dataInputs: Array(32_767).fill(twoIds[0]) }, /duplicate data input/],
      ...["true", 1, 0, null].map((requireFeeOutput) => [{ outputs: [payOut(), feeOut], requireFeeOutput }, /requireFeeOutput must be a boolean/]),
    ]) assert.throws(() => build(args), (err) => reason.test(err.message) && (err.message.startsWith(label) || /leading zero|creationHeight|Box candidate/.test(err.message)), `${label} ${reason}`);
    const built = build({ outputs: [payOut(), feeOut], dataInputs: twoIds });
    assert.deepEqual((built.tx || built.unsignedTx).dataInputs, twoIds.map((id) => ({ boxId: id.toLowerCase() })));
  }
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [jsPure0], externalInputs: Array(32_767).fill(extBox), allowExternalFunding: true, outputs: overOuts }),
    /at most 32767 inputs/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [jsPure0], externalInputs: Array(32_766).fill(extBox), allowExternalFunding: true, outputs: overOuts }),
    /duplicate input boxId/
  );

  // the last output of the largest transaction has the index 32,766
  const lastOutput = makeBox(10 * ERG, pureStubHex, H - 10, "js_last_output", [], 32_766);
  assert.equal(buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [lastOutput], outputs: [payOut(), feeOut] }).tx.inputs[0].boxId, lastOutput.boxId);
  assert.throws(() => makeBox(10 * ERG, pureStubHex, H - 10, "js_last_output", [], 32_767), /Box index must be in 0\.\.32766/);
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [{ ...lastOutput, index: 32_767 }], outputs: [payOut(), feeOut] }), /vaultInputs\[0\]\.index must be an integer in 0\.\.32766/);
  for (const dataInput of [{ ...jsOld, index: 32_767 }, { ...jsOld, index: -1 }]) {
    assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, dataInputs: [dataInput], outputs: [payOut(), feeOut] }), /dataInputs\[0\]\.index must be an integer in 0\.\.32766/);
  }

  // a node adds up amounts as signed 64-bit integers: here for a token which the transaction creates
  const maxLong = 0x7fffffffffffffffn;
  const minting = (first, second) => [
    payOut({ value: 5 * ERG, assets: [{ tokenId: jsPure0.boxId, amount: first }] }),
    payOut({ value: 5 * ERG - 2_000_000, assets: [{ tokenId: jsPure0.boxId, amount: second }] }),
    feeOut,
  ];
  const minted = buildStatelessSlhDsaPureSpendTx({ ...fundArgs, amountFormat: "string", outputs: minting(maxLong - 1n, 1n) });
  const vMinted = verifyStatelessSlhDsaTx({ signedTx: minted.tx, inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  assert.equal(vMinted.ok, true, vMinted.reason);
  const tooMany = /the total of token [0-9a-f]{64} exceeds 9223372036854775807/;
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: minting(maxLong, 1n) }), tooMany);
  mustFail(verifyStatelessSlhDsaTx({ signedTx: { ...minted.tx, outputs: minting(maxLong, 1n) }, inputBoxes: [jsPure0], height: H, vaultKind: "pure" }), tooMany, "token total above 2^63 - 1");
  const richBoxes = [maxLong, 1n].map((amount, i) => makeBox(5 * ERG, pureStubHex, H - 10, `js_rich_${i}`, [{ tokenId: tokA, amount }]));
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: richBoxes, outputs: [payOut(), feeOut], allowTokenBurn: [tokA] }), tooMany);
  mustFail(verifyStatelessSlhDsaTx({ signedTx: signPureTxManually(richBoxes, [payOut(), feeOut]), inputBoxes: richBoxes, height: H, vaultKind: "pure" }), tooMany, "token total of the inputs above 2^63 - 1");
  const richErg = [maxLong, 1n].map((value, i) => makeBox(value, pureStubHex, H - 10, `js_rich_erg_${i}`));
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: richErg, outputs: [payOut(), feeOut] }), /the total of nanoERG exceeds/);

  // every input has a context extension which a node can read, an external one too
  const withExtension = (index, change) => {
    const tx = JSON.parse(JSON.stringify(extBuilt.tx));
    change(tx.inputs[index].spendingProof.extension);
    return verifyStatelessSlhDsaTx({ signedTx: tx, inputBoxes: [jsPure0, extBox], height: H, vaultKind: "pure" });
  };
  const fill = (from, to) => (ext) => { for (let k = from; k <= to; k++) if (!(k in ext)) ext[k] = "0402"; };
  for (const index of [0, 1]) {
    for (const key of ["-1", "128", "00", "01", "+3", "1e1", " 3", ""]) {
      mustFail(withExtension(index, (ext) => { ext[key] = "0402"; }), new RegExp(`signedTx\\.inputs\\[${index}\\]\\.spendingProof\\.extension has invalid key`), `key '${key}'`);
    }
    for (const [value, reason] of [["", /must be a non-empty even hex string/], ["0", /even hex/], [null, /even hex/], [["0402"], /even hex/],
      ["0e0361", /truncated Coll\[Byte\] payload/], ["040200", /trailing byte/], ["048000", /non-canonical VLQ/], ["0903010203", /unsupported embeddable type code 9/]]) {
      mustFail(withExtension(index, (ext) => { ext["9"] = value; }), reason, `value ${JSON.stringify(value)}`);
    }
    const full = withExtension(index, fill(0, 126));
    assert.equal(full.ok, true, full.reason);
    mustFail(withExtension(index, fill(0, 127)), /has 128 entries, more than the 127 a node reads/, "128 entries");
    // without a proof, variable 127 claims storage rent; a node takes it with a proof
    mustFail(withExtension(index, (ext) => { ext["127"] = "0302"; }), new RegExp(`signedTx\\.inputs\\[${index}\\] claims storage rent: context variable 127 without a proof`), "variable 127");
  }
  assert.throws(() => assertEip12CosignExtensionParity(
    { ...hybMode0.unsignedTx, inputs: [{ ...hybMode0.unsignedTx.inputs[0], extension: { ...hybMode0.unsignedTx.inputs[0].extension, 9: "0e0361" } }] },
    simulateCosign(hybMode0.unsignedTx)
  ), /unsignedTx\.inputs\[0\]\.extension\["9"\]: invalid Sigma register constant: truncated/);

  // an output script: refused if no node reads it, named in a warning if only a node can tell
  const trueTree = "10010101d17300"; // sigmaProp(true)
  const verifyOutputs = (outputs) => verifyStatelessSlhDsaTx({ signedTx: signPureTxManually([jsPure0], outputs), inputBoxes: [jsPure0], height: H, vaultKind: "pure" });
  mustFail(verifyOutputs([payOut({ ergoTree: "0008cd" + offCurvePointHex }), feeOut]), /outputs\[0\]\.ergoTree is not a valid script/, "public key off the curve");
  mustFail(verifyOutputs([payOut({ ergoTree: "04" + trueTree.slice(2) }), feeOut]), /outputs\[0\]\.ergoTree is not a valid script: 0x04 is not the header/, "script of version 4");
  const toScript = verifyOutputs([payOut({ value: 5 * ERG, ergoTree: trueTree }), payOut({ value: 4 * ERG, ergoTree: pureStubHex }), payOut({ value: 1 * ERG - 2_000_000 }), feeOut]);
  assert.equal(toScript.ok, true, toScript.reason);
  assert.deepEqual(toScript.warnings, ["outputs[0] pays to a script which this library can not read: ask a node whether it takes the script, and whether the box can be spent"]);

  // a transaction of 98,304 B is accepted, with 56 B for each proof which another signer adds, and one byte more is not
  const manyIds = Array.from({ length: 2_700 }, (_, i) => i.toString(16).padStart(64, "0"));
  const coSigned = ({ tx, unsignedTx }) => {
    const signed = JSON.parse(JSON.stringify(tx || simulateCosign(unsignedTx)));
    signed.inputs[1].spendingProof.proofBytes = "ab".repeat(56);
    return signed;
  };
  for (const [i, length] of [2_086, 1_891, 1_912].entries()) {
    const [label, build] = threeBuilders[i];
    const buildWith = (extra) => build({
      dataInputs: manyIds,
      externalInputs: [extBox],
      allowExternalFunding: true,
      outputs: [payOut({ value: 12 * ERG, additionalRegisters: bytesRegister(length + extra) }), feeOut],
    });
    const verifyCoSigned = (signedTx) => verifyStatelessSlhDsaTx({ signedTx, inputBoxes: [i === 0 ? jsPure0 : jsHyb0, extBox], height: H, vaultKind: i === 0 ? "pure" : "hybrid" });
    const largestTaken = coSigned(buildWith(0));
    const vTaken = verifyCoSigned(largestTaken);
    assert.equal(vTaken.ok, true, vTaken.reason);
    assert.equal(vTaken.sizeBytes, 98_304);
    assert.throws(() => buildWith(1), new RegExp(`^Error: ${label}: the transaction has 98305 B, more than the 98304 B`));
    largestTaken.inputs[1].spendingProof.proofBytes += "ab";
    mustFail(verifyCoSigned(largestTaken), /^signedTx: the transaction has 98305 B, more than the 98304 B/, `${label} with 98,305 B`);
  }
  const wideRefresh = (length) => refreshWith((tx) => {
    tx.dataInputs = [...manyIds, ...manyIds.slice(0, 200).map((id) => "f" + id.slice(1))].map((boxId) => ({ boxId }));
    tx.outputs[1].additionalRegisters = bytesRegister(length);
  });
  assert.equal(wideRefresh(3_540).ok, true, wideRefresh(3_540).reason);
  mustFail(wideRefresh(3_541), /^signedTx: the transaction has 98305 B/, "Mode 3 with 98,305 B");
  // from the 129th token on, the number of a token takes 2 B, and a token which comes again keeps its number: this is the size
  // which node 6.0.8 measures
  const numberedTokens = Array.from({ length: 130 }, (_, i) => ({ tokenId: pq.toHex(pq.blake2b256(Buffer.from(`js-many-${i}`, "ascii"))), amount: 1 }));
  const tokenBoxes = [0, 65].map((from) => makeBox(5 * ERG, pureStubHex, H - 10, `js_many_${from}`, [...numberedTokens.slice(from, from + 65), numberedTokens[0]]));
  const tokenOuts = tokenBoxes.map(({ assets }, i) => payOut({ value: 5 * ERG - i * 2_000_000, assets }));
  const vTokens = verifyStatelessSlhDsaTx({ signedTx: signPureTxManually(tokenBoxes, [...tokenOuts, feeOut]), inputBoxes: tokenBoxes, height: H, vaultKind: "pure" });
  assert.equal(vTokens.ok, true, vTokens.reason);
  assert.equal(vTokens.sizeBytes, 15_898);

  // a node counts blocks as signed 32-bit integers, and takes the height of a box as a number
  const withDataInput = (dataInput, build = threeBuilders[0][1]) => build({ dataInputs: [dataInput], outputs: [payOut(), feeOut] });
  const verifyData = (dataBox) => verifyStatelessSlhDsaTx({ signedTx: withDataInput(dataBox.boxId).tx, inputBoxes: [jsPure0], dataInputBoxes: [dataBox], height: H, vaultKind: "pure" });
  for (const badHeight of [2 ** 31, -1, 1.5, String(H)]) {
    const reason = /height must be an integer in 0\.\.2147483647, got /;
    for (const [label, build] of threeBuilders) {
      assert.throws(() => build({ height: badHeight, outputs: [payOut(), feeOut] }), (err) => err.message.startsWith(label) && reason.test(err.message));
    }
    assert.throws(() => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: badHeight, vaultBox: jsOld, verifierAstBytesHex: pureAstHex }), reason);
    mustFail(verifyStatelessSlhDsaTx({ signedTx: pureRefresh.tx, inputBoxes: [jsOld], height: badHeight, vaultKind: "pure" }), reason, `height ${badHeight}`);
    const badBox = (box) => ({ ...box, creationHeight: badHeight });
    const boxReason = (label) => new RegExp(`^(?:Error: )?(?:PureMode0: )?${label}\\.creationHeight must be an integer in 0\\.\\.2147483647`);
    assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [badBox(jsPure0)], outputs: [payOut(), feeOut] }), boxReason("vaultInputs\\[0\\]"));
    assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, externalInputs: [badBox(extBox)], allowExternalFunding: true, outputs: overOuts }), boxReason("externalInputs\\[0\\]"));
    assert.throws(() => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: badBox(jsOld), verifierAstBytesHex: pureAstHex }), boxReason("vaultBox"));
    mustFail(verifyStatelessSlhDsaTx({ signedTx: extBuilt.tx, inputBoxes: [jsPure0, badBox(extBox)], height: H, vaultKind: "pure" }), boxReason("inputBoxes\\[1\\]"), `creationHeight ${badHeight}`);
    for (const [, build] of threeBuilders) assert.throws(() => withDataInput(badBox(jsOld), build), boxReason("dataInputs\\[0\\]"));
    mustFail(verifyData(badBox(jsOld)), boxReason("dataInputBoxes\\[0\\]"), `creationHeight ${badHeight} of a data input`);
  }
  // a data input is on chain already, so that it is not younger than the transaction
  const [dataAtHeight, laterData] = [H, H + 1].map((creationHeight) => makeBox(ERG, payTreeHex, creationHeight, "js_data_height"));
  const later = /dataInput(?:s|Boxes)\[0\]\.creationHeight 2000001 invalid at height 2000000$/;
  for (const [, build] of threeBuilders) {
    const { boxId, transactionId } = dataAtHeight;
    const { tx, unsignedTx } = withDataInput({ ...dataAtHeight, boxId: boxId.toUpperCase(), transactionId: transactionId.toUpperCase() }, build);
    assert.equal((tx || unsignedTx).dataInputs[0].boxId, boxId);
    if (unsignedTx) assert.equal(unsignedTx.dataInputs[0].transactionId, transactionId);
    assert.throws(() => withDataInput(laterData, build), later);
  }
  assert.equal(verifyData(dataAtHeight).ok, true, verifyData(dataAtHeight).reason);
  mustFail(verifyData(laterData), later, "a data input younger than the transaction");
  const lastHeight = 2 ** 31 - 1;
  const lateBox = makeBox(10 * ERG, pureStubHex, lastHeight - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_last_height");
  const lastRefresh = buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: lastHeight, vaultBox: lateBox, verifierAstBytesHex: pureAstHex });
  const vLastRefresh = verifyStatelessSlhDsaTx({ signedTx: lastRefresh.tx, inputBoxes: [lateBox], height: lastHeight, vaultKind: "pure" });
  assert.equal(vLastRefresh.ok, true, vLastRefresh.reason);

  // no register gets lost on the way to the bytes which are signed
  const registerNames = /additionalRegisters must be an object with no other keys than R4 to R9/;
  for (const registers of [JSON.parse('{"__proto__":"0402"}'), JSON.parse('{"R4":"0402","__proto__":"0402"}'), { R3: "0402" }, { R10: "0402" }, { r4: "0402" }, { 4: "0402" },
    new Map([["R4", "0402"]]), ["0402"], "0402", 1, true]) {
    for (const [, build] of threeBuilders) assert.throws(() => build({ outputs: [payOut({ additionalRegisters: registers }), feeOut] }), registerNames);
    const withRegisters = { ...jsPure0, additionalRegisters: registers };
    assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, vaultInputs: [withRegisters], outputs: [payOut(), feeOut] }), registerNames);
    mustFail(verifyStatelessSlhDsaTx({ signedTx: pureSingle.tx, inputBoxes: [withRegisters], height: H, vaultKind: "pure" }), registerNames, "registers of an input box");
    mustFail(refreshWith((tx) => { tx.outputs[1].additionalRegisters = registers; }), /additionalRegisters/, "registers of an output");
  }

  // the total of a token is checked in a refresh too
  const refreshBox = (...amounts) => makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_twice_one_token", amounts.map((amount) => ({ tokenId: tokA, amount })));
  const buildRefreshOf = (vaultBox) => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox, verifierAstBytesHex: pureAstHex, amountFormat: "string" });
  const fullBox = refreshBox(maxLong - 1n, 1n);
  const { tx: fullRefresh } = buildRefreshOf(fullBox);
  const vFull = verifyStatelessSlhDsaTx({ signedTx: fullRefresh, inputBoxes: [fullBox], height: H, vaultKind: "pure" });
  assert.equal(vFull.ok, true, vFull.reason);
  const overfullBox = refreshBox(maxLong, 1n);
  assert.throws(() => buildRefreshOf(overfullBox), tooMany);
  const overfullRefresh = JSON.parse(JSON.stringify(fullRefresh));
  overfullRefresh.inputs[0].boxId = overfullBox.boxId;
  overfullRefresh.outputs[0].assets[0].amount = String(maxLong);
  mustFail(verifyStatelessSlhDsaTx({ signedTx: overfullRefresh, inputBoxes: [overfullBox], height: H, vaultKind: "pure" }), tooMany, "Mode 3 token total above 2^63 - 1");

  // a node writes the length of a proof in 16 bits
  const withProofOf = (length) => {
    const tx = JSON.parse(JSON.stringify(extBuilt.tx));
    tx.inputs[1].spendingProof.proofBytes = "00".repeat(length);
    return verifyStatelessSlhDsaTx({ signedTx: tx, inputBoxes: [jsPure0, extBox], height: H, vaultKind: "pure" });
  };
  assert.equal(withProofOf(65_535).ok, true, withProofOf(65_535).reason);
  assert.deepEqual([127, 128, 65_535].map((length) => withProofOf(length).sizeBytes - withProofOf(0).sizeBytes), [127, 129, 65_537]);
  mustFail(withProofOf(65_536), /signedTx\.inputs\[1\]\.spendingProof\.proofBytes has more than 65535 B/, "proof of 65,536 B");

  // the hybrid script reads variable 2 in Mode 0 too, and fails if it is no Coll[Byte]; no other script or mode reads it
  const withVar2 = (signedTx, index, inputBoxes, vaultKind, value) => {
    const tx = JSON.parse(JSON.stringify(signedTx));
    tx.inputs[index].spendingProof.extension["2"] = value;
    return verifyStatelessSlhDsaTx({ signedTx: tx, inputBoxes, height: H, vaultKind });
  };
  const hybridMode0 = simulateCosign(hybMode0.unsignedTx);
  assert.equal(withVar2(hybridMode0, 0, [jsHyb0], "hybrid", "0e0101").ok, true);
  for (const value of ["0402", "1a010101", "0201"]) {
    mustFail(withVar2(hybridMode0, 0, [jsHyb0], "hybrid", value), /signedTx\.inputs\[0\] extension var 2 must start with Coll\[Byte\] type code 0x0e/, `variable 2 = ${value}`);
  }
  assert.equal(withVar2(pureSingle.tx, 0, [jsPure0], "pure", "0402").ok, true);
  assert.equal(withVar2(hybEscape.tx, 1, [jsHyb1, jsHyb0], "hybrid", "0402").ok, true);
  assert.equal(withVar2(pureRefresh.tx, 0, [jsOld], "pure", "0402").ok, true);

  // variable 127 without a proof is a claim of storage rent, in every mode and at every age of the box
  const expiredPure = makeBox(10 * ERG, pureStubHex, H - CONSENSUS_STORAGE_PERIOD, "js_expired_pure");
  const expiredHybrid = makeBox(10 * ERG, hybStubHex, H - CONSENSUS_STORAGE_PERIOD, "js_expired_hybrid");
  const outsAt = (height, value) => [payOut({ value: value - 2_000_000, creationHeight: height }), { ...feeOut, creationHeight: height }];
  const expiredSpend = signPureTxManually([expiredPure], outsAt(H - 1, 10 * ERG));
  const expiredBatch = signPureTxManually([jsPure0, expiredPure], outsAt(H, 20 * ERG));
  const expiredRefresh = buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: expiredPure, verifierAstBytesHex: pureAstHex }).tx;
  const expiredCoSigned = simulateCosign(threeBuilders[1][1]({ vaultInputs: [expiredHybrid], outputs: outsAt(H, 10 * ERG) }).unsignedTx);
  for (const [signedTx, index, inputBoxes, vaultKind, height, claims] of [
    [expiredSpend, 0, [expiredPure], "pure", H, true],
    [expiredSpend, 0, [expiredPure], "pure", H - 1, true],
    [expiredBatch, 1, [jsPure0, expiredPure], "pure", H, true],
    [expiredBatch, 0, [jsPure0, expiredPure], "pure", H, true],
    [expiredRefresh, 0, [expiredPure], "pure", H, true],
    [expiredCoSigned, 0, [expiredHybrid], "hybrid", H, false],
  ]) {
    const plain = verifyStatelessSlhDsaTx({ signedTx, inputBoxes, height, vaultKind });
    assert.equal(plain.ok, true, plain.reason);
    const withRentVar = JSON.parse(JSON.stringify(signedTx));
    withRentVar.inputs[index].spendingProof.extension["127"] = "0300";
    const result = verifyStatelessSlhDsaTx({ signedTx: withRentVar, inputBoxes, height, vaultKind });
    if (claims) mustFail(result, new RegExp(`signedTx\\.inputs\\[${index}\\] claims storage rent`), "claim of storage rent");
    else assert.equal(result.ok, true, result.reason);
  }
  // with proofs, a node takes this variable in two inputs only if the values differ, where 0 as a Byte and 0 as a Short are equal
  const secondExt = makeBox(ERG, payTreeHex, H - 10, "js_second_ext");
  const [hybridFunded, pureFunded] = [
    [threeBuilders[1][1], [extBox], [payOut({ value: 12 * ERG }), feeOut]],
    [threeBuilders[0][1], [extBox, secondExt], [payOut({ value: 13 * ERG }), feeOut]],
  ].map(([build, externalInputs, outputs]) => build({ allowExternalFunding: true, externalInputs, outputs }));
  for (const [tx, inputBoxes, vaultKind, first] of [
    [simulateCosign(hybridFunded.unsignedTx), [jsHyb0, extBox], "hybrid", 0],
    [pureFunded.tx, [jsPure0, extBox, secondExt], "pure", 1],
  ]) {
    const withRentVars = (...values) => {
      const signedTx = JSON.parse(JSON.stringify(tx));
      signedTx.inputs.slice(first).forEach(({ spendingProof }, i) => {
        spendingProof.proofBytes = "ab".repeat(56);
        if (values[i]) spendingProof.extension["127"] = values[i];
      });
      return verifyStatelessSlhDsaTx({ signedTx, inputBoxes, height: H, vaultKind });
    };
    for (const values of [[], ["0300"], [undefined, "0300"]]) assert.equal(withRentVars(...values).ok, true, withRentVars(...values).reason);
    for (const values of [["0300", "0300"], ["0200", "0300"], ["0300", "0302"]]) {
      mustFail(withRentVars(...values), /^signedTx\.inputs: more than one input has context variable 127/, `variable 127 = ${values}`);
    }
  }

  const refuses = (call, reason) => assert.throws(call, (err) => { assert.match(err.message, reason); return true; });

  // the exported functions below the builders refuse a malformed value, too
  const { assertValidSigmaConstantBytes } = slhDsaWalletModule;
  const plainBox = { value: 1_000_000, ergoTree: payTreeHex, creationHeight: 5, assets: [], additionalRegisters: {} };
  const bytesOf = (change) => serializeBoxCandidateBytesWithoutRefForDigest({ ...plainBox, ...change });
  const withToken = (change) => bytesOf({ assets: [{ tokenId: tokA, amount: 1, ...change }] });
  const digestOf = (change) => computeStatelessSlhDsaTxDigest({
    vaultKind: "pure", network: "mainnet", mode: 0, selfBoxIdHex: tokA, selfErgoTreeHex: pureStubHex, inputBoxIdsHex: [tokA], outputs: [plainBox], ...change,
  });
  const oneTokenEach = (count) => ({ assets: Array(count).fill({ tokenId: tokA, amount: 1 }) });
  const longBytes = (bytes) => Uint8Array.of(...bytes, 0);
  bytesOf({});
  digestOf({});
  bytesOf({ ...oneTokenEach(255), value: maxLong, creationHeight: 2 ** 31 - 1 });
  withToken({ amount: maxLong });
  for (const [reason, ...calls] of [
    [/^Error: Expected 48-byte SLH-DSA-SHA2-128s seed, got (?:47|49)$/, ...[47, 49].map((length) => () => keygenSlhDsaSha2_128s(new Uint8Array(length)))],
    [/^Error: Invalid SlhDsaKeyPair: /, ...["skSeed", "skPrf", "pkSeed", "pkRoot", "pkBytes"].flatMap((part) =>
      [undefined, pureKp[part].subarray(1), longBytes(pureKp[part]), Array.from(pureKp[part])].map((value) => () => signSlhDsaSha2_128s({ ...pureKp, [part]: value }, "ab")))],
    [/^Error: optRand must be 16 bytes, got (?:15|17)$/, ...[15, 17].map((length) => () => signSlhDsaSha2_128s(pureKp, "ab", { optRand: new Uint8Array(length) }))],
    [/^RangeError: box\.value must be non-negative: -1$/, () => bytesOf({ value: -1n })],
    [/^RangeError: box\.value must be a non-negative safe integer/, ...[-1, 1.5, 2 ** 53, NaN].map((value) => () => bytesOf({ value }))],
    [/^RangeError: box\.value decimal string must contain digits only/, ...["-1", "01", "1.0", " 1", ""].map((value) => () => bytesOf({ value }))],
    [/^TypeError: box\.value must be bigint, safe integer, or decimal string$/, ...[undefined, null, true, [1]].map((value) => () => bytesOf({ value }))],
    [/^RangeError: Invalid box value for consensus serialization: /, ...[0, 0n, "0", maxLong + 1n].map((value) => () => bytesOf({ value }))],
    [/^RangeError: Invalid creationHeight: /, ...[-1, 1.5, 2 ** 31, NaN, "-1", "01", "1.0", "", String(2 ** 31), undefined, null, 5n].map((creationHeight) => () => bytesOf({ creationHeight }))],
    [/^RangeError: Too many assets \(> 255\)$/, () => bytesOf(oneTokenEach(256))],
    [/^Error: TokenId must be 32 bytes$/, ...[31, 33].map((length) => () => withToken({ tokenId: "ab".repeat(length) }))],
    [/^RangeError: Invalid asset amount: /, ...[0, maxLong + 1n].map((amount) => () => withToken({ amount }))],
    [/^Error: Additional registers must be dense from R4$/, ...[{ R5: "0402" }, { R4: "0402", R6: "0402" }].map((additionalRegisters) => () => bytesOf({ additionalRegisters }))],
    [/^TypeError: Box candidate must be an object$/, ...[undefined, null, "box", 1].map((box) => () => serializeBoxCandidateBytesWithoutRefForDigest(box))],
    [/^RangeError: Box index must be in 0\.\.32766, got /, ...[-1, 1.5, "1", undefined].map((index) => () => computeErgoBoxIdHex(plainBox, tokA, index))],
    [/^TypeError: R4: register constant must be a non-empty Uint8Array$/, ...["0402", [4, 2], undefined].map((value) => () => assertValidSigmaConstantBytes(value, "R4"))],
    [/^Error: txDigest mode must be 0 or 1 /, ...[2, 3, "0", undefined].map((mode) => () => digestOf({ mode }))],
    [/^Error: inputBoxIdsHex must be a non-empty array$/, ...[[], { length: 1, 0: tokA }].map((inputBoxIdsHex) => () => digestOf({ inputBoxIdsHex }))],
    [/^Error: outputs must be a non-empty array$/, ...[[], { length: 1, 0: plainBox }].map((outputs) => () => digestOf({ outputs }))],
    [/^Error: Invalid network: /, () => digestOf({ network: "stagenet" })],
    [/^Error: Invalid vaultKind /, () => digestOf({ vaultKind: "stub" })],
    [/^Error: (?:selfBoxIdHex|inputBoxIdsHex\[0\]|dataInputBoxIdsHex\[0\]) must be a string of 64 hex characters/, ...["selfBoxIdHex", "inputBoxIdsHex", "dataInputBoxIdsHex"].map((name) =>
      () => digestOf({ [name]: name === "selfBoxIdHex" ? tokA.slice(1) : [tokA.slice(1)] }))],
    [/dataInputs\[0\] must be a 64-hex boxId string or EIP-12 box object$/, ...[null, 1, true].map((dataInput) => () => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, dataInputs: [dataInput], outputs: [payOut(), feeOut] }))],
  ]) for (const call of calls) assert.throws(call, reason);
  // a signature with a byte more or less is none, and neither is a public key
  const [signedMsg, itsSig] = ["ab", signSlhDsaSha2_128s(pureKp, "ab", { deterministic: true })];
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, signedMsg, itsSig), true);
  for (const [pk, sig] of [
    [pureKp.pkBytes, longBytes(itsSig)], [pureKp.pkBytes, itsSig.subarray(0, -1)], [longBytes(pureKp.pkBytes), itsSig], [pureKp.pkBytes.subarray(0, -1), itsSig],
  ]) assert.equal(verifySlhDsaSha2_128s(pk, signedMsg, sig), false);

  // the three builders of a spend, each with a second box of its vault and a box of another vault
  const listLike = (value) => ({ length: 1, 0: value });
  const laterExt = makeBox(2 * ERG + 2_000_000, payTreeHex, H - 2, "js_later_ext");
  const futureExt = makeBox(2 * ERG + 2_000_000, payTreeHex, H + 1, "js_future_ext");
  for (const [i, [label, build]] of threeBuilders.entries()) {
    const [own, stubHex, foreign] = i === 0 ? [jsPure0, pureStubHex, jsHyb0] : [jsHyb0, hybStubHex, jsPure0];
    const second = makeBox(2 * ERG, stubHex, H - CONSENSUS_STORAGE_PERIOD, `js_second_${label}`);
    const holder = makeBox(10 * ERG, stubHex, H - 10, `js_holder_${label}`, [{ tokenId: tokA, amount: 5 }]);
    const spend = (args) => () => build({ outputs: [payOut(), feeOut], ...args });
    const funded = (args) => spend({ allowExternalFunding: true, externalInputs: [extBox], outputs: [payOut({ value: 12 * ERG }), feeOut], ...args });
    const paying = (change, fee = {}) => spend({ outputs: [payOut(change), { ...feeOut, ...fee }] });
    const holding = (assets) => spend({ vaultInputs: [holder], outputs: [payOut({ assets }), feeOut] });
    const at = (height) => [payOut({ creationHeight: height }), { ...feeOut, creationHeight: height }];
    for (const [reason, ...calls] of [
      [/^X: vaultInputs must be a non-empty array$/, ...[undefined, [], listLike(own)].map((vaultInputs) => spend({ vaultInputs }))],
      [/^X: vaultInputs\[0\] must be a full box object$/, ...[null, own.boxId].map((box) => spend({ vaultInputs: [box] }))],
      [/^X: vaultInputs\[0\]\.index must be an integer in 0\.\.32766/, ...[-1, 1.5, "0", undefined].map((index) => spend({ vaultInputs: [{ ...own, index }] }))],
      [/^X: duplicate input boxId [0-9a-f]{64}$/, spend({ vaultInputs: [own, { ...own, boxId: own.boxId.toUpperCase() }] })],
      [/^X: input\[0\] ergoTree does not match expected 64 B stub vault$/, spend({ vaultInputs: [foreign] })],
      [/^X: input\[0\] invalid creationHeight 1999990 at height 1999989$/, spend({ height: H - 11, outputs: at(H - 11) })],
      [/^X: INPUTS\(0\) age \(1051200\) >= 1051200; Mode 2 delegation requires non-expired INPUTS\(0\)/, spend({ vaultInputs: [second, own] })],
      [/^X: INPUTS\(0\) anchor has only 1051190 blocks left/, spend({ vaultInputs: [own, second], minAnchorRemainingBlocks: CONSENSUS_STORAGE_PERIOD - 9 })],
      [/^X: minAnchorRemainingBlocks must be a safe integer number >= 0/, ...["1", -1, 1.5].map((minAnchorRemainingBlocks) => spend({ minAnchorRemainingBlocks }))],
      [/^X: outputs must be a non-empty array$/, ...[undefined, [], listLike(payOut())].map((outputs) => spend({ outputs }))],
      [/^X: externalInputs must be an array$/, ...[null, {}, "x"].map((externalInputs) => spend({ externalInputs }))],
      ...["allowOversizedStub", "allowExternalFunding", "allowHighFee"].map((name) =>
        [new RegExp(`^X: ${name} must be a boolean$`), ...["true", 1, 0, null].map((flag) => spend({ [name]: flag }))]),
      [/^X: maxOwnStubOutputBytes must be a safe integer number >= 1/, ...["858", 0, 1.5].map((maxOwnStubOutputBytes) => spend({ maxOwnStubOutputBytes }))],
      [/^X: externalInputs requires allowExternalFunding: true$/, funded({ allowExternalFunding: false })],
      [/^(?:maxFeeNano must be|minFeeNano decimal)/, spend({ maxFeeNano: -1 }), spend({ minFeeNano: "01" })],
      [/^allowTokenBurn\[\] must be a string of 64 hex characters/, spend({ allowTokenBurn: [tokA.slice(1)] })],
      [/^externalInputs\[0\] must be a full box object$/, funded({ externalInputs: [extBox.boxId] })],
      [/^X: duplicate input boxId [0-9a-f]{64} in externalInputs$/, funded({ externalInputs: [extBox, extBox] }), funded({ externalInputs: [own] })],
      [/^X: externalInputs\[0\] matches this vault's 64 B stub script/, funded({ externalInputs: [second] })],
      [/^X: externalInputs\[0\]\.creationHeight \(2000001\) exceeds height \(2000000\)$/, funded({ externalInputs: [futureExt] })],
      [/^X: output\[0\]\.creationHeight \(1999997\) precedes max input creationHeight \(1999998\)$/, funded({ externalInputs: [laterExt], outputs: at(H - 3) })],
      [/^X: output\[0\]\.creationHeight \(1999989\) precedes max input creationHeight \(1999990\)$/, paying({ creationHeight: H - 11 })],
      [/^X: output\[1\]\.creationHeight \(2000001\) exceeds height \(2000000\)$/, paying({}, { creationHeight: H + 1 })],
      [/^X: output\[0\]\.value \(\d+ nanoERG\) is below Ergo consensus minValuePerByte dust floor/, paying({ value: 1 })],
      [/^X: miner fee output\[1\] must not carry tokens$/, paying({}, { assets: [{ tokenId: own.boxId, amount: 1 }] })],
      [/^X: missing canonical token-free miner fee output \(>= 1000000 nanoERG\)$/, spend({ outputs: [payOut({ value: 10 * ERG })] }), paying({ value: 10 * ERG - 999_999 }, { value: 999_999 })],
      [/^X: total miner fee \(100000001 nanoERG\) exceeds maxFeeNano \(100000000 nanoERG\)/, paying({ value: 10 * ERG - 100_000_001 }, { value: 100_000_001 })],
      [/^X: ERG conservation mismatch \(inputs=10000000000 nanoERG, outputs=/, paying({ value: 10 * ERG - 1_999_999 }), paying({ value: 10 * ERG - 2_000_001 })],
      [/^X: outputs \(9999999999 nanoERG\) are below vault inputs/, funded({ outputs: [payOut({ value: 10 * ERG - 2_000_001 }), feeOut] })],
      [/^X: allowExternalFunding with outputs .* requires explicit externalInputs/, funded({ externalInputs: [] })],
      [/^X: ERG conservation mismatch with externalInputs/, ...[-1, 1].map((more) => funded({ outputs: [payOut({ value: 12 * ERG + more }), feeOut] }))],
      [/^X: silent token burn blocked for tokenId [0-9a-f]{64} \(in=5, out=[04]\)/, holding([]), holding([{ tokenId: tokA, amount: 4 }])],
      [/^X: output token [0-9a-f]{64} \(6\) exceeds input supply \(5\)$/, holding([{ tokenId: tokA, amount: 6 }])],
      [/^X: unexpected output tokenId [0-9a-f]{64} absent from inputs$/, paying({ assets: [{ tokenId: tokA, amount: 1 }] })],
      [i === 1 ? /^X: unrecognized option key 'amountFormat'$/ : /^Invalid amountFormat 'text' \(expected 'number' or 'string'\)$/, spend({ amountFormat: "text" })],
    ]) for (const call of calls) refuses(call, new RegExp(reason.source.replace("^X", `^${label}`)));
  }
  // the limits themselves are taken
  const atOwnHeight = { creationHeight: H - 10 };
  const leastOf = (box) => ({ ...box, value: 360 * (bytesOf({ ...box, value: 27_000 }).length + 33) });
  const leastPay = leastOf(payOut());
  const change = payOut({ value: 10 * ERG - 2_000_000 - leastPay.value });
  assert.throws(() => buildStatelessSlhDsaPureSpendTx({ ...fundArgs, outputs: [{ ...leastPay, value: leastPay.value - 1 }, { ...change, value: change.value + 1 }, feeOut] }), /dust floor/);
  for (const args of [
    { height: 0, vaultInputs: [makeBox(10 * ERG, pureStubHex, 0, "js_height_0")], outputs: [payOut({ creationHeight: 0 }), { ...feeOut, creationHeight: 0 }] },
    { dataInputs: [makeBox(ERG, payTreeHex, 0, "js_last_data", [], 32_766)], outputs: [payOut(), feeOut] },
    { outputs: [payOut({ assets: [{ tokenId: jsPure0.boxId, amount: Number.MAX_SAFE_INTEGER }] }), feeOut] },
    { outputs: [leastPay, change, feeOut] },
    { height: H - 10, outputs: [payOut(atOwnHeight), { ...feeOut, ...atOwnHeight }] },
    { vaultInputs: [jsPure0, expiredPure], minAnchorRemainingBlocks: CONSENSUS_STORAGE_PERIOD - 10, outputs: outsAt(H, 20 * ERG) },
    { allowExternalFunding: true, externalInputs: [makeBox(2 * ERG + 2_000_000, payTreeHex, H, "js_newest_ext")], outputs: overOuts },
    { outputs: [payOut({ value: 10 * ERG - 1_000_000 }), { ...feeOut, value: 1_000_000 }] },
    { outputs: [payOut({ value: 10 * ERG - 100_000_000 }), { ...feeOut, value: 100_000_000 }] },
  ]) {
    const { tx, mode } = buildStatelessSlhDsaPureSpendTx({ ...fundArgs, ...args });
    assert.equal(mode, 0);
    const inputBoxes = [...(args.vaultInputs || fundArgs.vaultInputs), ...(args.externalInputs || [])];
    const taken = verifyStatelessSlhDsaTx({ signedTx: tx, inputBoxes, height: args.height ?? H, vaultKind: "pure" });
    assert.equal(taken.ok, true, taken.reason);
  }
  // a transaction without a fee is for a miner who takes it directly
  for (const [, build] of threeBuilders) {
    const { tx, unsignedTx } = build({ outputs: [payOut({ value: 10 * ERG })], requireFeeOutput: false });
    assert.equal((tx || unsignedTx).outputs.length, 1);
  }

  // what only some of the builders take
  const [, [, mode0], [, mode1]] = threeBuilders;
  const spendOuts = { outputs: [payOut(), feeOut] };
  const lateVault = makeBox(10 * ERG, pureStubHex, 100, "js_very_old");
  const poorVault = makeBox(2_999_999, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_poor");
  const refresh = (args) => () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: jsOld, verifierAstBytesHex: pureAstHex, ...args });
  const estimate = (args) => () => estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0, ...args });
  const notOptions = [null, "x", 1, [jsPure0]];
  for (const [reason, ...calls] of [
    [/^PureMode0: parameters must be a plain object$/, ...[undefined, ...notOptions].map((params) => () => buildStatelessSlhDsaPureSpendTx(params))],
    [/^HybridMode0: parameters must be a plain object$/, ...[undefined, ...notOptions].map((params) => () => buildStatelessSlhDsaHybridMode0Tx(params))],
    [/^HybridMode1: parameters must be a plain object$/, ...[undefined, ...notOptions].map((params) => () => buildStatelessSlhDsaHybridEscapeTx(params))],
    [/^Mode3: parameters must be a plain object$/, ...[undefined, ...notOptions].map((params) => () => buildStatelessSlhDsaRentRefreshTx(params))],
    [/^classicalPkHex must be a valid on-curve 66-hex compressed secp256k1 point$/, ...[mode0, mode1].flatMap((build) => [undefined, offCurvePointHex].map((key) => () => build({ ...spendOuts, classicalPkHex: key })))],
    [/^Hybrid Mode 1 requires explicit escapeKeyCustody='separate-cold-seed'/, ...[undefined, "same-seed"].map((escapeKeyCustody) => () => mode1({ ...spendOuts, escapeKeyCustody }))],
    [/^Hybrid Mode 1 escapeColdPk must differ from primaryPqPkHex$/, ...[hybEscMat.publicKeyHex, ` ${hybEscMat.publicKeyHex.toUpperCase()}`].map((primaryPqPkHex) => () => mode1({ ...spendOuts, primaryPqPkHex }))],
    [/^Invalid amountFormat 'text'/, refresh({ amountFormat: "text" })],
    [/^Invalid vaultKind 'stub'/, refresh({ vaultKind: "stub" }), estimate({ vaultKind: "stub" })],
    [/^Invalid network: stagenet$/, refresh({ network: "stagenet" })],
    [/^Mode 3 verifierAstBytesHex rejected \(expected ergo-slhdsa-hybrid-vault\/v1\/mainnet template\)/, refresh({ vaultKind: "hybrid" })],
    [/^Mode 3 verifierAstBytesHex rejected \(expected ergo-slhdsa-pure-vault\/v1\/testnet template\)/, refresh({ network: "testnet" })],
    [/^vaultBox must be a full box object$/, ...[undefined, null, jsOld.boxId].map((vaultBox) => refresh({ vaultBox }))],
    [/^vaultBox\.ergoTree does not match 64 B stub derived from verifierAstBytesHex$/, refresh({ vaultBox: jsHyb0 })],
    [/^Invalid vaultBox\.creationHeight: 1999990 at height 1999989$/, refresh({ vaultBox: jsPure0, height: H - 11 })],
    [/^Mode 3 solo refresh requires box age >= 788400 blocks, got 788399$/, refresh({ height: H - 1 })],
    [/^Mode 3 fee must be 0 or in 1000000\.\.2000000 nanoERG, got /, ...[1, 999_999, 2_000_001].map((feeNano) => refresh({ feeNano }))],
    [/^Mode 3 refreshed value \(1999999\) below mandatory 2000000 nanoERG floor \(minimum 3000000 nanoERG box required for fee 1000000\)$/, refresh({ vaultBox: poorVault })],
    [/^Mode 3 successor size \(\d+ B\) exceeds SELF\.bytesWithoutRef\.size \+ 1/, refresh({ vaultBox: lateVault })],
    [/^mode must be 0, 1 or 3 /, ...[2, "0", undefined].map((mode) => estimate({ mode }))],
    [/^Mode 1 cold escape exists only for the hybrid vault$/, estimate({ mode: 1 })],
    [/^(?:inputCount|outputCount) must be a safe integer number >= 1/, ...["inputCount", "outputCount"].flatMap((name) => ["1", 0, 1.5].map((count) => estimate({ [name]: count })))],
    [/^(?:extraBytes|dataInputCount) must be a safe integer number >= 0/, ...["extraBytes", "dataInputCount"].flatMap((name) => ["1", -1, 1.5].map((count) => estimate({ [name]: count })))],
    [/^Mode 3 rent refresh requires inputCount = 1 and outputCount in 1\.\.2$/, estimate({ mode: 3, inputCount: 2 }), estimate({ mode: 3, outputCount: 3 })],
    [/^(?:feePerByteNano|minFeeNano) must be a non-negative safe integer/, estimate({ feePerByteNano: -1 }), estimate({ minFeeNano: -1 })],
    [/^estimateStatelessSlhDsaFee: Mode 3 minFeeNano \(2000001\) exceeds consensus refresh fee cap \(2000000\)$/, estimate({ mode: 3, minFeeNano: 2_000_001 })],
  ]) for (const call of calls) refuses(call, reason);
  for (const feeNano of [0, 1_000_000, 2_000_000]) assert.equal(refresh({ feeNano })().tx.outputs.length, feeNano === 0 ? 1 : 2);
  assert.equal(refresh({ vaultBox: poorVault, feeNano: 0 })().tx.outputs[0].value, 2_999_999);
  const leastVault = makeBox(2_000_000, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_least");
  assert.equal(refresh({ vaultBox: leastVault, feeNano: 0 })().tx.outputs[0].value, 2_000_000);
  assert.equal(estimate({ mode: 3, minFeeNano: 2_000_000 })().recommendedFeeNano, 2_000_000n);
  assert.equal(estimate({ feePerByteNano: 0, minFeeNano: 2_000_001 })().recommendedFeeNano, 2_000_001n);

  // what a co-signer may not change
  const parity = (change, unsignedTx = hybMode0.unsignedTx) => () => {
    const signed = simulateCosign(hybMode0.unsignedTx);
    return assertEip12CosignExtensionParity(unsignedTx, change(signed) || signed);
  };
  const unchanged = () => undefined;
  assert.equal(parity(unchanged)().ok, true);
  for (const [reason, ...calls] of [
    [/^unsignedTx\.inputs must be a non-empty array$/, ...[null, {}, { inputs: [] }, { inputs: listLike(jsHyb0) }].map((unsignedTx) => parity(unchanged, unsignedTx))],
    [/^signedTx\.inputs must be an array$/, ...[null, {}, { inputs: listLike(jsHyb0) }].map((signedTx) => () => assertEip12CosignExtensionParity(hybMode0.unsignedTx, signedTx))],
    [/^Co-sign parity: input count mismatch \(unsigned=1, signed=2\)$/, parity((tx) => { tx.inputs.push(tx.inputs[0]); })],
    [/^signedTx\.inputs\[0\]\.boxId must be a string of 64 hex characters/, parity((tx) => { tx.inputs[0] = null; }), parity((tx) => { delete tx.inputs[0].boxId; })],
    [/^Co-sign parity: inputs\[0\] boxId reordered or replaced/, parity((tx) => { tx.inputs[0].boxId = jsHyb1.boxId; })],
    [/^signedTx\.inputs\[0\]\.spendingProof\.extension is missing/, ...[undefined, null, "x", {}, { extension: [] }, { extension: "x" }].map((proof) => parity((tx) => { tx.inputs[0].spendingProof = proof; }))],
    [/^Co-sign parity: dataInputs changed during signing$/, parity((tx) => { tx.dataInputs = [{ boxId: jsOld.boxId }]; })],
    [/^signedTx\.dataInputs\[0\] must be a string of 64 hex characters/, parity((tx) => { tx.dataInputs = [null]; })],
    [/^Co-sign parity: output count mismatch$/, parity((tx) => { tx.outputs.pop(); }), parity((tx) => { delete tx.outputs; }), parity(unchanged, { ...hybMode0.unsignedTx, outputs: undefined })],
    [/^Co-sign parity: outputs\[1\] bytesWithoutRef changed during signing$/, parity((tx) => { tx.outputs[1].value = "1999999"; })],
  ]) for (const call of calls) refuses(call, reason);

  // the verifier names what is wrong with a transaction, and never throws
  const checks = (signedTx, inputBoxes, vaultKind = "pure") => (change = unchanged, args = {}) => {
    const tx = JSON.parse(JSON.stringify(signedTx));
    const result = change(tx);
    return verifyStatelessSlhDsaTx({ signedTx: result === undefined ? tx : result, inputBoxes, height: H, vaultKind, ...args });
  };
  const single = checks(pureSingle.tx, [jsPure0]);
  const batch = checks(pureBatch.tx, [jsMt0, jsMt1, jsMt2]);
  const external = checks(extBuilt.tx, [jsPure0, extBox]);
  const escapes = checks(hybEscape.tx, [jsHyb1, jsHyb0], "hybrid");
  const refreshed = checks(pureRefresh.tx, [jsOld]);
  const plainOld = makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_plain_old");
  const plainRefreshed = checks(refresh({ vaultBox: plainOld })().tx, [plainOld]);
  // the height of the successor takes one byte more than the one of this box, which is allowed
  const earlyVault = makeBox(10 * ERG, pureStubHex, 16_383, "js_two_byte_height");
  const earlyRefreshed = checks(refresh({ vaultBox: earlyVault })().tx, [earlyVault]);
  const setExt = (index, key, value) => (tx) => { tx.inputs[index].spendingProof.extension[key] = value; };
  const setOut = (index, change) => (tx) => { Object.assign(tx.outputs[index], change); };
  const hybridAst = hybEscape.tx.inputs[0].spendingProof.extension["7"];
  for (const check of [single, batch, external, escapes, refreshed, plainRefreshed, earlyRefreshed]) assert.equal(check().ok, true, check().reason);
  assert.equal(single(setOut(0, { creationHeight: H - 10 }), { height: H - 10 }).reason, "outputs[1].creationHeight exceeds height");
  for (const [reason, ...results] of [
    [/^verifyStatelessSlhDsaTx: parameters must be a plain object$/, ...notOptions.map((params) => verifyStatelessSlhDsaTx(params))],
    [/^verifyStatelessSlhDsaTx: unrecognized option key 'inputs'$/, single(unchanged, { inputs: [] })],
    [/^Invalid vaultKind 'stub'/, single(unchanged, { vaultKind: "stub" })],
    [/^Invalid network: stagenet$/, single(unchanged, { network: "stagenet" })],
    [/^signedTx\.inputs must be a non-empty array$/, ...[null, [], "x", 1].map((tx) => single(() => tx)), single((tx) => { tx.inputs = []; }), single((tx) => { tx.inputs = listLike(tx.inputs[0]); })],
    [/^signedTx\.dataInputs must be an array$/, single((tx) => { delete tx.dataInputs; }), single((tx) => { tx.dataInputs = {}; })],
    [/^signedTx\.outputs must be a non-empty array$/, ...[undefined, [], {}].map((outputs) => single((tx) => { tx.outputs = outputs; }))],
    [/^signedTx has more than 32767 inputs or outputs$/, single((tx) => { tx.inputs = Array(32_768).fill(tx.inputs[0]); }), single((tx) => { tx.outputs = Array(32_768).fill(tx.outputs[0]); })],
    [/^signedTx\.id must be a 64-character hex string when provided$/, ...["", tokA.slice(1), 5, [tokA]].map((id) => single((tx) => { tx.id = id; }))],
    [/^signedTx\.inputs\[0\]\.spendingProof\.proofBytes must be a hex string/, single((tx) => { tx.inputs[0] = null; }), ...[undefined, null, []].map((proof) => single((tx) => { tx.inputs[0].spendingProof = proof; })),
      ...[undefined, null, "a", "zz"].map((proofBytes) => single((tx) => { tx.inputs[0].spendingProof.proofBytes = proofBytes; }))],
    [/^signedTx\.inputs\[0\]\.spendingProof\.extension is missing/, ...[undefined, null, [], "x"].map((extension) => single((tx) => { tx.inputs[0].spendingProof.extension = extension; }))],
    [/^signedTx\.outputs\[0\] must have ergoTree, assets and additionalRegisters$/, single((tx) => { tx.outputs[0] = null; }),
      ...[{ ergoTree: undefined }, { assets: undefined }, { assets: {} }, { additionalRegisters: undefined }, { additionalRegisters: [] }].map((change) => single(setOut(0, change)))],
    [/^inputBoxes must list the full box of every signed input, in the same order$/, ...[undefined, [], listLike(jsPure0), [jsPure0, extBox]].map((inputBoxes) => single(unchanged, { inputBoxes }))],
    [/^inputBoxes\[0\] must be a full box object$/, ...[null, jsPure0.boxId].map((box) => single(unchanged, { inputBoxes: [box] }))],
    [/^signedTx\.inputs\[0\]\.boxId does not match inputBoxes\[0\]/, single(unchanged, { inputBoxes: [jsOld] })],
    [/^duplicate input boxId [0-9a-f]{64}$/, external((tx) => { tx.inputs[1] = tx.inputs[0]; }, { inputBoxes: [jsPure0, jsPure0] })],
    [/^inputBoxes\[0\]\.creationHeight 1999990 invalid at height 1999989$/, single(unchanged, { height: H - 11 })],
    [/^signedTx\.inputs\[0\] extension var 7 \(verifier AST\) must be a Sigma Coll\[Byte\] constant hex string$/, single((tx) => { delete tx.inputs[0].spendingProof.extension["7"]; })],
    [/^inputBoxes\[0\]\.ergoTree is not the 64 B stub pinned by the var 7 AST$/, single((tx) => { tx.inputs[0].boxId = extBox.boxId; }, { inputBoxes: [extBox] })],
    [/^signedTx\.inputs\[0\] extension var 0 \(mode\) must be a Sigma SByte constant/, single(setExt(0, "0", "0400")), single((tx) => { delete tx.inputs[0].spendingProof.extension["0"]; })],
    [/^signedTx\.inputs\[2\] is a vault stub input placed after an external input/, batch((tx) => { tx.inputs[1].boxId = extBox.boxId; }, { inputBoxes: [jsMt0, extBox, jsMt2] })],
    [/^signedTx\.inputs\[1\] var 7 AST differs from INPUTS\(0\)$/, batch(setExt(1, "7", hybridAst))],
    [/^signedTx\.inputs\[1\] extension var 7 must be a Sigma Coll\[Byte\] constant hex string$/, batch((tx) => { delete tx.inputs[1].spendingProof.extension["7"]; })],
    [/^signedTx\.inputs\[1\] extension var 0 \(mode\) must be a Sigma SByte constant/, batch(setExt(1, "0", "0402"))],
    [/^signedTx\.inputs\[2\] must use Mode 2 batch delegation, got mode [013]$/, ...["0200", "0201", "0203"].map((mode) => batch(setExt(2, "0", mode)))],
    [/^dataInputBoxes must be an array$/, single(unchanged, { dataInputBoxes: {} }), single(unchanged, { dataInputBoxes: null })],
    [/^dataInputBoxes must match signedTx\.dataInputs one-to-one$/, single(unchanged, { dataInputBoxes: [jsOld] })],
    [/^dataInputBoxes\[0\] does not match signedTx\.dataInputs\[0\]$/, single((tx) => { tx.dataInputs = [{ boxId: jsHyb0.boxId }]; }, { dataInputBoxes: [jsOld] })],
    [/^INPUTS\(0\) mode must be 0, 1 or 3, got (?:2|4|255)$/, ...["0202", "0204", "02ff"].map((mode) => single(setExt(0, "0", mode)))],
    [/^Mode 1 cold escape is not defined for the pure vault$/, single(setExt(0, "0", "0201"))],
    [/^Mode 2 anchor INPUTS\(0\) is expired \(age 1051200 >= 1051200\)$/, batch(unchanged, { height: H - 3 + CONSENSUS_STORAGE_PERIOD })],
    [/^outputs\[0\]\.value \(1\) is below consensus minValuePerByte dust floor$/, single(setOut(0, { value: 1 }))],
    [/^outputs\[0\]\.creationHeight exceeds height$/, single(setOut(0, { creationHeight: H + 1 }))],
    [/^ERG conservation mismatch \(inputs=10000000000, outputs=(?:9999999999|10000000001)\)$/, ...[-1, 1].map((more) => single(setOut(0, { value: 6 * ERG + more })))],
    [/^output token [0-9a-f]{64} exceeds input supply$/, single(setOut(0, { assets: [{ tokenId: tokA, amount: 1 }] })), batch(setOut(0, { assets: [{ tokenId: tokA, amount: 41 }] })),
      ...[jsMt1, jsMt2].map(({ boxId }) => batch(setOut(0, { assets: [{ tokenId: tokA, amount: 40 }, { tokenId: boxId, amount: 1 }] })))], // no new token, whose id would be the one of the first input
    [/^signedTx\.inputs\[0\] extension var 1 \(signature\) must be a Sigma Coll\[Byte\] constant hex string$/, single((tx) => { delete tx.inputs[0].spendingProof.extension["1"]; })],
    [/^signedTx\.inputs\[0\] extension var 1 \(signature\) must start with Coll\[Byte\] type code 0x0e$/, single(setExt(0, "1", "0402"))],
    [/^SLH-DSA signature must be 7856 B, got 2$/, single(setExt(0, "1", "0e02abcd"))],
    [/^signedTx\.inputs\[0\] extension var 2 \(escapeColdPk\) must be a Sigma Coll\[Byte\] constant hex string$/, escapes((tx) => { delete tx.inputs[0].spendingProof.extension["2"]; })],
    [/^escapeColdPk must be 32 B$/, escapes(setExt(0, "2", "0e0101"))],
    [/^SLH-DSA signature does not verify against the recomputed Mode 1 txDigest$/, escapes(setOut(0, { ergoTree: hybStubHex }))],
    [/^Mode 0 \(pure\) requires empty proofBytes on INPUTS\(0\)$/, single((tx) => { tx.inputs[0].spendingProof.proofBytes = "ab"; })],
    [/^Mode 1 \(hybrid\) requires empty proofBytes on INPUTS\(0\)$/, escapes((tx) => { tx.inputs[0].spendingProof.proofBytes = "ab"; })],
    [/^Mode 2 delegated vault input signedTx\.inputs\[2\] requires empty proofBytes$/, batch((tx) => { tx.inputs[2].spendingProof.proofBytes = "ab"; })],
    [/^Mode 3 rent refresh requires empty proofBytes on INPUTS\(0\)$/, refreshed((tx) => { tx.inputs[0].spendingProof.proofBytes = "ab"; })],
    [/^Mode 3 rent refresh requires INPUTS\.size == 1$/, external(setExt(0, "0", "0203"))],
    [/^Mode 3 rent refresh requires 1 or 2 outputs$/, refreshed((tx) => { tx.outputs.push(tx.outputs[1]); })],
    [/^Mode 3 requires box age >= 788400, got 788399$/, refreshed(unchanged, { height: H - 1 })],
    [/^Mode 3 successor script differs from SELF$/, refreshed(setOut(0, { ergoTree: payTreeHex }))],
    [/^Mode 3 successor creationHeight must be within HEIGHT - 5 \.\. HEIGHT$/, ...[H - 6, H + 1].map((creationHeight) => refreshed(setOut(0, { creationHeight })))],
    [/^Mode 3 successor tokens differ from SELF/, ...[[], [...jsOld.assets].reverse(), jsOld.assets.slice(0, 1), [jsOld.assets[0], { ...jsOld.assets[1], amount: 79 }]].map((assets) => refreshed(setOut(0, { assets })))],
    [/^Mode 3 successor must carry empty R4\.\.R9$/, refreshed(setOut(0, { additionalRegisters: { R4: "0402" } }))],
    [/^Mode 3 successor value outside \[max\(2,000,000, SELF\.value - 2,000,000\), SELF\.value\]$/, ...[10 * ERG - 2_000_001, 10 * ERG + 1].map((value) => refreshed(setOut(0, { value })))],
    [/^Mode 3 successor exceeds SELF\.bytesWithoutRef\.size \+ 1$/, plainRefreshed((tx) => { tx.inputs[0].boxId = lateVault.boxId; }, { inputBoxes: [lateVault] })],
    [/^Mode 3 OUTPUTS\(1\) must be a token-free canonical miner fee output$/, refreshed(setOut(1, { ergoTree: payTreeHex })), refreshed(setOut(1, { assets: [{ tokenId: tokA, amount: 1 }] }))],
    [/^ERG conservation mismatch \(input=10000000000, outputs=(?:9999999999|10000000001)\)$/, ...[-1, 1].map((more) => refreshed(setOut(1, { value: 2_000_000 + more })))],
  ]) for (const result of results) mustFail(result, reason, String(reason));
  for (const creationHeight of [H - 5, H]) assert.equal(refreshed(setOut(0, { creationHeight })).ok, true);

  // a fee which nodes do not relay by default is named in a warning
  const lowFee = (fee) => [`low miner fee (${fee} nanoERG < 1000000 nanoERG): nodes do not relay the transaction by default`];
  assert.deepEqual(refreshWith(setFee(1_000_000)).warnings, []);
  assert.deepEqual(refreshWith(setFee(999_999)).warnings, lowFee(999_999));
  assert.deepEqual(refreshWith((tx) => { tx.outputs[0].value += tx.outputs.pop().value; }).warnings, lowFee(0));
  const noFee = verifyOutputs([payOut({ value: 10 * ERG })]);
  assert.equal(noFee.ok, true, noFee.reason);
  assert.deepEqual(noFee.warnings, lowFee(0));
  const refreshToBadFee = JSON.parse(JSON.stringify(pureRefresh.tx));
  refreshToBadFee.outputs[1].ergoTree = "1b0208";
  mustFail(verifyStatelessSlhDsaTx({ signedTx: refreshToBadFee, inputBoxes: [jsOld], height: H, vaultKind: "pure" }), /OUTPUTS\(1\) must be a token-free canonical miner fee output/, "Mode 3 fee script");
  guardCount += 1;

  // G33: Vault stub boxes MUST NOT be passed in externalInputs (would omit Mode 2 delegation and var 7 AST)
  const jsPureExtStub = makeBox(8 * ERG, pureStubHex, H - 8, "js_pure_ext_stub");
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      ...fundArgs,
      vaultInputs: [jsPure0],
      externalInputs: [jsPureExtStub],
      outputs: [{ value: 18 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      allowExternalFunding: true,
    }),
    /externalInputs\[0\] matches this vault's 64 B stub script/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [jsHyb0],
      externalInputs: [jsHyb1],
      outputs: [{ value: 18 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      allowExternalFunding: true,
      deterministic: true,
    }),
    /externalInputs\[0\] matches this vault's 64 B stub script/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({
      escapeColdSeed48: hybEscMat.seed48Hex,
      classicalPkHex,
      primaryPqPkHex: hybPrimMat.publicKeyHex,
      escapeKeyCustody: "separate-cold-seed",
      height: H,
      vaultInputs: [jsHyb0],
      externalInputs: [jsHyb1],
      outputs: [{ value: 18 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      allowExternalFunding: true,
      deterministic: true,
    }),
    /externalInputs\[0\] matches this vault's 64 B stub script/
  );
  guardCount += 1;

  // Mode 3 strips third-party R4..R9 on the incoming box into an empty-register successor (no bricking)
  const regBox = (() => {
    const cand = { value: 10 * ERG, ergoTree: pureStubHex, creationHeight: H - DEFAULT_STORAGE_RENT_REFRESH_AGE, assets: [], additionalRegisters: { R4: "0402", R5: "0504", R6: "0e03616263", R7: "0101", R8: "0200", R9: "0406" } };
    const txIdHex = pq.toHex(pq.blake2b256(Buffer.from("js_reg_m3", "ascii")));
    return { boxId: computeErgoBoxIdHex(cand, txIdHex, 0), transactionId: txIdHex, index: 0, ...cand };
  })();
  const regRefresh = buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: regBox, verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n });
  assert.deepEqual(regRefresh.tx.outputs[0].additionalRegisters, {});
  assert.equal(verifyStatelessSlhDsaTx({ signedTx: regRefresh.tx, inputBoxes: [regBox], height: H, vaultKind: "pure" }).ok, true);

  assert.equal(buildStatelessSlhDsaHybridAstHex(classicalPkHex, hybPrimMat.publicKeyHex, hybEscMat.publicKeyHashHex, "mainnet").length, 1799 * 2);

  if (emitPath) {
    fs.mkdirSync(path.dirname(path.resolve(emitPath)), { recursive: true });
    const bundle = {
      format: "ergo-js-slhdsa-bundle/v1",
      cases: [
        {
          id: "js-pure-mode0-single",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureSingle.txDigestHex,
          inputBoxes: [jsPure0],
          tx: pureSingle.tx,
        },
        {
          id: "js-pure-mode2-multitoken-batch",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureBatch.txDigestHex,
          inputBoxes: [jsMt0, jsMt1, jsMt2],
          tx: pureBatch.tx,
        },
        {
          id: "js-pure-mode3-rent-refresh",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          inputBoxes: [jsOld],
          tx: pureRefresh.tx,
        },
        {
          id: "js-hybrid-mode0-dual",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: true,
          domainTagAscii: HYBRID_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: hybMode0.txDigestHex,
          inputBoxes: [jsHyb0],
          tx: hybMode0.unsignedTx,
        },
        {
          id: "js-hybrid-mode1-cold-escape-batch",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: HYBRID_DOMAIN_MAINNET,
          mode: 1,
          txDigestHex: hybEscape.txDigestHex,
          inputBoxes: [jsHyb1, jsHyb0],
          tx: hybEscape.tx,
        },
        {
          id: "js-pure-mode0-negative-bitflip",
          height: H,
          expectedValid: false,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureSingle.txDigestHex,
          inputBoxes: [jsPure0],
          tx: tamperedTx,
        },
      ],
    };
    fs.writeFileSync(emitPath, JSON.stringify(bundle, null, 2) + "\n", "utf8");
  }

  // 7. Extract and execute the copy-paste JS snippet from docs/WALLET-QUICKSTART-CHECKLIST.md
  //    so doc imports and parameter names can never drift out of sync with the live SDKs.
  const quickstartPath = path.join(repoRoot, "docs", "WALLET-QUICKSTART-CHECKLIST.md");
  const quickstartMd = fs.readFileSync(quickstartPath, "utf8");
  const qsMatch = /```js\r?\n([\s\S]*?)```/.exec(quickstartMd);
  assert.ok(qsMatch, "Missing ```js snippet in docs/WALLET-QUICKSTART-CHECKLIST.md");
  const qsCode = qsMatch[1];
  const ruleBExports = ruleBModule;
  const walletExports = slhDsaWalletModule;
  const importRe = /import\s*\{([\s\S]*?)\}\s*from\s*"([^"]+)";/g;
  let impMatch;
  let importBlocks = 0;
  const boundScope = {};
  while ((impMatch = importRe.exec(qsCode)) !== null) {
    importBlocks += 1;
    const names = impMatch[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const modPath = impMatch[2];
    const mod = modPath === "./scripts/ergo-pq-rule-b.mjs"
      ? ruleBExports
      : modPath === "./scripts/ergo-pq-slhdsa-wallet.mjs"
        ? walletExports
        : null;
    assert.ok(mod, `Unexpected quickstart import path: ${modPath}`);
    for (const name of names) {
      assert.equal(typeof mod[name], "function", `Quickstart imports non-exported symbol '${name}' from ${modPath}`);
      boundScope[name] = mod[name];
    }
  }
  assert.equal(importBlocks, 2, "Quickstart snippet must import both Rule B and SLH-DSA wallet modules");
  const qsBody = qsCode.replace(importRe, "");
  const qsRunner = new Function(
    ...Object.keys(boundScope),
    "mnemonic",
    "passphrase",
    "currentHeight",
    "pureVaultInputs",
    "pureOutputs",
    "classicalPkHex",
    "escapePqPkHashHex",
    "hybridVaultInputs",
    "hybridOutputs",
    `${qsBody}\nreturn { check, stub64Hex, pureRes, hybRes };`
  );
  const qsOut = qsRunner(
    ...Object.values(boundScope),
    vec.fixtures.primaryMnemonic,
    "",
    H,
    [jsPure0],
    [
      { value: 6 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      { value: 4 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    classicalPkHex,
    hybEscMat.publicKeyHashHex,
    [jsHyb0],
    [
      { value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ]
  );
  assert.equal(qsOut.check.authenticated, true);
  assert.equal(qsOut.check.displayAddressAllowed, true);
  assert.equal(qsOut.stub64Hex, pureStubHex);
  assert.equal(qsOut.pureRes.requiresSchnorrCoSign, false);
  assert.equal(qsOut.hybRes.requiresSchnorrCoSign, true);
  assertNoSecretFields(qsOut.pureRes, "quickstartPureRes");
  assertNoSecretFields(qsOut.hybRes, "quickstartHybRes");

  // 8. Test-only FIPS 205 `mod 15` workload and SHA-256 compression oracle (10/10 SLH-DSA-bearing fixtures)
  assert.equal(oracleSpendRecords.length, 6);
  const fips205Mod15Closed = runFips205Mod15Oracle({
    acvp,
    spendRecords: oracleSpendRecords,
    signerKp: pureKp,
    signMsg32: oracleSpendRecords[0].msg,
  });
  assert.equal(fips205Mod15Closed, 10);

  console.log(
    `SLHDSA_WALLET_SDK_VERIFIED=PASS (acvp=4/4 spendVectors=${verifiedSpendVectors}/8 sigCases=${verifiedSigCases}/6 opensslDiff=${opensslDiffStatus} bitFlipRejects=5 builderNegativeGuards=${guardCount} fips205Mod15Oracle=${fips205Mod15Closed}/10 quickstartSnippet=PASS secretLeakCheck=CLEAN)`
  );
}

main();
