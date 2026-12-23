/**
 * Ergo Zero-Fork Quantum Vaults - Pure Zero-Dependency RFC 7693 Blake2b-256 + WOTS+ / XMSS Engine.
 *
 * Designed to match `ergo.quantum.WotsPlus` (Scala / Sigma v6 `blake2b256`) BIT-FOR-BIT across
 * all three security tiers (L1-128, L3-192, L5-256), usable directly in browsers (GitHub Pages /
 * web wallets) and Node.js with ZERO external dependencies or build steps.
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const MASK64 = 0xffffffffffffffffn;

  const IV = new BigUint64Array([
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn,
    0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
    0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
  ]);

  const SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
  ];

  function rotr64(x, n) {
    return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
  }

  function compress(h, block, t, isLast) {
    const v = new BigUint64Array(16);
    const m = new BigUint64Array(16);
    for (let i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = IV[i];
    }
    v[12] ^= t & MASK64;
    v[13] ^= t >> 64n;
    if (isLast) v[14] ^= MASK64;

    const dv = new DataView(block.buffer, block.byteOffset, 128);
    for (let i = 0; i < 16; i++) {
      m[i] = dv.getBigUint64(i * 8, true);
    }

    function G(a, b, c, d, x, y) {
      v[a] = (v[a] + v[b] + x) & MASK64;
      v[d] = rotr64(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & MASK64;
      v[b] = rotr64(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & MASK64;
      v[d] = rotr64(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & MASK64;
      v[b] = rotr64(v[b] ^ v[c], 63n);
    }

    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]);
      G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]);
      G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]);
      G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]);
      G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for (let i = 0; i < 8; i++) {
      h[i] ^= v[i] ^ v[i + 8];
    }
  }

  /** Exact RFC 7693 Blake2b-256 (32-byte digest matching Ergo Sigma `blake2b256`). */
  function blake2b256(input) {
    const isByteArray =
      input instanceof Uint8Array ||
      (ArrayBuffer.isView(input) && Object.prototype.toString.call(input) === "[object Uint8Array]");
    const data = isByteArray ? input : new TextEncoder().encode(String(input));
    const h = new BigUint64Array(IV);
    h[0] ^= 0x01010020n; // fanout=1, depth=1, keylen=0, outlen=32

    const block = new Uint8Array(128);
    let offset = 0;
    const len = data.length;

    while (offset + 128 < len) {
      block.set(data.subarray(offset, offset + 128), 0);
      offset += 128;
      compress(h, block, BigInt(offset), false);
    }

    block.fill(0);
    if (offset < len) {
      block.set(data.subarray(offset, len), 0);
    }
    compress(h, block, BigInt(len), true);

    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) {
      dv.setBigUint64(i * 8, h[i], true);
    }
    return out;
  }

  // --- Byte Helpers ---
  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  function toHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function fromHex(hex) {
    if (typeof hex !== "string" || /[^0-9a-f]/i.test(hex)) throw new Error("Invalid hex string");
    const clean = hex;
    if (clean.length % 2 !== 0) throw new Error("Odd hex length");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function longToBytesBe(num) {
    const out = new Uint8Array(8);
    const dv = new DataView(out.buffer);
    dv.setBigInt64(0, BigInt(num), false);
    return out;
  }

  function utf8(str) {
    return new TextEncoder().encode(str);
  }

  // --- Exact WotsPlus.scala Protocol Constants & Multi-Tier WOTS+ / XMSS Engine ---
  const WOTS_DOMAIN_TAG = utf8("ERGO_PQ_WOTS_V2");
  const WOTS_RAND_TAG = utf8("ERGO_PQ_RAND_V2");
  const LEAF_PREFIX = new Uint8Array([0x00]);
  const NODE_PREFIX = new Uint8Array([0x01]);

  const TIERS = {
    "L1-128": { name: "L1-128", hashLen: 16, msgChains: 32, csumChains: 3, totalChains: 35, maxStep: 15 },
    "L3-192": { name: "L3-192", hashLen: 24, msgChains: 48, csumChains: 3, totalChains: 51, maxStep: 15 },
    "L5-256": { name: "L5-256", hashLen: 32, msgChains: 64, csumChains: 3, totalChains: 67, maxStep: 15 }
  };

  function hashN(tier, input) {
    const full = blake2b256(input);
    return tier.hashLen === 32 ? full : full.subarray(0, tier.hashLen);
  }

  function seedPrefixFor(vaultNftId, signerSlot, leafIndex) {
    return concatBytes(vaultNftId, new Uint8Array([signerSlot & 0xff]), longToBytesBe(leafIndex));
  }

  function wotsMessageDigest(tier, randomizerR, vaultNftId, signerSlot, leafIndex, outsDigest) {
    return hashN(tier, concatBytes(WOTS_DOMAIN_TAG, randomizerR, seedPrefixFor(vaultNftId, signerSlot, leafIndex), outsDigest));
  }

  function digestToDigits(tier, digestN) {
    if (digestN.length !== tier.hashLen) throw new Error(`Expected ${tier.hashLen} bytes, got ${digestN.length}`);
    const digits = new Array(tier.totalChains);
    let csum = 0;
    for (let i = 0; i < tier.hashLen; i++) {
      const u = digestN[i];
      const hi = Math.floor(u / 16);
      const lo = u % 16;
      digits[2 * i] = hi;
      digits[2 * i + 1] = lo;
      csum += (15 - hi) + (15 - lo);
    }
    const base = tier.msgChains;
    digits[base] = Math.floor(csum / 256) % 16;
    digits[base + 1] = Math.floor(csum / 16) % 16;
    digits[base + 2] = csum % 16;
    return digits;
  }

  function chainAdvance(tier, prefix, chainIdx, startStep, endStepExclusive, startVal) {
    let acc = startVal;
    const buf = new Uint8Array(prefix.length + 2 + tier.hashLen);
    buf.set(prefix, 0);
    buf[prefix.length] = chainIdx & 0xff;
    for (let s = startStep; s < endStepExclusive; s++) {
      buf[prefix.length + 1] = s & 0xff;
      buf.set(acc, prefix.length + 2);
      acc = hashN(tier, buf);
    }
    return acc;
  }

  function deriveLeafSecrets(tier, masterSeed, vaultNftId, signerSlot, leafIndex) {
    const prefix = seedPrefixFor(vaultNftId, signerSlot, leafIndex);
    const secrets = new Array(tier.totalChains);
    for (let i = 0; i < tier.totalChains; i++) {
      secrets[i] = hashN(tier, concatBytes(masterSeed, prefix, new Uint8Array([i & 0xff])));
    }
    return secrets;
  }

  function compressLeafPk(tier, prefix, pubEnds) {
    let acc = concatBytes(LEAF_PREFIX, prefix);
    for (let i = 0; i < pubEnds.length; i++) {
      acc = hashN(tier, concatBytes(acc, pubEnds[i]));
    }
    return acc;
  }

  function merkleParentHash(tier, vaultNftId, signerSlot, level, parentIdx, left, right) {
    return hashN(
      tier,
      concatBytes(NODE_PREFIX, vaultNftId, new Uint8Array([signerSlot & 0xff, level & 0xff]), longToBytesBe(parentIdx), left, right)
    );
  }

  function computeLeafHash(tier, masterSeed, vaultNftId, signerSlot, leafIndex) {
    const prefix = seedPrefixFor(vaultNftId, signerSlot, leafIndex);
    const secrets = deriveLeafSecrets(tier, masterSeed, vaultNftId, signerSlot, leafIndex);
    const pubEnds = new Array(tier.totalChains);
    for (let i = 0; i < tier.totalChains; i++) {
      pubEnds[i] = chainAdvance(tier, prefix, i, 0, tier.maxStep, secrets[i]);
    }
    return compressLeafPk(tier, prefix, pubEnds);
  }

  function buildXmssTree(tier, depth, masterSeed, vaultNftId, signerSlot = 0) {
    if (!Number.isInteger(depth) || depth < 1 || depth > 16) throw new RangeError("Invalid tree depth");
    if (masterSeed.length !== 32 || vaultNftId.length !== 32) throw new Error("Expected 32-byte seed and NFT ID");
    const numLeaves = 1 << depth;
    const leafLayer = new Array(numLeaves);
    for (let idx = 0; idx < numLeaves; idx++) {
      leafLayer[idx] = computeLeafHash(tier, masterSeed, vaultNftId, signerSlot, idx);
    }
    const layers = [leafLayer];
    let current = leafLayer;
    for (let lvl = 0; lvl < depth; lvl++) {
      const next = new Array(current.length / 2);
      for (let i = 0; i < current.length; i += 2) {
        next[i / 2] = merkleParentHash(tier, vaultNftId, signerSlot, lvl, i / 2, current[i], current[i + 1]);
      }
      layers.push(next);
      current = next;
    }
    return { tier, depth, numLeaves, masterSeed, vaultNftId, signerSlot, layers, root: layers[layers.length - 1][0] };
  }

  function authPath(tree, leafIndex) {
    const n = tree.tier.hashLen;
    const out = new Uint8Array(tree.depth * n);
    let idx = leafIndex;
    for (let lvl = 0; lvl < tree.depth; lvl++) {
      const sib = tree.layers[lvl][idx ^ 1];
      out.set(sib, lvl * n);
      idx = idx >> 1;
    }
    return out;
  }

  function signOutputs(tree, leafIndex, outsDigest) {
    if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= tree.numLeaves || outsDigest.length !== 32)
      throw new RangeError("Invalid signing leaf or digest");
    const tier = tree.tier;
    const prefix = seedPrefixFor(tree.vaultNftId, tree.signerSlot, leafIndex);
    const r = hashN(tier, concatBytes(WOTS_RAND_TAG, tree.masterSeed, prefix, outsDigest));
    const msgDig = wotsMessageDigest(tier, r, tree.vaultNftId, tree.signerSlot, leafIndex, outsDigest);
    const digits = digestToDigits(tier, msgDig);
    const secrets = deriveLeafSecrets(tier, tree.masterSeed, tree.vaultNftId, tree.signerSlot, leafIndex);
    const n = tier.hashLen;
    const sigFlat = new Uint8Array(tier.totalChains * n);
    for (let i = 0; i < tier.totalChains; i++) {
      const chunk = chainAdvance(tier, prefix, i, 0, digits[i], secrets[i]);
      sigFlat.set(chunk, i * n);
    }
    return { randomizerR: r, sigFlat, authPathFlat: authPath(tree, leafIndex), msgDigest: msgDig, digits };
  }

  function verifyOffchain(tier, vaultNftId, signerSlot, leafIndex, expectedRoot, depth, outsDigest, bundle) {
    const n = tier.hashLen;
    if (!Number.isInteger(depth) || depth < 1 || depth > 16 || !Number.isInteger(leafIndex) ||
        leafIndex < 0 || leafIndex >= (1 << depth) || vaultNftId.length !== 32 || outsDigest.length !== 32 ||
        expectedRoot.length !== n || bundle.randomizerR.length !== n || bundle.sigFlat.length !== tier.totalChains * n ||
        bundle.authPathFlat.length !== depth * n) return false;
    const msgDig = wotsMessageDigest(tier, bundle.randomizerR, vaultNftId, signerSlot, leafIndex, outsDigest);
    const digits = digestToDigits(tier, msgDig);
    const prefix = seedPrefixFor(vaultNftId, signerSlot, leafIndex);
    const pubEnds = new Array(tier.totalChains);
    for (let i = 0; i < tier.totalChains; i++) {
      const chunk = bundle.sigFlat.subarray(i * n, (i + 1) * n);
      pubEnds[i] = chainAdvance(tier, prefix, i, digits[i], tier.maxStep, chunk);
    }
    let curHash = compressLeafPk(tier, prefix, pubEnds);
    let curIdx = leafIndex;
    for (let lvl = 0; lvl < depth; lvl++) {
      const sib = bundle.authPathFlat.subarray(lvl * n, (lvl + 1) * n);
      const isRight = (curIdx % 2) === 1;
      const parentIdx = Math.floor(curIdx / 2);
      curHash = isRight
        ? merkleParentHash(tier, vaultNftId, signerSlot, lvl, parentIdx, sib, curHash)
        : merkleParentHash(tier, vaultNftId, signerSlot, lvl, parentIdx, curHash, sib);
      curIdx = parentIdx;
    }
    return toHex(curHash) === toHex(expectedRoot);
  }

  const api = {
    blake2b256,
    TIERS,
    hashN,
    toHex,
    fromHex,
    utf8,
    longToBytesBe,
    digestToDigits,
    wotsMessageDigest,
    buildXmssTree,
    signOutputs,
    verifyOffchain
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoPqBlake2b = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
