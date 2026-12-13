#!/usr/bin/env node
'use strict';

/**
 * ZERO-DEPENDENCY, FAIL-CLOSED verifier for the UTXO Seed-Proof Compatibility Test Suite (v1).
 * Uses Node.js built-in modules ONLY (no npm install, no Rust, no Scala, no Ergo node required).
 *
 * By default, REQUIRES vectors/receipt.json with all 5 tracked file SHA-256 hashes and strict
 * receipt invariants (pass --skip-receipt only during pre-Rust bootstrap to check fixture
 * consistency alone without consensus replay).
 */

import assert from 'node:assert/strict';
import { createECDH, createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const suiteRoot = resolve(__dirname, '..');
const vectorsDir = resolve(suiteRoot, 'vectors');
const skipReceipt = process.argv.includes('--skip-receipt');

const SECP256K1_N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
const HARDENED = 0x80000000;
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const EXPECTED_RECEIPT_FILES = [
  'bitcoin-controls.tsv',
  'bitcoin-inventory.tsv',
  'capacity-defaults.json',
  'derivation-dialects.json',
  'hardened-boundary.json',
];
const EXPECTED_VERIFICATION_SCOPE =
  'Single-input SegWit v0 script evaluation via libbitcoinconsensus (pre-Taproot flags); not full transaction or block validation.';
const EXPECTED_VECTOR_BASIS = {
  'bip32-3': 'executed_upstream_oracle',
  'bip32-4': 'executed_upstream_oracle',
  'btcd-399': 'executed_upstream_oracle',
  'bitcore-depth0-diverge': 'executed_upstream_oracle',
  'bitcore-depth1-diverge': 'executed_upstream_oracle',
  'bitcore-control-match': 'executed_upstream_oracle',
  'ergo-1627-depth0-control': 'source_modeled_from_upstream',
  'ergo-1627-depth2-diverge-upstream': 'pinned_upstream_test_vector',
  'ergo-1627-depth1-diverge-synthetic': 'source_modeled_from_upstream',
  'ergo-pre-eip3-m1-diverge': 'pinned_upstream_test_vector',
  'ergo-pre-eip3-m1-control': 'source_modeled_from_upstream',
};
const VECTOR_REQUIRED_KEYS = [
  'id',
  'dialectId',
  'ecosystem',
  'class',
  'role',
  'verificationBasis',
  'seedKind',
  'seedHex',
  'canonicalPath',
  'dialectPath',
  'leadingZeroDepth',
  'leadingZeroScalarHex',
  'strictBip32',
  'dialectResult',
  'diverges',
  'notes',
];

// Pure-JS RFC 7693 Blake2b-256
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
];
const MASK64 = 0xffffffffffffffffn;
const rotr64 = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & MASK64;

function blake2b256(input) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const h = B2B_IV.slice();
  h[0] ^= 0x01010020n;
  const blockCount = Math.max(1, Math.ceil(bytes.length / 128));
  for (let b = 0; b < blockCount; b++) {
    const isLast = b === blockCount - 1;
    const chunk = Buffer.alloc(128);
    bytes.copy(chunk, 0, b * 128, Math.min(bytes.length, (b + 1) * 128));
    const m = new Array(16);
    for (let i = 0; i < 16; i++) m[i] = chunk.readBigUInt64LE(i * 8);
    const v = new Array(16);
    for (let i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = B2B_IV[i];
    }
    const t = BigInt(isLast ? bytes.length : (b + 1) * 128);
    v[12] ^= t & MASK64;
    v[13] ^= t >> 64n;
    if (isLast) v[14] ^= MASK64;
    const mix = (a, bb, c, d, x, y) => {
      v[a] = (v[a] + v[bb] + x) & MASK64;
      v[d] = rotr64(v[d] ^ v[a], 32);
      v[c] = (v[c] + v[d]) & MASK64;
      v[bb] = rotr64(v[bb] ^ v[c], 24);
      v[a] = (v[a] + v[bb] + y) & MASK64;
      v[d] = rotr64(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) & MASK64;
      v[bb] = rotr64(v[bb] ^ v[c], 63);
    };
    for (let r = 0; r < 12; r++) {
      const s = B2B_SIGMA[r % 10];
      mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
      mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
      mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
      mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
      mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
      mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
      mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
      mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(h[i], i * 8);
  return out;
}

const sha256 = data => createHash('sha256').update(data).digest();
const sha256d = data => sha256(sha256(data));
const hash160 = data => createHash('ripemd160').update(sha256(data)).digest();
const hmac512 = (key, data) => createHmac('sha512', key).update(data).digest();
const ser256 = k => Buffer.from(k.toString(16).padStart(64, '0'), 'hex');
const serShortestUnsigned = k => {
  let h = k.toString(16);
  if (h.length % 2 === 1) h = '0' + h;
  return Buffer.from(h, 'hex');
};
const ser32 = i => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(i >>> 0);
  return b;
};
const toScalar = buf => BigInt('0x' + buf.toString('hex'));

function assertExactKeys(obj, expectedKeys, label) {
  const actual = Object.keys(obj).sort();
  const expected = [...expectedKeys].sort();
  assert.deepEqual(actual, expected, `Unexpected or missing keys on ${label}`);
}

function base58Encode(buf) {
  let num = BigInt('0x' + (buf.toString('hex') || '00'));
  let encoded = '';
  while (num > 0n) {
    encoded = BASE58_ALPHABET[Number(num % 58n)] + encoded;
    num /= 58n;
  }
  for (const byte of buf) {
    if (byte === 0) encoded = '1' + encoded;
    else break;
  }
  return encoded;
}

function compressedPubkey(scalar) {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(ser256(scalar));
  return ecdh.getPublicKey(null, 'compressed');
}

function btcP2pkhAddress(pkBuf) {
  const payload = Buffer.concat([Buffer.of(0x00), hash160(pkBuf)]);
  return base58Encode(Buffer.concat([payload, sha256d(payload).subarray(0, 4)]));
}

function ergoP2pkMainnetAddress(pkBuf) {
  const payload = Buffer.concat([Buffer.of(0x01), pkBuf]);
  return base58Encode(Buffer.concat([payload, blake2b256(payload).subarray(0, 4)]));
}

function parsePath(pathStr) {
  const parts = pathStr.split('/');
  assert.equal(parts[0], 'm');
  return parts.slice(1).map(seg => {
    const isHardened = seg.endsWith("'");
    const num = Number(isHardened ? seg.slice(0, -1) : seg);
    assert(Number.isInteger(num) && num >= 0);
    return [num, isHardened];
  });
}

function deriveMaster(seed) {
  const I = hmac512(Buffer.from('Bitcoin seed', 'ascii'), seed);
  const k = toScalar(I.subarray(0, 32));
  assert(k > 0n && k < SECP256K1_N);
  return { k, c: Buffer.from(I.subarray(32)), depth: 0 };
}

function deriveStep(node, index, isHardened, mode) {
  let data;
  if (isHardened) {
    const strip =
      mode === 'bitcore-noncompliant-bip32' ||
      (mode === 'ergo-pre1627-compact' && node.depth >= 1);
    const keyBytes = strip ? serShortestUnsigned(node.k) : ser256(node.k);
    if (mode === 'btcutil-issue172' && node.depth > 0) {
      keyBytes.fill(0);
      serShortestUnsigned(node.k).copy(keyBytes);
    }
    data = Buffer.concat([Buffer.of(0x00), keyBytes, ser32(index + HARDENED)]);
  } else {
    data = Buffer.concat([compressedPubkey(node.k), ser32(index)]);
  }
  const I = hmac512(node.c, data);
  const il = toScalar(I.subarray(0, 32));
  assert(il < SECP256K1_N);
  const childK = (il + node.k) % SECP256K1_N;
  assert(childK !== 0n);
  return { k: childK, c: Buffer.from(I.subarray(32)), depth: node.depth + 1 };
}

function derivePath(seed, pathStr, mode = 'strict') {
  let node = deriveMaster(seed);
  const trace = [node];
  for (const [index, isHardened] of parsePath(pathStr)) {
    node = deriveStep(node, index, isHardened, mode);
    trace.push(node);
  }
  return { leaf: node, trace };
}

const addrFor = (ecosystem, pkBuf) =>
  ecosystem === 'bitcoin' ? btcP2pkhAddress(pkBuf) : ergoP2pkMainnetAddress(pkBuf);

const wtxidHex = txBuf => Buffer.from(sha256d(txBuf)).reverse().toString('hex');

// ---------------------------------------------------------------------------
// 1. Verify Exhibit 1: Derivation Dialects (strict schema + crypto replay)
// ---------------------------------------------------------------------------
const dialects = JSON.parse(readFileSync(resolve(vectorsDir, 'derivation-dialects.json'), 'utf8'));
assertExactKeys(dialects, ['schema', 'notice', 'taxonomy', 'dialects', 'vectors', 'candidates'], 'derivation-dialects.json');
assert.equal(dialects.schema, 'utxo-seed-proof-compat.derivation-dialects.v1');
assert.deepEqual(dialects.taxonomy, ['serialization_bug', 'path_convention', 'seed_to_master']);

const expectedDepth0 = {
  'btcutil-issue172': true,
  'bitcore-noncompliant-bip32': false,
  'ergo-pre1627-compact': true,
  'ergo-pre-eip3-path': true,
};
assert.deepEqual(dialects.dialects.map(item => item.id).sort(), Object.keys(expectedDepth0).sort());
for (const d of dialects.dialects) {
  assertExactKeys(
    d,
    ['id', 'ecosystem', 'class', 'summary', 'sourcePin', 'sourceUrl', 'oraclePin', 'depth0Preserved', 'incidenceDenominator'],
    `dialect ${d.id}`
  );
  assert(d.sourceUrl.startsWith('https://'), `Non-https sourceUrl in ${d.id}`);
  assert.equal(d.depth0Preserved, expectedDepth0[d.id], `depth0Preserved mismatch on ${d.id}`);
}

assert.deepEqual(dialects.vectors.map(item => item.id).sort(), Object.keys(EXPECTED_VECTOR_BASIS).sort());
const goFixtures = new Map([
  ['bip32-3', ["m/0'", '026557fdda1d5d43d79611f784780471f086d58e8126b8c40acb82272a7712e7f2']],
  ['bip32-4', ["m/0'/1'", '030c57e5dd443e93615e479326a754fe1fb19290091785742f6a7f96d5b6143cb6']],
  ['btcd-399', ["m/0'/0'", '02d5ba43e857215ab590bdd47b061a89dcb3aac269e4c2f8f99df7313ea939a5b1']],
]);
const dialectHasDivergent = new Set();
const dialectHasControl = new Set();

for (const v of dialects.vectors) {
  if (goFixtures.has(v.id)) {
    const [path, key] = goFixtures.get(v.id);
    const control = v.id === 'bip32-3';
    assert.equal(v.dialectId, 'btcutil-issue172');
    assert.equal(v.ecosystem, 'bitcoin');
    assert.equal(v.class, 'serialization_bug');
    assert.equal(v.canonicalPath, path);
    assert.equal(v.dialectPath, path);
    assert.equal(v.leadingZeroDepth, control ? 0 : 1);
    assert.equal(v.dialectResult.compressedPubkey, key);
    assert.equal(v.diverges, !control);
    assert.equal(v.crossDialectCheck.otherDialectId, 'bitcore-noncompliant-bip32');
    assert.equal(v.crossDialectCheck.basis, 'executed_upstream_oracle');
    assert.equal(v.crossDialectCheck.matchesStrict, false);
    assert.notEqual(v.crossDialectCheck.compressedPubkey, key);
  }
  const allowedVectorKeys = [...VECTOR_REQUIRED_KEYS];
  if ('mnemonic' in v) allowedVectorKeys.push('mnemonic');
  if ('crossDialectCheck' in v) allowedVectorKeys.push('crossDialectCheck');
  assertExactKeys(v, allowedVectorKeys, `vector ${v.id}`);
  assert.equal(v.verificationBasis, EXPECTED_VECTOR_BASIS[v.id], `Unexpected verificationBasis on ${v.id}`);
  const seed = Buffer.from(v.seedHex, 'hex');
  if (v.mnemonic) {
    const derivedSeed = pbkdf2Sync(
      Buffer.from(v.mnemonic.normalize('NFKD'), 'utf8'),
      Buffer.from('mnemonic', 'utf8'),
      2048,
      64,
      'sha512'
    );
    assert.equal(derivedSeed.toString('hex'), v.seedHex, `BIP39 seed mismatch for ${v.id}`);
  }
  const strictWalk = derivePath(seed, v.canonicalPath, 'strict');
  const dialectMode = v.class === 'path_convention' ? 'strict' : v.dialectId;
  const dialectWalk = derivePath(seed, v.dialectPath, dialectMode);

  const strictPkBuf = compressedPubkey(strictWalk.leaf.k);
  const dialectPkBuf = compressedPubkey(dialectWalk.leaf.k);
  assert.equal(strictPkBuf.toString('hex'), v.strictBip32.compressedPubkey, `${v.id} strict pk`);
  assert.equal(addrFor(v.ecosystem, strictPkBuf), v.strictBip32.address, `${v.id} strict addr`);
  assert.equal(dialectPkBuf.toString('hex'), v.dialectResult.compressedPubkey, `${v.id} dialect pk`);
  assert.equal(addrFor(v.ecosystem, dialectPkBuf), v.dialectResult.address, `${v.id} dialect addr`);
  assert.equal(strictPkBuf.toString('hex') !== dialectPkBuf.toString('hex'), v.diverges, `${v.id} diverges`);

  if (v.diverges) dialectHasDivergent.add(v.dialectId);
  else dialectHasControl.add(v.dialectId);

  if (v.leadingZeroDepth !== null) {
    const parentHex = ser256(strictWalk.trace[v.leadingZeroDepth].k).toString('hex');
    assert.equal(parentHex.slice(0, 2), '00', `${v.id} expected leading 0x00 at depth ${v.leadingZeroDepth}`);
    assert.equal(parentHex, v.leadingZeroScalarHex, `${v.id} leadingZeroScalarHex`);
  }
  if (v.crossDialectCheck) {
    const otherWalk = derivePath(seed, v.dialectPath, v.crossDialectCheck.otherDialectId);
    const otherPkBuf = compressedPubkey(otherWalk.leaf.k);
    assert.equal(otherPkBuf.toString('hex'), v.crossDialectCheck.compressedPubkey, `${v.id} cross-dialect pk`);
    assert.equal(addrFor(v.ecosystem, otherPkBuf), v.crossDialectCheck.address, `${v.id} cross-dialect addr`);
    assert.equal(
      otherPkBuf.toString('hex') === strictPkBuf.toString('hex'),
      v.crossDialectCheck.matchesStrict,
      `${v.id} cross-dialect matchesStrict`
    );
  }
}

// Charter requirement: every verified dialect has both divergent AND convergent controls
for (const d of dialects.dialects) {
  assert(dialectHasDivergent.has(d.id), `Dialect ${d.id} missing divergent vector`);
  assert(dialectHasControl.has(d.id), `Dialect ${d.id} missing convergent control vector`);
}

// Strict candidate schema check (forbids any extra keys like compressedPubkey)
for (const cand of dialects.candidates) {
  assertExactKeys(cand, ['id', 'ecosystem', 'class', 'status', 'summary', 'requiredOracle'], `candidate ${cand.id}`);
  assert.equal(cand.status, 'candidate_unimplemented');
}

// ---------------------------------------------------------------------------
// 2. Verify Exhibit 2: Hardened Boundary + Explicit Adversary + Controls TSV
// ---------------------------------------------------------------------------
const boundary = JSON.parse(readFileSync(resolve(vectorsDir, 'hardened-boundary.json'), 'utf8'));
assertExactKeys(boundary, ['schema', 'notice', 'fixture', 'adversaryBelowHardenedLine', 'inventorySummary', 'inventory'], 'hardened-boundary.json');
assert.equal(boundary.schema, 'utxo-seed-proof-compat.hardened-boundary.v1');
assert.equal(boundary.fixture.threshold, 2);
assert.equal(boundary.fixture.totalSigners, 3);
assert.equal(boundary.fixture.prevoutSats, 100000);
assert.equal(boundary.fixture.outputSats, 99000);

const signers = boundary.fixture.signers;
assert.equal(signers.length, 3);
for (const s of signers) {
  const seed = Buffer.from(s.seedHex, 'hex');
  const branch = derivePath(seed, "m/48'/0'/0'/2'", 'strict').leaf;
  const leaf = derivePath(seed, boundary.fixture.path, 'strict').leaf;
  assert.equal(compressedPubkey(branch.k).toString('hex'), s.depth4PublicKey);
  assert.equal(branch.c.toString('hex'), s.depth4ChainCode);
  assert.equal(compressedPubkey(leaf.k).toString('hex'), s.leafPublicKey);
}

const sortedKeys = signers.map(s => s.leafPublicKey).sort();
const expectedWitnessScript = '52' + sortedKeys.map(k => '21' + k).join('') + '53ae';
assert.equal(expectedWitnessScript, boundary.fixture.witnessScript);
const expectedScriptPubKey = '0020' + sha256(Buffer.from(expectedWitnessScript, 'hex')).toString('hex');
assert.equal(expectedScriptPubKey, boundary.fixture.scriptPubKey);

// Explicit Adversary below the hardened line: BOTH Alice and Bob exported depth-4 xpubs
const adv = boundary.adversaryBelowHardenedLine;
assertExactKeys(
  adv,
  [
    'targetSigners',
    'knownPublicInputs',
    'curveBreakOutputs',
    'reconstructedBranchesMatchSigners',
    'reconstructedLeavesMatchSigners',
    'forgedCaseEquivalence',
    'forgedWtxid',
    'forgedTxBytes',
    'hardenedBarrierNote',
  ],
  'adversaryBelowHardenedLine'
);
assert.deepEqual(adv.targetSigners, ['Alice', 'Bob']);
assert.deepEqual(adv.forgedCaseEquivalence, [60, 52, 56]);
assert.equal(adv.reconstructedBranchesMatchSigners, true);
assert.equal(adv.reconstructedLeavesMatchSigners, true);
assert(typeof adv.hardenedBarrierNote === 'string' && adv.hardenedBarrierNote.includes('HMAC-SHA512') && adv.hardenedBarrierNote.includes(`${adv.forgedTxBytes}-byte`));
assert.equal(adv.knownPublicInputs.exportedDepth4Xpubs.length, 2);
assert.equal(adv.curveBreakOutputs.length, 2);

for (let i = 0; i < 2; i++) {
  const signer = signers[i];
  const pubInput = adv.knownPublicInputs.exportedDepth4Xpubs[i];
  const breakOut = adv.curveBreakOutputs[i];
  assert.equal(pubInput.signer, signer.name);
  assert.equal(pubInput.depth4PublicKey, signer.depth4PublicKey);
  assert.equal(pubInput.depth4ChainCode, signer.depth4ChainCode);
  assert.equal(breakOut.signer, signer.name);

  const recoveredScalar = BigInt('0x' + breakOut.recoveredDepth4ScalarHex);
  assert.equal(compressedPubkey(recoveredScalar).toString('hex'), signer.depth4PublicKey);
  let node = { k: recoveredScalar, c: Buffer.from(pubInput.depth4ChainCode, 'hex'), depth: 4 };
  node = deriveStep(node, 0, false, 'strict');
  node = deriveStep(node, 0, false, 'strict');
  assert.equal(ser256(node.k).toString('hex'), breakOut.derivedLeafScalarHex);
  assert.equal(compressedPubkey(node.k).toString('hex'), signer.leafPublicKey);
  assert.equal(compressedPubkey(node.k).toString('hex'), breakOut.derivedLeafPublicKey);
}

// Verify all 64 inventory rows + bitcoin-inventory.tsv + per-row txBytes + inventorySummary
const invLines = readFileSync(resolve(vectorsDir, 'bitcoin-inventory.tsv'), 'utf8').trimEnd().split('\n');
assert.equal(invLines.length, 64);
assert.equal(boundary.inventory.length, 64);

let rejected = 0;
let spendOnly = 0;
let both = 0;
let minBytes = Infinity;
let maxBytes = 0;
const maskTxs = new Map();

for (let code = 0; code < 64; code++) {
  const row = boundary.inventory[code];
  const [cStr, maskStr, seedsStr, accStr, txHex] = invLines[code].split('\t');
  const states = [Math.floor(code / 16) % 4, Math.floor(code / 4) % 4, code % 4];
  const expectedMask = (states[0] ? 1 : 0) | (states[1] ? 2 : 0) | (states[2] ? 4 : 0);
  const expectedSeeds = states.filter(s => s === 3).length;
  const expectedAccepted = states.filter(Boolean).length >= 2;
  const txBuf = Buffer.from(txHex, 'hex');
  assert.equal(txBuf.toString('hex'), txHex);
  const computedWtxid = wtxidHex(txBuf);
  minBytes = Math.min(minBytes, txBuf.length);
  maxBytes = Math.max(maxBytes, txBuf.length);

  assert.equal(Number(cStr), code);
  assert.equal(Number(maskStr), expectedMask);
  assert.equal(Number(seedsStr), expectedSeeds);
  assert.equal(accStr === 'true', expectedAccepted);
  assert.deepEqual(row, {
    code,
    states,
    signerMask: expectedMask,
    matchingSeeds: expectedSeeds,
    spendAccepted: expectedAccepted,
    twoSeedModel: expectedSeeds >= 2,
    txBytes: txBuf.length,
    wtxid: computedWtxid,
  });
  if (!maskTxs.has(expectedMask)) maskTxs.set(expectedMask, txHex);
  else assert.equal(maskTxs.get(expectedMask), txHex, `Mask ${expectedMask} tx inconsistency at code ${code}`);

  if (!expectedAccepted) rejected++;
  else if (expectedSeeds < 2) spendOnly++;
  else both++;
}

assert.deepEqual(boundary.inventorySummary, {
  totalCases: 64,
  rejected: 10,
  spendOnly: 44,
  bothSpendAndTwoSeed: 10,
  txByteSizeRange: { minBytes, maxBytes },
  identicalWtxidPresets: {
    codes: [60, 52, 56],
    txBytes: 349,
    wtxid: adv.forgedWtxid,
  },
});
assert.deepEqual([rejected, spendOnly, both], [10, 44, 10]);

const tx60 = invLines[60].split('\t')[4];
assert.equal(invLines[52].split('\t')[4], tx60);
assert.equal(invLines[56].split('\t')[4], tx60);
assert.equal(Buffer.from(tx60, 'hex').length, adv.forgedTxBytes);
assert.equal(wtxidHex(Buffer.from(tx60, 'hex')), adv.forgedWtxid);

// Verify bitcoin-controls.tsv structure and primary tx consistency
const ctrlLines = readFileSync(resolve(vectorsDir, 'bitcoin-controls.tsv'), 'utf8').trimEnd().split('\n');
assert.equal(ctrlLines.length, 9);
for (let mask = 0; mask < 8; mask++) {
  const cols = ctrlLines[mask].split('\t');
  const expectedAccept = [3, 5, 6, 7].includes(mask);
  assert.equal(cols[0], String(mask));
  assert.equal(cols[1], String(expectedAccept));
  assert.equal(cols.length, expectedAccept ? 7 : 4);
  assert.equal(cols[2], maskTxs.get(mask), `Control primary tx mismatch for mask ${mask}`);
  for (const hexCol of cols.slice(2)) {
    assert(/^[0-9a-f]+$/.test(hexCol) && hexCol.length % 2 === 0, `Invalid hex in control row ${mask}`);
    const b = Buffer.from(hexCol, 'hex');
    assert.equal(b.toString('hex'), hexCol);
    assert(hexCol.includes(expectedWitnessScript), `Control tx missing witnessScript on mask ${mask}`);
  }
  for (const negCol of cols.slice(3)) {
    assert.notEqual(negCol, cols[2], `Negative control equals primary tx on mask ${mask}`);
  }
}
const advCols = ctrlLines[8].split('\t');
assert.equal(advCols[0], 'adversary_exported_xpubs');
assert.equal(advCols[1], 'true');
assert.equal(advCols.length, 4);
assert.equal(advCols[2], tx60);
for (const hexCol of advCols.slice(2)) {
  assert(/^[0-9a-f]+$/.test(hexCol) && hexCol.length % 2 === 0, 'Invalid hex in adversary control row');
  const b = Buffer.from(hexCol, 'hex');
  assert.equal(b.toString('hex'), hexCol);
  assert(hexCol.includes(expectedWitnessScript), 'Adversary control tx missing witnessScript');
}
assert.notEqual(advCols[3], advCols[2], 'Adversary negative control equals primary forged tx');

// ---------------------------------------------------------------------------
// 3. Verify Exhibit 3: Parameterized Capacity Defaults
// ---------------------------------------------------------------------------
const cap = JSON.parse(readFileSync(resolve(vectorsDir, 'capacity-defaults.json'), 'utf8'));
assertExactKeys(cap, ['schema', 'kind', 'notice', 'bitcoinWeightModel', 'references', 'presets'], 'capacity-defaults.json');
assert.equal(cap.schema, 'utxo-seed-proof-compat.capacity-defaults.v1');
assert.equal(cap.kind, 'parameterized_model_not_measured');
for (const ref of cap.references) assert(ref.url.startsWith('https://'));
for (const p of cap.presets) {
  const txWu = p.baseTxNonWitnessBytes * cap.bitcoinWeightModel.nonWitnessWuPerByte + Math.round(p.proofKiB * 1024) * cap.bitcoinWeightModel.witnessWuPerByte;
  const usableWu = Math.floor((cap.bitcoinWeightModel.maxBlockWeightUnits * p.blockSharePct) / 100);
  const proofsPerBlock = Math.floor(usableWu / txWu);
  assert(proofsPerBlock >= 1, `Preset ${p.id} must fit at least 1 proof per block`);
}

// ---------------------------------------------------------------------------
// 4. Fail-Closed Receipt Enforcement
// ---------------------------------------------------------------------------
const receiptPath = resolve(vectorsDir, 'receipt.json');
if (skipReceipt) {
  console.log(
    `OK (FIXTURE CONSISTENCY ONLY, --skip-receipt: no Bitcoin Core consensus replay checked): ${dialects.vectors.length} derivation vectors (+ ${dialects.candidates.length} candidates), 64 BIP48 inventory cases + adversary xpub-forgery (${adv.forgedTxBytes} B, wtxid ${adv.forgedWtxid}).`
  );
  process.exit(0);
}

assert(existsSync(receiptPath), 'Fail-closed: vectors/receipt.json is required (pass --skip-receipt only for fixture-only check)');
const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
assertExactKeys(
  receipt,
  [
    'schema',
    'bitcoinCoreVersion',
    'verificationScope',
    'fileSha256',
    'inventoryVerified',
    'distinctControlsRejected',
    'totalControlExecutions',
    'adversaryForgedAccepted',
    'adversaryForgedWtxid',
  ],
  'vectors/receipt.json'
);
assert.equal(receipt.schema, 'utxo-seed-proof-compat.receipt.v1');
assert.equal(receipt.bitcoinCoreVersion, '26.0');
assert.equal(receipt.verificationScope, EXPECTED_VERIFICATION_SCOPE);
assertExactKeys(receipt.fileSha256, EXPECTED_RECEIPT_FILES, 'receipt.fileSha256');

for (const fileName of EXPECTED_RECEIPT_FILES) {
  const actual = sha256(readFileSync(resolve(vectorsDir, fileName))).toString('hex');
  assert.equal(actual, receipt.fileSha256[fileName], `Receipt SHA-256 mismatch for ${fileName}`);
}

assert.deepEqual(receipt.inventoryVerified, { total: 64, accepted: 54, rejected: 10 });
assert.equal(receipt.distinctControlsRejected, 19);
assert.equal(receipt.totalControlExecutions, 31);
assert.equal(receipt.adversaryForgedAccepted, true);
assert.equal(receipt.adversaryForgedWtxid, adv.forgedWtxid);

console.log(
  `OK (zero-dep + receipt binding): ${dialects.vectors.length} derivation vectors (+ ${dialects.candidates.length} candidates), 64 BIP48 cases (${minBytes}-${maxBytes} B) + adversary xpub-forgery (${adv.forgedTxBytes} B, wtxid ${adv.forgedWtxid}), bound to Bitcoin Core ${receipt.bitcoinCoreVersion} receipt (${receipt.distinctControlsRejected} distinct negative checks / ${receipt.totalControlExecutions} executions).`
);
