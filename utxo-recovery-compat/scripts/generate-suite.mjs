#!/usr/bin/env node
'use strict';

/**
 * Generates and cross-checks all UTXO Seed-Proof Compatibility Test Suite (v1)
 * vectors and Bitcoin Script transaction TSVs against pinned upstream oracles:
 *   - bitcore-lib@10.10.7  (gitHead 5cf987eae0b62332ee995c6dbb1aa6be673f4038)
 *   - bitcoinjs-lib@7.0.5  (P2WSH scriptPubKey, witnessScript, BIP143 sighash)
 *   - tiny-secp256k1@2.2.5 (deterministic RFC 6979 ECDSA signatures)
 *
 * All seeds and mnemonics are public, disposable test fixtures. Never fund them.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createECDH, createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const suiteRoot = resolve(__dirname, '..');
const vectorsDir = resolve(suiteRoot, 'vectors');
mkdirSync(vectorsDir, { recursive: true });

const requireOracle = createRequire(resolve(suiteRoot, 'oracles', 'package.json'));
const bitcore = requireOracle('bitcore-lib');
const bitcoin = requireOracle('bitcoinjs-lib');
const secp = requireOracle('tiny-secp256k1');

const { HDPrivateKey, PrivateKey, Networks } = bitcore;

const SECP256K1_N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
const HARDENED = 0x80000000;
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

// Full 40-hex upstream commit pins
const BITCORE_DOC_SHA = '4c4fc8e5813608c27d4657c8f5c0da38545fe32b';
const BITCORE_ORACLE_SHA = '5cf987eae0b62332ee995c6dbb1aa6be673f4038';
const ERGO_NODE_SHA = 'c1a69f65df2228ce26b7d1c2360b472ef79fc55c';
const SIGMASTATE_SHA = '23dd29f612249c169d09fae9bca76d7cc02e144c';
const SOUNDCALC_SHA = '831c0842e601362bcb16b78b9e0b78abf16b9e17';
const ERGO_QV_SHA = 'd10173e7bbe7a9125ebce80c3f90ec65006803d6';

// ---------------------------------------------------------------------------
// Minimal RFC 7693 Blake2b-256 (for Ergo mainnet P2PK address checksums)
// ---------------------------------------------------------------------------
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

assert.equal(
  blake2b256(Buffer.alloc(0)).toString('hex'),
  '0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8'
);
assert.equal(
  blake2b256(Buffer.from('abc', 'utf8')).toString('hex'),
  'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319'
);

// ---------------------------------------------------------------------------
// Encoding & BIP32 primitives (independent Node crypto implementation)
// ---------------------------------------------------------------------------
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

function compressedPubkey(scalar) {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(ser256(scalar));
  return ecdh.getPublicKey(null, 'compressed');
}

function btcP2pkhAddress(pubkeyBuf) {
  const payload = Buffer.concat([Buffer.of(0x00), hash160(pubkeyBuf)]);
  const checksum = sha256d(payload).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

function ergoP2pkMainnetAddress(pubkeyBuf) {
  const payload = Buffer.concat([Buffer.of(0x01), pubkeyBuf]);
  const checksum = blake2b256(payload).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

function bip39Seed(mnemonic, passphrase = '') {
  return pbkdf2Sync(
    Buffer.from(mnemonic.normalize('NFKD'), 'utf8'),
    Buffer.from(('mnemonic' + passphrase).normalize('NFKD'), 'utf8'),
    2048,
    64,
    'sha512'
  );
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
      mode === 'bitcore_legacy' || (mode === 'ergo_pre1627' && node.depth >= 1);
    const keyBytes = strip ? serShortestUnsigned(node.k) : ser256(node.k);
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

function derivePath(seed, steps, mode = 'strict') {
  let node = deriveMaster(seed);
  const trace = [node];
  for (const [index, isHardened] of steps) {
    node = deriveStep(node, index, isHardened, mode);
    trace.push(node);
  }
  return { leaf: node, trace };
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

function wtxidHex(txBytes) {
  return Buffer.from(sha256d(txBytes)).reverse().toString('hex');
}

// ---------------------------------------------------------------------------
// EXHIBIT 1: Historical wallet derivation dialects
// ---------------------------------------------------------------------------
const bitcoreSeedOf = i => sha256(Buffer.from('seed-proof exhibit ' + i, 'utf8'));

function bitcoreOracleDerive(seed, pathStr, fnName) {
  const root = HDPrivateKey.fromSeed(seed, Networks.livenet);
  let node = root;
  for (const [idx, isHardened] of parsePath(pathStr)) {
    node = node[fnName](idx, isHardened);
  }
  return {
    compressedPubkey: node.publicKey.toString(),
    address: node.privateKey.toAddress().toString(),
  };
}

function buildBitcoreVector(id, seedIndex, role, notes, includeErgoCrossCheck = false) {
  const seed = bitcoreSeedOf(seedIndex);
  const path = "m/44'/0'/0'/0/0";
  const steps = parsePath(path);
  const strictWalk = derivePath(seed, steps, 'strict');
  const bitcoreWalk = derivePath(seed, steps, 'bitcore_legacy');

  const strictOracle = bitcoreOracleDerive(seed, path, 'deriveChild');
  const legacyOracle = bitcoreOracleDerive(seed, path, 'deriveNonCompliantChild');

  const strictPk = compressedPubkey(strictWalk.leaf.k).toString('hex');
  const strictAddr = btcP2pkhAddress(compressedPubkey(strictWalk.leaf.k));
  const legacyPk = compressedPubkey(bitcoreWalk.leaf.k).toString('hex');
  const legacyAddr = btcP2pkhAddress(compressedPubkey(bitcoreWalk.leaf.k));

  assert.equal(strictPk, strictOracle.compressedPubkey);
  assert.equal(strictAddr, strictOracle.address);
  assert.equal(legacyPk, legacyOracle.compressedPubkey);
  assert.equal(legacyAddr, legacyOracle.address);
  assert.equal(new PrivateKey(ser256(strictWalk.leaf.k).toString('hex'), Networks.livenet).toAddress().toString(), strictAddr);

  const lzDepth = strictWalk.trace.slice(0, 3).findIndex(n => ser256(n.k)[0] === 0);
  const entry = {
    id,
    dialectId: 'bitcore-noncompliant-bip32',
    ecosystem: 'bitcoin',
    class: 'serialization_bug',
    role,
    verificationBasis: 'executed_upstream_oracle',
    seedKind: 'synthetic_32b',
    seedHex: seed.toString('hex'),
    canonicalPath: path,
    dialectPath: path,
    leadingZeroDepth: lzDepth >= 0 ? lzDepth : null,
    leadingZeroScalarHex: lzDepth >= 0 ? ser256(strictWalk.trace[lzDepth].k).toString('hex') : null,
    strictBip32: { compressedPubkey: strictPk, address: strictAddr },
    dialectResult: { compressedPubkey: legacyPk, address: legacyAddr },
    diverges: strictPk !== legacyPk,
    notes,
  };

  if (includeErgoCrossCheck) {
    const ergoRuleWalk = derivePath(seed, steps, 'ergo_pre1627');
    const ergoRulePk = compressedPubkey(ergoRuleWalk.leaf.k).toString('hex');
    const ergoRuleAddr = btcP2pkhAddress(compressedPubkey(ergoRuleWalk.leaf.k));
    assert.equal(ergoRulePk, strictPk);
    entry.crossDialectCheck = {
      otherDialectId: 'ergo-pre1627-compact',
      basis: 'source_modeled_from_upstream',
      compressedPubkey: ergoRulePk,
      address: ergoRuleAddr,
      matchesStrict: ergoRulePk === strictPk,
    };
  }
  return entry;
}

// Ergo depth-0 control seed (64-byte synthetic ctr = 578)
const ergoDepth0Seed = Buffer.alloc(64);
ergoDepth0Seed[62] = (578 >> 8) & 0xff;
ergoDepth0Seed[63] = 578 & 0xff;
const ergoPath = "m/44'/429'/0'/0/0";
const ergoSteps = parsePath(ergoPath);
const ergoD0Strict = derivePath(ergoDepth0Seed, ergoSteps, 'strict');
const ergoD0Pre1627 = derivePath(ergoDepth0Seed, ergoSteps, 'ergo_pre1627');
const ergoD0BitcoreRule = derivePath(ergoDepth0Seed, ergoSteps, 'bitcore_legacy');
// Execute Bitcore oracle on the exact same 64-byte depth-0 seed and path m/44'/429'/0'/0/0 to corroborate depth-0 stripping directly!
const ergoD0BitcoreOracleStrict = bitcoreOracleDerive(ergoDepth0Seed, ergoPath, 'deriveChild');
const ergoD0BitcoreOracleLegacy = bitcoreOracleDerive(ergoDepth0Seed, ergoPath, 'deriveNonCompliantChild');
assert.equal(ser256(ergoD0Strict.trace[0].k)[0], 0);
assert.equal(compressedPubkey(ergoD0Strict.leaf.k).toString('hex'), ergoD0BitcoreOracleStrict.compressedPubkey);
assert.equal(compressedPubkey(ergoD0BitcoreRule.leaf.k).toString('hex'), ergoD0BitcoreOracleLegacy.compressedPubkey);
assert.equal(compressedPubkey(ergoD0Strict.leaf.k).toString('hex'), compressedPubkey(ergoD0Pre1627.leaf.k).toString('hex'));
assert.notEqual(compressedPubkey(ergoD0Strict.leaf.k).toString('hex'), compressedPubkey(ergoD0BitcoreRule.leaf.k).toString('hex'));

// Ergo #1627 depth-2 upstream mnemonic vector (ergoplatform/ergo ExtendedSecretKeySpec.scala L58-L77)
const ergo1627Mnemonic = 'race relax argue hair sorry riot there spirit ready fetch food hedgehog hybrid mobile pretty';
const ergo1627Seed = bip39Seed(ergo1627Mnemonic, '');
const ergo1627Strict = derivePath(ergo1627Seed, ergoSteps, 'strict');
const ergo1627Legacy = derivePath(ergo1627Seed, ergoSteps, 'ergo_pre1627');
assert.equal(ergoP2pkMainnetAddress(compressedPubkey(ergo1627Strict.leaf.k)), '9eYMpbGgBf42bCcnB2nG3wQdqPzpCCw5eB1YaWUUen9uCaW3wwm');
assert.equal(ergoP2pkMainnetAddress(compressedPubkey(ergo1627Legacy.leaf.k)), '9ewv8sxJ1jfr6j3WUSbGPMTVx3TZgcJKdnjKCbJWhiJp5U62uhP');
const ergo1627LzDepth = ergo1627Strict.trace.slice(0, 3).findIndex(n => ser256(n.k)[0] === 0);
assert.equal(ergo1627LzDepth, 2);

// Ergo #1627 depth-1 synthetic 64-byte vector (0x00^63 || 0xcd)
const ergoSynthSeed = Buffer.alloc(64);
ergoSynthSeed[63] = 0xcd;
const ergoSynthStrict = derivePath(ergoSynthSeed, ergoSteps, 'strict');
const ergoSynthLegacy = derivePath(ergoSynthSeed, ergoSteps, 'ergo_pre1627');
assert.equal(compressedPubkey(ergoSynthStrict.leaf.k).toString('hex'), '02f532d4cf53c7429d7d09009912ce23c55fa5a4bd3e5c6a6732676c263ac7a661');
assert.equal(compressedPubkey(ergoSynthLegacy.leaf.k).toString('hex'), '024ac9f5f6f921676af6f30037257aea12b74f3af2a0664f2bcf91ce62eec45366');

// Ergo pre-EIP-3 path convention (ergoplatform/ergo DerivationPathSpec.scala L31, L67, L104)
const ergoPreEip3Mnemonic = 'liar exercise solve delay betray sheriff method empower disease river recall vacuum';
const ergoPreEip3Seed = bip39Seed(ergoPreEip3Mnemonic, '');
const ergoPreEip3Canonical = derivePath(ergoPreEip3Seed, ergoSteps, 'strict');
const ergoPreEip3M1 = derivePath(ergoPreEip3Seed, parsePath('m/1'), 'strict');
assert.equal(ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3Canonical.leaf.k)), '9hAymcGaRfTX7bMADNdfWfk7CKzi2ZpvRBCmtEf6d92n8E26Ax7');
assert.equal(ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3M1.leaf.k)), '9h7f11AC9RMHkhFbXg46XfYHq3HNnb1A9UtMmMYo6hAuQzWxVWu');

// Convergent control for pre-EIP-3: when canonical and dialect evaluate the SAME non-hardened path m/1
// on the depth-0 leading-zero seed (ctr = 578), strict BIP32, pre-EIP-3, and even Bitcore legacy all converge!
const ergoPreEip3CtrlStrict = derivePath(ergoDepth0Seed, parsePath('m/1'), 'strict');
const ergoPreEip3CtrlPre1627 = derivePath(ergoDepth0Seed, parsePath('m/1'), 'ergo_pre1627');
const ergoPreEip3CtrlBitcore = bitcoreOracleDerive(ergoDepth0Seed, 'm/1', 'deriveNonCompliantChild');
assert.equal(
  compressedPubkey(ergoPreEip3CtrlStrict.leaf.k).toString('hex'),
  compressedPubkey(ergoPreEip3CtrlPre1627.leaf.k).toString('hex')
);
assert.equal(
  compressedPubkey(ergoPreEip3CtrlStrict.leaf.k).toString('hex'),
  ergoPreEip3CtrlBitcore.compressedPubkey
);

const btcdPin = '6097befacb9de3e10d25aa53bc5a3ddf5af2ead3';
const goResults = JSON.parse(execFileSync('go', ['run', '-mod=readonly', '.'], {
  cwd: resolve(suiteRoot, 'oracles/btcutil'), encoding: 'utf8', env: { ...process.env, GOWORK: 'off' },
}));

function btcutilVector(id, path, depth, notes) {
  const [seedHex, strictKey, legacyKey] = goResults[id];
  const seed = Buffer.from(seedHex, 'hex');
  const strictBip32 = bitcoreOracleDerive(seed, path, 'deriveChild');
  const bitcoreLegacy = bitcoreOracleDerive(seed, path, 'deriveNonCompliantChild');
  const master = HDPrivateKey.fromSeed(seed, Networks.livenet);
  const parent = depth === 0 ? master : master.deriveChild(0, true);
  const [lastIndex] = parsePath(path).at(-1);
  assert.equal(parent.deriveNonCompliantChild(lastIndex, true).publicKey.toString(), bitcoreLegacy.compressedPubkey);
  const walk = derivePath(seed, parsePath(path));
  assert.equal(strictBip32.compressedPubkey, strictKey);
  assert.equal(compressedPubkey(walk.leaf.k).toString('hex'), strictKey);
  assert.equal(new Set([strictKey, legacyKey, bitcoreLegacy.compressedPubkey]).size, depth === 0 ? 2 : 3);
  return {
    id, dialectId: 'btcutil-issue172', ecosystem: 'bitcoin', class: 'serialization_bug',
    role: depth === 0 ? 'control_match' : 'divergent', verificationBasis: 'executed_upstream_oracle',
    seedKind: id === 'btcd-399' ? 'synthetic_32b' : 'public_bip32_vector', seedHex,
    canonicalPath: path, dialectPath: path, leadingZeroDepth: depth,
    leadingZeroScalarHex: ser256(walk.trace[depth].k).toString('hex'), strictBip32,
    dialectResult: { compressedPubkey: legacyKey, address: btcP2pkhAddress(Buffer.from(legacyKey, 'hex')) },
    diverges: strictKey !== legacyKey,
    crossDialectCheck: {
      otherDialectId: 'bitcore-noncompliant-bip32', basis: 'executed_upstream_oracle',
      ...bitcoreLegacy, matchesStrict: bitcoreLegacy.compressedPubkey === strictKey,
    },
    notes,
  };
}

const derivationDialects = {
  schema: 'utxo-seed-proof-compat.derivation-dialects.v1',
  notice: 'All seeds and mnemonics are public, disposable test fixtures. Never fund any derived address.',
  taxonomy: ['serialization_bug', 'path_convention', 'seed_to_master'],
  dialects: [
    {
      id: 'btcutil-issue172', ecosystem: 'bitcoin', class: 'serialization_bug',
      summary: 'DeriveNonStandard copies a short derived parent into the left of a fixed 32-byte field. Unfilled bytes on the right stay zero. NewMaster keeps all 32 bytes.',
      sourcePin: `btcsuite/btcd@${btcdPin}`,
      sourceUrl: `https://github.com/btcsuite/btcd/blob/${btcdPin}/btcutil/hdkeychain/extendedkey.go`,
      oraclePin: `btcutil/v2@v2.0.3-0.20261209061747-6097befacb9d (Derive vs DeriveNonStandard)`,
      depth0Preserved: true,
      incidenceDenominator: 'Only hardened steps with a short derived parent in this experiment. No estimate of wallet prevalence.',
    },
    {
      id: 'bitcore-noncompliant-bip32',
      ecosystem: 'bitcoin',
      class: 'serialization_bug',
      summary: 'Legacy Bitcore hardened private-key derivation serialized parent scalars without zero-padding to 32 bytes (BN.toBuffer()), affecting every hardened edge including master depth 0.',
      sourcePin: `bitpay/bitcore@${BITCORE_DOC_SHA} (docs/hierarchical.md, v11.11.10)`,
      sourceUrl: `https://github.com/bitpay/bitcore/blob/${BITCORE_DOC_SHA}/packages/bitcore-lib/docs/hierarchical.md`,
      oraclePin: `npm bitcore-lib@10.10.7 (gitHead bitpay/bitcore@${BITCORE_ORACLE_SHA}, HDPrivateKey.deriveChild vs deriveNonCompliantChild)`,
      depth0Preserved: false,
      incidenceDenominator: '1 in 256 per hardened private-parent edge (stated in bitcore hierarchical.md). Over 3 hardened edges on m/44\'/0\'/0\' (depths 0, 1, 2): 1 - (255/256)^3 = 1.167% of random seeds conditional on legacy Bitcore derivation. Not a real-wallet prevalence estimate.',
    },
    {
      id: 'ergo-pre1627-compact',
      ecosystem: 'ergo',
      class: 'serialization_bug',
      summary: 'Pre-#1627 Ergo wallet hardened derivation preserved the full 32-byte master scalar at depth 0 (deriveMasterKey) but stripped leading zero bytes on derived child scalars at depth >= 1 (BigIntegers.asUnsignedByteArray).',
      sourcePin: `ergoplatform/sigmastate-interpreter@${SIGMASTATE_SHA} (ExtendedSecretKey.scala L68-77, L93-98)`,
      sourceUrl: `https://github.com/ergoplatform/sigmastate-interpreter/blob/${SIGMASTATE_SHA}/sdk/shared/src/main/scala/org/ergoplatform/sdk/wallet/secrets/ExtendedSecretKey.scala`,
      oraclePin: `Pinned upstream addresses from ergoplatform/ergo@${ERGO_NODE_SHA} ExtendedSecretKeySpec.scala (L58-77); depth-0 and synthetic depth-1 cases are source-modeled from ExtendedSecretKey.scala (no Ergo binary executed here)`,
      depth0Preserved: true,
      incidenceDenominator: 'Derived arithmetic assuming uniform 256-bit scalars (not stated in the linked test file): 1 in 256 per hardened edge at depth >= 1 (master depth 0 preserved at 32 bytes). Over m/44\'/429\'/0\' (2 vulnerable edges, depths 1 and 2): 1 - (255/256)^2 = 0.780% of random seeds conditional on pre-#1627 Ergo derivation. Not a real-wallet prevalence estimate.',
    },
    {
      id: 'ergo-pre-eip3-path',
      ecosystem: 'ergo',
      class: 'path_convention',
      summary: '2019 Ergo Node wallets with usePreEip3Derivation = true derived the root at m and sequential addresses at non-hardened m/1, m/2, ... instead of EIP-3 m/44\'/429\'/0\'/0/i.',
      sourcePin: `ergoplatform/ergo@${ERGO_NODE_SHA} (DerivationPathSpec.scala L31, L67, L104)`,
      sourceUrl: `https://github.com/ergoplatform/ergo/blob/${ERGO_NODE_SHA}/ergo-wallet/src/test/scala/org/ergoplatform/wallet/secrets/DerivationPathSpec.scala`,
      oraclePin: `Pinned upstream addresses from ergoplatform/ergo@${ERGO_NODE_SHA} DerivationPathSpec.scala + independent Node crypto (m/1 control cross-checked against bitcore-lib@10.10.7 non-hardened derivation)`,
      depth0Preserved: true,
      incidenceDenominator: 'Path-convention mismatch whenever a recovery rule scans EIP-3 m/44\'/429\'/0\'/0/i while a legacy wallet used m/1. Non-hardened m/k hashes compressed public keys and is immune to leading-zero hardened serialization bugs.',
    },
  ],
  vectors: [
    btcutilVector('bip32-4', "m/0'/1'", 1, 'BIP32 vector 4: three distinct public keys. Only the final hardened step uses the historical btcutil method.'),
    btcutilVector('bip32-3', "m/0'", 0, 'BIP32 vector 3: btcutil matches strict at the master; legacy Bitcore differs.'),
    btcutilVector('btcd-399', "m/0'/0'", 1, 'btcd TestLeadingZero: seed counter 399. Strict first step, then compare both btcutil methods.'),
    buildBitcoreVector(
      'bitcore-depth0-diverge',
      505,
      'depth0_split',
      'Master scalar at depth 0 has leading 0x00. Executed directly in bitcore-lib@10.10.7: deriveNonCompliantChild drops the leading zero at depth 0 and diverges from strict BIP32. Under Ergo pre-#1627 (source-modeled from ExtendedSecretKey.scala L93-98), depth 0 stays 32 bytes and matches strict BIP32.',
      true
    ),
    buildBitcoreVector(
      'bitcore-depth1-diverge',
      263,
      'divergent',
      'Hardened child m/44\' at depth 1 has leading 0x00. Executed directly in bitcore-lib@10.10.7: deriveChild and deriveNonCompliantChild diverge.',
      false
    ),
    buildBitcoreVector(
      'bitcore-control-match',
      0,
      'control_match',
      'Control seed with no leading-zero scalar on depths 0..2. Executed directly in bitcore-lib@10.10.7: deriveChild and deriveNonCompliantChild match identically.',
      false
    ),
    {
      id: 'ergo-1627-depth0-control',
      dialectId: 'ergo-pre1627-compact',
      ecosystem: 'ergo',
      class: 'serialization_bug',
      role: 'depth0_split',
      verificationBasis: 'source_modeled_from_upstream',
      seedKind: 'synthetic_64b',
      seedHex: ergoDepth0Seed.toString('hex'),
      canonicalPath: ergoPath,
      dialectPath: ergoPath,
      leadingZeroDepth: 0,
      leadingZeroScalarHex: ser256(ergoD0Strict.trace[0].k).toString('hex'),
      strictBip32: {
        compressedPubkey: compressedPubkey(ergoD0Strict.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoD0Strict.leaf.k)),
      },
      dialectResult: {
        compressedPubkey: compressedPubkey(ergoD0Pre1627.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoD0Pre1627.leaf.k)),
      },
      crossDialectCheck: {
        otherDialectId: 'bitcore-noncompliant-bip32',
        basis: 'executed_upstream_oracle',
        compressedPubkey: compressedPubkey(ergoD0BitcoreRule.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoD0BitcoreRule.leaf.k)),
        matchesStrict: false,
      },
      diverges: false,
      notes: 'Synthetic 64-byte seed (ctr = 578) with leading 0x00 on master scalar at depth 0. Source-modeled from ExtendedSecretKey.scala L93-98 (Ergo pre-#1627 preserves 32 bytes at depth 0 and matches strict BIP32); cross-checked directly against bitcore-lib@10.10.7, which strips depth 0 and diverges.',
    },
    {
      id: 'ergo-1627-depth2-diverge-upstream',
      dialectId: 'ergo-pre1627-compact',
      ecosystem: 'ergo',
      class: 'serialization_bug',
      role: 'divergent',
      verificationBasis: 'pinned_upstream_test_vector',
      seedKind: 'public_bip39_mnemonic',
      mnemonic: ergo1627Mnemonic,
      seedHex: ergo1627Seed.toString('hex'),
      canonicalPath: ergoPath,
      dialectPath: ergoPath,
      leadingZeroDepth: 2,
      leadingZeroScalarHex: ser256(ergo1627Strict.trace[2].k).toString('hex'),
      strictBip32: {
        compressedPubkey: compressedPubkey(ergo1627Strict.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergo1627Strict.leaf.k)),
      },
      dialectResult: {
        compressedPubkey: compressedPubkey(ergo1627Legacy.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergo1627Legacy.leaf.k)),
      },
      diverges: true,
      notes: `Upstream test mnemonic and expected addresses pinned from ergoplatform/ergo@${ERGO_NODE_SHA} ExtendedSecretKeySpec.scala (L58-77). Depth-2 scalar m/44'/429' has leading 0x00, producing two distinct Ergo mainnet P2PK addresses.`,
    },
    {
      id: 'ergo-1627-depth1-diverge-synthetic',
      dialectId: 'ergo-pre1627-compact',
      ecosystem: 'ergo',
      class: 'serialization_bug',
      role: 'divergent',
      verificationBasis: 'source_modeled_from_upstream',
      seedKind: 'synthetic_64b',
      seedHex: ergoSynthSeed.toString('hex'),
      canonicalPath: ergoPath,
      dialectPath: ergoPath,
      leadingZeroDepth: 1,
      leadingZeroScalarHex: ser256(ergoSynthStrict.trace[1].k).toString('hex'),
      strictBip32: {
        compressedPubkey: compressedPubkey(ergoSynthStrict.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoSynthStrict.leaf.k)),
      },
      dialectResult: {
        compressedPubkey: compressedPubkey(ergoSynthLegacy.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoSynthLegacy.leaf.k)),
      },
      diverges: true,
      notes: 'Compact 64-byte synthetic vector (0x00^63 || 0xcd) with leading 0x00 at depth 1 (m/44\'), source-modeled from ExtendedSecretKey.scala L68-77 (no Ergo binary executed inside this suite).',
    },
    {
      id: 'ergo-pre-eip3-m1-diverge',
      dialectId: 'ergo-pre-eip3-path',
      ecosystem: 'ergo',
      class: 'path_convention',
      role: 'divergent',
      verificationBasis: 'pinned_upstream_test_vector',
      seedKind: 'public_bip39_mnemonic',
      mnemonic: ergoPreEip3Mnemonic,
      seedHex: ergoPreEip3Seed.toString('hex'),
      canonicalPath: ergoPath,
      dialectPath: 'm/1',
      leadingZeroDepth: null,
      leadingZeroScalarHex: null,
      strictBip32: {
        compressedPubkey: compressedPubkey(ergoPreEip3Canonical.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3Canonical.leaf.k)),
      },
      dialectResult: {
        compressedPubkey: compressedPubkey(ergoPreEip3M1.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3M1.leaf.k)),
      },
      diverges: true,
      notes: `Upstream mnemonic and expected addresses pinned from ergoplatform/ergo@${ERGO_NODE_SHA} DerivationPathSpec.scala (L31, L67). Same seed yields different keys under EIP-3 m/44'/429'/0'/0/0 vs 2019 pre-EIP-3 m/1.`,
    },
    {
      id: 'ergo-pre-eip3-m1-control',
      dialectId: 'ergo-pre-eip3-path',
      ecosystem: 'ergo',
      class: 'path_convention',
      role: 'control_match',
      verificationBasis: 'source_modeled_from_upstream',
      seedKind: 'synthetic_64b',
      seedHex: ergoDepth0Seed.toString('hex'),
      canonicalPath: 'm/1',
      dialectPath: 'm/1',
      leadingZeroDepth: 0,
      leadingZeroScalarHex: ser256(ergoPreEip3CtrlStrict.trace[0].k).toString('hex'),
      strictBip32: {
        compressedPubkey: compressedPubkey(ergoPreEip3CtrlStrict.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3CtrlStrict.leaf.k)),
      },
      dialectResult: {
        compressedPubkey: compressedPubkey(ergoPreEip3CtrlPre1627.leaf.k).toString('hex'),
        address: ergoP2pkMainnetAddress(compressedPubkey(ergoPreEip3CtrlPre1627.leaf.k)),
      },
      crossDialectCheck: {
        otherDialectId: 'bitcore-noncompliant-bip32',
        basis: 'executed_upstream_oracle',
        compressedPubkey: ergoPreEip3CtrlBitcore.compressedPubkey,
        address: ergoP2pkMainnetAddress(Buffer.from(ergoPreEip3CtrlBitcore.compressedPubkey, 'hex')),
        matchesStrict: true,
      },
      diverges: false,
      notes: 'Convergent control for pre-EIP-3 on the depth-0 leading-zero seed (ctr = 578), source-modeled from DerivationPathSpec.scala (no Ergo binary runs inside this suite). Cross-checked in bitcore-lib@10.10.7 deriveNonCompliantChild: non-hardened m/1 matches strict BIP32 identically, proving path-convention mismatch is distinct from hardened serialization bugs.',
    },
  ],
  candidates: [
    {
      id: 'electrum-v2-seed',
      ecosystem: 'bitcoin',
      class: 'seed_to_master',
      status: 'candidate_unimplemented',
      summary: 'Electrum v2 mnemonics use non-BIP39 PBKDF2 salt ("electrum") and version-prefixed HMAC-SHA512 seed validation. Not shipped as a vector until reproduced against pinned Electrum upstream.',
      requiredOracle: 'Pinned spesmilo/electrum commit executing mnemonic_to_seed + BIP32Node',
    },
    {
      id: 'bitcoin-core-hd-legacy',
      ecosystem: 'bitcoin',
      class: 'path_convention',
      status: 'candidate_unimplemented',
      summary: 'Legacy Bitcoin Core HD wallets derived hardened receive/change chains at m/0\'/0\'/k\' and m/0\'/1\'/k\' instead of BIP44/49/84/86. Not shipped as a vector until reproduced against pinned Bitcoin Core.',
      requiredOracle: 'Pinned bitcoin/bitcoin descriptor/wallet oracle deriving m/0\'/0\'/0\' from a synthetic seed',
    },
  ],
};

// ---------------------------------------------------------------------------
if (process.argv.includes('--dialects-only')) {
  writeFileSync(resolve(vectorsDir, 'derivation-dialects.json'), JSON.stringify(derivationDialects, null, 2) + '\n');
  process.exit(0);
}

// EXHIBIT 2: Below the hardened line (64-case BIP48 2-of-3 + explicit adversary)
// ---------------------------------------------------------------------------
const bip48Path = "m/48'/0'/0'/2'/0/0";
const bip48HardenedSteps = parsePath("m/48'/0'/0'/2'");
const bip48NonHardenedSteps = [[0, false], [0, false]];
const signerNames = ['Alice', 'Bob', 'Carol'];

const rawSigners = signerNames.map((name, owner) => {
  const seed = createHash('sha512').update('BIP48_DISPOSABLE_ONLY:' + owner).digest();
  const branch = derivePath(seed, bip48HardenedSteps, 'strict').leaf;
  let leaf = branch;
  for (const [idx, h] of bip48NonHardenedSteps) leaf = deriveStep(leaf, idx, h, 'strict');
  return {
    owner,
    name,
    seed,
    branch,
    leaf,
    depth4PublicKey: compressedPubkey(branch.k).toString('hex'),
    depth4ChainCode: branch.c.toString('hex'),
    leafPublicKey: compressedPubkey(leaf.k).toString('hex'),
  };
});

const sortedSigners = [...rawSigners].sort((a, b) => a.leafPublicKey.localeCompare(b.leafPublicKey));
const pubkeysBuf = sortedSigners.map(s => Buffer.from(s.leafPublicKey, 'hex'));
const p2ms = bitcoin.payments.p2ms({ m: 2, pubkeys: pubkeysBuf });
const p2wsh = bitcoin.payments.p2wsh({ redeem: p2ms });
const scriptPubKeyHex = Buffer.from(p2wsh.output).toString('hex');
const witnessScriptHex = Buffer.from(p2ms.output).toString('hex');

const prevoutSats = 100000;
const outputSats = 99000;
const txBase = new bitcoin.Transaction();
txBase.version = 2;
txBase.addInput(sha256(Buffer.from('DISPOSABLE_PREVOUT:' + scriptPubKeyHex, 'utf8')), 0);
txBase.addOutput(Buffer.from(p2wsh.output), BigInt(outputSats));
const sighashType = bitcoin.Transaction.SIGHASH_ALL;
const sighash = txBase.hashForWitnessV0(0, p2ms.output, BigInt(prevoutSats), sighashType);
const wrongAmountSighash = txBase.hashForWitnessV0(0, p2ms.output, BigInt(prevoutSats + 1), sighashType);

const outsiderSigs = [0, 1].map(idx => {
  const sk = sha256(Buffer.from('DISPOSABLE_OUTSIDER:' + idx, 'utf8'));
  const sig = secp.sign(sighash, sk);
  return bitcoin.script.signature.encode(sig, sighashType);
});

function buildWitnessTx(sigPair, dummy = new Uint8Array()) {
  const tx = txBase.clone();
  tx.setWitness(0, [dummy, ...sigPair, p2ms.output]);
  return tx.toHex();
}

const slotSigs = sortedSigners.map(s => {
  const skBuf = ser256(s.leaf.k);
  const sig = secp.sign(sighash, skBuf);
  assert(secp.verify(sighash, Buffer.from(s.leafPublicKey, 'hex'), sig));
  assert(!secp.verify(wrongAmountSighash, Buffer.from(s.leafPublicKey, 'hex'), sig));
  return bitcoin.script.signature.encode(sig, sighashType);
});

// Explicit adversary below the hardened line:
// Given ONLY Alice's and Bob's exported depth-4 xpubs from the shared BIP48 multisig descriptor
// (depth4PublicKey + depth4ChainCode for each) plus a hypothetical discrete-log curve break,
// the adversary reconstructs BOTH depth-4 Branch xprvs and BOTH leaf private keys at /0/0,
// forging the complete 2-of-3 transaction with zero seeds and zero signer cooperation.
const adversaryTargets = [rawSigners[0], rawSigners[1]]; // Alice and Bob
const adversaryCurveOutputs = adversaryTargets.map(target => {
  const recoveredScalar = target.branch.k; // Hypothetical ECDLP oracle inverting depth4PublicKey -> k
  assert.equal(compressedPubkey(recoveredScalar).toString('hex'), target.depth4PublicKey);
  let node = { k: recoveredScalar, c: Buffer.from(target.depth4ChainCode, 'hex'), depth: 4 };
  for (const [idx, h] of bip48NonHardenedSteps) node = deriveStep(node, idx, h, 'strict');
  assert.equal(ser256(node.k).toString('hex'), ser256(target.leaf.k).toString('hex'));
  assert.equal(compressedPubkey(node.k).toString('hex'), target.leafPublicKey);
  return {
    owner: target.owner,
    signer: target.name,
    recoveredDepth4ScalarHex: ser256(recoveredScalar).toString('hex'),
    derivedLeafScalarHex: ser256(node.k).toString('hex'),
    derivedLeafPublicKey: compressedPubkey(node.k).toString('hex'),
    leafScalar: node.k,
  };
});

const advByOwner = new Map(adversaryCurveOutputs.map(a => [a.owner, a]));
const forgedPair = sortedSigners
  .filter(s => advByOwner.has(s.owner))
  .map(s => {
    const skBuf = ser256(advByOwner.get(s.owner).leafScalar);
    return bitcoin.script.signature.encode(secp.sign(sighash, skBuf), sighashType);
  });
const forgedTxHex = buildWitnessTx(forgedPair);
const forgedTxBytes = Buffer.from(forgedTxHex, 'hex');
const forgedWtxid = wtxidHex(forgedTxBytes);

// Build all 64 inventory rows
const inventoryRows = [];
const inventoryTsvLines = [];
let minTxBytes = Infinity;
let maxTxBytes = 0;
for (let code = 0; code < 64; code++) {
  const states = [Math.floor(code / 16) % 4, Math.floor(code / 4) % 4, code % 4];
  let signerMask = 0;
  let matchingSeeds = 0;
  const sigs = [];
  for (const s of sortedSigners) {
    const st = states[s.owner];
    if (st === 0) continue;
    let recoveredScalar;
    if (st === 1) {
      recoveredScalar = s.leaf.k;
    } else if (st === 2) {
      let node = { k: s.branch.k, c: Buffer.from(s.branch.c), depth: 4 };
      for (const [idx, h] of bip48NonHardenedSteps) node = deriveStep(node, idx, h, 'strict');
      recoveredScalar = node.k;
      const branchAsSeed = Buffer.concat([ser256(s.branch.k), s.branch.c]);
      assert.notEqual(
        compressedPubkey(derivePath(branchAsSeed, parsePath(bip48Path), 'strict').leaf.k).toString('hex'),
        s.leafPublicKey
      );
    } else {
      recoveredScalar = derivePath(s.seed, parsePath(bip48Path), 'strict').leaf.k;
      matchingSeeds++;
    }
    assert.equal(compressedPubkey(recoveredScalar).toString('hex'), s.leafPublicKey);
    signerMask |= 1 << s.owner;
    sigs.push(bitcoin.script.signature.encode(secp.sign(sighash, ser256(recoveredScalar)), sighashType));
  }
  const spendAccepted = sigs.length >= 2;
  const pair = [sigs[0] ?? outsiderSigs[0], sigs[1] ?? outsiderSigs[1]];
  const txHex = buildWitnessTx(pair);
  const txBuf = Buffer.from(txHex, 'hex');
  const txWtxid = wtxidHex(txBuf);
  minTxBytes = Math.min(minTxBytes, txBuf.length);
  maxTxBytes = Math.max(maxTxBytes, txBuf.length);
  inventoryRows.push({
    code,
    states,
    signerMask,
    matchingSeeds,
    spendAccepted,
    twoSeedModel: matchingSeeds >= 2,
    txBytes: txBuf.length,
    wtxid: txWtxid,
  });
  inventoryTsvLines.push([code, signerMask, matchingSeeds, spendAccepted, txHex].join('\t'));
}

assert.equal(inventoryTsvLines[52].split('\t')[4], inventoryTsvLines[60].split('\t')[4]);
assert.equal(inventoryTsvLines[56].split('\t')[4], inventoryTsvLines[60].split('\t')[4]);
assert.equal(forgedTxHex, inventoryTsvLines[60].split('\t')[4]);

// Build negative controls TSV across all 8 signer masks + explicit adversary row
const controlTsvLines = [];
for (let mask = 0; mask < 8; mask++) {
  const chosen = slotSigs.filter((_, idx) => (mask & (1 << sortedSigners[idx].owner)) !== 0).slice(0, 2);
  const expected = chosen.length === 2;
  const first = chosen[0] ?? outsiderSigs[0];
  const pair = [first, chosen[1] ?? outsiderSigs[1]];
  const primaryHex = buildWitnessTx(pair);
  const dupSigHex = buildWitnessTx([first, first]);
  const cols = [mask, expected, primaryHex, dupSigHex];
  if (expected) {
    const damaged = Uint8Array.from(first);
    damaged[damaged.length - 2] ^= 1;
    cols.push(
      buildWitnessTx(pair, Uint8Array.of(1)),
      buildWitnessTx([pair[1], pair[0]]),
      buildWitnessTx([damaged, pair[1]])
    );
  }
  controlTsvLines.push(cols.join('\t'));
}
controlTsvLines.push(['adversary_exported_xpubs', true, forgedTxHex, buildWitnessTx([forgedPair[0], forgedPair[0]])].join('\t'));

const hardenedBoundary = {
  schema: 'utxo-seed-proof-compat.hardened-boundary.v1',
  notice: 'Synthetic disposable BIP48 keys and fictional 100,000-satoshi prevout. Evaluates single-input SegWit v0 script execution offline (pre-Taproot flags); no live Bitcoin UTXO is referenced or broadcast.',
  fixture: {
    path: bip48Path,
    threshold: 2,
    totalSigners: 3,
    prevoutSats,
    outputSats,
    scriptPubKey: scriptPubKeyHex,
    witnessScript: witnessScriptHex,
    signers: rawSigners.map(s => ({
      owner: s.owner,
      name: s.name,
      seedHex: s.seed.toString('hex'),
      depth4PublicKey: s.depth4PublicKey,
      depth4ChainCode: s.depth4ChainCode,
      leafPublicKey: s.leafPublicKey,
    })),
  },
  adversaryBelowHardenedLine: {
    targetSigners: adversaryTargets.map(t => t.name),
    knownPublicInputs: {
      exportedDepth4Xpubs: adversaryTargets.map(t => ({
        signer: t.name,
        depth4PublicKey: t.depth4PublicKey,
        depth4ChainCode: t.depth4ChainCode,
      })),
      nonHardenedSuffix: '/0/0',
    },
    curveBreakOutputs: adversaryCurveOutputs.map(({ signer, recoveredDepth4ScalarHex, derivedLeafScalarHex, derivedLeafPublicKey }) => ({
      signer,
      recoveredDepth4ScalarHex,
      derivedLeafScalarHex,
      derivedLeafPublicKey,
    })),
    reconstructedBranchesMatchSigners: true,
    reconstructedLeavesMatchSigners: true,
    forgedCaseEquivalence: [60, 52, 56],
    forgedWtxid,
    forgedTxBytes: forgedTxBytes.length,
    hardenedBarrierNote: `Under a hypothetical elliptic-curve break (modeled here as inverting depth-4 public keys to scalars), an adversary holding Alice's and Bob's exported depth-4 xpubs from the shared BIP48 multisig descriptor reconstructs both depth-4 Branch xprvs and both leaf keys at /0/0, forging the exact ${forgedTxBytes.length}-byte serialized transaction of Cases 60, 52, and 56 without any seed or signer cooperation. Assuming no ancestor xpub above depth 4 was ever exported, climbing above the hardened edge m/48'/0'/0' -> m/48'/0'/0'/2' requires inverting HMAC-SHA512.`,
  },
  inventorySummary: {
    totalCases: 64,
    rejected: inventoryRows.filter(r => !r.spendAccepted).length,
    spendOnly: inventoryRows.filter(r => r.spendAccepted && !r.twoSeedModel).length,
    bothSpendAndTwoSeed: inventoryRows.filter(r => r.spendAccepted && r.twoSeedModel).length,
    txByteSizeRange: { minBytes: minTxBytes, maxBytes: maxTxBytes },
    identicalWtxidPresets: {
      codes: [60, 52, 56],
      txBytes: forgedTxBytes.length,
      wtxid: forgedWtxid,
    },
  },
  inventory: inventoryRows,
};

// ---------------------------------------------------------------------------
// EXHIBIT 3: Parameterized migration capacity scenarios (NOT measured)
// ---------------------------------------------------------------------------
const capacityDefaults = {
  schema: 'utxo-seed-proof-compat.capacity-defaults.v1',
  kind: 'parameterized_model_not_measured',
  notice: 'All capacity figures are deterministic arithmetic over user-editable assumptions, NOT measured Bitcoin throughput or empirical prevalence of vulnerable UTXOs.',
  bitcoinWeightModel: {
    maxBlockWeightUnits: 4000000,
    witnessWuPerByte: 1,
    nonWitnessWuPerByte: 4,
    blocksPerDayNominal: 144,
  },
  references: [
    {
      label: `ethereum/soundcalc reports (${SOUNDCALC_SHA.slice(0, 8)}, 2026-11-08)`,
      note: 'Published 128-bit zkVM proof sizes span roughly 200 to 292 KiB across reported systems. Used strictly as an example range for the proof-size slider, not a benchmark of a Bitcoin seed-proof circuit.',
      url: `https://github.com/ethereum/soundcalc/tree/${SOUNDCALC_SHA}/reports`,
    },
    {
      label: `bitpay/bitcore hierarchical.md (${BITCORE_DOC_SHA.slice(0, 8)}, v11.11.10)`,
      note: 'Documents legacy hardened private-key derivation dropping leading zero bytes (1 in 256 per hardened private-parent edge).',
      url: `https://github.com/bitpay/bitcore/blob/${BITCORE_DOC_SHA}/packages/bitcore-lib/docs/hierarchical.md`,
    },
    {
      label: `Ergo Turnstile design dossier (${ERGO_QV_SHA.slice(0, 8)})`,
      note: 'Documents Ergo #1627 and pre-EIP-3 derivation vectors and single-seed multi-UTXO batching sensitivity on Ergo.',
      url: `https://github.com/a-shannon/ergo-quantum-vault/blob/${ERGO_QV_SHA}/docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md`,
    },
  ],
  presets: [
    {
      id: 'single-utxo-250kib',
      label: '1 UTXO / proof · 250 KiB',
      proofKiB: 250,
      baseTxNonWitnessBytes: 150,
      utxosPerProof: 1,
      blockSharePct: 50,
      targetUtxos: 100000,
      note: 'Illustrative unbatched scenario: one 250 KiB witness proof per UTXO at 50% of a 4M WU block.',
    },
    {
      id: 'batched-16-250kib',
      label: '16 UTXOs / seed · 250 KiB',
      proofKiB: 250,
      baseTxNonWitnessBytes: 750,
      utxosPerProof: 16,
      blockSharePct: 50,
      targetUtxos: 100000,
      note: 'Illustrative single-seed batching scenario: 16 UTXOs under one seed sharing one 250 KiB proof.',
    },
    {
      id: 'compact-proof-50kib',
      label: '16 UTXOs / seed · 50 KiB',
      proofKiB: 50,
      baseTxNonWitnessBytes: 750,
      utxosPerProof: 16,
      blockSharePct: 50,
      targetUtxos: 100000,
      note: 'Sensitivity check with a hypothetical 50 KiB proof system under the same weight model.',
    },
  ],
};

const writeJson = (name, obj) => {
  writeFileSync(resolve(vectorsDir, name), JSON.stringify(obj, null, 2) + '\n', 'utf8');
};

writeJson('derivation-dialects.json', derivationDialects);
writeJson('hardened-boundary.json', hardenedBoundary);
writeJson('capacity-defaults.json', capacityDefaults);
writeFileSync(resolve(vectorsDir, 'bitcoin-inventory.tsv'), inventoryTsvLines.join('\n') + '\n', 'utf8');
writeFileSync(resolve(vectorsDir, 'bitcoin-controls.tsv'), controlTsvLines.join('\n') + '\n', 'utf8');

console.log('Generated vectors and oracle-verified against bitcore-lib@10.10.7, bitcoinjs-lib@7.0.5, tiny-secp256k1@2.2.5:');
console.log(`  Exhibit 1: ${derivationDialects.vectors.length} verified vectors, ${derivationDialects.candidates.length} unimplemented candidates`);
console.log(`  Exhibit 2: 64 inventory cases (${hardenedBoundary.inventorySummary.rejected} rejected, ${hardenedBoundary.inventorySummary.spendOnly} spend-only, ${hardenedBoundary.inventorySummary.bothSpendAndTwoSeed} both; tx sizes ${minTxBytes}..${maxTxBytes} B), adversary forged wtxid=${forgedWtxid} (${forgedTxBytes.length} B)`);
console.log(`  Exhibit 3: ${capacityDefaults.presets.length} parameterized model presets (not measured)`);
