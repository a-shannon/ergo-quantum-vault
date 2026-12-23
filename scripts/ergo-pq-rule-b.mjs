/**
 * Ergo Rule B (`ergo-pq/v1`, ErgoForum #5385) Zero-Dependency Reference Library &
 * Section 5 Authenticated Wallet Descriptor Import Verifier.
 *
 * Designed for direct adoption by Ergo wallet teams (Nautilus, Satergo, Minotaur,
 * Fleet SDK, and hardware signers). Uses only Node built-in `node:crypto`
 * (PBKDF2-HMAC-SHA512, HMAC-SHA512, SHA-256) and the repository's pure-JS
 * RFC 7693 Blake2b-256 (`docs/ergo-pq-blake2b.js`).
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { isUint8Array } from "node:util/types";

const require = createRequire(import.meta.url);
const pq = require("../docs/ergo-pq-blake2b.js");

export const RULE_B_DOMAIN_KEY_ASCII = "ergo-pq/v1";
export const DESCRIPTOR_FORMAT_V1 = "ergo-pq-descriptor/v1";
export const ERGO_COIN_TYPE = 429;
export const HARDENED_BIT = 0x80000000;
export const STATELESS_SLHDSA_PURE_TEMPLATE_ID = "ergo-slhdsa-pure-v1";
export const STATELESS_SLHDSA_HYBRID_TEMPLATE_ID = "ergo-slhdsa-hybrid-v1";
export const STATELESS_SLHDSA_NATIVE_TEMPLATE_ID = "ergo-slhdsa-native-v1";

// Frozen canonical Sigma v6 (`treeVersion = 3`) standalone verifier AST templates verified
// byte-for-byte identical across `sigma-state 6.0.3` and unmodified `ergo-6.0.8.jar` (`6.0.7`).
const STATELESS_SLHDSA_PURE_AST_LEN = 1660;
const STATELESS_SLHDSA_PURE_PK_OFF = 61;
const STATELESS_SLHDSA_PURE_DOM_OFF = 554;
const STATELESS_SLHDSA_PURE_MAINNET_TEMPLATE_HEX =
  "d805d601e30002d60295e67201e4720102ffd603102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6040e200000000000000000000000000000000000000000000000000000000000000000d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101959372020200d801d606e3010e95eded0101e6720693b1e4720604e07ad810d607b4720404000420d608b372070e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d6098301020200d60ae47206d60bb3b4720a040004207207d60cb4720404200440d60ddb6501fed60eccb3b3720bccb3b3b3720b720c0e020000b0a5b0720db0a4cbb3b3b3b3b3b30e216572676f2d736c686473612d707572652d7661756c742f76312f6d61696e6e65748301027202c5a7c2a7db0406b1a4db0406b1720ddb0406b1a5d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c48c720e027205d60fdc050a7cb37209b4720e042a04380105feffffffffffff3fd610b3b3720872097a720fd6117eb2720e04380004d6127eb2720e043a0004d6139a9c9e958f721104009a721104800472110404048004958f721204009a72120480047212d614db04067213d615b4720504000400d616b3b3721083010202037214d1938cb0b472030400040e8602b4ccb3b3b3b3b372108301020204721472057205b0b472030400041c7215d901174c0ed807d6198c721702d61a9c9d721904040406d61b7eb2720e9a721a04020004d61c958f721b04009a721b048004721bd61d9a9c721904804095939e721904040400d801d61d7eb2720e721a00049a9c958f721d04009a721d048004721d04209d721c0420d801d61d7eb2720e9a721a040400049a9c9e721c0420048004958f721d04009a721d048004721dd61e9a04209c721904a003d61f9a721e0420b38c7217018cb0b47203040004188602b4ccb3b3b372167205db0406721db4720a721e721f04000420721dd901204c4c0ed807d6228c722002d6238c722001d6248c722302d6259d72240404d6268c722301d6279a721f9c72220420d628b4720a72279a722704208602b4ccb3b3b37216db04069a72220402db0406722595939e722404040400b372267228b3722872260400042072250104000420dc0509dc050c720f010412017e721305d901174c4d0ed80ad6198c721702d61a8c721701d61b8c721a02d61cdc050d721b010412d61db3b372088301027d7219027a721cd61e7ddc050a721b0105fe0704d61fdb0406721ed620b0b47203040004208602b47203040004000400d901204c4c10d805d6228c722001d6237eb28c721a018c7220020004d624958f722304009a72230480047223d6259d72240420d6269e722404208602b38c722201830204722572269a8c7222029999043c72257226d6218c722002d6229a04e02d9c721904800b86028cb0b47203040004128602b4ccb3b3b3b3b3721d8301020201721f72057205b072037215d901234c0ed802d6258c722302d6269a72229c72250420b38c722301b0b4b472030400041eb2b38c7220018303049e9d722104800404209e9d7221042004209e72210420722500041eb4720a72269a72260420d901274c0eb4ccb3b3b3b3b3721d7209721fdb04067225db04068c7227028c7227010400042004000420721ed901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a9a722204e0089c72250420d62bb4720a722a9a722a04208602b4ccb3b3b3b3b3721d83010202027205db04069a72250402db0406722895939e722704040400b37229722bb3722b722904000420722801721c01720cd10100d10100";

const STATELESS_SLHDSA_HYBRID_AST_LEN = 1799;
const STATELESS_SLHDSA_HYBRID_CLS_OFF = 21;
const STATELESS_SLHDSA_HYBRID_ESC_OFF = 454;
const STATELESS_SLHDSA_HYBRID_PK_OFF = 506;
const STATELESS_SLHDSA_HYBRID_DOM_OFF = 679;
const STATELESS_SLHDSA_HYBRID_MAINNET_TEMPLATE_HEX =
  "d805d601e30002d60295e67201e4720102ffd60307000000000000000000000000000000000000000000000000000000000000000000d604102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101d801d606937202020095ec72069372020201d802d607e3020ed608e3010e95eded957206ed9472039fdb6a01dd0601000101edede6720793b1e47207044093cbe472070e200000000000000000000000000000000000000000000000000000000000000000e6720893b1e4720804e07ad811d6099572060e200000000000000000000000000000000000000000000000000000000000000000e47207d60ab4720904000420d60bb3720a0e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d60c8301020200d60de47208d60eb3b4720d04000420720ad60fb4720904200440d610db6501fed611ccb3b3720eccb3b3b3720e720f0e020000b0a5b07210b0a4cbb3b3b3b3b3b30e236572676f2d736c686473612d6879627269642d7661756c742f76312f6d61696e6e65748301027202c5a7c2a7db0406b1a4db0406b17210db0406b1a5d901113c0e63cbb38c721101c58c721102d901113c0e63cbb38c721101c58c721102d901113c0e63cbb38c721101c48c7211027205d612dc050a7cb3720cb47211042a04380105feffffffffffff3fd613b3b3720b720c7a7212d6147eb2721104380004d6157eb27211043a0004d6169a9c9e958f721404009a721404800472140404048004958f721504009a72150480047215d617db04067216d618b4720504000400d619b3b372138301020203721795938cb0b472040400040e8602b4ccb3b3b3b3b372138301020204721772057205b0b472040400041c7218d9011a4c0ed807d61c8c721a02d61d9c9d721c04040406d61e7eb272119a721d04020004d61f958f721e04009a721e048004721ed6209a9c721c04804095939e721c04040400d801d6207eb27211721d00049a9c958f722004009a7220048004722004209d721f0420d801d6207eb272119a721d040400049a9c9e721f0420048004958f722004009a72200480047220d6219a04209c721c04a003d6229a72210420b38c721a018cb0b47204040004188602b4ccb3b3b372197205db04067220b4720d72217222040004207220d901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a72229c72250420d62bb4720d722a9a722a04208602b4ccb3b3b37219db04069a72250402db0406722895939e722704040400b37229722bb3722b72290400042072280104000420dc0509dc050c7212010412017e721605d9011a4c4d0ed80ad61c8c721a02d61d8c721a01d61e8c721d02d61fdc050d721e010412d620b3b3720b8301027d721c027a721fd6217ddc050a721e0105fe0704d622db04067221d623b0b47204040004208602b47204040004000400d901234c4c10d805d6258c722301d6267eb28c721d018c7223020004d627958f722604009a72260480047226d6289d72270420d6299e722704208602b38c722501830204722872299a8c7225029999043c72287229d6248c722302d6259a04e02d9c721c04800b86028cb0b47204040004128602b4ccb3b3b3b3b372208301020201722272057205b072047218d901264c0ed802d6288c722602d6299a72259c72280420b38c722601b0b4b472040400041eb2b38c7223018303049e9d722404800404209e9d7224042004209e72240420722800041eb4720d72299a72290420d9012a4c0eb4ccb3b3b3b3b37220720c7222db04067228db04068c722a028c722a0104000420040004207221d901264c4c0ed807d6288c722602d6298c722601d62a8c722902d62b9d722a0404d62c8c722901d62d9a9a722504e0089c72280420d62eb4720d722d9a722d04208602b4ccb3b3b3b3b3722083010202027205db04069a72280402db0406722b95939e722a04040400b3722c722eb3722e722c04000420722b01721f01720f957206cd7203d10101d10100d10100d10100";

const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_EULER_EXP = (SECP256K1_P - 1n) >> 1n;

function modPow(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

export function isValidCompressedSecp256k1Hex(hex) {
  if (!isHexOfLengths(hex, [66])) return false;
  const prefix = hex.slice(0, 2).toLowerCase();
  if (prefix !== "02" && prefix !== "03") return false;
  const x = BigInt("0x" + hex.slice(2));
  if (x <= 0n || x >= SECP256K1_P) return false;
  const rhs = (((x * x) % SECP256K1_P) * x + 7n) % SECP256K1_P;
  return rhs !== 0n && modPow(rhs, SECP256K1_EULER_EXP, SECP256K1_P) === 1n;
}

const DOMAIN_KEY = Buffer.from(RULE_B_DOMAIN_KEY_ASCII, "ascii");
const PAD48 = Buffer.alloc(48, 0);
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Sigma v6 (`treeVersion = 3`, size bit + constant segregation) 64-byte
// `stubHashPinnedVaultScript(verifierVarId)` template bytes around the 32-byte
// `verifierScriptHash` constant and the two 1-byte `verifierVarId` operands
// (`4..124` for new funding; `125..126` accepted only for legacy descriptor recovery).
const STUB_V6_PREFIX_HEX = "1b3e020e20";
const STUB_V6_MID_A_HEX = "0100d801d601e3";
const STUB_V6_MID_B_HEX = "0e95ede6720193cbe472017300d408";
const STUB_V6_SUFFIX_HEX = "d17301";

const SCHEME_100_TIER_ROOT_HEX_LEN = Object.freeze({
  "L1-128": 32,
  "L3-192": 48,
  "L5-256": 64,
});

const SCHEME_100_VAULT_TYPES = new Set([
  "single-device-hash",
  "hybrid-escape",
  "multi-device-avl",
  "fixed-dao",
  "dynamic-dao",
  "bridge-guard",
  "inheritance",
  "eltoo",
]);

const ALLOWED_IMPORT_OPTIONS = new Set([
  "expectedNetwork",
  "expectedErgoTreeHex",
  "expectedErgoTreeHashHex",
  "expectedVerifierAstBytesHex",
  "expectedVerifierAstHashHex",
  "expectedClassicalPkHex",
  "expectedEscapePqPkHashHex",
  "seed64",
  "coldSeed64",
  "maxTreeDepth",
  "nativeSlhDsaActivated",
  "singletonEvidence",
]);

const BIP32_PATH_RE = /^m(?:\/(?:0|[1-9]\d*)'?){0,10}$/;

function isValidBip32Path(path) {
  if (typeof path !== "string" || !BIP32_PATH_RE.test(path)) return false;
  if (path === "m") return true;
  const parts = path.split("/").slice(1);
  for (const part of parts) {
    const numStr = part.endsWith("'") ? part.slice(0, -1) : part;
    const n = Number(numStr);
    if (!Number.isSafeInteger(n) || n < 0 || n >= HARDENED_BIT) return false;
  }
  return true;
}

const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const ALLOWED_DESCRIPTOR_TOP_KEYS = new Set([
  "format",
  "ruleVersion",
  "network",
  "schemeId",
  "schemeParams",
  "account",
  "index",
  "stateful",
  "vaultNftId",
  "expectedMerkleRootHex",
  "expectedCommitmentHex",
  "expectedPublicKeyHex",
  "expectedErgoTreeHashHex",
  "isStubWrapped",
  "verifierVarId",
  "verifierAstBytesHex",
  "verifierAstHashHex",
  "highWaterLeafIndex",
]);

const ALLOWED_RECOVERY_CARD_TOP_KEYS = new Set([
  "format",
  "network",
  "account",
  "index",
  "templateId",
  "p2sAddress",
  "stubErgoTreeHex",
  "verifierAstHashHex",
  "classicalPkHex",
  "primaryPqPkHex",
  "escapePqPkHashHex",
  "classicalDerivationPath",
  "classicalDerivationDialect",
]);

const FORBIDDEN_SECRET_KEYS_LOWER = new Set([
  "bip39seedhex",
  "seed64",
  "seed64hex",
  "coldseed64",
  "coldseed64hex",
  "mnemonic",
  "passphrase",
  "leafhex",
  "leafhexes",
  "leaf",
  "secrethex",
  "vaultseedhex",
  "seed48hex",
  "skseedhex",
  "skprfhex",
  "privatekeyhex",
  "xprv",
  "masterseedhex",
]);

const PAY2SH_192_UNSEG_RE = /^0[0-9a-f](?:[0-9a-f]{2}){0,2}ea02d193b4cbe4e3([0-9a-f]{2})0e040004300e18[0-9a-f]{48}d408\1$/;
// Second branch: `ErgoTree.withSegregation` moves all three constants (slice bounds and hash) out of the body.
const PAY2SH_192_SEG_RE = /^1[0-9a-f](?:[0-9a-f]{2}){0,2}(?:010e18[0-9a-f]{48}ea02d193b4cbe4e3([0-9a-f]{2})0e040004307300d408\1|03040004300e18[0-9a-f]{48}ea02d193b4cbe4e3([0-9a-f]{2})0e730073017302d408\2)$/;

function isPay2SH192ErgoTreeHex(treeHexLower) {
  return PAY2SH_192_UNSEG_RE.test(treeHexLower) || PAY2SH_192_SEG_RE.test(treeHexLower);
}

function findForbiddenSecretOrUnsafeKey(val, depth = 0) {
  if (depth > 12) return "__max_depth_exceeded__";
  if (val === null || val === undefined || typeof val !== "object") return null;
  if (Array.isArray(val)) {
    for (const item of val) {
      const hit = findForbiddenSecretOrUnsafeKey(item, depth + 1);
      if (hit !== null) return hit;
    }
    return null;
  }
  for (const k of Object.keys(val)) {
    if (UNSAFE_OBJECT_KEYS.has(k) || FORBIDDEN_SECRET_KEYS_LOWER.has(k.toLowerCase())) {
      return k;
    }
    const hit = findForbiddenSecretOrUnsafeKey(val[k], depth + 1);
    if (hit !== null) return hit;
  }
  return null;
}

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasUnsafeKeys(obj) {
  for (const k of Object.keys(obj)) {
    if (UNSAFE_OBJECT_KEYS.has(k)) return true;
  }
  return false;
}

function hmacSha512(key, data) {
  return crypto.createHmac("sha512", key).update(data).digest();
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function isHexOfLengths(val, allowedLengths) {
  if (typeof val !== "string") return false;
  if (!allowedLengths.includes(val.length)) return false;
  return /^[0-9a-f]+$/i.test(val);
}

export function isEvenNonEmptyHex(val) {
  return typeof val === "string" && /^([0-9a-f]{2})+$/i.test(val);
}

export function fromHexStrict(hex, label = "hex") {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})*$/i.test(hex)) {
    throw new Error(`Invalid even-length hex string for ${label}`);
  }
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

export function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function base58Encode(bytes) {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) leadingZeros++;
  let num = 0n;
  for (let i = 0; i < bytes.length; i++) num = (num << 8n) | BigInt(bytes[i]);
  let chars = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    chars = BASE58_ALPHABET[rem] + chars;
    num /= 58n;
  }
  return "1".repeat(leadingZeros) + chars;
}

/** Encode a serialized ErgoTree hex string as an Ergo Base58Check P2S address. */
export function encodeP2SAddress(ergoTreeHex, network = "mainnet") {
  if (!isEvenNonEmptyHex(ergoTreeHex)) {
    throw new Error("ergoTreeHex must be non-empty even-length hex");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  const prefixByte = network === "testnet" ? 0x13 : 0x03;
  const payload = fromHexStrict(ergoTreeHex, "ergoTreeHex");
  const headAndBody = concatBytes(Uint8Array.of(prefixByte), payload);
  const checksum = pq.blake2b256(headAndBody).subarray(0, 4);
  return base58Encode(concatBytes(headAndBody, checksum));
}

/**
 * Deterministically reconstruct the exact 64-byte Sigma v6 (`treeVersion = 3`)
 * `stubHashPinnedVaultScript(verifierVarId)` ErgoTree bytes for a 32-byte `verifierAstHashHex`.
 * Enforces `verifierVarId` in `4..124` for new funding (reserving `0..3` for vault witnesses,
 * `125..126` for `Pay2SHAddress.scriptId` (`126`) and any future `v4` 64-bit storage-rent slot
 * (`125` or `126`), and `127` for legacy statutory storage rent). Pass `{ allowLegacyVerifierVarId: true }` only
 * when reconstructing legacy `125..126` descriptors issued before the `4..124` new-funding
 * restriction during import/recovery.
 */
export function buildStubErgoTreeHex(verifierAstHashHex, verifierVarId = 7, options = {}) {
  if (!isHexOfLengths(verifierAstHashHex, [64])) {
    throw new Error("verifierAstHashHex must be 64-char hex (32 bytes)");
  }
  if (!isPlainObject(options) || hasUnsafeKeys(options)) {
    throw new Error("options must be a plain object without unsafe keys");
  }
  for (const key of Object.keys(options)) {
    if (key !== "allowLegacyVerifierVarId") {
      throw new Error(`Unrecognized buildStubErgoTreeHex option key: ${key}`);
    }
  }
  const hasAllowLegacy = Object.hasOwn(options, "allowLegacyVerifierVarId");
  if (hasAllowLegacy && typeof options.allowLegacyVerifierVarId !== "boolean") {
    throw new Error("options.allowLegacyVerifierVarId must be a boolean");
  }
  const allowLegacy = hasAllowLegacy && options.allowLegacyVerifierVarId === true;
  const maxVarId = allowLegacy ? 126 : 124;
  if (!Number.isInteger(verifierVarId) || verifierVarId < 4 || verifierVarId > maxVarId) {
    throw new Error(
      allowLegacy
        ? `verifierVarId must be an integer in 4..126 for legacy stub reconstruction, got ${verifierVarId}`
        : `verifierVarId must be an integer in 4..124 for new funding (pass { allowLegacyVerifierVarId: true } to reconstruct legacy 125..126 descriptors), got ${verifierVarId}`
    );
  }
  const varHex = verifierVarId.toString(16).padStart(2, "0");
  return (
    STUB_V6_PREFIX_HEX +
    verifierAstHashHex.toLowerCase() +
    STUB_V6_MID_A_HEX +
    varHex +
    STUB_V6_MID_B_HEX +
    varHex +
    STUB_V6_SUFFIX_HEX
  );
}

/**
 * Zero-compiler deterministic reconstruction of the exact 1,660-byte Sigma v6 standalone verifier AST
 * for `StatelessSlhDsaPureVault` (EIP-0055 Scheme 2, single BIP39 seed, 0 B Schnorr).
 */
export function buildStatelessSlhDsaPureAstHex(primaryPqPkHex, network = "mainnet") {
  if (!isHexOfLengths(primaryPqPkHex, [64])) {
    throw new Error("primaryPqPkHex must be 64-char hex (32 bytes)");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  const out = fromHexStrict(STATELESS_SLHDSA_PURE_MAINNET_TEMPLATE_HEX, "pureTemplate");
  if (out.length !== STATELESS_SLHDSA_PURE_AST_LEN) {
    throw new Error("Internal Pure template length mismatch");
  }
  out.set(fromHexStrict(primaryPqPkHex, "primaryPqPkHex"), STATELESS_SLHDSA_PURE_PK_OFF);
  const dom = Buffer.from(`ergo-slhdsa-pure-vault/v1/${network}`, "ascii");
  out.set(dom, STATELESS_SLHDSA_PURE_DOM_OFF);
  return toHex(out);
}

/**
 * Construct an EIP-0055 Scheme 2 stub-wrapped descriptor (`ergo-pq-descriptor/v1`) for
 * `StatelessSlhDsaPureVault` (64 B stub, 1,660 B verifier AST, 94-char P2S address).
 */
export function buildStatelessSlhDsaPureStubDescriptor(primaryPqPkHex, options = {}) {
  const network = options.network ?? "mainnet";
  const account = options.account ?? 0;
  const index = options.index ?? 0;
  const verifierVarId = options.verifierVarId ?? 7;
  if (verifierVarId !== 7) {
    throw new Error(`Stateless SLH-DSA Pure template requires canonical verifierVarId=7, got ${verifierVarId}`);
  }
  if (!Number.isInteger(account) || account < 0 || account >= HARDENED_BIT) {
    throw new Error("account must be an integer in 0..2^31-1");
  }
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error("index must be an integer in 0..2^31-1");
  }
  const verifierAstBytesHex = buildStatelessSlhDsaPureAstHex(primaryPqPkHex, network);
  const verifierAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(verifierAstBytesHex)));
  const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, verifierVarId);
  const expectedErgoTreeHashHex = pq.toHex(pq.blake2b256(fromHexStrict(stubErgoTreeHex)));
  return {
    format: DESCRIPTOR_FORMAT_V1,
    ruleVersion: RULE_B_DOMAIN_KEY_ASCII,
    network,
    schemeId: 2,
    schemeParams: {
      vaultType: "stateless-slhdsa-pure",
      templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID,
    },
    account,
    index,
    stateful: false,
    vaultNftId: null,
    expectedMerkleRootHex: null,
    expectedCommitmentHex: null,
    expectedPublicKeyHex: primaryPqPkHex.toLowerCase(),
    expectedErgoTreeHashHex,
    isStubWrapped: true,
    verifierVarId,
    verifierAstBytesHex,
    verifierAstHashHex,
    highWaterLeafIndex: null,
  };
}

/**
 * Zero-compiler deterministic reconstruction of the exact 1,799-byte Sigma v6 standalone verifier AST
 * for `StatelessSlhDsaHybridVault` (Experimental Scheme 101: Hybrid 2FA + Separate-Cold-Escape).
 */
export function buildStatelessSlhDsaHybridAstHex(
  classicalPkHex,
  primaryPqPkHex,
  escapePqPkHashHex,
  network = "mainnet"
) {
  if (!isValidCompressedSecp256k1Hex(classicalPkHex)) {
    throw new Error("classicalPkHex must be a valid 33-byte compressed secp256k1 point (02/03 prefix, on-curve)");
  }
  if (!isHexOfLengths(primaryPqPkHex, [64])) {
    throw new Error("primaryPqPkHex must be 64-char hex (32 bytes)");
  }
  if (!isHexOfLengths(escapePqPkHashHex, [64])) {
    throw new Error("escapePqPkHashHex must be 64-char hex (32 bytes)");
  }
  const primaryHash = pq.toHex(pq.blake2b256(fromHexStrict(primaryPqPkHex, "primaryPqPkHex")));
  if (primaryHash === escapePqPkHashHex.toLowerCase()) {
    throw new Error("escapePqPkHashHex must not equal blake2b256(primaryPqPkHex); use an independent cold backup key");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  const out = fromHexStrict(STATELESS_SLHDSA_HYBRID_MAINNET_TEMPLATE_HEX, "hybridTemplate");
  if (out.length !== STATELESS_SLHDSA_HYBRID_AST_LEN) {
    throw new Error("Internal Hybrid template length mismatch");
  }
  out.set(fromHexStrict(classicalPkHex, "classicalPkHex"), STATELESS_SLHDSA_HYBRID_CLS_OFF);
  out.set(fromHexStrict(escapePqPkHashHex, "escapePqPkHashHex"), STATELESS_SLHDSA_HYBRID_ESC_OFF);
  out.set(fromHexStrict(primaryPqPkHex, "primaryPqPkHex"), STATELESS_SLHDSA_HYBRID_PK_OFF);
  const dom = Buffer.from(`ergo-slhdsa-hybrid-vault/v1/${network}`, "ascii");
  out.set(dom, STATELESS_SLHDSA_HYBRID_DOM_OFF);
  return toHex(out);
}

/**
 * Construct an experimental Scheme 101 stub-wrapped descriptor (`ergo-pq-descriptor/v1`) for
 * `StatelessSlhDsaHybridVault`. Caller MUST explicitly pass `escapeKeyCustody: "separate-cold-seed"`.
 */
export function buildStatelessSlhDsaHybridStubDescriptor(
  classicalPkHex,
  primaryPqPkHex,
  escapePqPkHashHex,
  options = {}
) {
  const network = options.network ?? "mainnet";
  const account = options.account ?? 0;
  const index = options.index ?? 0;
  const verifierVarId = options.verifierVarId ?? 7;
  const classicalDerivationPath = options.classicalDerivationPath ?? `m/44'/429'/${account}'/0/${index}`;
  const classicalDerivationDialect = options.classicalDerivationDialect;
  const escapeKeyCustody = options.escapeKeyCustody;
  if (verifierVarId !== 7) {
    throw new Error(`Stateless SLH-DSA Hybrid template requires canonical verifierVarId=7, got ${verifierVarId}`);
  }
  if (escapeKeyCustody !== "separate-cold-seed") {
    throw new Error("Hybrid descriptor requires explicit escapeKeyCustody='separate-cold-seed' to confirm independent cold custody");
  }
  if (!isValidBip32Path(classicalDerivationPath)) {
    throw new Error("classicalDerivationPath must be a bounded BIP-32/EIP-3 path (indices < 2^31, depth 0..10)");
  }
  if (
    classicalDerivationDialect !== undefined &&
    !CLASSICAL_ERGO_DIALECTS.includes(classicalDerivationDialect)
  ) {
    throw new Error(
      `classicalDerivationDialect must be one of ${CLASSICAL_ERGO_DIALECTS.join(", ")}`
    );
  }
  if (!Number.isInteger(account) || account < 0 || account >= HARDENED_BIT) {
    throw new Error("account must be an integer in 0..2^31-1");
  }
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error("index must be an integer in 0..2^31-1");
  }
  const verifierAstBytesHex = buildStatelessSlhDsaHybridAstHex(
    classicalPkHex,
    primaryPqPkHex,
    escapePqPkHashHex,
    network
  );
  const verifierAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(verifierAstBytesHex)));
  const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, verifierVarId);
  const expectedErgoTreeHashHex = pq.toHex(pq.blake2b256(fromHexStrict(stubErgoTreeHex)));
  const schemeParams = {
    vaultType: "stateless-slhdsa-hybrid-escape",
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    classicalPkHex: classicalPkHex.toLowerCase(),
    classicalDerivationPath,
    ...(classicalDerivationDialect !== undefined ? { classicalDerivationDialect } : {}),
    escapePqPkHashHex: escapePqPkHashHex.toLowerCase(),
    escapeKeyCustody: "separate-cold-seed",
  };
  return {
    format: DESCRIPTOR_FORMAT_V1,
    ruleVersion: RULE_B_DOMAIN_KEY_ASCII,
    network,
    schemeId: 101,
    schemeParams,
    account,
    index,
    stateful: false,
    vaultNftId: null,
    expectedMerkleRootHex: null,
    expectedCommitmentHex: null,
    expectedPublicKeyHex: primaryPqPkHex.toLowerCase(),
    expectedErgoTreeHashHex,
    isStubWrapped: true,
    verifierVarId,
    verifierAstBytesHex,
    verifierAstHashHex,
    highWaterLeafIndex: null,
  };
}

/**
 * Compute BIP39 64-byte seed with strict Unicode NFKD normalization.
 * Rejects empty/blank mnemonics (parity with Scala `RuleBKeyDerivation.bip39Seed`).
 * Note: does not validate BIP39 wordlists or checksum bits; wallets MUST validate both before calling.
 */
export function bip39Seed(mnemonic, passphrase = "") {
  if (typeof mnemonic !== "string" || typeof passphrase !== "string") {
    throw new Error("mnemonic and passphrase must be strings");
  }
  if (mnemonic.trim().length === 0) {
    throw new Error("mnemonic must not be empty");
  }
  const normMnemonic = Buffer.from(mnemonic.normalize("NFKD"), "utf8");
  const normSalt = Buffer.from(("mnemonic" + passphrase).normalize("NFKD"), "utf8");
  return crypto.pbkdf2Sync(normMnemonic, normSalt, 2048, 64, "sha512");
}

/** Rule B master root node: `HMAC-SHA512("ergo-pq/v1", seed64)`. */
export function deriveRoot(seed64) {
  if (!isUint8Array(seed64) || seed64.length !== 64) {
    throw new Error("Expected 64-byte BIP39 seed");
  }
  const out = hmacSha512(DOMAIN_KEY, seed64);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

/** SLIP-0010 ed25519 hardened child derivation (`0 <= index < 2^31`). */
export function deriveHardenedChild(parent, index) {
  if (
    !parent ||
    !isUint8Array(parent.key) ||
    parent.key.length !== 32 ||
    !isUint8Array(parent.chainCode) ||
    parent.chainCode.length !== 32
  ) {
    throw new Error("Expected parent node with 32-byte key and 32-byte chainCode");
  }
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error(`Invalid hardened child index: ${index}`);
  }
  const data = Buffer.alloc(37);
  data[0] = 0x00;
  Buffer.from(parent.key).copy(data, 1, 0, 32);
  data.writeUInt32BE((index | HARDENED_BIT) >>> 0, 33);
  const out = hmacSha512(parent.chainCode, data);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

/** Derive an arbitrary hardened path below the Rule B root node. */
export function deriveHardenedPath(seed64, indices) {
  if (!Array.isArray(indices)) throw new Error("indices must be an array");
  let node = deriveRoot(seed64);
  for (const idx of indices) {
    node = deriveHardenedChild(node, idx);
  }
  return node;
}

/** Canonical five-level Rule B leaf: `pq / 429' / account' / scheme' / use' / index'`. */
export function deriveLeaf(seed64, account, scheme, use, index) {
  if (!Number.isInteger(scheme) || scheme < 1 || scheme > 255) {
    throw new Error("Rule B scheme must be an integer in 1..255");
  }
  return deriveHardenedPath(seed64, [ERGO_COIN_TYPE, account, scheme, use, index]).key;
}

/** Rule B v1 length expansion (`1 <= lengthBytes <= 64`): `HMAC-SHA512(leaf32, ASCII(label))[0..len)`. */
export function expand(leaf32, labelAscii, lengthBytes) {
  if (!isUint8Array(leaf32) || leaf32.length !== 32) {
    throw new Error("Expected 32-byte leaf");
  }
  if (typeof labelAscii !== "string" || labelAscii.length === 0) {
    throw new Error("labelAscii must be a non-empty ASCII string");
  }
  if (!/^[\x20-\x7e]+$/.test(labelAscii)) {
    throw new Error("labelAscii must contain printable ASCII only");
  }
  if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > 64) {
    throw new Error(`Invalid expand length: ${lengthBytes}`);
  }
  const out = hmacSha512(leaf32, Buffer.from(labelAscii, "ascii"));
  return Buffer.from(out.subarray(0, lengthBytes));
}

function referenceWotsCommit(secret, pkSeed, prefix) {
  const totalChains = 67;
  const buf = new Uint8Array(32 + totalChains * 32);
  buf.set(pkSeed, 0);
  for (let c = 0; c < totalChains; c++) {
    let x = pq.blake2b256(concatBytes(secret, Uint8Array.of(c)));
    for (let s = 0; s < 15; s++) {
      x = pq.blake2b256(concatBytes(pkSeed, prefix, Uint8Array.of(c, s), x));
    }
    buf.set(x, 32 + c * 32);
  }
  return pq.blake2b256(buf);
}

/**
 * SECRET-RETURNING KEY DERIVATION API (handle strictly inside secure signer memory; never log or export
 * `secretHex`). Scheme 1 (`#5385` reference sign-once WOTS+ flag-vault) key and commitment derivation.
 */
export function deriveScheme1FlagVault(seed64, account = 0, vaultIdx = 0) {
  const secret = deriveLeaf(seed64, account, 1, 0, vaultIdx);
  const pkSeed = deriveLeaf(seed64, account, 1, 1, vaultIdx);
  const commitment = referenceWotsCommit(secret, pkSeed, new Uint8Array(0));
  return {
    secretHex: toHex(secret),
    pkSeedHex: toHex(pkSeed),
    commitmentHex: toHex(commitment),
  };
}

/**
 * Independent FIPS 205 `SLH-DSA-SHA2-128s` public-key derivation (`slh_keygen_internal`,
 * top hypertree layer `d - 1 = 6`, `h' = 9`, `n = 16`, `len = 35`, `w = 16`) from a
 * 48-byte seed (`SK.seed[0..15] || SK.prf[16..31] || PK.seed[32..47]`).
 */
export function deriveSlhDsaSha2_128sPkFromSeed48(seed48) {
  if (!isUint8Array(seed48) || seed48.length !== 48) {
    throw new Error("Expected 48-byte SLH-DSA-SHA2-128s seed");
  }
  const s48 = Buffer.from(seed48);
  const skSeed = s48.subarray(0, 16);
  const pkSeed = s48.subarray(32, 48);
  const N = 16;
  const LEN = 35;
  const H_PRIME = 9;
  const NUM_LEAVES = 1 << H_PRIME; // 512

  const prefix = Buffer.alloc(64 + 22 + 32);
  pkSeed.copy(prefix, 0, 0, 16);
  PAD48.copy(prefix, 16);

  function tweakFixed(adrs, bodyLen, bodyA, bodyB) {
    adrs.copy(prefix, 64, 0, 22);
    bodyA.copy(prefix, 86, 0, 16);
    if (bodyB) bodyB.copy(prefix, 102, 0, 16);
    return crypto.createHash("sha256").update(prefix.subarray(0, 86 + bodyLen)).digest().subarray(0, N);
  }

  function tweakTl(adrs, body) {
    adrs.copy(prefix, 64, 0, 22);
    return crypto.createHash("sha256").update(prefix.subarray(0, 86)).update(body).digest().subarray(0, N);
  }

  const skAdrs = Buffer.alloc(22, 0);
  const hashAdrs = Buffer.alloc(22, 0);
  const pkAdrs = Buffer.alloc(22, 0);
  skAdrs[0] = 6;
  hashAdrs[0] = 6;
  pkAdrs[0] = 6;
  skAdrs[9] = 5; // TypeWotsPrf
  hashAdrs[9] = 0; // TypeWotsHash
  pkAdrs[9] = 1; // TypeWotsPk

  const pkParts = Buffer.alloc(LEN * N);
  let level = new Array(NUM_LEAVES);
  for (let kp = 0; kp < NUM_LEAVES; kp++) {
    skAdrs.writeUInt32BE(kp, 10);
    hashAdrs.writeUInt32BE(kp, 10);
    pkAdrs.writeUInt32BE(kp, 10);
    for (let c = 0; c < LEN; c++) {
      skAdrs.writeUInt32BE(c, 14);
      skAdrs.writeUInt32BE(0, 18);
      let x = tweakFixed(skAdrs, 16, skSeed, null);
      hashAdrs.writeUInt32BE(c, 14);
      for (let s = 0; s < 15; s++) {
        hashAdrs.writeUInt32BE(s, 18);
        x = tweakFixed(hashAdrs, 16, x, null);
      }
      x.copy(pkParts, c * N);
    }
    level[kp] = tweakTl(pkAdrs, pkParts);
  }

  const treeAdrs = Buffer.alloc(22, 0);
  treeAdrs[0] = 6;
  treeAdrs[9] = 2; // TypeTree
  for (let h = 1; h <= H_PRIME; h++) {
    treeAdrs.writeUInt32BE(h, 14);
    const next = new Array(level.length >> 1);
    for (let j = 0; j < next.length; j++) {
      treeAdrs.writeUInt32BE(j, 18);
      next[j] = tweakFixed(treeAdrs, 32, level[2 * j], level[2 * j + 1]);
    }
    level = next;
  }
  return Buffer.concat([pkSeed, level[0]]);
}

/** SECRET-RETURNING KEY DERIVATION API (keep leafHex/seed48Hex/skSeedHex/skPrfHex in signer memory only). Scheme 2 (stateless FIPS 205 `SLH-DSA-SHA2-128s`) full key derivation. */
export function deriveScheme2SlhDsaSha2_128s(seed64, account = 0, index = 0) {
  const leaf = deriveLeaf(seed64, account, 2, 0, index);
  const seed48 = expand(leaf, "slh-dsa-sha2-128s", 48);
  const publicKey = deriveSlhDsaSha2_128sPkFromSeed48(seed48);
  return {
    leafHex: toHex(leaf),
    seed48Hex: toHex(seed48),
    skSeedHex: toHex(seed48.subarray(0, 16)),
    skPrfHex: toHex(seed48.subarray(16, 32)),
    pkSeedHex: toHex(seed48.subarray(32, 48)),
    pkRootHex: toHex(publicKey.subarray(16, 32)),
    publicKeyHex: toHex(publicKey),
  };
}

/** SECRET-RETURNING KEY DERIVATION API (keep leafHexes in signer memory only). Scheme 3 (`#5372`/`#5385` 8-leaf rotating schedule) root derivation. */
export function deriveScheme3Schedule(seed64, account = 0) {
  const pkSeed = deriveLeaf(seed64, account, 3, 1, 0);
  const leafHexes = [];
  let level = [];
  for (let i = 0; i < 8; i++) {
    const secret = deriveLeaf(seed64, account, 3, 0, i);
    leafHexes.push(toHex(secret));
    const commit = referenceWotsCommit(secret, pkSeed, Uint8Array.of(i));
    level.push(pq.blake2b256(commit));
  }
  while (level.length > 1) {
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(pq.blake2b256(concatBytes(level[j], level[j + 1])));
    }
    level = next;
  }
  return {
    pkSeedHex: toHex(pkSeed),
    leafHexes,
    scheduleRootHex: toHex(level[0]),
  };
}

/** SECRET-RETURNING KEY DERIVATION API (keep vaultSeedHex in signer memory only). Provisional Scheme 100 (`ergo-quantum-vault`) 32-byte vault seed derivation. */
export function deriveScheme100VaultSeed(seed64, account = 0, vaultIndex = 0) {
  return {
    vaultSeedHex: toHex(deriveLeaf(seed64, account, 100, 0, vaultIndex)),
  };
}

/**
 * SECRET-RETURNING KEY DERIVATION API (keep leafHex/seed48Hex/skSeedHex/skPrfHex in signer memory only).
 * Experimental Scheme 101 (`StatelessSlhDsaHybridVault`) primary FIPS 205 `SLH-DSA-SHA2-128s`
 * key derivation under isolated Rule B scheme `101`, `use = 0` (`pq/429'/account'/101'/0'/index'`),
 * kept strictly domain-separated from Scheme 2 Pure keys.
 */
export function deriveScheme101SlhDsaPrimary(seed64, account = 0, index = 0) {
  const leaf = deriveLeaf(seed64, account, 101, 0, index);
  const seed48 = expand(leaf, "slh-dsa-sha2-128s", 48);
  const publicKey = deriveSlhDsaSha2_128sPkFromSeed48(seed48);
  return {
    leafHex: toHex(leaf),
    seed48Hex: toHex(seed48),
    skSeedHex: toHex(seed48.subarray(0, 16)),
    skPrfHex: toHex(seed48.subarray(16, 32)),
    pkSeedHex: toHex(seed48.subarray(32, 48)),
    pkRootHex: toHex(publicKey.subarray(16, 32)),
    publicKeyHex: toHex(publicKey),
  };
}

/**
 * SECRET-RETURNING COLD-DEVICE KEY DERIVATION API (run only on independent cold/air-gapped device; never log or export secrets).
 * Experimental Scheme 101 (`StatelessSlhDsaHybridVault`) independent cold-escape FIPS 205
 * `SLH-DSA-SHA2-128s` key derivation under isolated Rule B scheme `101`, `use = 1`
 * (`pq/429'/account'/101'/1'/index'`). MUST be invoked with an independent cold BIP39 seed.
 */
export function deriveScheme101SlhDsaColdEscape(coldSeed64, account = 0, index = 0) {
  const leaf = deriveLeaf(coldSeed64, account, 101, 1, index);
  const seed48 = expand(leaf, "slh-dsa-sha2-128s", 48);
  const publicKey = deriveSlhDsaSha2_128sPkFromSeed48(seed48);
  const publicKeyHashHex = pq.toHex(pq.blake2b256(publicKey));
  return {
    leafHex: toHex(leaf),
    seed48Hex: toHex(seed48),
    skSeedHex: toHex(seed48.subarray(0, 16)),
    skPrfHex: toHex(seed48.subarray(16, 32)),
    pkSeedHex: toHex(seed48.subarray(32, 48)),
    pkRootHex: toHex(publicKey.subarray(16, 32)),
    publicKeyHex: toHex(publicKey),
    publicKeyHashHex,
  };
}

/**
 * Schema-only validation for `ergo-pq-descriptor/v1` (strict JSON types, scheme
 * allocation, hardened bounds, key-material mutual exclusion, and stub AST hash format).
 *
 * Does NOT authenticate `expectedErgoTreeHashHex` or reconstruct the final ErgoTree;
 * use `verifyDescriptorImportV1` for Section 5 wallet import authentication.
 */
export function validateDescriptorSchemaV1(d) {
  const fail = (reason) => ({ ok: false, scope: "schema-only", reason });
  if (!isPlainObject(d) || hasUnsafeKeys(d)) {
    return fail("Descriptor must be a plain JSON object without unsafe keys");
  }
  const secretHit = findForbiddenSecretOrUnsafeKey(d);
  if (secretHit !== null) {
    return fail(`Descriptor must not contain secret or unsafe field '${secretHit}'`);
  }
  if (d.schema === "ergo-pq-vault-descriptor-v1") {
    return fail(
      "Detected legacy Scala CLI stateful XMSS watch-only descriptor ('ergo-pq-vault-descriptor-v1'); EIP-0055 wallet import requires format 'ergo-pq-descriptor/v1'"
    );
  }
  for (const key of Object.keys(d)) {
    if (!ALLOWED_DESCRIPTOR_TOP_KEYS.has(key)) {
      return fail(`Unrecognized top-level descriptor field '${key}'`);
    }
  }
  if (d.format !== DESCRIPTOR_FORMAT_V1) return fail("Invalid format");
  if (d.ruleVersion !== RULE_B_DOMAIN_KEY_ASCII) return fail("Invalid ruleVersion");
  if (d.network !== "mainnet" && d.network !== "testnet") return fail("Invalid network");
  if (!Number.isInteger(d.schemeId) || d.schemeId <= 0 || d.schemeId > 255) {
    return fail("Invalid schemeId");
  }
  const isRecognizedScheme =
    d.schemeId === 1 || d.schemeId === 2 || d.schemeId === 3 || (d.schemeId >= 100 && d.schemeId <= 255);
  if (!isRecognizedScheme) {
    return fail("Reserved or unassigned schemeId (4..99) is not admitted");
  }
  if (
    !Number.isInteger(d.account) ||
    d.account < 0 ||
    d.account >= HARDENED_BIT ||
    !Number.isInteger(d.index) ||
    d.index < 0 ||
    d.index >= HARDENED_BIT
  ) {
    return fail("Account and index must be integers in 0 .. 2^31 - 1");
  }
  if (typeof d.stateful !== "boolean") {
    return fail("stateful must be a boolean");
  }
  if (typeof d.isStubWrapped !== "boolean") {
    return fail("isStubWrapped must be a boolean");
  }
  if (d.vaultNftId !== null && !isHexOfLengths(d.vaultNftId, [64])) {
    return fail("vaultNftId must be null or 64-char hex");
  }
  if (!isHexOfLengths(d.expectedErgoTreeHashHex, [64])) {
    return fail("expectedErgoTreeHashHex must be 64-char hex");
  }

  if (d.stateful === true) {
    if (!Number.isInteger(d.highWaterLeafIndex) || d.highWaterLeafIndex < 0 || d.highWaterLeafIndex >= HARDENED_BIT) {
      return fail("Stateful descriptor requires integer highWaterLeafIndex in 0 .. 2^31 - 1");
    }
  } else {
    if (d.highWaterLeafIndex !== null) {
      return fail("Stateless descriptor must have highWaterLeafIndex=null");
    }
  }

  const merkle = d.expectedMerkleRootHex ?? null;
  const commit = d.expectedCommitmentHex ?? null;
  const pubkey = d.expectedPublicKeyHex ?? null;
  const presentCount = [merkle, commit, pubkey].filter((x) => x !== null).length;
  if (presentCount !== 1) {
    return fail("Exactly one key-material field must be non-null");
  }

  if (
    d.schemeParams !== undefined &&
    d.schemeParams !== null &&
    (!isPlainObject(d.schemeParams) || hasUnsafeKeys(d.schemeParams))
  ) {
    return fail("schemeParams must be a plain JSON object without unsafe keys or null");
  }
  if (d.schemeId >= 100 && d.schemeId <= 255) {
    if (
      !d.schemeParams ||
      !isPlainObject(d.schemeParams) ||
      hasUnsafeKeys(d.schemeParams) ||
      Object.keys(d.schemeParams).length === 0
    ) {
      return fail("Experimental schemeId 100..255 requires non-empty plain schemeParams");
    }
  }

  if (d.schemeId === 1) {
    if (d.stateful !== true) return fail("Scheme 1 must have stateful=true");
    if (!isHexOfLengths(commit, [64])) return fail("Scheme 1 requires 64-hex expectedCommitmentHex");
    if (d.highWaterLeafIndex > 1) return fail("Scheme 1 highWaterLeafIndex exceeds its single one-time key");
    if (d.schemeParams !== undefined && d.schemeParams !== null) {
      for (const k of Object.keys(d.schemeParams)) {
        if (!["flagNftId", "backstopHeight", "ownerKeyHex", "successorHashHex"].includes(k)) {
          return fail(`Scheme 1 schemeParams contains unrecognized key '${k}'`);
        }
      }
      if (d.schemeParams.flagNftId !== undefined && !isHexOfLengths(d.schemeParams.flagNftId, [64])) {
        return fail("Scheme 1 schemeParams.flagNftId must be 64-char hex when provided");
      }
      if (
        d.schemeParams.backstopHeight !== undefined &&
        (!Number.isInteger(d.schemeParams.backstopHeight) ||
          d.schemeParams.backstopHeight <= 0 ||
          d.schemeParams.backstopHeight > 0x7fffffff)
      ) {
        return fail("Scheme 1 schemeParams.backstopHeight must be a positive 32-bit integer when provided");
      }
      if (d.schemeParams.ownerKeyHex !== undefined && !isValidCompressedSecp256k1Hex(d.schemeParams.ownerKeyHex)) {
        return fail("Scheme 1 schemeParams.ownerKeyHex must be a valid 66-hex compressed secp256k1 point when provided");
      }
      if (d.schemeParams.successorHashHex !== undefined && !isHexOfLengths(d.schemeParams.successorHashHex, [64])) {
        return fail("Scheme 1 schemeParams.successorHashHex must be 64-char hex when provided");
      }
    }
  } else if (d.schemeId === 2) {
    if (!isHexOfLengths(pubkey, [64])) return fail("Scheme 2 requires 64-hex expectedPublicKeyHex");
    if (d.stateful !== false) return fail("Scheme 2 must have stateful=false");
    if (d.vaultNftId !== null) return fail("Scheme 2 must have vaultNftId=null");
    if (d.highWaterLeafIndex !== null) return fail("Scheme 2 must have highWaterLeafIndex=null");
    if (d.isStubWrapped === true) {
      // EIP-0055 Section 7: stub-wrapped Scheme 2 defaults to the canonical Layer 0
      // `ergo-slhdsa-pure-v1` template (`vaultType: "stateless-slhdsa-pure"`). Omitted or
      // null `schemeParams` / `vaultType` / `templateId` infer those canonical values; explicit
      // contradictory values or unknown keys are rejected.
      if (d.schemeParams !== undefined && d.schemeParams !== null) {
        for (const k of Object.keys(d.schemeParams)) {
          if (k !== "vaultType" && k !== "templateId") {
            return fail(`Stub-wrapped Scheme 2 schemeParams contains unrecognized key '${k}'`);
          }
        }
        if (
          d.schemeParams.vaultType !== undefined &&
          d.schemeParams.vaultType !== null &&
          d.schemeParams.vaultType !== "stateless-slhdsa-pure"
        ) {
          return fail("Stub-wrapped Scheme 2 requires schemeParams.vaultType='stateless-slhdsa-pure'");
        }
        if (
          d.schemeParams.templateId !== undefined &&
          d.schemeParams.templateId !== null &&
          d.schemeParams.templateId !== STATELESS_SLHDSA_PURE_TEMPLATE_ID
        ) {
          return fail(`Stub-wrapped Scheme 2 requires schemeParams.templateId='${STATELESS_SLHDSA_PURE_TEMPLATE_ID}'`);
        }
      }
      if (d.verifierVarId !== 7) {
        return fail("Stub-wrapped Scheme 2 stateless template requires canonical verifierVarId=7");
      }
    } else if (d.schemeParams !== undefined && d.schemeParams !== null) {
      if (
        d.schemeParams.vaultType === "stateless-slhdsa-pure" ||
        d.schemeParams.templateId === STATELESS_SLHDSA_PURE_TEMPLATE_ID
      ) {
        return fail("Stateless SLH-DSA Pure template requires isStubWrapped=true (inline trees cross ergo#2251 1,717 B rent threshold)");
      }
    }
  } else if (d.schemeId === 3) {
    if (d.stateful !== true) return fail("Scheme 3 must have stateful=true");
    if (d.index !== 0) return fail("Scheme 3 schedule descriptor requires index=0");
    if (d.highWaterLeafIndex > 8) return fail("Scheme 3 highWaterLeafIndex exceeds 8-leaf schedule capacity");
    if (!isHexOfLengths(merkle, [64])) return fail("Scheme 3 requires 64-hex expectedMerkleRootHex");
  } else if (d.schemeId === 100) {
    if (d.stateful !== true) return fail("Scheme 100 must have stateful=true");
    if (d.vaultNftId === null) return fail("Scheme 100 requires non-null 64-hex vaultNftId");
    const vaultType = d.schemeParams.vaultType;
    if (typeof vaultType !== "string" || !SCHEME_100_VAULT_TYPES.has(vaultType)) {
      return fail("Scheme 100 requires recognized string schemeParams.vaultType");
    }
    const tier = d.schemeParams.tier;
    if (typeof tier !== "string" || !Object.prototype.hasOwnProperty.call(SCHEME_100_TIER_ROOT_HEX_LEN, tier)) {
      return fail("Scheme 100 requires string schemeParams.tier in {L1-128, L3-192, L5-256}");
    }
    const tierLen = SCHEME_100_TIER_ROOT_HEX_LEN[tier];
    if (!isHexOfLengths(merkle, [tierLen])) {
      return fail(`Scheme 100 ${tier} requires ${tierLen}-hex expectedMerkleRootHex`);
    }
    const depth = d.schemeParams.treeDepth;
    if (!Number.isInteger(depth) || depth < 1 || depth > 16) {
      return fail("Scheme 100 requires integer schemeParams.treeDepth in 1..16");
    }
    if (d.highWaterLeafIndex > (1 << depth)) {
      return fail(`Scheme 100 highWaterLeafIndex (${d.highWaterLeafIndex}) exceeds leaf capacity (2^${depth})`);
    }
  } else if (d.schemeId === 101) {
    if (d.stateful !== false) return fail("Scheme 101 must have stateful=false");
    if (d.vaultNftId !== null) return fail("Scheme 101 must have vaultNftId=null");
    if (d.highWaterLeafIndex !== null) return fail("Scheme 101 must have highWaterLeafIndex=null");
    if (d.isStubWrapped !== true) {
      return fail("Scheme 101 requires isStubWrapped=true (inline trees cross ergo#2251 1,717 B rent threshold)");
    }
    if (d.verifierVarId !== 7) {
      return fail("Scheme 101 requires canonical verifierVarId=7");
    }
    if (!isHexOfLengths(pubkey, [64])) return fail("Scheme 101 requires 64-hex expectedPublicKeyHex");
    if (d.schemeParams.vaultType !== "stateless-slhdsa-hybrid-escape") {
      return fail("Scheme 101 requires schemeParams.vaultType='stateless-slhdsa-hybrid-escape'");
    }
    if (d.schemeParams.templateId !== STATELESS_SLHDSA_HYBRID_TEMPLATE_ID) {
      return fail(`Scheme 101 requires schemeParams.templateId='${STATELESS_SLHDSA_HYBRID_TEMPLATE_ID}'`);
    }
    if (!isValidCompressedSecp256k1Hex(d.schemeParams.classicalPkHex)) {
      return fail("Scheme 101 requires valid on-curve 66-hex compressed secp256k1 schemeParams.classicalPkHex");
    }
    if (
      d.schemeParams.classicalDerivationPath !== undefined &&
      d.schemeParams.classicalDerivationPath !== null &&
      !isValidBip32Path(d.schemeParams.classicalDerivationPath)
    ) {
      return fail("Scheme 101 schemeParams.classicalDerivationPath must be null or a bounded BIP-32/EIP-3 path (indices < 2^31, depth 0..10)");
    }
    if (
      d.schemeParams.classicalDerivationDialect !== undefined &&
      d.schemeParams.classicalDerivationDialect !== null &&
      !CLASSICAL_ERGO_DIALECTS.includes(d.schemeParams.classicalDerivationDialect)
    ) {
      return fail(`Scheme 101 schemeParams.classicalDerivationDialect must be one of ${CLASSICAL_ERGO_DIALECTS.join(", ")}`);
    }
    if (!isHexOfLengths(d.schemeParams.escapePqPkHashHex, [64])) {
      return fail("Scheme 101 requires 64-hex schemeParams.escapePqPkHashHex");
    }
    const primaryPkHash = pq.toHex(pq.blake2b256(fromHexStrict(pubkey, "expectedPublicKeyHex")));
    if (primaryPkHash === d.schemeParams.escapePqPkHashHex.toLowerCase()) {
      return fail("Scheme 101 escapePqPkHashHex must not equal blake2b256(expectedPublicKeyHex)");
    }
    if (d.schemeParams.escapeKeyCustody !== "separate-cold-seed") {
      return fail("Scheme 101 requires schemeParams.escapeKeyCustody='separate-cold-seed'");
    }
  } else {
    const validAny =
      (merkle !== null && isHexOfLengths(merkle, [32, 48, 64])) ||
      (commit !== null && isHexOfLengths(commit, [64])) ||
      (pubkey !== null && isHexOfLengths(pubkey, [64]));
    if (!validAny) return fail("Invalid key-material hex length for experimental scheme");
  }

  if (d.isStubWrapped === true) {
    if (!Number.isInteger(d.verifierVarId) || d.verifierVarId < 0 || d.verifierVarId > 126) {
      return fail("Stub-wrapped descriptor requires valid verifierVarId in 0..126");
    }
    if (!isEvenNonEmptyHex(d.verifierAstBytesHex)) {
      return fail("Stub-wrapped descriptor requires non-empty even-length hex verifierAstBytesHex");
    }
    if (!isHexOfLengths(d.verifierAstHashHex, [64])) {
      return fail("Stub-wrapped descriptor requires 64-hex verifierAstHashHex");
    }
    const actualHash = pq.toHex(pq.blake2b256(fromHexStrict(d.verifierAstBytesHex, "verifierAstBytesHex")));
    if (actualHash !== d.verifierAstHashHex.toLowerCase()) {
      return fail("verifierAstHashHex mismatch");
    }
  } else {
    if (d.verifierVarId !== null || d.verifierAstBytesHex !== null || d.verifierAstHashHex !== null) {
      return fail("Non-stub descriptor must have explicit null stub verifier fields");
    }
  }

  return { ok: true, scope: "schema-only" };
}

/**
 * Full Section 5 / Section 7 wallet-import verification for `ergo-pq-descriptor/v1`.
 *
 * Enforces:
 *   1. All `validateDescriptorSchemaV1` rules plus strict `options` allowlist.
 *      - Stub-wrapped Scheme 2 descriptors MUST use the canonical `ergo-slhdsa-pure-v1`
 *        template with `verifierVarId === 7`; Scheme 101 descriptors MUST be stub-wrapped
 *        with `ergo-slhdsa-hybrid-v1` and `verifierVarId === 7`.
 *      - If `options.expectedNetwork` is provided, rejects any network mismatch.
 *   2. For stub-wrapped vaults (`isStubWrapped === true`):
 *        - Requires `verifierVarId` in `4..126` for import/recovery (reserving `0..3` for vault
 *          witnesses and `127` for statutory storage rent); legacy `125..126` stubs authenticate
 *          for recovery (`authenticated = true`) with `displayAddressAllowed = false` because
 *          new funding is restricted to `4..124` (reserving `125..126` for `Pay2SHAddress.scriptId`
 *          (`126`) and any future `v4` 64-bit storage-rent slot (`125` or `126`)).
 *        - Recomputes `blake2b256(verifierAstBytes)` == `verifierAstHashHex`, verifies exact
 *          frozen-template AST reconstruction for Scheme 2 (`ergo-slhdsa-pure-v1`) and
 *          Scheme 101 (`ergo-slhdsa-hybrid-v1`), reconstructs the 64-byte Sigma v6 stub
 *          ErgoTree, and verifies `blake2b256(stubErgoTree)` == `expectedErgoTreeHashHex`.
 *        - Enforces caller-supplied `expectedVerifierAstBytesHex`, `expectedVerifierAstHashHex`,
 *          `expectedErgoTreeHex`, and `expectedErgoTreeHashHex` whenever provided
 *          (`scope: "section-5-full-authenticated"`). Otherwise returns
 *          `scope: "section-5-stub-binding-only"` unless full seed+parameter authentication succeeds.
 *   3. For inline vaults (`isStubWrapped === false`):
 *        - Rejects `expectedVerifierAst*` options explicitly.
 *        - Fails closed unless caller supplies independently derived `expectedErgoTreeHex`
 *          (or `expectedErgoTreeHashHex`) matching `descriptor.expectedErgoTreeHashHex`.
 *   4. Optional `seed64` consistency check:
 *        - Re-derives Scheme 1 commitment, Scheme 2 FIPS 205 `SLH-DSA-SHA2-128s` PK,
 *          Scheme 3 schedule root, Scheme 100 `single-device-hash` XMSS Merkle root
 *          (bounded by validated `maxTreeDepth` in `1..20`, default `12`), or isolated
 *          Scheme 101 primary PQ key (`pq/429'/account'/101'/0'/index'`).
 *        - Pure Scheme 2 stub upgrades to `section-5-full-authenticated` from `seed64` ONLY
 *          when wallet-selected `options.expectedNetwork === d.network` and `verifierVarId === 7`.
 *        - Hybrid Scheme 101 `seedVerified` authenticates ONLY the isolated Scheme 101 primary
 *          PQ key (`use = 0`); upgrading to `section-5-full-authenticated` additionally requires
 *          `options.expectedNetwork`, `options.expectedClassicalPkHex`, and
 *          `options.expectedEscapePqPkHashHex` (or wallet-derived `expectedVerifierAst*`/`expectedErgoTree*`).
 *          Note: `schemeParams.classicalDerivationPath` is syntax/bounds-checked only as an unverified
 *          recovery hint (it is not committed in the AST); wallets must verify that `expectedClassicalPkHex`
 *          was derived from their own wallet path.
 */
export function verifyDescriptorImportV1(d, options = {}) {
  const safeNet =
    d && (d.network === "mainnet" || d.network === "testnet") ? d.network : null;
  const fail = (reason) => ({
    ok: false,
    authenticated: false,
    displayAddressAllowed: false,
    scope: "section-5-rejected",
    network: safeNet,
    schemeId: d && Number.isInteger(d.schemeId) ? d.schemeId : null,
    p2sAddress: null,
    ergoTreeHashHex: null,
    stubErgoTreeHex: null,
    seedVerified: false,
    coldSeedVerified: false,
    reason,
  });

  if (!isPlainObject(options) || hasUnsafeKeys(options)) {
    return fail("options must be a plain object without unsafe keys");
  }
  for (const key of Object.keys(options)) {
    if (!ALLOWED_IMPORT_OPTIONS.has(key)) {
      return fail(`Unrecognized option key: ${key}`);
    }
  }

  if (options.nativeSlhDsaActivated !== undefined && typeof options.nativeSlhDsaActivated !== "boolean") {
    return fail("options.nativeSlhDsaActivated must be a boolean");
  }

  const schema = validateDescriptorSchemaV1(d);
  if (!schema.ok) return fail(schema.reason);

  if (options.expectedNetwork !== undefined) {
    if (options.expectedNetwork !== "mainnet" && options.expectedNetwork !== "testnet") {
      return fail("options.expectedNetwork must be 'mainnet' or 'testnet'");
    }
    if (d.network !== options.expectedNetwork) {
      return fail(`Descriptor network '${d.network}' does not match wallet-selected expectedNetwork '${options.expectedNetwork}'`);
    }
  }

  let hybridClassicalAuthenticated = false;
  let hybridEscapeAuthenticated = false;
  let coldSeedVerified = false;
  if (options.expectedClassicalPkHex !== undefined) {
    if (d.schemeId !== 101) {
      return fail("options.expectedClassicalPkHex is only valid for Scheme 101 descriptors");
    }
    if (!isValidCompressedSecp256k1Hex(options.expectedClassicalPkHex)) {
      return fail("options.expectedClassicalPkHex must be a valid 66-hex compressed secp256k1 point");
    }
    if (options.expectedClassicalPkHex.toLowerCase() !== d.schemeParams.classicalPkHex.toLowerCase()) {
      return fail("Scheme 101 classicalPkHex does not match wallet-derived options.expectedClassicalPkHex");
    }
    hybridClassicalAuthenticated = true;
  }
  if (options.expectedEscapePqPkHashHex !== undefined) {
    if (d.schemeId !== 101) {
      return fail("options.expectedEscapePqPkHashHex is only valid for Scheme 101 descriptors");
    }
    if (!isHexOfLengths(options.expectedEscapePqPkHashHex, [64])) {
      return fail("options.expectedEscapePqPkHashHex must be 64-char hex");
    }
    if (options.expectedEscapePqPkHashHex.toLowerCase() !== d.schemeParams.escapePqPkHashHex.toLowerCase()) {
      return fail("Scheme 101 escapePqPkHashHex does not match wallet-derived options.expectedEscapePqPkHashHex");
    }
    hybridEscapeAuthenticated = true;
  }
  if (options.coldSeed64 !== undefined) {
    if (d.schemeId !== 101) {
      return fail("options.coldSeed64 is only valid for Scheme 101 descriptors");
    }
    if (!isUint8Array(options.coldSeed64) || options.coldSeed64.length !== 64) {
      return fail("options.coldSeed64 must be a 64-byte Uint8Array or Buffer");
    }
    if (
      isUint8Array(options.seed64) &&
      options.seed64.length === 64 &&
      Buffer.compare(Buffer.from(options.coldSeed64), Buffer.from(options.seed64)) === 0
    ) {
      return fail("Scheme 101 coldSeed64 must be derived from an independent cold seed, not identical to hot seed64");
    }
    const derivedCold = deriveScheme101SlhDsaColdEscape(options.coldSeed64, d.account, d.index);
    if (derivedCold.publicKeyHex === d.expectedPublicKeyHex.toLowerCase()) {
      return fail("Scheme 101 coldSeed64 escape public key must differ from expectedPublicKeyHex");
    }
    if (derivedCold.publicKeyHashHex !== d.schemeParams.escapePqPkHashHex.toLowerCase()) {
      return fail("Scheme 101 escapePqPkHashHex does not match derived coldSeed64 escape key hash");
    }
    coldSeedVerified = true;
    hybridEscapeAuthenticated = true;
  }

  let stubErgoTreeHex = null;
  let verifiedErgoTreeHex = null;
  let scope = null;
  const expectedTreeHashLower = d.expectedErgoTreeHashHex.toLowerCase();

  // Pre-activation native SLH-DSA gate applies across ALL schemes and both stub and inline descriptors.
  const rawTemplateId =
    d.schemeParams && typeof d.schemeParams.templateId === "string"
      ? d.schemeParams.templateId.trim().toLowerCase()
      : "";
  const rawVaultType =
    d.schemeParams && typeof d.schemeParams.vaultType === "string"
      ? d.schemeParams.vaultType.trim().toLowerCase()
      : "";
  if (
    (rawTemplateId === STATELESS_SLHDSA_NATIVE_TEMPLATE_ID ||
      rawVaultType === "stateless-slhdsa-native") &&
    options.nativeSlhDsaActivated !== true
  ) {
    return fail(
      "Refusing pre-activation Layer 2 native SLH-DSA (ergo-slhdsa-native-v1 / 0xBA) address before explicit nativeSlhDsaActivated=true opt-in"
    );
  }

  if (d.isStubWrapped === true) {
    if (!Number.isInteger(d.verifierVarId) || d.verifierVarId < 4 || d.verifierVarId > 126) {
      return fail("Section 5 stub reconstruction requires verifierVarId in 4..126");
    }
    const astBytes = fromHexStrict(d.verifierAstBytesHex, "verifierAstBytesHex");
    const actualAstHash = pq.toHex(pq.blake2b256(astBytes));
    if (actualAstHash !== d.verifierAstHashHex.toLowerCase()) {
      return fail("verifierAstHashHex mismatch");
    }

    if (d.schemeId === 2) {
      const canonicalPureAst = buildStatelessSlhDsaPureAstHex(d.expectedPublicKeyHex, d.network);
      if (d.verifierAstBytesHex.toLowerCase() !== canonicalPureAst) {
        return fail("Scheme 2 verifierAstBytesHex does not match canonical frozen template ergo-slhdsa-pure-v1");
      }
    } else if (d.schemeId === 101) {
      const canonicalHybAst = buildStatelessSlhDsaHybridAstHex(
        d.schemeParams.classicalPkHex,
        d.expectedPublicKeyHex,
        d.schemeParams.escapePqPkHashHex,
        d.network
      );
      if (d.verifierAstBytesHex.toLowerCase() !== canonicalHybAst) {
        return fail("Scheme 101 verifierAstBytesHex does not match canonical frozen template ergo-slhdsa-hybrid-v1");
      }
    }

    let callerAuthenticated = false;
    if (options.expectedVerifierAstBytesHex !== undefined) {
      if (!isEvenNonEmptyHex(options.expectedVerifierAstBytesHex)) {
        return fail("options.expectedVerifierAstBytesHex must be non-empty even-length hex");
      }
      if (options.expectedVerifierAstBytesHex.toLowerCase() !== d.verifierAstBytesHex.toLowerCase()) {
        return fail("verifierAstBytesHex does not match wallet-derived expectedVerifierAstBytesHex");
      }
      callerAuthenticated = true;
    }
    if (options.expectedVerifierAstHashHex !== undefined) {
      if (!isHexOfLengths(options.expectedVerifierAstHashHex, [64])) {
        return fail("options.expectedVerifierAstHashHex must be 64-char hex");
      }
      if (options.expectedVerifierAstHashHex.toLowerCase() !== actualAstHash) {
        return fail("verifierAstHashHex does not match wallet-derived expectedVerifierAstHashHex");
      }
      callerAuthenticated = true;
    }

    stubErgoTreeHex = buildStubErgoTreeHex(actualAstHash, d.verifierVarId, {
      allowLegacyVerifierVarId: true,
    });
    const stubTreeHash = pq.toHex(pq.blake2b256(fromHexStrict(stubErgoTreeHex, "stubErgoTreeHex")));
    if (stubTreeHash !== expectedTreeHashLower) {
      return fail(`Reconstructed 64 B stub ErgoTree hash ${stubTreeHash} != expectedErgoTreeHashHex ${expectedTreeHashLower}`);
    }

    if (options.expectedErgoTreeHex !== undefined) {
      if (!isEvenNonEmptyHex(options.expectedErgoTreeHex)) {
        return fail("options.expectedErgoTreeHex must be non-empty even-length hex");
      }
      if (options.expectedErgoTreeHex.toLowerCase() !== stubErgoTreeHex) {
        return fail("Reconstructed 64 B stub ErgoTree does not match wallet-derived options.expectedErgoTreeHex");
      }
      callerAuthenticated = true;
    }
    if (options.expectedErgoTreeHashHex !== undefined) {
      if (!isHexOfLengths(options.expectedErgoTreeHashHex, [64])) {
        return fail("options.expectedErgoTreeHashHex must be 64-char hex");
      }
      if (options.expectedErgoTreeHashHex.toLowerCase() !== stubTreeHash) {
        return fail("Reconstructed 64 B stub ErgoTree hash does not match wallet-derived options.expectedErgoTreeHashHex");
      }
      callerAuthenticated = true;
    }

    verifiedErgoTreeHex = stubErgoTreeHex;
    scope = callerAuthenticated ? "section-5-full-authenticated" : "section-5-stub-binding-only";
  } else {
    if (
      options.expectedVerifierAstBytesHex !== undefined ||
      options.expectedVerifierAstHashHex !== undefined
    ) {
      return fail("options.expectedVerifierAst* is only valid for stub-wrapped descriptors");
    }
    const hasTreeHex = options.expectedErgoTreeHex !== undefined;
    const hasTreeHash = options.expectedErgoTreeHashHex !== undefined;
    if (!hasTreeHex && !hasTreeHash) {
      return fail("Inline Section 5 import requires wallet-derived options.expectedErgoTreeHex or options.expectedErgoTreeHashHex");
    }
    if (!hasTreeHex && options.nativeSlhDsaActivated !== true) {
      return fail(
        "Pre-activation inline import requires options.expectedErgoTreeHex (not hash-only) to verify ErgoTree header version (< 4) and reject 192-bit Pay2SH scripts"
      );
    }
    let derivedHashFromTree = null;
    if (hasTreeHex) {
      if (!isEvenNonEmptyHex(options.expectedErgoTreeHex)) {
        return fail("options.expectedErgoTreeHex must be non-empty even-length hex");
      }
      const treeHexLower = options.expectedErgoTreeHex.toLowerCase();
      if (isPay2SH192ErgoTreeHex(treeHexLower)) {
        return fail("Refusing 192-bit Pay2SHAddress script (EIP-0055 Section 7 Rule 2 forbids Pay2SH wrapping; use full P2S)");
      }
      const treeBytes = fromHexStrict(treeHexLower, "expectedErgoTreeHex");
      const treeVersion = treeBytes[0] & 0x07;
      if (treeVersion >= 4 && options.nativeSlhDsaActivated !== true) {
        return fail(
          `Refusing pre-activation ErgoTree v${treeVersion} (>= 4, e.g. Layer 2 0xBA) address before explicit nativeSlhDsaActivated=true opt-in`
        );
      }
      // Verify the inline ErgoTree actually embeds the descriptor's key commitment on a byte boundary for standardized schemes.
      const treeBuf = Buffer.from(treeBytes);
      if (d.schemeId === 1 && !treeBuf.includes(fromHexStrict(d.expectedCommitmentHex, "expectedCommitmentHex"))) {
        return fail("Inline Scheme 1 ErgoTree does not embed expectedCommitmentHex");
      }
      if (d.schemeId === 2 && !treeBuf.includes(fromHexStrict(d.expectedPublicKeyHex, "expectedPublicKeyHex"))) {
        return fail("Inline Scheme 2 ErgoTree does not embed expectedPublicKeyHex");
      }
      if (d.schemeId === 3 && !treeBuf.includes(fromHexStrict(d.expectedMerkleRootHex, "expectedMerkleRootHex"))) {
        return fail("Inline Scheme 3 ErgoTree does not embed expectedMerkleRootHex");
      }
      derivedHashFromTree = pq.toHex(pq.blake2b256(treeBytes));
      if (derivedHashFromTree !== expectedTreeHashLower) {
        return fail(`Wallet-derived ErgoTree hash ${derivedHashFromTree} != expectedErgoTreeHashHex ${expectedTreeHashLower}`);
      }
      verifiedErgoTreeHex = treeHexLower;
    }
    if (hasTreeHash) {
      if (!isHexOfLengths(options.expectedErgoTreeHashHex, [64])) {
        return fail("options.expectedErgoTreeHashHex must be 64-char hex");
      }
      const callerHash = options.expectedErgoTreeHashHex.toLowerCase();
      if (callerHash !== expectedTreeHashLower) {
        return fail(`Wallet-derived expectedErgoTreeHashHex ${callerHash} != descriptor ${expectedTreeHashLower}`);
      }
      if (derivedHashFromTree !== null && derivedHashFromTree !== callerHash) {
        return fail("options.expectedErgoTreeHex hash disagrees with options.expectedErgoTreeHashHex");
      }
    }
    scope = "section-5-full-authenticated";
  }

  if (options.maxTreeDepth !== undefined) {
    if (!Number.isInteger(options.maxTreeDepth) || options.maxTreeDepth < 1 || options.maxTreeDepth > 20) {
      return fail("options.maxTreeDepth must be an integer in 1..20");
    }
  }

  let seedVerified = false;
  if (options.seed64 !== undefined) {
    if (!isUint8Array(options.seed64) || options.seed64.length !== 64) {
      return fail("options.seed64 must be a 64-byte Uint8Array or Buffer");
    }
    if (d.schemeId === 1) {
      const derived = deriveScheme1FlagVault(options.seed64, d.account, d.index);
      if (derived.commitmentHex !== d.expectedCommitmentHex.toLowerCase()) {
        return fail("Scheme 1 expectedCommitmentHex does not match derived seed64 key material");
      }
      seedVerified = true;
    } else if (d.schemeId === 2) {
      const derived = deriveScheme2SlhDsaSha2_128s(options.seed64, d.account, d.index);
      if (derived.publicKeyHex !== d.expectedPublicKeyHex.toLowerCase()) {
        return fail("Scheme 2 expectedPublicKeyHex does not match derived FIPS 205 SLH-DSA-SHA2-128s public key");
      }
      if (
        d.isStubWrapped === true &&
        d.verifierVarId === 7 &&
        options.expectedNetwork === d.network
      ) {
        scope = "section-5-full-authenticated";
      }
      seedVerified = true;
    } else if (d.schemeId === 3) {
      const derived = deriveScheme3Schedule(options.seed64, d.account);
      if (derived.scheduleRootHex !== d.expectedMerkleRootHex.toLowerCase()) {
        return fail("Scheme 3 expectedMerkleRootHex does not match derived schedule root");
      }
      seedVerified = true;
    } else if (d.schemeId === 100) {
      if (d.schemeParams.vaultType !== "single-device-hash") {
        return fail(`Scheme 100 seed64 verification currently supports vaultType 'single-device-hash', got '${d.schemeParams.vaultType}'`);
      }
      const maxTreeDepth = options.maxTreeDepth !== undefined ? options.maxTreeDepth : 12;
      const depth = d.schemeParams.treeDepth;
      const tier = pq.TIERS[d.schemeParams.tier];
      if (!tier) return fail("Unknown Scheme 100 tier");
      if (depth > maxTreeDepth) {
        return fail(`Scheme 100 seed verification requires treeDepth <= ${maxTreeDepth}, got ${depth}`);
      }
      const vaultSeed = deriveLeaf(options.seed64, d.account, 100, 0, d.index);
      const tree = pq.buildXmssTree(tier, depth, Uint8Array.from(vaultSeed), fromHexStrict(d.vaultNftId, "vaultNftId"), 0);
      const derivedRootHex = pq.toHex(tree.root);
      if (derivedRootHex !== d.expectedMerkleRootHex.toLowerCase()) {
        return fail("Scheme 100 expectedMerkleRootHex does not match derived XMSS Merkle root");
      }
      seedVerified = true;
    } else if (d.schemeId === 101) {
      // Note: seed64 authenticates ONLY the isolated Scheme 101 primary PQ key
      // (`pq/429'/account'/101'/0'/index'`). Also run a same-(account, index) negative
      // derivation heuristic: reject any descriptor whose escapePqPkHashHex matches
      // the hot seed64's own cold-escape path at the same `(account, index)`. (This
      // catches the common same-seed error but cannot detect an escape key derived from
      // the hot seed at a different account or index; separate cold custody remains an
      // operational requirement.)
      // Full authentication also requires wallet-selected `expectedNetwork`,
      // `expectedClassicalPkHex`, and `expectedEscapePqPkHashHex` (or an independently
      // computed `expectedVerifierAst*` / `expectedErgoTree*`).
      const derived = deriveScheme101SlhDsaPrimary(options.seed64, d.account, d.index);
      if (derived.publicKeyHex !== d.expectedPublicKeyHex.toLowerCase()) {
        return fail("Scheme 101 expectedPublicKeyHex does not match derived isolated Scheme 101 primary FIPS 205 SLH-DSA-SHA2-128s public key");
      }
      const hotEscapeCollision = deriveScheme101SlhDsaColdEscape(options.seed64, d.account, d.index);
      if (hotEscapeCollision.publicKeyHashHex === d.schemeParams.escapePqPkHashHex.toLowerCase()) {
        return fail("Scheme 101 escapePqPkHashHex matches hot seed64 cold-escape path; single-seed Hybrid custody is forbidden");
      }
      if (
        d.isStubWrapped === true &&
        d.verifierVarId === 7 &&
        options.expectedNetwork === d.network &&
        hybridClassicalAuthenticated &&
        hybridEscapeAuthenticated
      ) {
        scope = "section-5-full-authenticated";
      }
      seedVerified = true;
    } else {
      return fail(`Seed verification is not defined for experimental schemeId ${d.schemeId}`);
    }
  }

  const legacyStubSlot = d.isStubWrapped === true && d.verifierVarId > 124;
  const keysExhausted =
    (d.schemeId === 1 && d.highWaterLeafIndex >= 1) ||
    (d.schemeId === 3 && d.highWaterLeafIndex >= 8) ||
    (d.schemeId === 100 && d.highWaterLeafIndex >= (1 << d.schemeParams.treeDepth));
  const authenticated = scope === "section-5-full-authenticated";
  const result = {
    ok: true,
    authenticated,
    displayAddressAllowed: authenticated && !legacyStubSlot && !keysExhausted && verifiedErgoTreeHex !== null,
    scope,
    network: d.network,
    schemeId: d.schemeId,
    p2sAddress: verifiedErgoTreeHex !== null ? encodeP2SAddress(verifiedErgoTreeHex, d.network) : null,
    ergoTreeHashHex: expectedTreeHashLower,
    stubErgoTreeHex,
    seedVerified,
    coldSeedVerified,
    reason: null,
  };
  if (result.displayAddressAllowed && (d.vaultNftId !== null || hasFlagSingleton(d))) {
    result.displayAddressAllowed = singletonReadyForDisplay(d, options);
  }
  return result;
}

// The wallet checks the mint transaction and durable backup out-of-band. Never
// infer these facts from the imported descriptor or from an unspent box balance.
function hasFlagSingleton(d) {
  // Other profiles may use the same extension name; their wallet must check any additional roles.
  return (
    d.schemeId === 1 &&
    isPlainObject(d.schemeParams) &&
    Object.hasOwn(d.schemeParams, "flagNftId") &&
    d.schemeParams.flagNftId !== undefined
  );
}

function singletonReadyForDisplay(d, options) {
  if (!Object.hasOwn(options, "singletonEvidence")) return false;
  const e = options.singletonEvidence;
  if (!isPlainObject(e) || hasUnsafeKeys(e)) return false;
  const singleton = (id, idKey, supplyKey) =>
    Object.hasOwn(e, idKey) &&
    Object.hasOwn(e, supplyKey) &&
    isHexOfLengths(id, [64]) &&
    isHexOfLengths(e[idKey], [64]) &&
    e[idKey].toLowerCase() === id.toLowerCase() &&
    e[supplyKey] === 1;
  return (
    ["network", "ergoTreeHashHex", "backupConfirmed"].every((k) => Object.hasOwn(e, k)) &&
    e.network === d.network &&
    isHexOfLengths(e.ergoTreeHashHex, [64]) &&
    e.ergoTreeHashHex.toLowerCase() === d.expectedErgoTreeHashHex.toLowerCase() &&
    (d.vaultNftId === null || singleton(d.vaultNftId, "vaultNftId", "mintedSupply")) &&
    (!hasFlagSingleton(d) || singleton(d.schemeParams.flagNftId, "flagNftId", "flagMintedSupply")) &&
    e.backupConfirmed === true
  );
}

// ---------------------------------------------------------------------------
// Scheme 101 dual-seed recovery helpers (public-only outputs)
// ---------------------------------------------------------------------------

/** Supported classical Ergo BIP32 `secp256k1` derivation dialects for Scheme 101 recovery scans. */
export const CLASSICAL_ERGO_DIALECTS = Object.freeze(["canonical-eip3", "pre-1627-eip3", "pre-eip3-legacy"]);
export const RECOVERY_CARD_FORMAT_V1 = "ergo-pq-recovery-card/v1";

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const BIP32_SEED_KEY = Buffer.from("Bitcoin seed", "ascii");
const BIP44_PURPOSE = 44;
const STUB_ERGO_TREE_HEX_RE = /^1b3e020e20[0-9a-f]{64}0100d801d601e3070e95ede6720193cbe472017300d40807d17301$/;

function bytesToBigInt(bytes) {
  let x = 0n;
  for (let i = 0; i < bytes.length; i++) x = (x << 8n) | BigInt(bytes[i]);
  return x;
}

function scalarToFixed32(k) {
  const out = Buffer.alloc(32);
  let x = k;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Shortest unsigned big-endian encoding (pre-`#1627` `BigIntegers.asUnsignedByteArray` behaviour). */
function scalarToShortestUnsigned(k) {
  const fixed = scalarToFixed32(k);
  let off = 0;
  while (off < 31 && fixed[off] === 0) off++;
  return fixed.subarray(off);
}

function u32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function compressedPubFromScalar(k) {
  const ecdh = crypto.createECDH("secp256k1");
  ecdh.setPrivateKey(scalarToFixed32(k));
  return Buffer.from(ecdh.getPublicKey(undefined, "compressed"));
}

function bip32MasterNode(seed64) {
  if (!isUint8Array(seed64) || seed64.length !== 64) {
    throw new Error("Expected 64-byte BIP39 seed");
  }
  const i = hmacSha512(BIP32_SEED_KEY, seed64);
  const k = bytesToBigInt(i.subarray(0, 32));
  if (k <= 0n || k >= SECP256K1_N) throw new Error("BIP32 master scalar out of [1, n-1]");
  return { k, chainCode: Buffer.from(i.subarray(32, 64)), depth: 0 };
}

function bip32ChildNode(parent, index, hardened, dialect) {
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error(`BIP32 child index must be an integer in 0..2^31-1, got ${index}`);
  }
  let data;
  if (hardened) {
    const keyBytes =
      dialect === "pre-1627-eip3" && parent.depth > 0
        ? scalarToShortestUnsigned(parent.k)
        : scalarToFixed32(parent.k);
    data = Buffer.concat([Buffer.of(0x00), keyBytes, u32be((index | HARDENED_BIT) >>> 0)]);
  } else {
    data = Buffer.concat([compressedPubFromScalar(parent.k), u32be(index)]);
  }
  const i = hmacSha512(parent.chainCode, data);
  const il = bytesToBigInt(i.subarray(0, 32));
  if (il >= SECP256K1_N) throw new Error("BIP32 CKD produced IL >= n (refusing to skip to another index)");
  const k = (il + parent.k) % SECP256K1_N;
  if (k === 0n) throw new Error("BIP32 CKD produced a zero scalar (refusing to skip to another index)");
  return { k, chainCode: Buffer.from(i.subarray(32, 64)), depth: parent.depth + 1 };
}

function normalizeClassicalPathOptions(options) {
  if (!isPlainObject(options) || hasUnsafeKeys(options)) {
    throw new Error("Classical derivation options must be a plain object");
  }
  const dialect = options.dialect ?? "canonical-eip3";
  const account = options.account ?? 0;
  const change = options.change ?? 0;
  const index = options.index ?? 0;
  if (!CLASSICAL_ERGO_DIALECTS.includes(dialect)) {
    throw new Error(`Unknown classical dialect '${dialect}' (expected one of ${CLASSICAL_ERGO_DIALECTS.join(", ")})`);
  }
  if (!Number.isInteger(account) || account < 0 || account >= HARDENED_BIT) {
    throw new Error("account must be an integer in 0..2^31-1");
  }
  if (change !== 0 && change !== 1) {
    throw new Error("change must be 0 or 1");
  }
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error("index must be an integer in 0..2^31-1");
  }
  if (dialect === "pre-eip3-legacy" && (account !== 0 || change !== 0)) {
    throw new Error("pre-eip3-legacy dialect is defined only for account = 0, change = 0 (m for index 0, m/index otherwise)");
  }
  return { dialect, account, change, index };
}

/** Human-readable BIP32 path for a classical dialect tuple (public metadata only). */
export function classicalDerivationPathFor({ dialect = "canonical-eip3", account = 0, change = 0, index = 0 } = {}) {
  const o = normalizeClassicalPathOptions({ dialect, account, change, index });
  if (o.dialect === "pre-eip3-legacy") return o.index === 0 ? "m" : `m/${o.index}`;
  return `m/44'/429'/${o.account}'/${o.change}/${o.index}`;
}

/**
 * Derive the compressed SEC1 `secp256k1` public key (66 hex) of a classical Ergo wallet address
 * for one of the three historical dialects. Returns the PUBLIC key only (no scalar, no chain code).
 *
 *   - `"canonical-eip3"`: `m/44'/429'/account'/change/index`, hardened edges use `0x00 || ser256(k)`.
 *   - `"pre-1627-eip3"`: same path, but derived (depth >= 1) parent scalars are serialized at their
 *     shortest unsigned width on hardened edges (pre-`#1627` Sigma `ExtendedSecretKey`); the depth-0
 *     master scalar keeps its full 32 bytes.
 *   - `"pre-eip3-legacy"`: 2019 `usePreEip3Derivation` (`index = 0` -> master `m`, `index >= 1` -> `m/index`).
 *
 * Fails closed on `IL >= n` or a zero child scalar; never advances to another index.
 */
export function deriveClassicalErgoPublicKeyHex(seed64, options = {}) {
  const o = normalizeClassicalPathOptions(options);
  const m = bip32MasterNode(seed64);
  let node;
  if (o.dialect === "pre-eip3-legacy") {
    node = o.index === 0 ? m : bip32ChildNode(m, o.index, false, o.dialect);
  } else {
    const k44 = bip32ChildNode(m, BIP44_PURPOSE, true, o.dialect);
    const k429 = bip32ChildNode(k44, ERGO_COIN_TYPE, true, o.dialect);
    const kAcc = bip32ChildNode(k429, o.account, true, o.dialect);
    const kCh = bip32ChildNode(kAcc, o.change, false, o.dialect);
    node = bip32ChildNode(kCh, o.index, false, o.dialect);
  }
  return toHex(compressedPubFromScalar(node.k));
}

function parseCollByteConstantHex(hex) {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})+$/i.test(hex)) return null;
  const b = Buffer.from(hex, "hex");
  if (b[0] !== 0x0e) return null;
  let len = 0;
  let shift = 0;
  let pos = 1;
  while (true) {
    if (pos >= b.length || shift > 28) return null;
    const byte = b[pos++];
    len += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  if (pos + len !== b.length) return null;
  return Uint8Array.from(b.subarray(pos));
}

/**
 * Parse a stateless `SLH-DSA-SHA2-128s` standalone verifier AST and confirm it is byte-identical to the
 * canonical frozen template for `(vaultKind, network)`. Returns the embedded PUBLIC keys only.
 * Throws on wrong length, wrong domain tag, or any non-template byte.
 */
export function parseStatelessSlhDsaVerifierAst(astBytesOrHex, { vaultKind, network = "mainnet" } = {}) {
  // Copy into this realm: a foreign-realm array fails `instanceof Uint8Array`.
  const ast = isUint8Array(astBytesOrHex) ? Uint8Array.from(astBytesOrHex) : fromHexStrict(astBytesOrHex, "verifierAstBytesHex");
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  let expectedLen;
  let domOff;
  let domAscii;
  if (vaultKind === "pure") {
    expectedLen = STATELESS_SLHDSA_PURE_AST_LEN;
    domOff = STATELESS_SLHDSA_PURE_DOM_OFF;
    domAscii = `ergo-slhdsa-pure-vault/v1/${network}`;
  } else if (vaultKind === "hybrid") {
    expectedLen = STATELESS_SLHDSA_HYBRID_AST_LEN;
    domOff = STATELESS_SLHDSA_HYBRID_DOM_OFF;
    domAscii = `ergo-slhdsa-hybrid-vault/v1/${network}`;
  } else {
    throw new Error(`Invalid vaultKind '${vaultKind}' (expected 'pure' or 'hybrid')`);
  }
  if (ast.length !== expectedLen) {
    throw new Error(`verifier AST length (${ast.length} B) does not match ${vaultKind} template (${expectedLen} B)`);
  }
  const dom = Buffer.from(domAscii, "ascii");
  if (Buffer.compare(Buffer.from(ast.subarray(domOff, domOff + dom.length)), dom) !== 0) {
    throw new Error(`verifier AST does not carry the expected ${vaultKind}/${network} domain tag (${domAscii})`);
  }
  const astHex = toHex(ast);
  let parsed;
  let rebuiltHex;
  if (vaultKind === "pure") {
    const primaryPqPkHex = toHex(ast.subarray(STATELESS_SLHDSA_PURE_PK_OFF, STATELESS_SLHDSA_PURE_PK_OFF + 32));
    rebuiltHex = buildStatelessSlhDsaPureAstHex(primaryPqPkHex, network);
    parsed = { vaultKind, network, primaryPqPkHex, classicalPkHex: null, escapePqPkHashHex: null };
  } else {
    const classicalPkHex = toHex(ast.subarray(STATELESS_SLHDSA_HYBRID_CLS_OFF, STATELESS_SLHDSA_HYBRID_CLS_OFF + 33));
    const escapePqPkHashHex = toHex(ast.subarray(STATELESS_SLHDSA_HYBRID_ESC_OFF, STATELESS_SLHDSA_HYBRID_ESC_OFF + 32));
    const primaryPqPkHex = toHex(ast.subarray(STATELESS_SLHDSA_HYBRID_PK_OFF, STATELESS_SLHDSA_HYBRID_PK_OFF + 32));
    rebuiltHex = buildStatelessSlhDsaHybridAstHex(classicalPkHex, primaryPqPkHex, escapePqPkHashHex, network);
    parsed = { vaultKind, network, primaryPqPkHex, classicalPkHex, escapePqPkHashHex };
  }
  if (rebuiltHex !== astHex) {
    throw new Error(`verifier AST is not byte-identical to the canonical ${vaultKind} template`);
  }
  const verifierAstHashHex = pq.toHex(pq.blake2b256(ast));
  return {
    ...parsed,
    verifierAstHashHex,
    stubErgoTreeHex: buildStubErgoTreeHex(verifierAstHashHex, 7),
  };
}

function resolveEscapeHashLookup(coldSeed64, escapePqPkHashHexByPath) {
  if (coldSeed64 !== undefined && coldSeed64 !== null) {
    if (!isUint8Array(coldSeed64) || coldSeed64.length !== 64) {
      throw new Error("coldSeed64 must be a 64-byte Uint8Array or Buffer");
    }
    return (account, index) => deriveScheme101SlhDsaColdEscape(coldSeed64, account, index).publicKeyHashHex;
  }
  if (!isPlainObject(escapePqPkHashHexByPath) || hasUnsafeKeys(escapePqPkHashHexByPath)) {
    throw new Error("Provide coldSeed64 (offline recovery device) or escapePqPkHashHexByPath { \"account/index\": hash } exported from the cold device");
  }
  for (const [k, v] of Object.entries(escapePqPkHashHexByPath)) {
    if (!/^(0|[1-9]\d*)\/(0|[1-9]\d*)$/.test(k) || !isHexOfLengths(v, [64])) {
      throw new Error(`escapePqPkHashHexByPath entry '${k}' must map "account/index" to a 64-hex Blake2b-256 hash`);
    }
  }
  return (account, index) => {
    const v = escapePqPkHashHexByPath[`${account}/${index}`];
    return v === undefined ? null : v.toLowerCase();
  };
}

/**
 * Enumerate every public Scheme 101 Hybrid vault candidate reachable from a hot seed (classical key +
 * isolated primary PQ key) and an independent cold escape source, across classical dialects, accounts,
 * change branches and a gap limit. Returns PUBLIC fields only, ready for an explorer UTXO scan of
 * `stubErgoTreeHex` / `p2sAddress`. Candidates whose classical key coincides across dialects are merged
 * (the first dialect is reported in `dialect`, all equivalent ones in `equivalentDialects`).
 *
 * Supply either `coldSeed64` (offline recovery device holding both mnemonics) or
 * `escapePqPkHashHexByPath` (`{ "account/index": escapePqPkHashHex }`) exported from the cold device.
 */
export function recoverScheme101Candidates({
  hotSeed64,
  coldSeed64,
  escapePqPkHashHexByPath,
  network = "mainnet",
  accounts = [0],
  gapLimit = 5,
  dialects = [...CLASSICAL_ERGO_DIALECTS],
  changes = [0],
} = {}) {
  if (!isUint8Array(hotSeed64) || hotSeed64.length !== 64) {
    throw new Error("hotSeed64 must be a 64-byte Uint8Array or Buffer");
  }
  if (isUint8Array(coldSeed64) && Buffer.compare(Buffer.from(coldSeed64), Buffer.from(hotSeed64)) === 0) {
    throw new Error("coldSeed64 must differ from hotSeed64 (single-seed Scheme 101 custody is forbidden)");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  if (!Number.isInteger(gapLimit) || gapLimit < 1 || gapLimit > 1000) {
    throw new Error("gapLimit must be an integer in 1..1000");
  }
  if (!Array.isArray(accounts) || accounts.length === 0 || accounts.length > 100) {
    throw new Error("accounts must be a non-empty array (at most 100 entries)");
  }
  if (!Array.isArray(dialects) || dialects.length === 0) {
    throw new Error("dialects must be a non-empty array");
  }
  if (!Array.isArray(changes) || changes.length === 0) {
    throw new Error("changes must be a non-empty array of 0 and/or 1");
  }
  for (const a of accounts) {
    if (!Number.isInteger(a) || a < 0 || a >= HARDENED_BIT) throw new Error("accounts entries must be integers in 0..2^31-1");
  }
  for (const d of dialects) {
    if (!CLASSICAL_ERGO_DIALECTS.includes(d)) throw new Error(`Unknown classical dialect '${d}'`);
  }
  for (const c of changes) {
    if (c !== 0 && c !== 1) throw new Error("changes entries must be 0 or 1");
  }
  const escapeLookup = resolveEscapeHashLookup(coldSeed64, escapePqPkHashHexByPath);

  const candidates = [];
  const byStub = new Map();
  for (const account of [...new Set(accounts)]) {
    for (let index = 0; index < gapLimit; index++) {
      const escapePqPkHashHex = escapeLookup(account, index);
      if (escapePqPkHashHex === null) continue;
      const primaryPqPkHex = deriveScheme101SlhDsaPrimary(hotSeed64, account, index).publicKeyHex;
      for (const dialect of [...new Set(dialects)]) {
        for (const change of [...new Set(changes)]) {
          if (dialect === "pre-eip3-legacy" && (account !== 0 || change !== 0)) continue;
          let classicalPkHex;
          try {
            classicalPkHex = deriveClassicalErgoPublicKeyHex(hotSeed64, { dialect, account, change, index });
          } catch {
            continue; // invalid BIP32 edge for this tuple: never substitute another index
          }
          const astHex = buildStatelessSlhDsaHybridAstHex(classicalPkHex, primaryPqPkHex, escapePqPkHashHex, network);
          const verifierAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
          const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, 7);
          const existing = byStub.get(stubErgoTreeHex);
          if (existing) {
            if (!existing.equivalentDialects.includes(dialect)) existing.equivalentDialects.push(dialect);
            continue;
          }
          const rec = {
            account,
            index,
            dialect,
            equivalentDialects: [dialect],
            change,
            classicalDerivationPath: classicalDerivationPathFor({ dialect, account, change, index }),
            classicalPkHex,
            primaryPqPkHex,
            escapePqPkHashHex,
            stubErgoTreeHex,
            p2sAddress: encodeP2SAddress(stubErgoTreeHex, network),
            verifierAstHashHex,
          };
          byStub.set(stubErgoTreeHex, rec);
          candidates.push(rec);
        }
      }
    }
  }
  return candidates;
}

function extractVar7Hex(rec) {
  if (!rec || typeof rec !== "object") return undefined;
  const ext =
    (rec.spendingProof && typeof rec.spendingProof === "object" && rec.spendingProof.extension) ||
    rec.extension;
  if (!ext || typeof ext !== "object") return undefined;
  return ext["7"];
}

/**
 * Recover the standalone verifier AST of a stub vault from previously spent inputs (explorer/node
 * records with `spendingProof.extension["7"]` or `extension["7"]`). Every candidate is decoded as a
 * Sigma `Coll[Byte]` constant (`0e || vlq(len) || ast`), length- and domain-checked for
 * `(vaultKind, network)`, and accepted only if `buildStubErgoTreeHex(blake2b256(ast)) === expectedStubHex`.
 */
export function recoverAstFromChain(expectedStubHex, spentInputs, { vaultKind, network = "mainnet" } = {}) {
  const stub = String(expectedStubHex || "").trim().toLowerCase();
  if (!STUB_ERGO_TREE_HEX_RE.test(stub)) {
    return { found: false, reason: "expectedStubHex is not a canonical 64 B verifierVarId=7 stub ErgoTree" };
  }
  if (vaultKind !== "pure" && vaultKind !== "hybrid") {
    return { found: false, reason: `Invalid vaultKind '${vaultKind}' (expected 'pure' or 'hybrid')` };
  }
  if (network !== "mainnet" && network !== "testnet") {
    return { found: false, reason: `Invalid Ergo network: ${network}` };
  }
  if (!Array.isArray(spentInputs) || spentInputs.length === 0) {
    return { found: false, reason: "spentInputs must be a non-empty array of spent input records" };
  }
  const expectedLen = vaultKind === "pure" ? STATELESS_SLHDSA_PURE_AST_LEN : STATELESS_SLHDSA_HYBRID_AST_LEN;
  const domAscii = `ergo-slhdsa-${vaultKind}-vault/v1/${network}`;
  const domOff = vaultKind === "pure" ? STATELESS_SLHDSA_PURE_DOM_OFF : STATELESS_SLHDSA_HYBRID_DOM_OFF;
  const dom = Buffer.from(domAscii, "ascii");
  const rejections = [];
  for (let i = 0; i < spentInputs.length; i++) {
    const v7 = extractVar7Hex(spentInputs[i]);
    if (v7 === undefined) {
      rejections.push(`input[${i}]: no extension var 7`);
      continue;
    }
    const ast = parseCollByteConstantHex(v7);
    if (ast === null) {
      rejections.push(`input[${i}]: var 7 is not a well-formed Coll[Byte] constant`);
      continue;
    }
    if (ast.length !== expectedLen) {
      rejections.push(`input[${i}]: AST length ${ast.length} B != ${expectedLen} B`);
      continue;
    }
    if (Buffer.compare(Buffer.from(ast.subarray(domOff, domOff + dom.length)), dom) !== 0) {
      rejections.push(`input[${i}]: AST domain tag mismatch for ${vaultKind}/${network}`);
      continue;
    }
    const verifierAstHashHex = pq.toHex(pq.blake2b256(ast));
    if (buildStubErgoTreeHex(verifierAstHashHex, 7) !== stub) {
      rejections.push(`input[${i}]: blake2b256(AST) does not match expectedStubHex`);
      continue;
    }
    let publicKeys = { classicalPkHex: null, primaryPqPkHex: null, escapePqPkHashHex: null };
    try {
      const p = parseStatelessSlhDsaVerifierAst(ast, { vaultKind, network });
      publicKeys = {
        classicalPkHex: p.classicalPkHex,
        primaryPqPkHex: p.primaryPqPkHex,
        escapePqPkHashHex: p.escapePqPkHashHex,
      };
    } catch {
      // Hash-pinned AST is authoritative for spending even if it is not the canonical template.
    }
    return {
      found: true,
      vaultKind,
      network,
      inputIndex: i,
      verifierAstBytesHex: toHex(ast),
      verifierAstHashHex,
      ...publicKeys,
    };
  }
  return {
    found: false,
    reason: `No spent input carried a var 7 AST matching expectedStubHex (${rejections.slice(0, 4).join("; ")})`,
  };
}

/**
 * Build a strictly public Scheme 101 recovery card from an `ergo-pq-descriptor/v1` Hybrid descriptor.
 * The card holds the three public AST parameters (`classicalPkHex`, `primaryPqPkHex`,
 * `escapePqPkHashHex`), so the `1,799 B` verifier AST can be rebuilt with the cold mnemonic alone if the
 * hot mnemonic is lost. Fails closed unless the descriptor's AST, hash and stub reconstruct exactly.
 */
export function buildScheme101RecoveryCard(descriptor) {
  if (!isPlainObject(descriptor) || hasUnsafeKeys(descriptor)) {
    throw new Error("descriptor must be a plain object");
  }
  const secretHit = findForbiddenSecretOrUnsafeKey(descriptor);
  if (secretHit !== null) {
    throw new Error(`descriptor must not contain secret or unsafe field '${secretHit}'`);
  }
  if (descriptor.schemeId !== 101 || !isPlainObject(descriptor.schemeParams) ||
      descriptor.schemeParams.templateId !== STATELESS_SLHDSA_HYBRID_TEMPLATE_ID) {
    throw new Error(`Recovery cards are defined only for Scheme 101 '${STATELESS_SLHDSA_HYBRID_TEMPLATE_ID}' descriptors`);
  }
  if (descriptor.isStubWrapped !== true || descriptor.verifierVarId !== 7) {
    throw new Error("Scheme 101 recovery card requires a stub-wrapped descriptor with verifierVarId = 7");
  }
  const network = descriptor.network;
  if (network !== "mainnet" && network !== "testnet") throw new Error(`Invalid Ergo network: ${network}`);
  const { account, index } = descriptor;
  if (!Number.isInteger(account) || account < 0 || account >= HARDENED_BIT ||
      !Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error("descriptor account/index must be integers in 0..2^31-1");
  }
  const classicalPkHex = String(descriptor.schemeParams.classicalPkHex || "").toLowerCase();
  const escapePqPkHashHex = String(descriptor.schemeParams.escapePqPkHashHex || "").toLowerCase();
  const primaryPqPkHex = String(descriptor.expectedPublicKeyHex || "").toLowerCase();
  const astHex = buildStatelessSlhDsaHybridAstHex(classicalPkHex, primaryPqPkHex, escapePqPkHashHex, network);
  const verifierAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
  const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, 7);
  if (typeof descriptor.verifierAstBytesHex !== "string" || descriptor.verifierAstBytesHex.toLowerCase() !== astHex) {
    throw new Error("descriptor.verifierAstBytesHex does not match the AST rebuilt from its public parameters");
  }
  if (String(descriptor.verifierAstHashHex || "").toLowerCase() !== verifierAstHashHex) {
    throw new Error("descriptor.verifierAstHashHex does not match blake2b256(rebuilt AST)");
  }
  if (String(descriptor.expectedErgoTreeHashHex || "").toLowerCase() !== pq.toHex(pq.blake2b256(fromHexStrict(stubErgoTreeHex)))) {
    throw new Error("descriptor.expectedErgoTreeHashHex does not match the rebuilt 64 B stub");
  }
  const classicalDerivationPath = descriptor.schemeParams.classicalDerivationPath ?? null;
  if (classicalDerivationPath !== null && !isValidBip32Path(classicalDerivationPath)) {
    throw new Error("descriptor classicalDerivationPath must be a bounded BIP-32 path or null");
  }
  const classicalDerivationDialect = descriptor.schemeParams.classicalDerivationDialect ?? null;
  if (
    classicalDerivationDialect !== null &&
    !CLASSICAL_ERGO_DIALECTS.includes(classicalDerivationDialect)
  ) {
    throw new Error(`descriptor classicalDerivationDialect must be null or one of ${CLASSICAL_ERGO_DIALECTS.join(", ")}`);
  }
  return {
    format: RECOVERY_CARD_FORMAT_V1,
    network,
    account,
    index,
    templateId: STATELESS_SLHDSA_HYBRID_TEMPLATE_ID,
    p2sAddress: encodeP2SAddress(stubErgoTreeHex, network),
    stubErgoTreeHex,
    verifierAstHashHex,
    classicalPkHex,
    primaryPqPkHex,
    escapePqPkHashHex,
    classicalDerivationPath,
    ...(classicalDerivationDialect !== null ? { classicalDerivationDialect } : {}),
  };
}

/**
 * Verify a Scheme 101 recovery card and rebuild its `1,799 B` verifier AST (public operation).
 * Note: `account`, `index`, `classicalDerivationPath`, and `classicalDerivationDialect` are syntax-
 * and bounds-validated as recovery hints; they are not cryptographically committed inside the AST.
 * Returns `{ ok: true, verifierAstBytesHex, verifierAstHashHex, stubErgoTreeHex, p2sAddress, reason: null }`
 * or `{ ok: false, reason }`.
 */
export function verifyScheme101RecoveryCard(card) {
  try {
    if (!isPlainObject(card) || hasUnsafeKeys(card) || card.format !== RECOVERY_CARD_FORMAT_V1) {
      return { ok: false, reason: `card must be a plain '${RECOVERY_CARD_FORMAT_V1}' object` };
    }
    const secretHit = findForbiddenSecretOrUnsafeKey(card);
    if (secretHit !== null) {
      return { ok: false, reason: `card must not contain secret or unsafe field '${secretHit}'` };
    }
    for (const key of Object.keys(card)) {
      if (!ALLOWED_RECOVERY_CARD_TOP_KEYS.has(key)) {
        return { ok: false, reason: `Unrecognized recovery card field '${key}'` };
      }
    }
    if (card.templateId !== STATELESS_SLHDSA_HYBRID_TEMPLATE_ID) {
      return { ok: false, reason: "card templateId must be ergo-slhdsa-hybrid-v1" };
    }
    if (card.network !== "mainnet" && card.network !== "testnet") {
      return { ok: false, reason: `Invalid Ergo network: ${card.network}` };
    }
    if (!Number.isInteger(card.account) || card.account < 0 || card.account >= HARDENED_BIT) {
      return { ok: false, reason: "card account must be an integer in 0..2^31-1" };
    }
    if (!Number.isInteger(card.index) || card.index < 0 || card.index >= HARDENED_BIT) {
      return { ok: false, reason: "card index must be an integer in 0..2^31-1" };
    }
    if (
      card.classicalDerivationPath !== undefined &&
      card.classicalDerivationPath !== null &&
      !isValidBip32Path(card.classicalDerivationPath)
    ) {
      return { ok: false, reason: "card classicalDerivationPath must be a bounded BIP-32 path or null" };
    }
    if (
      card.classicalDerivationDialect !== undefined &&
      card.classicalDerivationDialect !== null &&
      !CLASSICAL_ERGO_DIALECTS.includes(card.classicalDerivationDialect)
    ) {
      return { ok: false, reason: `card classicalDerivationDialect must be null or one of ${CLASSICAL_ERGO_DIALECTS.join(", ")}` };
    }
    const astHex = buildStatelessSlhDsaHybridAstHex(card.classicalPkHex, card.primaryPqPkHex, card.escapePqPkHashHex, card.network);
    const verifierAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(astHex, "astHex")));
    const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, 7);
    if (String(card.verifierAstHashHex || "").toLowerCase() !== verifierAstHashHex) {
      return { ok: false, reason: "card verifierAstHashHex does not match the rebuilt AST" };
    }
    if (String(card.stubErgoTreeHex || "").toLowerCase() !== stubErgoTreeHex) {
      return { ok: false, reason: "card stubErgoTreeHex does not match the rebuilt stub" };
    }
    const p2sAddress = encodeP2SAddress(stubErgoTreeHex, card.network);
    if (card.p2sAddress !== p2sAddress) {
      return { ok: false, reason: "card p2sAddress does not match the rebuilt stub" };
    }
    return { ok: true, verifierAstBytesHex: astHex, verifierAstHashHex, stubErgoTreeHex, p2sAddress, reason: null };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}
