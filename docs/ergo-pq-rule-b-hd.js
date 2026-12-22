/**
 * Ergo Rule B (Draft EIP-0055, `ergo-pq/v1`) Pure-JS Browser & Node HD Derivation Engine
 * for Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` (Scheme 2) Ergo P2S Addresses.
 *
 * Demonstrates deterministic single-mnemonic post-quantum HD address derivation with:
 * - ZERO elliptic curve operations (PBKDF2-HMAC-SHA512 + HMAC-SHA512 + SHA-256 + Blake2b-256 only)
 * - ZERO external dependencies or network calls (runs identically in browsers and Node.js)
 * - ZERO signature counter state (stateless FIPS 205 `SLH-DSA-SHA2-128s`, Scheme 2)
 * - 100% bit-exact parity with `scripts/ergo-pq-rule-b.mjs`, `RuleBKeyDerivation.scala`,
 *   and unmodified `ergo-6.0.8.jar` `64 B` stub-wrapped `StatelessSlhDsaPureVault` addresses.
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const RULE_B_DOMAIN_KEY_ASCII = "ergo-pq/v1";
  const ERGO_COIN_TYPE = 429;
  const HARDENED_BIT = 0x80000000;
  const SLHDSA_EXPAND_LABEL = "slh-dsa-sha2-128s";
  const STATELESS_SLHDSA_PURE_TEMPLATE_ID = "ergo-slhdsa-pure-v1";
  const BATCH_FINGERPRINT_VERSION = "ergo-pq-hd-batch-fingerprint/v1";
  const PUBLIC_TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

  // Frozen canonical Sigma v6 (`treeVersion = 3`) standalone verifier AST template for
  // `StatelessSlhDsaPureVault` (verified byte-identical across `sigma-state 6.0.3` and `ergo-6.0.8.jar`).
  const STATELESS_SLHDSA_PURE_AST_LEN = 1660;
  const STATELESS_SLHDSA_PURE_PK_OFF = 61;
  const STATELESS_SLHDSA_PURE_DOM_OFF = 554;
  const STATELESS_SLHDSA_PURE_MAINNET_TEMPLATE_HEX =
    "d805d601e30002d60295e67201e4720102ffd603102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6040e200000000000000000000000000000000000000000000000000000000000000000d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101959372020200d801d606e3010e95eded0101e6720693b1e4720604e07ad810d607b4720404000420d608b372070e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d6098301020200d60ae47206d60bb3b4720a040004207207d60cb4720404200440d60ddb6501fed60eccb3b3720bccb3b3b3720b720c0e020000b0a5b0720db0a4cbb3b3b3b3b3b30e216572676f2d736c686473612d707572652d7661756c742f76312f6d61696e6e65748301027202c5a7c2a7db0406b1a4db0406b1720ddb0406b1a5d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c48c720e027205d60fdc050a7cb37209b4720e042a04380105feffffffffffff3fd610b3b3720872097a720fd6117eb2720e04380004d6127eb2720e043a0004d6139a9c9e958f721104009a721104800472110404048004958f721204009a72120480047212d614db04067213d615b4720504000400d616b3b3721083010202037214d1938cb0b472030400040e8602b4ccb3b3b3b3b372108301020204721472057205b0b472030400041c7215d901174c0ed807d6198c721702d61a9c9d721904040406d61b7eb2720e9a721a04020004d61c958f721b04009a721b048004721bd61d9a9c721904804095939e721904040400d801d61d7eb2720e721a00049a9c958f721d04009a721d048004721d04209d721c0420d801d61d7eb2720e9a721a040400049a9c9e721c0420048004958f721d04009a721d048004721dd61e9a04209c721904a003d61f9a721e0420b38c7217018cb0b47203040004188602b4ccb3b3b372167205db0406721db4720a721e721f04000420721dd901204c4c0ed807d6228c722002d6238c722001d6248c722302d6259d72240404d6268c722301d6279a721f9c72220420d628b4720a72279a722704208602b4ccb3b3b37216db04069a72220402db0406722595939e722404040400b372267228b3722872260400042072250104000420dc0509dc050c720f010412017e721305d901174c4d0ed80ad6198c721702d61a8c721701d61b8c721a02d61cdc050d721b010412d61db3b372088301027d7219027a721cd61e7ddc050a721b0105fe0704d61fdb0406721ed620b0b47203040004208602b47203040004000400d901204c4c10d805d6228c722001d6237eb28c721a018c7220020004d624958f722304009a72230480047223d6259d72240420d6269e722404208602b38c722201830204722572269a8c7222029999043c72257226d6218c722002d6229a04e02d9c721904800b86028cb0b47203040004128602b4ccb3b3b3b3b3721d8301020201721f72057205b072037215d901234c0ed802d6258c722302d6269a72229c72250420b38c722301b0b4b472030400041eb2b38c7220018303049e9d722104800404209e9d7221042004209e72210420722500041eb4720a72269a72260420d901274c0eb4ccb3b3b3b3b3721d7209721fdb04067225db04068c7227028c7227010400042004000420721ed901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a9a722204e0089c72250420d62bb4720a722a9a722a04208602b4ccb3b3b3b3b3721d83010202027205db04069a72250402db0406722895939e722704040400b37229722bb3722b722904000420722801721c01720cd10100d10100";

  const STUB_V6_PREFIX_HEX = "1b3e020e20";
  const STUB_V6_MID_A_HEX = "0100d801d601e3";
  const STUB_V6_MID_B_HEX = "0e95ede6720193cbe472017300d408";
  const STUB_V6_SUFFIX_HEX = "d17301";
  const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  function resolveBlake2b() {
    if (root && root.ErgoPqBlake2b) return root.ErgoPqBlake2b;
    if (typeof require === "function") return require("./ergo-pq-blake2b.js");
    throw new Error("ErgoPqBlake2b must be loaded before ErgoPqRuleBHd");
  }

  function asciiBytes(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code > 0x7f) throw new Error("Non-ASCII character in ASCII byte conversion");
      out[i] = code;
    }
    return out;
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(str);
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(str, "utf8"));
    throw new Error("No UTF-8 encoder available");
  }

  function fromHex(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new Error("Invalid hex string");
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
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

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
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

  // --- FIPS 180-4 SHA-512 (64-bit BigUint64Array) + HMAC-SHA512 + PBKDF2-HMAC-SHA512 ---
  const MASK64 = 0xffffffffffffffffn;
  const SHA512_IV = new BigUint64Array([
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
  ]);
  const SHA512_K = new BigUint64Array([
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ]);

  function rotr64(x, n) {
    return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
  }

  function sha512Compress(h, block, offset, w) {
    for (let i = 0; i < 16; i++) {
      const o = offset + i * 8;
      const hi =
        ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
      const lo =
        ((block[o + 4] << 24) | (block[o + 5] << 16) | (block[o + 6] << 8) | block[o + 7]) >>> 0;
      w[i] = (BigInt(hi) << 32n) | BigInt(lo);
    }
    for (let i = 16; i < 80; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = rotr64(x, 1n) ^ rotr64(x, 8n) ^ (x >> 7n);
      const s1 = rotr64(y, 19n) ^ rotr64(y, 61n) ^ (y >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3];
    let e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (hh + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }
    h[0] = (h[0] + a) & MASK64;
    h[1] = (h[1] + b) & MASK64;
    h[2] = (h[2] + c) & MASK64;
    h[3] = (h[3] + d) & MASK64;
    h[4] = (h[4] + e) & MASK64;
    h[5] = (h[5] + f) & MASK64;
    h[6] = (h[6] + g) & MASK64;
    h[7] = (h[7] + hh) & MASK64;
  }

  function sha512(msg) {
    const len = msg.length;
    const padLen = ((len + 17 + 127) >> 7) << 7;
    const padded = new Uint8Array(padLen);
    padded.set(msg, 0);
    padded[len] = 0x80;
    const bitLen = BigInt(len) * 8n;
    for (let i = 0; i < 8; i++) {
      padded[padLen - 1 - i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
    }
    const h = new BigUint64Array(SHA512_IV);
    const w = new BigUint64Array(80);
    for (let off = 0; off < padLen; off += 128) {
      sha512Compress(h, padded, off, w);
    }
    const out = new Uint8Array(64);
    for (let i = 0; i < 8; i++) {
      const v = h[i];
      const o = i * 8;
      out[o] = Number((v >> 56n) & 0xffn);
      out[o + 1] = Number((v >> 48n) & 0xffn);
      out[o + 2] = Number((v >> 40n) & 0xffn);
      out[o + 3] = Number((v >> 32n) & 0xffn);
      out[o + 4] = Number((v >> 24n) & 0xffn);
      out[o + 5] = Number((v >> 16n) & 0xffn);
      out[o + 6] = Number((v >> 8n) & 0xffn);
      out[o + 7] = Number(v & 0xffn);
    }
    return out;
  }

  function makeHmacSha512Context(keyBytes) {
    let key = keyBytes.length > 128 ? sha512(keyBytes) : keyBytes;
    const ipad = new Uint8Array(128);
    const opad = new Uint8Array(128);
    ipad.fill(0x36);
    opad.fill(0x5c);
    for (let i = 0; i < key.length; i++) {
      ipad[i] ^= key[i];
      opad[i] ^= key[i];
    }
    const w = new BigUint64Array(80);
    const ipadH = new BigUint64Array(SHA512_IV);
    const opadH = new BigUint64Array(SHA512_IV);
    sha512Compress(ipadH, ipad, 0, w);
    sha512Compress(opadH, opad, 0, w);

    const innerBuf = new Uint8Array(256);
    const outerBuf = new Uint8Array(128);
    outerBuf[64] = 0x80;
    outerBuf[126] = 0x06; // (128 + 64) * 8 = 1536 = 0x0600
    outerBuf[127] = 0x00;

    return function mac(data) {
      const hIn = new BigUint64Array(ipadH);
      const totalIn = 128 + data.length;
      const inPadLen = ((data.length + 17 + 127) >> 7) << 7;
      const buf = inPadLen <= innerBuf.length ? innerBuf : new Uint8Array(inPadLen);
      buf.fill(0, 0, inPadLen);
      buf.set(data, 0);
      buf[data.length] = 0x80;
      const bitLen = BigInt(totalIn) * 8n;
      for (let i = 0; i < 8; i++) {
        buf[inPadLen - 1 - i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
      }
      for (let off = 0; off < inPadLen; off += 128) {
        sha512Compress(hIn, buf, off, w);
      }
      for (let i = 0; i < 8; i++) {
        const v = hIn[i];
        const o = i * 8;
        outerBuf[o] = Number((v >> 56n) & 0xffn);
        outerBuf[o + 1] = Number((v >> 48n) & 0xffn);
        outerBuf[o + 2] = Number((v >> 40n) & 0xffn);
        outerBuf[o + 3] = Number((v >> 32n) & 0xffn);
        outerBuf[o + 4] = Number((v >> 24n) & 0xffn);
        outerBuf[o + 5] = Number((v >> 16n) & 0xffn);
        outerBuf[o + 6] = Number((v >> 8n) & 0xffn);
        outerBuf[o + 7] = Number(v & 0xffn);
      }
      const hOut = new BigUint64Array(opadH);
      sha512Compress(hOut, outerBuf, 0, w);
      const out = new Uint8Array(64);
      for (let i = 0; i < 8; i++) {
        const v = hOut[i];
        const o = i * 8;
        out[o] = Number((v >> 56n) & 0xffn);
        out[o + 1] = Number((v >> 48n) & 0xffn);
        out[o + 2] = Number((v >> 40n) & 0xffn);
        out[o + 3] = Number((v >> 32n) & 0xffn);
        out[o + 4] = Number((v >> 24n) & 0xffn);
        out[o + 5] = Number((v >> 16n) & 0xffn);
        out[o + 6] = Number((v >> 8n) & 0xffn);
        out[o + 7] = Number(v & 0xffn);
      }
      return out;
    };
  }

  function hmacSha512(keyBytes, dataBytes) {
    return makeHmacSha512Context(keyBytes)(dataBytes);
  }

  function bip39Seed(mnemonic, passphrase = "") {
    if (typeof mnemonic !== "string" || typeof passphrase !== "string") {
      throw new Error("mnemonic and passphrase must be strings");
    }
    if (mnemonic.trim().length === 0) {
      throw new Error("mnemonic must not be empty");
    }
    const pwd = utf8Bytes(mnemonic.normalize("NFKD"));
    const salt = utf8Bytes(("mnemonic" + passphrase).normalize("NFKD"));
    const mac = makeHmacSha512Context(pwd);
    const saltBlock = new Uint8Array(salt.length + 4);
    saltBlock.set(salt, 0);
    saltBlock[salt.length + 3] = 1; // block index 1 (64 bytes output = 1 SHA-512 block)
    let u = mac(saltBlock);
    const out = new Uint8Array(u);
    for (let iter = 1; iter < 2048; iter++) {
      u = mac(u);
      for (let j = 0; j < 64; j++) out[j] ^= u[j];
    }
    return out;
  }

  // --- FIPS 180-4 SHA-256 (32-bit Int32 JIT-friendly + pkSeed midstate cache) ---
  const SHA256_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256CompressBlock(state, block, offset, w) {
    for (let i = 0; i < 16; i++) {
      const o = offset + (i << 2);
      w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) | 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = state[0] | 0, b = state[1] | 0, c = state[2] | 0, d = state[3] | 0;
    let e = state[4] | 0, f = state[5] | 0, g = state[6] | 0, h = state[7] | 0;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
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

  // --- Rule B (`ergo-pq/v1`) Derivation ---
  const DOMAIN_KEY_BYTES = asciiBytes(RULE_B_DOMAIN_KEY_ASCII);

  function deriveRoot(seed64) {
    if (!(seed64 instanceof Uint8Array) || seed64.length !== 64) {
      throw new Error("Expected 64-byte BIP39 seed");
    }
    const out = hmacSha512(DOMAIN_KEY_BYTES, seed64);
    return {
      key: out.slice(0, 32),
      chainCode: out.slice(32, 64)
    };
  }

  // A Uint8Array from another window/realm has a different constructor.
  function isNodeBytes(value) {
    return (
      ArrayBuffer.isView(value) &&
      value.byteLength === 32 &&
      value.length === 32 &&
      Object.prototype.toString.call(value) === "[object Uint8Array]"
    );
  }

  function deriveHardenedChild(parent, index) {
    if (!parent || !isNodeBytes(parent.key) || !isNodeBytes(parent.chainCode)) {
      throw new Error("Expected parent node with 32-byte key and 32-byte chainCode");
    }
    if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
      throw new Error(`Invalid hardened child index: ${index}`);
    }
    const data = new Uint8Array(37);
    data[0] = 0x00;
    data.set(parent.key, 1);
    writeU32BE(data, 33, (index | HARDENED_BIT) >>> 0);
    const out = hmacSha512(parent.chainCode, data);
    return {
      key: out.slice(0, 32),
      chainCode: out.slice(32, 64)
    };
  }

  function deriveHardenedPath(seed64, indices) {
    if (!Array.isArray(indices) && !(ArrayBuffer.isView(indices) && Number.isInteger(indices.length))) {
      throw new Error("indices must be an array or typed array");
    }
    let node = deriveRoot(seed64);
    for (let i = 0; i < indices.length; i++) {
      node = deriveHardenedChild(node, indices[i]);
    }
    return node;
  }

  function deriveLeaf(seed64, account, scheme, use, index) {
    if (!Number.isInteger(scheme) || scheme < 1 || scheme > 255) {
      throw new Error("Rule B scheme must be an integer in 1..255");
    }
    return deriveHardenedPath(seed64, [ERGO_COIN_TYPE, account, scheme, use, index]).key;
  }

  function expand(leaf32, labelAscii, lengthBytes) {
    if (!(leaf32 instanceof Uint8Array) || leaf32.length !== 32) {
      throw new Error("Expected 32-byte leaf");
    }
    if (typeof labelAscii !== "string" || labelAscii.length === 0 || !/^[\x20-\x7e]+$/.test(labelAscii)) {
      throw new Error("labelAscii must be non-empty printable ASCII (0x20..0x7E)");
    }
    if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > 64) {
      throw new Error(`Invalid expand length: ${lengthBytes}`);
    }
    return hmacSha512(leaf32, asciiBytes(labelAscii)).slice(0, lengthBytes);
  }

  // --- FIPS 205 `SLH-DSA-SHA2-128s` Public-Key Derivation (Midstate-Cached SHA-256) ---
  function deriveSlhDsaSha2_128sPkFromSeed48(seed48) {
    if (!(seed48 instanceof Uint8Array) || seed48.length !== 48) {
      throw new Error("Expected 48-byte SLH-DSA-SHA2-128s seed");
    }
    const skSeed = seed48.subarray(0, 16);
    const pkSeed = seed48.subarray(32, 48);
    const N = 16;
    const LEN = 35;
    const H_PRIME = 9;
    const NUM_LEAVES = 1 << H_PRIME; // 512

    const w = new Int32Array(64);
    const midstate = new Uint32Array(SHA256_IV);
    const firstBlock = new Uint8Array(64);
    firstBlock.set(pkSeed, 0);
    sha256CompressBlock(midstate, firstBlock, 0, w);

    const state = new Uint32Array(8);
    const blk16 = new Uint8Array(64);
    blk16[38] = 0x80; // 22 B ADRS + 16 B body = 38 B; total 64 + 38 = 102 B = 816 bits
    blk16[62] = 0x03;
    blk16[63] = 0x30;

    const blk32 = new Uint8Array(64);
    blk32[54] = 0x80; // 22 B ADRS + 32 B body = 54 B; total 64 + 54 = 118 B = 944 bits
    blk32[62] = 0x03;
    blk32[63] = 0xb0;

    // T_l buffer: 22 B ADRS + 560 B pkParts = 582 B -> 640 B padded (10 blocks); total 64 + 582 = 646 B = 5168 bits
    const tlBuf = new Uint8Array(640);
    tlBuf[0] = 6; // layer d - 1 = 6
    tlBuf[9] = 1; // TypeWotsPk
    tlBuf[582] = 0x80;
    tlBuf[638] = 0x14;
    tlBuf[639] = 0x30;

    const skBlk = new Uint8Array(blk16);
    skBlk[0] = 6;
    skBlk[9] = 5; // TypeWotsPrf
    skBlk.set(skSeed, 22);

    const hashBlk = new Uint8Array(blk16);
    hashBlk[0] = 6;
    hashBlk[9] = 0; // TypeWotsHash

    let level = new Uint8Array(NUM_LEAVES * N);

    for (let kp = 0; kp < NUM_LEAVES; kp++) {
      writeU32BE(skBlk, 10, kp);
      writeU32BE(hashBlk, 10, kp);
      writeU32BE(tlBuf, 10, kp);

      for (let c = 0; c < LEN; c++) {
        writeU32BE(skBlk, 14, c);
        writeU32BE(skBlk, 18, 0);
        state.set(midstate);
        sha256CompressBlock(state, skBlk, 0, w);
        writeState16(state, hashBlk, 22);

        writeU32BE(hashBlk, 14, c);
        for (let s = 0; s < 15; s++) {
          writeU32BE(hashBlk, 18, s);
          state.set(midstate);
          sha256CompressBlock(state, hashBlk, 0, w);
          writeState16(state, hashBlk, 22);
        }
        tlBuf.set(hashBlk.subarray(22, 38), 22 + c * N);
      }

      state.set(midstate);
      for (let off = 0; off < 640; off += 64) {
        sha256CompressBlock(state, tlBuf, off, w);
      }
      writeState16(state, level, kp * N);
    }

    blk32[0] = 6;
    blk32[9] = 2; // TypeTree
    let count = NUM_LEAVES;
    for (let h = 1; h <= H_PRIME; h++) {
      writeU32BE(blk32, 14, h);
      const nextCount = count >> 1;
      const nextLevel = new Uint8Array(nextCount * N);
      for (let j = 0; j < nextCount; j++) {
        writeU32BE(blk32, 18, j);
        const srcOff = j * 32;
        blk32.set(level.subarray(srcOff, srcOff + 32), 22);
        state.set(midstate);
        sha256CompressBlock(state, blk32, 0, w);
        writeState16(state, nextLevel, j * N);
      }
      level = nextLevel;
      count = nextCount;
    }

    const pk = new Uint8Array(32);
    pk.set(pkSeed, 0);
    pk.set(level.subarray(0, 16), 16);
    return pk;
  }

  // --- Zero-Compiler Ergo `StatelessSlhDsaPureVault` (`64 B` Stub) P2S Reconstruction ---
  function buildStatelessSlhDsaPureAstHex(primaryPqPkHex, network = "mainnet") {
    if (typeof primaryPqPkHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(primaryPqPkHex)) {
      throw new Error("primaryPqPkHex must be 64 hex characters (32 bytes)");
    }
    if (network !== "mainnet" && network !== "testnet") {
      throw new Error(`Invalid Ergo network: ${network}`);
    }
    const out = fromHex(STATELESS_SLHDSA_PURE_MAINNET_TEMPLATE_HEX);
    if (out.length !== STATELESS_SLHDSA_PURE_AST_LEN) {
      throw new Error("Internal Pure template length mismatch");
    }
    out.set(fromHex(primaryPqPkHex), STATELESS_SLHDSA_PURE_PK_OFF);
    out.set(asciiBytes(`ergo-slhdsa-pure-vault/v1/${network}`), STATELESS_SLHDSA_PURE_DOM_OFF);
    return toHex(out);
  }

  function buildStubErgoTreeHex(verifierAstHashHex, verifierVarId = 7) {
    if (typeof verifierAstHashHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(verifierAstHashHex)) {
      throw new Error("verifierAstHashHex must be 64 hex characters (32 bytes)");
    }
    if (!Number.isInteger(verifierVarId) || verifierVarId < 4 || verifierVarId > 124) {
      throw new Error(`Invalid verifierVarId (must be 4..124 for new funding): ${verifierVarId}`);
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

  function encodeP2SAddress(ergoTreeHex, network = "mainnet") {
    if (network !== "mainnet" && network !== "testnet") {
      throw new Error(`Invalid Ergo network: ${network}`);
    }
    if (typeof ergoTreeHex !== "string" || ergoTreeHex.length === 0 || ergoTreeHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(ergoTreeHex)) {
      throw new Error("ergoTreeHex must be a non-empty even-length hex string");
    }
    const pq = resolveBlake2b();
    const prefixByte = network === "testnet" ? 0x13 : 0x03;
    const payload = fromHex(ergoTreeHex);
    const headAndBody = concatBytes(Uint8Array.of(prefixByte), payload);
    const checksum = pq.blake2b256(headAndBody).subarray(0, 4);
    return base58Encode(concatBytes(headAndBody, checksum));
  }

  function deriveScheme2SlhDsaAddressAt(seed64, index, options = {}) {
    const account = options.account ?? 0;
    const network = options.network ?? "mainnet";
    const verifierVarId = options.verifierVarId ?? 7;
    if (verifierVarId !== 7) {
      throw new Error(`Stateless SLH-DSA Pure template requires verifierVarId = 7, got ${verifierVarId}`);
    }
    const pq = resolveBlake2b();
    const leaf = deriveLeaf(seed64, account, 2, 0, index);
    const seed48 = expand(leaf, SLHDSA_EXPAND_LABEL, 48);
    const pkBytes = deriveSlhDsaSha2_128sPkFromSeed48(seed48);
    const publicKeyHex = toHex(pkBytes);
    const verifierAstHex = buildStatelessSlhDsaPureAstHex(publicKeyHex, network);
    const verifierAstHashHex = toHex(pq.blake2b256(fromHex(verifierAstHex)));
    const stubErgoTreeHex = buildStubErgoTreeHex(verifierAstHashHex, verifierVarId);
    const ergoTreeHashHex = toHex(pq.blake2b256(fromHex(stubErgoTreeHex)));
    const address = encodeP2SAddress(stubErgoTreeHex, network);
    return {
      index,
      path: `pq/${ERGO_COIN_TYPE}'/${account}'/2'/0'/${index}'`,
      publicKeyHex,
      verifierAstHashHex,
      stubErgoTreeHex,
      ergoTreeHashHex,
      address,
      network,
      templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID
    };
  }

  function deriveScheme2SlhDsaBatch(mnemonic, options = {}) {
    if (typeof mnemonic !== "string" || mnemonic.trim().length === 0) {
      throw new Error("deriveScheme2SlhDsaBatch requires an explicit non-empty mnemonic (no public default fallback)");
    }
    const { count = 10 } = options;
    // The last index (count - 1) must fit 31 bits before hardening.
    if (!Number.isInteger(count) || count < 0 || count > HARDENED_BIT) {
      throw new Error("count must be an integer in 0..2^31");
    }
    const passphrase = options.passphrase ?? "";
    const account = options.account ?? 0;
    const network = options.network ?? "mainnet";
    const seed64 = bip39Seed(mnemonic, passphrase);
    const items = [];
    for (let i = 0; i < count; i++) {
      items.push(deriveScheme2SlhDsaAddressAt(seed64, i, { account, network }));
    }
    return {
      ruleVersion: RULE_B_DOMAIN_KEY_ASCII,
      network,
      account,
      schemeId: 2,
      use: 0,
      count,
      items
    };
  }

  function verifyRestoreEquivalence(generatedItems, restoredItems) {
    const genOk = Array.isArray(generatedItems) && generatedItems.every(x => x && typeof x === "object");
    const rstOk = Array.isArray(restoredItems) && restoredItems.every(x => x && typeof x === "object");
    const expectedCount = genOk ? generatedItems.length : 0;
    const distinctPublicKeys = rstOk ? new Set(restoredItems.map(x => x.publicKeyHex).filter(Boolean)).size : 0;
    const distinctAddresses = rstOk ? new Set(restoredItems.map(x => x.address).filter(Boolean)).size : 0;
    let matchedCount = 0;
    if (genOk && rstOk && generatedItems.length === restoredItems.length) {
      for (let i = 0; i < expectedCount; i++) {
        const a = generatedItems[i];
        const b = restoredItems[i];
        if (
          a.index === b.index &&
          a.path === b.path &&
          a.publicKeyHex === b.publicKeyHex &&
          a.ergoTreeHashHex === b.ergoTreeHashHex &&
          a.address === b.address
        ) {
          matchedCount++;
        }
      }
    }
    const ok =
      expectedCount > 0 &&
      distinctPublicKeys === expectedCount &&
      distinctAddresses === expectedCount &&
      matchedCount === expectedCount;
    return {
      ok,
      expectedCount,
      distinctPublicKeys,
      distinctAddresses,
      matchedCount
    };
  }

  function computeBatchFingerprint(items) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new Error("Expected non-empty derived address batch");
    }
    const pq = resolveBlake2b();
    const lines = [BATCH_FINGERPRINT_VERSION];
    for (let i = 0; i < items.length; i++) {
      const x = items[i];
      if (
        !x ||
        !Number.isInteger(x.index) ||
        typeof x.path !== "string" ||
        typeof x.publicKeyHex !== "string" ||
        typeof x.ergoTreeHashHex !== "string" ||
        typeof x.address !== "string"
      ) {
        throw new Error(`Invalid batch item at position ${i}`);
      }
      lines.push(`${x.index}|${x.path}|${x.publicKeyHex}|${x.ergoTreeHashHex}|${x.address}`);
    }
    const canonical = lines.join("\n") + "\n";
    const digestHex = toHex(pq.blake2b256(utf8Bytes(canonical)));
    return Object.freeze({
      version: BATCH_FINGERPRINT_VERSION,
      count: items.length,
      digestHex
    });
  }

  function verifyRestoreByFingerprint(expectedFingerprint, restoredItems) {
    const validExpected = Boolean(
      expectedFingerprint &&
      expectedFingerprint.version === BATCH_FINGERPRINT_VERSION &&
      Number.isInteger(expectedFingerprint.count) &&
      expectedFingerprint.count > 0 &&
      typeof expectedFingerprint.digestHex === "string" &&
      /^[0-9a-f]{64}$/.test(expectedFingerprint.digestHex)
    );
    const expectedCount = validExpected ? expectedFingerprint.count : 0;
    const items = Array.isArray(restoredItems) ? restoredItems : [];
    const distinctPublicKeys = new Set(items.map(x => x && x.publicKeyHex).filter(Boolean)).size;
    const distinctAddresses = new Set(items.map(x => x && x.address).filter(Boolean)).size;
    let restoredDigestHex = null;
    let digestMatched = false;
    if (validExpected && items.length === expectedCount) {
      try {
        const fp = computeBatchFingerprint(items);
        restoredDigestHex = fp.digestHex;
        digestMatched = fp.count === expectedFingerprint.count && fp.digestHex === expectedFingerprint.digestHex;
      } catch (_) {
        digestMatched = false;
      }
    }
    const ok =
      validExpected &&
      digestMatched &&
      distinctPublicKeys === expectedCount &&
      distinctAddresses === expectedCount;
    return {
      ok,
      expectedCount,
      distinctPublicKeys,
      distinctAddresses,
      matchedCount: ok ? expectedCount : 0,
      expectedDigestHex: validExpected ? expectedFingerprint.digestHex : null,
      restoredDigestHex
    };
  }

  const api = Object.freeze({
    RULE_B_DOMAIN_KEY_ASCII,
    ERGO_COIN_TYPE,
    SLHDSA_EXPAND_LABEL,
    STATELESS_SLHDSA_PURE_TEMPLATE_ID,
    BATCH_FINGERPRINT_VERSION,
    PUBLIC_TEST_MNEMONIC,
    bip39Seed,
    deriveRoot,
    deriveHardenedChild,
    deriveHardenedPath,
    deriveLeaf,
    expand,
    deriveSlhDsaSha2_128sPkFromSeed48,
    buildStatelessSlhDsaPureAstHex,
    buildStubErgoTreeHex,
    encodeP2SAddress,
    deriveScheme2SlhDsaAddressAt,
    deriveScheme2SlhDsaBatch,
    computeBatchFingerprint,
    verifyRestoreByFingerprint,
    verifyRestoreEquivalence,
    toHex,
    fromHex
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoPqRuleBHd = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
