/**
 * Ergo Zero-Fork Quantum Vaults — Zero-Dependency Browser / Node.js Sigma v6 Transaction Builder SDK.
 *
 * Implements bit-exact Ergo Sigma v6 binary serialization:
 *   - Unsigned VLQ & ZigZag32 / ZigZag64 codecs
 *   - Sigma `ValueSerializer` constants (SByte, SInt, SLong, SGroupElement, Coll[Byte], Coll[Int], Coll[Long])
 *   - `ErgoBoxCandidate.bytesWithoutRef` canonical serializer (for exact `WotsPlus.outputsDigest`)
 *   - Compiled Sigma v6 (`treeVersion = 3`) NFT-patchable ErgoTree templates:
 *       * `HASH_L1_D4`   — Single-Device Hash Vault L1-128 (16 leaves, 1,380 B)
 *       * `HASH_L1_D6`   — Single-Device Hash Vault L1-128 (64 leaves, 1,384 B)
 *       * `HYBRID_L1_D4` — Hybrid Escape Vault L1-128 (16 leaves, 720-block timelock, 1,842 B)
 *       * `HASH_L5_D4`   — Single-Device Hash Vault L5-256 (16 leaves, 1,364 B)
 *   - Transaction builders:
 *       * `buildAndSignHashVaultTx`     — Stateful WOTS+/XMSS 1-tx spend (`proofBytes = ""`, 0 B Schnorr)
 *       * `buildRentRefreshOrTopUpTx`   — Permissionless storage-rent refresh / +0.1 ERG top-up (0 B proof, 0 B ext, ZERO leaf burned)
 *       * `buildAndSignHybridEscapeTx`  — Instant PQ WOTS+ emergency veto from state=0 or armed state=1 (0 B Schnorr)
 *   - WebCrypto Keystore (`encryptKeystoreV1` / `decryptKeystoreV1`):
 *       * AES-256-GCM + PBKDF2-SHA256 (200,000 iterations) with explicit `nextLeafIndex` OTS reuse protection & root integrity check
 *
 * Proven end-to-end in CI: transactions built and signed 100% by this pure JavaScript module
 * are parsed and cryptographically verified by Ergo's real Scala `SigmaPropVerifier` (`sigma-state 6.0.3`)!
 *
 * MIT License — Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  function getPq() {
    if (typeof module !== "undefined" && module.exports) {
      return require("./ergo-pq-blake2b.js");
    }
    return root.ErgoPqBlake2b;
  }

  function getCrypto() {
    if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
      return globalThis.crypto;
    }
    if (typeof require === "function") {
      return require("node:crypto").webcrypto;
    }
    throw new Error("WebCrypto SubtleCrypto API is unavailable in this environment.");
  }

  // --- Compiled Sigma v6 (treeVersion=3) Templates with Unique 32-Byte Sentinel NFT ---
  const SENTINEL_NFT_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

  const VAULT_TEMPLATES = {
    HASH_L1_D4: {
      id: "HASH_L1_D4",
      label: "Single-Device Hash Vault L1-128 (16 leaves)",
      kind: "hash",
      tierName: "L1-128",
      treeDepth: 4,
      maxLeaves: 16,
      bytes: 1380,
      minTopUpNano: 100_000_000,
      storageRentRefreshAge: 788_400,
      ergoTreeHex: "1be10a760e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0400040004000502040004000400040004000502040a058084af5f04e09e600201010102000402042001000480090480010420040004200200042004800904000402040404060408040a040c040e04100412041404160418041a041c04000402040404060408040a040c040e04100412041404160418041a041c041e04000404040204200e0f4552474f5f50515f574f54535f5632040004200e209b5a6bb82b017766bd43c99bc9f543c375f03a53da9a9355a40f42d2ee0db40d0400042004000480040420042004200400042004000420040204200400042004000420041e041e100400020406040004020404044004200402042004800404200420042004200400042004000420040402010200042004020420040404020400042004000420010001000100d80ad601db6308a7d6027300d603eded91b172017301938cb27201730200017202938cb27201730300027304d60491b1a57305d605957204b2a5730600a7d606edededededed720493c27205c2a791b1db630872057307938cb2db63087205730800017202938cb2db6308720573090002730ae6c672050404e6c67205050ed607e4c6a70404d608e4c6a7050ed609edededededed7203720693db630872057201928cc772050199a3730b93e4c672050404720793e4c67205050e7208d802d609c17205d60ac1a7ec9272099a720a730ced92a39a8cc7a701730d927209720ad60ae3000ed1ec720995ededef72097203edede6720ae6e3010ee6e30202d801d60be4e30202959593720b730e730f9593720b7310d801d60c9a72077311ededed8f720c7312720693e4c672050404720c93e4c67205050e72087313d802d60ce4720ad60de4e3010e95edededed93b1720c731493b1720d731593b17208731692720773178f72077318d806d60e8301027319d60fb3b37202720e7a7e720705d610b4720c731a731bd611830f04731c731d731e731f7320732173227323732473257326732773287329732ad612b0831004732b732c732d732e732f7330733173327333733473357336733773387339733a8602b3720e720f733bd901124c4c0ed809d6148c721201d6158c721202d6169c7215733cd6179a7216733dd6189c7217733ed6197eb2b4cbb3b3b3733fb4720c73407341720fb0a57342d901193c0e63cbb38c721901c48c7219027343734472150004d61a958f721973459a721973467219d61b9d721a7347d61c9e721a73488602b4cbb3b4cbb38c721401b07211b472109c721673497218d9011d4c0ed802d61f8c721d02d6208c721d019592721f721bb4cbb3b3720f8302027d7216027d721f027220734a734b7220734c734db07211b4721072189c9a7217734e734fd9011d4c0ed802d61f8c721d02d6208c721d019592721f721cb4cbb3b3720f8302027d7217027d721f027220735073517220735273539a9a8c721402997354721b997355721cd6138c721202938cb073568602b08303047357735873598c721201d901144c0ed802d6168c721402d6179a735a7216b4cbb38c721401b07211b472109c7217735b9c9a7217735c735dd901184c0ed802d61a8c721802d61b8c7218019592721ab28303049e9d7213735e735f9e9d7213736073619e72137362721600b4cbb3b3720f8302027d7217027d721a02721b73637364721b736573667207d901144c4c0ed807d6168c721401d6178c721602d6188c721402d6199d72177367d61ab3b3b38301027368720283020273697d7218027a7e721905d61bb4720d9c7218736a9c9a7218736b736cd61c8c721601860295939e7217736d736eb4cbb3b3721a721b721c736f7370b4cbb3b3721a721c721b737173727219017208737373747375"
    },
    HASH_L1_D6: {
      id: "HASH_L1_D6",
      label: "Single-Device Hash Vault L1-128 (64 leaves)",
      kind: "hash",
      tierName: "L1-128",
      treeDepth: 6,
      maxLeaves: 64,
      bytes: 1384,
      minTopUpNano: 100_000_000,
      storageRentRefreshAge: 788_400,
      ergoTreeHex: "1be50a760e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0400040004000502040004000400040004000502040a058084af5f04e09e600201010102000402048001010004800904c001042004000480010200042004800904000402040404060408040a040c040e04100412041404160418041a041c04000402040404060408040a040c040e04100412041404160418041a041c041e04000404040204200e0f4552474f5f50515f574f54535f5632040004200e209b5a6bb82b017766bd43c99bc9f543c375f03a53da9a9355a40f42d2ee0db40d0400042004000480040420042004200400042004000420040204200400042004000420041e041e100600020406080a040004020404044004200402042004800404200420042004200400042004000420040402010200042004020420040404020400042004000420010001000100d80ad601db6308a7d6027300d603eded91b172017301938cb27201730200017202938cb27201730300027304d60491b1a57305d605957204b2a5730600a7d606edededededed720493c27205c2a791b1db630872057307938cb2db63087205730800017202938cb2db6308720573090002730ae6c672050404e6c67205050ed607e4c6a70404d608e4c6a7050ed609edededededed7203720693db630872057201928cc772050199a3730b93e4c672050404720793e4c67205050e7208d802d609c17205d60ac1a7ec9272099a720a730ced92a39a8cc7a701730d927209720ad60ae3000ed1ec720995ededef72097203edede6720ae6e3010ee6e30202d801d60be4e30202959593720b730e730f9593720b7310d801d60c9a72077311ededed8f720c7312720693e4c672050404720c93e4c67205050e72087313d802d60ce4720ad60de4e3010e95edededed93b1720c731493b1720d731593b17208731692720773178f72077318d806d60e8301027319d60fb3b37202720e7a7e720705d610b4720c731a731bd611830f04731c731d731e731f7320732173227323732473257326732773287329732ad612b0831004732b732c732d732e732f7330733173327333733473357336733773387339733a8602b3720e720f733bd901124c4c0ed809d6148c721201d6158c721202d6169c7215733cd6179a7216733dd6189c7217733ed6197eb2b4cbb3b3b3733fb4720c73407341720fb0a57342d901193c0e63cbb38c721901c48c7219027343734472150004d61a958f721973459a721973467219d61b9d721a7347d61c9e721a73488602b4cbb3b4cbb38c721401b07211b472109c721673497218d9011d4c0ed802d61f8c721d02d6208c721d019592721f721bb4cbb3b3720f8302027d7216027d721f027220734a734b7220734c734db07211b4721072189c9a7217734e734fd9011d4c0ed802d61f8c721d02d6208c721d019592721f721cb4cbb3b3720f8302027d7217027d721f027220735073517220735273539a9a8c721402997354721b997355721cd6138c721202938cb073568602b08303047357735873598c721201d901144c0ed802d6168c721402d6179a735a7216b4cbb38c721401b07211b472109c7217735b9c9a7217735c735dd901184c0ed802d61a8c721802d61b8c7218019592721ab28303049e9d7213735e735f9e9d7213736073619e72137362721600b4cbb3b3720f8302027d7217027d721a02721b73637364721b736573667207d901144c4c0ed807d6168c721401d6178c721602d6188c721402d6199d72177367d61ab3b3b38301027368720283020273697d7218027a7e721905d61bb4720d9c7218736a9c9a7218736b736cd61c8c721601860295939e7217736d736eb4cbb3b3721a721b721c736f7370b4cbb3b3721a721c721b737173727219017208737373747375"
    },
    HYBRID_L1_D4: {
      id: "HYBRID_L1_D4",
      label: "Hybrid Escape Vault L1-128 (16 leaves, 720-block timelock)",
      kind: "hybrid",
      tierName: "L1-128",
      treeDepth: 4,
      maxLeaves: 16,
      timelockDelay: 720,
      bytes: 1842,
      minTopUpNano: 100_000_000,
      storageRentRefreshAge: 788_400,
      ergoTreeHex: "1baf0e8c010e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000400040005020601000400040004000400040005020e209b5a6bb82b017766bd43c99bc9f543c375f03a53da9a9355a40f42d2ee0db40d0400040204a00b04a00b040a0440040204000400040004000400010101000400040a040004000400058084af5f04e09e600201010102000402042004000400040001000480090480010420040004200200042004800904000402040404060408040a040c040e04100412041404160418041a041c04000402040404060408040a040c040e04100412041404160418041a041c041e04000404040204200e0f4552474f5f50515f574f54535f5632040004200400042004000480040420042004200400042004000420040204200400042004000420041e041e100400020406040004020404044004200402042004800404200420042004200400042004000420040402010200042004020420040404020400042004000420010001000100d80ed601db6308a7d6027300d603eded91b172017301938cb27201730200017202938cb27201730300027304d604e4c6a70407d6059fdb6a01dd7305d6069472047205d607e4c6a70504d60891b1a57306d609957208b2a5730700a7d60aedededededededededed720893c27209c2a791b1db630872097308938cb2db63087209730900017202938cb2db63087209730a0002730be6c672090407e6c672090504e6c672090604e6c67209070ee6c672090804e6c67209090ed60be4c6a70604d60ce4c6a7070ed60d730cd60ee3000eeb02ea02d1ecedededededededededededed72037206937207730d720a93db63087209720192c17209c1a793e4c672090407720493e4c672090504730e93e4c672090604720b93e4c67209070e720c92e4c6720908049aa3730f90e4c6720908049a9aa37310731193b1e4c67209090e731295ededed72037206937207731392a3e4c6a70804ed93b0a5720dd9010f3c0e63cbb38c720f01c48c720f02e4c6a7090e95eded720891b1db630872097314938cb2db63087209731500017202edededededed720a93e4c672090407720493e4c672090504731693e4c672090604720b93e4c67209070e720c93e4c672090804731793b1e4c67209090e73187319731acd7204d1ecededededededededededed7203937207731b720a93db630872097201928cc772090199a3731c93e4c672090407720493e4c672090504731d93e4c672090604720b93e4c67209070e720c93e4c672090804731e93b1e4c67209090e731fd802d60fc17209d610c1a7ec92720f9a72107320ed92a39a8cc7a701732192720f721095ed7203edede6720ee6e3010ee6e30202d801d60fe4e30202959593720f732273239593720f7324d801d6109a720b7325ededededededed8f72107326720a94e4c672090407720593e4c672090504732793e4c672090604721093e4c67209070e720c93e4c672090804732893b1e4c67209090e7329732ad802d610e4720ed611e4e3010e95edededed93b17210732b93b17211732c93b1720c732d92720b732e8f720b732fd806d6128301027330d613b3b3720272127a7e720b05d614b4721073317332d615830f047333733473357336733773387339733a733b733c733d733e733f73407341d616b083100473427343734473457346734773487349734a734b734c734d734e734f735073518602b3721272137352d901164c4c0ed809d6188c721601d6198c721602d61a9c72197353d61b9a721a7354d61c9c721b7355d61d7eb2b4cbb3b3b37356b47210735773587213b0a5720dd9011d3c0e63cbb38c721d01c48c721d027359735a72190004d61e958f721d735b9a721d735c721dd61f9d721e735dd6209e721e735e8602b4cbb3b4cbb38c721801b07215b472149c721a735f721cd901214c0ed802d6238c722102d6248c72210195927223721fb4cbb3b372138302027d721a027d722302722473607361722473627363b07215b47214721c9c9a721b73647365d901214c0ed802d6238c722102d6248c722101959272237220b4cbb3b372138302027d721b027d7223027224736673677224736873699a9a8c72180299736a721f99736b7220d6178c721602938cb0736c8602b0830304736d736e736f8c721601d901184c0ed802d61a8c721802d61b9a7370721ab4cbb38c721801b07215b472149c721b73719c9a721b73727373d9011c4c0ed802d61e8c721c02d61f8c721c019592721eb28303049e9d7217737473759e9d7217737673779e72177378721a00b4cbb3b372138302027d721b027d721e02721f7379737a721f737b737c720bd901184c4c0ed807d61a8c721801d61b8c721a02d61c8c721802d61d9d721b737dd61eb3b3b3830102737e7202830202737f7d721c027a7e721d05d61fb472119c721c7380019c9a721c738101738201d6208c721a01860295939e721b738301738401b4cbb3b3721e721f7220738501738601b4cbb3b3721e7220721f738701738801721d01720c738901738a01738b01"
    },
    HASH_L5_D4: {
      id: "HASH_L5_D4",
      label: "Single-Device Hash Vault L5-256 (16 leaves)",
      kind: "hash",
      tierName: "L5-256",
      treeDepth: 4,
      maxLeaves: 16,
      bytes: 1364,
      minTopUpNano: 100_000_000,
      storageRentRefreshAge: 788_400,
      ergoTreeHex: "1bd10a740e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0400040004000502040004000400040004000502040a058084af5f04e09e600201010102000402042001000480220480020440040004200200044004802204000402040404060408040a040c040e04100412041404160418041a041c04000402040404060408040a040c040e04100412041404160418041a041c041e04200422042404260428042a042c042e04300432043404360438043a043c043e04000404040204400e0f4552474f5f50515f574f54535f5632040004400e209b5a6bb82b017766bd43c99bc9f543c375f03a53da9a9355a40f42d2ee0db40d040004800404200420044004020440041e041e100400020406040004020404048001044004020440048004042004200420042004040201020004400402044004040402010001000100d80ad601db6308a7d6027300d603eded91b172017301938cb27201730200017202938cb27201730300027304d60491b1a57305d605957204b2a5730600a7d606edededededed720493c27205c2a791b1db630872057307938cb2db63087205730800017202938cb2db6308720573090002730ae6c672050404e6c67205050ed607e4c6a70404d608e4c6a7050ed609edededededed7203720693db630872057201928cc772050199a3730b93e4c672050404720793e4c67205050e7208d802d609c17205d60ac1a7ec9272099a720a730ced92a39a8cc7a701730d927209720ad60ae3000ed1ec720995ededef72097203edede6720ae6e3010ee6e30202d801d60be4e30202959593720b730e730f9593720b7310d801d60c9a72077311ededed8f720c7312720693e4c672050404720c93e4c67205050e72087313d802d60ce4720ad60de4e3010e95edededed93b1720c731493b1720d731593b17208731692720773178f72077318d806d60e8301027319d60fb3b37202720e7a7e720705d610b4720c731a731bd611830f04731c731d731e731f7320732173227323732473257326732773287329732ad612b0832004732b732c732d732e732f7330733173327333733473357336733773387339733a733b733c733d733e733f7340734173427343734473457346734773487349734a8602b3720e720f734bd901124c4c0ed809d6148c721201d6158c721202d6169c7215734cd6179a7216734dd6189c7217734ed6197eb2cbb3b3b3734fb4720c73507351720fb0a57352d901193c0e63cbb38c721901c48c72190272150004d61a958f721973539a721973547219d61b9d721a7355d61c9e721a73568602cbb3cbb38c721401b07211b472109c721673577218d9011d4c0ed802d61f8c721d02d6208c721d019592721f721bcbb3b3720f8302027d7216027d721f0272207220b07211b4721072189c9a721773587359d9011d4c0ed802d61f8c721d02d6208c721d019592721f721ccbb3b3720f8302027d7217027d721f02722072209a9a8c72140299735a721b99735b721cd6138c721202938cb0735c8602b0830304735d735e735f8c721201d901144c0ed802d6168c721402d6179a73607216cbb38c721401b07211b472109c721773619c9a721773627363d901184c0ed802d61a8c721802d61b8c7218019592721ab28303049e9d7213736473659e9d7213736673679e72137368721600cbb3b3720f8302027d7217027d721a02721b721b7207d901144c4c0ed807d6168c721401d6178c721602d6188c721402d6199d72177369d61ab3b3b3830102736a7202830202736b7d7218027a7e721905d61bb4720d9c7218736c9c9a7218736d736ed61c8c721601860295939e7217736f7370cbb3b3721a721b721ccbb3b3721a721c721b7219017208737173727373"
    }
  };

  function patchTemplateErgoTree(templateId, vaultNftHex) {
    const tpl = VAULT_TEMPLATES[templateId];
    if (!tpl) throw new Error("Unknown vault templateId: " + templateId);
    const clean = String(vaultNftHex || "").trim().toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]{64}$/.test(clean)) {
      throw new Error("vaultNftHex must be 64 lowercase hex characters (32 bytes).");
    }
    const idx = tpl.ergoTreeHex.indexOf(SENTINEL_NFT_HEX);
    if (idx < 0 || tpl.ergoTreeHex.indexOf(SENTINEL_NFT_HEX, idx + 1) >= 0) {
      throw new Error("Template sentinel invariant violated for " + templateId);
    }
    return tpl.ergoTreeHex.replace(SENTINEL_NFT_HEX, clean);
  }

  // --- Unsigned VLQ & ZigZag Codecs (exact Scorex / Sigma wire format) ---
  function putULongVlq(val) {
    let x = BigInt(val);
    if (x < 0n) throw new Error("Negative value passed to unsigned VLQ: " + val);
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

  function zigzag32(n) {
    const x = BigInt(n | 0);
    return ((x << 1n) ^ (x >> 31n)) & 0xffffffffn;
  }

  function zigzag64(n) {
    const x = BigInt.asIntN(64, BigInt(n));
    return BigInt.asUintN(64, (x << 1n) ^ (x >> 63n));
  }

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

  // --- Exact Ergo Sigma ValueSerializer Constant Encoders ---
  // Type codes from sigmastate/serialization/TypeSerializer.scala:
  //   SByte = 0x02, SInt = 0x04, SLong = 0x05, SGroupElement = 0x07,
  //   Coll[Byte] = 0x0e (12 + 2), Coll[Int] = 0x10 (12 + 4), Coll[Long] = 0x11 (12 + 5)
  function encodeByteConst(b) {
    return new Uint8Array([0x02, b & 0xff]);
  }

  function encodeIntConst(v) {
    return concatBytes(new Uint8Array([0x04]), putULongVlq(zigzag32(v)));
  }

  function encodeLongConst(v) {
    return concatBytes(new Uint8Array([0x05]), putULongVlq(zigzag64(v)));
  }

  function encodeGroupElementConst(compressedPkBytesOrHex) {
    const pq = getPq();
    const bytes = typeof compressedPkBytesOrHex === "string"
      ? pq.fromHex(compressedPkBytesOrHex)
      : compressedPkBytesOrHex;
    if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
      throw new Error("GroupElement must be a 33-byte compressed secp256k1 point (0x02/0x03 prefix).");
    }
    return concatBytes(new Uint8Array([0x07]), bytes);
  }

  function encodeByteArrayConst(bytes) {
    return concatBytes(new Uint8Array([0x0e]), putULongVlq(bytes.length), bytes);
  }

  function encodeIntArrayConst(arr) {
    const parts = [new Uint8Array([0x10]), putULongVlq(arr.length)];
    for (const v of arr) parts.push(putULongVlq(zigzag32(v)));
    return concatBytes(...parts);
  }

  function encodeLongArrayConst(arr) {
    const parts = [new Uint8Array([0x11]), putULongVlq(arr.length)];
    for (const v of arr) parts.push(putULongVlq(zigzag64(v)));
    return concatBytes(...parts);
  }

  /**
   * Exact canonical `ErgoBoxCandidate.bytesWithNoRef` matching Ergo consensus (`sigma-state 6.0.3`).
   */
  function serializeBoxCandidateBytesWithoutRef(box) {
    const pq = getPq();
    const parts = [];
    parts.push(putULongVlq(box.value));
    parts.push(pq.fromHex(box.ergoTreeHex));
    parts.push(putULongVlq(box.creationHeight));

    const assets = box.assets || [];
    parts.push(new Uint8Array([assets.length & 0xff]));
    for (const a of assets) {
      const tid = pq.fromHex(a.tokenId);
      if (tid.length !== 32) throw new Error("TokenId must be 32 bytes");
      parts.push(tid);
      parts.push(putULongVlq(a.amount));
    }

    const regs = box.additionalRegisters || {};
    const regKeys = Object.keys(regs).sort(); // R4, R5, R6, R7, R8, R9
    parts.push(new Uint8Array([regKeys.length & 0xff]));
    for (const k of regKeys) {
      parts.push(pq.fromHex(regs[k]));
    }
    return concatBytes(...parts);
  }

  /**
   * Exact canonical `WotsPlus.outputsDigest` matching ErgoScript:
   *   OUTPUTS.fold(blake2b256("ERGO_PQ_VAULT_OUTS_V2"), (acc, b) => blake2b256(acc ++ b.bytesWithoutRef))
   */
  function computeOutputsDigest(outputBoxes) {
    const pq = getPq();
    let acc = pq.blake2b256("ERGO_PQ_VAULT_OUTS_V2");
    for (const box of outputBoxes) {
      const boxBytes = serializeBoxCandidateBytesWithoutRef(box);
      acc = pq.blake2b256(concatBytes(acc, boxBytes));
    }
    return acc;
  }

  /**
   * Build and sign a complete Single-Device Hash Vault (Stateful WOTS+ / XMSS) Ergo Node v6 `/transactions` JSON
   * completely in pure JavaScript (zero Scala / zero WASM / zero external dependencies!).
   */
  function buildAndSignHashVaultTx(params) {
    const pq = getPq();
    const tier = pq.TIERS[params.tierName];
    if (!tier) throw new Error("Unknown tier: " + params.tierName);

    const masterSeed = pq.fromHex(params.masterSeedHex);
    const vaultNft = pq.fromHex(params.vaultNftHex);
    const leafIndex = params.leafIndex;
    const isTerminal = Boolean(params.isTerminal);
    const maxLeaves = 1 << params.treeDepth;
    if (!isTerminal && leafIndex + 1 >= maxLeaves) {
      throw new Error(`Leaf #${leafIndex} is the final leaf (maxLeaves=${maxLeaves}); must use isTerminal=true.`);
    }
    const tree = pq.buildXmssTree(tier, params.treeDepth, masterSeed, vaultNft, 0);

    const outputs = [];
    if (!isTerminal) {
      const changeErg = BigInt(params.inputValue) - BigInt(params.sendAmount) - BigInt(params.feeAmount || 0);
      if (changeErg <= 0n) throw new Error("Insufficient inputValue for partial spend + fee");
      outputs.push({
        value: toSafeNanoNumber(changeErg, "changeErg"),
        ergoTreeHex: params.vaultErgoTreeHex,
        creationHeight: params.height,
        assets: [{ tokenId: params.vaultNftHex, amount: 1 }],
        additionalRegisters: {
          R4: pq.toHex(encodeIntConst(leafIndex + 1)),
          R5: pq.toHex(encodeByteArrayConst(tree.root))
        }
      });
    }

    outputs.push({
      value: toSafeNanoNumber(params.sendAmount, "sendAmount"),
      ergoTreeHex: params.recipientErgoTreeHex,
      creationHeight: params.height,
      assets: [],
      additionalRegisters: {}
    });

    if (params.feeAmount && BigInt(params.feeAmount) > 0n && params.feeErgoTreeHex) {
      outputs.push({
        value: toSafeNanoNumber(params.feeAmount, "feeAmount"),
        ergoTreeHex: params.feeErgoTreeHex,
        creationHeight: params.height,
        assets: [],
        additionalRegisters: {}
      });
    }

    const outsDigest = computeOutputsDigest(outputs);
    const bundle = pq.signOutputs(tree, leafIndex, outsDigest);
    const rAndSig = concatBytes(bundle.randomizerR, bundle.sigFlat);

    const extension = {
      "0": pq.toHex(encodeByteArrayConst(rAndSig)),
      "1": pq.toHex(encodeByteArrayConst(bundle.authPathFlat)),
      "2": pq.toHex(encodeByteConst(isTerminal ? 1 : 0))
    };

    const nodeOutputs = outputs.map(o => ({
      value: o.value,
      ergoTree: o.ergoTreeHex,
      creationHeight: o.creationHeight,
      assets: o.assets,
      additionalRegisters: o.additionalRegisters
    }));

    return {
      merkleRootHex: pq.toHex(tree.root),
      outsDigestHex: pq.toHex(outsDigest),
      tx: {
        inputs: [
          {
            boxId: params.inputBoxIdHex,
            spendingProof: {
              proofBytes: "",
              extension
            }
          }
        ],
        dataInputs: [],
        outputs: nodeOutputs
      }
    };
  }

  function toSafeNanoNumber(val, label) {
    const b = BigInt(val);
    if (b < 0n) throw new Error(`Negative nanoERG value for ${label}: ${b}`);
    if (b > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error(`Value exceeds JS Number.MAX_SAFE_INTEGER for JSON number serialization (${label}=${b}); use Scala CLI for >9,007,199 ERG boxes.`);
    }
    return Number(b);
  }

  /**
   * Build a Permissionless Storage-Rent Refresh or +0.10 ERG Top-Up transaction:
   *   - Input 0 (PQ Vault): `proofBytes = ""` (0 B Schnorr), `extension = {}` (0 B WOTS+!)
   *   - Preserves `leafIndex` strictly UNCHANGED -> ZERO WOTS+ one-time leaf burned!
   *   - Resets box `creationHeight` within `[HEIGHT - 5, HEIGHT]` (contract-level storage-rent freshness guard;
   *     consensus EIP-39 separately guarantees `creationHeight >= max(input.creationHeight)`).
   *   - Supports both `kind: "hash"` (Single-Device Hash Vault) and `kind: "hybrid"` (Hybrid Escape Vault in resting state=0).
   */
  function buildRentRefreshOrTopUpTx(params) {
    const pq = getPq();
    const kind = params.kind || "hash";
    const height = Number(params.height);
    const creationHeight = params.creationHeight !== undefined ? Number(params.creationHeight) : height;
    if (!params.allowInvalidBackdateForTest && creationHeight < height - 5) {
      throw new Error(`Storage-rent freshness violation: creationHeight (${creationHeight}) < height - 5 (${height - 5})`);
    }
    const inputVal = BigInt(params.inputValue);
    const topUpNano = BigInt(params.topUpAmount || 0);
    const feeNano = BigInt(params.feeAmount || 0);
    const newVaultVal = inputVal + topUpNano;
    const rootBytes = pq.fromHex(params.merkleRootHex);

    let regs;
    if (kind === "hybrid") {
      regs = {
        R4: pq.toHex(encodeGroupElementConst(params.hotOwnerPkHex)),
        R5: pq.toHex(encodeIntConst(0)),
        R6: pq.toHex(encodeIntConst(params.leafIndex)),
        R7: pq.toHex(encodeByteArrayConst(rootBytes)),
        R8: pq.toHex(encodeIntConst(0)),
        R9: pq.toHex(encodeByteArrayConst(new Uint8Array(0)))
      };
    } else {
      regs = {
        R4: pq.toHex(encodeIntConst(params.leafIndex)),
        R5: pq.toHex(encodeByteArrayConst(rootBytes))
      };
    }

    const inputs = [
      {
        boxId: params.inputBoxIdHex,
        spendingProof: {
          proofBytes: "",
          extension: {}
        }
      }
    ];

    const outputs = [
      {
        value: toSafeNanoNumber(newVaultVal, "newVaultVal"),
        ergoTree: params.vaultErgoTreeHex,
        creationHeight,
        assets: [{ tokenId: params.vaultNftHex, amount: 1 }],
        additionalRegisters: regs
      }
    ];

    if (params.fundingBox) {
      const fVal = BigInt(params.fundingBox.value);
      const changeVal = fVal - topUpNano - feeNano;
      if (changeVal < 0n) throw new Error("Insufficient fundingBox value for topUpAmount + feeAmount");
      inputs.push({
        boxId: params.fundingBox.boxIdHex,
        spendingProof: {
          proofBytes: params.fundingBox.proofBytes || "",
          extension: {}
        }
      });
      if (feeNano > 0n && params.feeErgoTreeHex) {
        outputs.push({
          value: toSafeNanoNumber(feeNano, "feeNano"),
          ergoTree: params.feeErgoTreeHex,
          creationHeight,
          assets: [],
          additionalRegisters: {}
        });
      }
      if (changeVal > 0n) {
        outputs.push({
          value: toSafeNanoNumber(changeVal, "changeVal"),
          ergoTree: params.fundingBox.changeErgoTreeHex || params.fundingBox.ergoTreeHex,
          creationHeight,
          assets: [],
          additionalRegisters: {}
        });
      }
    } else if (feeNano > 0n && params.feeErgoTreeHex) {
      outputs.push({
        value: toSafeNanoNumber(feeNano, "feeNano"),
        ergoTree: params.feeErgoTreeHex,
        creationHeight,
        assets: [],
        additionalRegisters: {}
      });
    }

    return {
      mode: topUpNano >= 100_000_000n ? "top-up" : "3yr-storage-rent-refresh",
      leafIndexPreserved: params.leafIndex,
      vaultProofBytes: 0,
      vaultExtensionBytes: 0,
      tx: {
        inputs,
        dataInputs: [],
        outputs
      }
    };
  }

  /**
   * Build and sign a Hybrid Escape Vault (Architecture #3) Branch 3 (`isPqVeto`) Emergency Escape transaction!
   * Works instantaneously from `state = 0` (resting) OR `state = 1` (trapped timelocked theft attempt),
   * requiring ZERO `secp256k1` / `proveDlog` signature (`proofBytes = ""`, 0 B Schnorr!).
   *   - `isTerminal = true`:  sweeps 100% of funds to `recipientErgoTreeHex` (e.g., pure Hash Vault)
   *   - `isTerminal = false`: rotates `R4 = newHotOwnerPkHex`, resets `R5 = 0`, increments `R6 = leafIndex + 1`, clears `R8/R9`
   */
  function buildAndSignHybridEscapeTx(params) {
    const pq = getPq();
    const tier = pq.TIERS[params.tierName || "L1-128"];
    if (!tier) throw new Error("Unknown tier: " + params.tierName);

    const masterSeed = pq.fromHex(params.masterSeedHex);
    const vaultNft = pq.fromHex(params.vaultNftHex);
    const leafIndex = Number(params.leafIndex);
    const isTerminal = Boolean(params.isTerminal);
    const maxLeaves = 1 << params.treeDepth;
    if (!isTerminal && leafIndex + 1 >= maxLeaves) {
      throw new Error(`Leaf #${leafIndex} is the final leaf (maxLeaves=${maxLeaves}); must use isTerminal=true.`);
    }
    const tree = pq.buildXmssTree(tier, params.treeDepth, masterSeed, vaultNft, 0);

    const outputs = [];
    if (!isTerminal) {
      const sendNano = BigInt(params.sendAmount || 0);
      const feeNano = BigInt(params.feeAmount || 0);
      const stayNano = BigInt(params.inputValue) - sendNano - feeNano;
      if (stayNano <= 0n) throw new Error("Insufficient inputValue for rotating veto + sendAmount + feeAmount");
      if (!params.newHotOwnerPkHex) throw new Error("newHotOwnerPkHex (33-byte compressed point) required when isTerminal=false");
      outputs.push({
        value: toSafeNanoNumber(stayNano, "stayNano"),
        ergoTreeHex: params.vaultErgoTreeHex,
        creationHeight: params.height,
        assets: [{ tokenId: params.vaultNftHex, amount: 1 }],
        additionalRegisters: {
          R4: pq.toHex(encodeGroupElementConst(params.newHotOwnerPkHex)),
          R5: pq.toHex(encodeIntConst(0)),
          R6: pq.toHex(encodeIntConst(leafIndex + 1)),
          R7: pq.toHex(encodeByteArrayConst(tree.root)),
          R8: pq.toHex(encodeIntConst(0)),
          R9: pq.toHex(encodeByteArrayConst(new Uint8Array(0)))
        }
      });
      if (sendNano > 0n && params.recipientErgoTreeHex) {
        outputs.push({
          value: toSafeNanoNumber(sendNano, "sendNano"),
          ergoTreeHex: params.recipientErgoTreeHex,
          creationHeight: params.height,
          assets: [],
          additionalRegisters: {}
        });
      }
    } else {
      const feeNano = BigInt(params.feeAmount || 0);
      const sweepNano = params.sendAmount !== undefined ? BigInt(params.sendAmount) : (BigInt(params.inputValue) - feeNano);
      if (sweepNano <= 0n) throw new Error("Sweep amount must be positive");
      outputs.push({
        value: toSafeNanoNumber(sweepNano, "sweepNano"),
        ergoTreeHex: params.recipientErgoTreeHex,
        creationHeight: params.height,
        assets: params.carryNftToRecipient ? [{ tokenId: params.vaultNftHex, amount: 1 }] : [],
        additionalRegisters: params.recipientRegisters || {}
      });
    }

    if (params.feeAmount && BigInt(params.feeAmount) > 0n && params.feeErgoTreeHex) {
      outputs.push({
        value: toSafeNanoNumber(params.feeAmount, "feeAmount"),
        ergoTreeHex: params.feeErgoTreeHex,
        creationHeight: params.height,
        assets: [],
        additionalRegisters: {}
      });
    }

    const outsDigest = computeOutputsDigest(outputs);
    const bundle = pq.signOutputs(tree, leafIndex, outsDigest);
    const rAndSig = concatBytes(bundle.randomizerR, bundle.sigFlat);

    const extension = {
      "0": pq.toHex(encodeByteArrayConst(rAndSig)),
      "1": pq.toHex(encodeByteArrayConst(bundle.authPathFlat)),
      "2": pq.toHex(encodeByteConst(isTerminal ? 1 : 0))
    };

    return {
      merkleRootHex: pq.toHex(tree.root),
      outsDigestHex: pq.toHex(outsDigest),
      tx: {
        inputs: [
          {
            boxId: params.inputBoxIdHex,
            spendingProof: {
              proofBytes: "",
              extension
            }
          }
        ],
        dataInputs: [],
        outputs: outputs.map(o => ({
          value: o.value,
          ergoTree: o.ergoTreeHex,
          creationHeight: o.creationHeight,
          assets: o.assets,
          additionalRegisters: o.additionalRegisters
        }))
      }
    };
  }

  // --- Encrypted Browser / Node Keystore v1 (WebCrypto AES-256-GCM + PBKDF2-SHA256 200k iter) ---
  async function encryptKeystoreV1(payload, passphrase, opts) {
    const pq = getPq();
    const cryptoApi = getCrypto();
    const options = opts || {};
    const iterations = Number(options.iterations || 200_000);
    if (!passphrase || String(passphrase).length < 8) {
      throw new Error("Passphrase must be at least 8 characters long.");
    }
    const tierName = payload.tierName || "L1-128";
    const tier = pq.TIERS[tierName];
    if (!tier) throw new Error("Unknown tierName: " + tierName);
    const treeDepth = Number(payload.treeDepth || 4);
    const masterSeedHex = String(payload.masterSeedHex || "").trim().toLowerCase();
    const vaultNftHex = String(payload.vaultNftHex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(masterSeedHex) || !/^[0-9a-f]{64}$/.test(vaultNftHex)) {
      throw new Error("masterSeedHex and vaultNftHex must be 64-char hex strings.");
    }
    const tree = pq.buildXmssTree(tier, treeDepth, pq.fromHex(masterSeedHex), pq.fromHex(vaultNftHex), 0);
    const merkleRootHex = pq.toHex(tree.root);
    const nextLeafIndex = Number(payload.nextLeafIndex || 0);

    const salt = new Uint8Array(16);
    const iv = new Uint8Array(12);
    cryptoApi.getRandomValues(salt);
    cryptoApi.getRandomValues(iv);

    const keyMat = await cryptoApi.subtle.importKey(
      "raw",
      pq.utf8(String(passphrase)),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    const aesKey = await cryptoApi.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      keyMat,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );

    const secretObj = {
      masterSeedHex,
      vaultNftHex,
      tierName,
      treeDepth,
      merkleRootHex,
      nextLeafIndex,
      templateId: payload.templateId || (treeDepth === 6 ? "HASH_L1_D6" : "HASH_L1_D4")
    };
    const aad = pq.utf8(`ergo-pq-keystore-v1:${vaultNftHex}:${merkleRootHex}:${tierName}:${treeDepth}`);
    const ctBuf = await cryptoApi.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      pq.utf8(JSON.stringify(secretObj))
    );

    return {
      format: "ergo-pq-keystore-v1",
      warning: "STATEFUL OTS KEYSTORE: Never sign with a leafIndex <= on-chain R4/R6. Always sync nextLeafIndex from the live UTXO before signing after restoring a backup.",
      createdAt: new Date().toISOString(),
      templateId: secretObj.templateId,
      tierName,
      treeDepth,
      maxLeaves: 1 << treeDepth,
      vaultNftHex,
      merkleRootHex,
      nextLeafIndex,
      kdf: { name: "PBKDF2", hash: "SHA-256", iterations, saltHex: pq.toHex(salt) },
      cipher: { name: "AES-256-GCM", ivHex: pq.toHex(iv), ciphertextHex: pq.toHex(new Uint8Array(ctBuf)) }
    };
  }

  async function decryptKeystoreV1(envelope, passphrase) {
    const pq = getPq();
    const cryptoApi = getCrypto();
    if (!envelope || envelope.format !== "ergo-pq-keystore-v1") {
      throw new Error("Unsupported keystore format (expected ergo-pq-keystore-v1).");
    }
    const salt = pq.fromHex(envelope.kdf.saltHex);
    const iv = pq.fromHex(envelope.cipher.ivHex);
    const ct = pq.fromHex(envelope.cipher.ciphertextHex);
    const iterations = Number(envelope.kdf.iterations);

    const keyMat = await cryptoApi.subtle.importKey(
      "raw",
      pq.utf8(String(passphrase)),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    const aesKey = await cryptoApi.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      keyMat,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    const aad = pq.utf8(
      `ergo-pq-keystore-v1:${envelope.vaultNftHex}:${envelope.merkleRootHex}:${envelope.tierName}:${envelope.treeDepth}`
    );
    let plainBuf;
    try {
      plainBuf = await cryptoApi.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        aesKey,
        ct
      );
    } catch (_) {
      throw new Error("Keystore decryption failed (wrong passphrase or tampered envelope/AAD).");
    }
    const decoded = JSON.parse(new TextDecoder().decode(new Uint8Array(plainBuf)));
    const tier = pq.TIERS[decoded.tierName];
    if (!tier) throw new Error("Invalid tier inside decrypted keystore.");
    const tree = pq.buildXmssTree(tier, decoded.treeDepth, pq.fromHex(decoded.masterSeedHex), pq.fromHex(decoded.vaultNftHex), 0);
    const derivedRoot = pq.toHex(tree.root);
    if (derivedRoot !== envelope.merkleRootHex || derivedRoot !== decoded.merkleRootHex) {
      throw new Error("Keystore integrity check failed: derived XMSS Merkle root does not match envelope!");
    }
    return decoded;
  }

  const sdk = {
    SENTINEL_NFT_HEX,
    VAULT_TEMPLATES,
    patchTemplateErgoTree,
    putULongVlq,
    zigzag32,
    zigzag64,
    encodeByteConst,
    encodeIntConst,
    encodeLongConst,
    encodeGroupElementConst,
    encodeByteArrayConst,
    encodeIntArrayConst,
    encodeLongArrayConst,
    serializeBoxCandidateBytesWithoutRef,
    computeOutputsDigest,
    buildAndSignHashVaultTx,
    buildRentRefreshOrTopUpTx,
    buildAndSignHybridEscapeTx,
    encryptKeystoreV1,
    decryptKeystoreV1
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = sdk;
  } else {
    root.ErgoPqTxSdk = sdk;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
