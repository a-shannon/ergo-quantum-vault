package ergo.quantum

import org.ergoplatform.{ErgoAddressEncoder, ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.data.{CAnyValue, CGroupElement}
import sigma.serialization.ValueSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.nio.charset.StandardCharsets
import java.util.Arrays

/**
  * Zero-fork, 100% stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` (Pure Mode, empty context
  * `0x00 || 0x00 || msg`) vaults for Ergo Sigma v6 (`treeVersion = 3`), designed to sit
  * behind the canonical `64 B` EIP-0055 Section 7 Rule 2 hash-pinned stub-tree
  * (`executeFromVar[SigmaProp](7)`):
  *
  *   - **11a. `StatelessSlhDsaPureVault` (EIP-0055 Scheme `2`, single BIP39 seed):**
  *       * Zero `secp256k1`, zero Schnorr proof (`0 B`), zero NFT, zero registers, zero leaf state.
  *       * Resting UTXO: `64 B` stub ErgoTree (`107 B` box, `94`-char Mainnet P2S address),
  *         keeping boxes far below `ergo#2251`'s `1,717 B` 32-bit storage-rent `imul` overflow.
  *       * Mode `0`: FIPS 205 `SLH-DSA-SHA2-128s(primaryPqPk, txDigest)` (`~104k` node cost, `1.30%` of 8M).
  *       * Mode `2`: Multi-UTXO Batch Delegation to non-expired `INPUTS(0)` (`HEIGHT - creationHeight < 1,051,200`)
  *         so consolidating `40` UTXOs (verified at `76,065 B` `< 98,304 B` relay cap; ~50+ theoretical wire ceiling)
  *         requires ONLY ONE `7,856 B` signature.
  *       * Mode `3`: Solo 3-Year Storage-Rent Refresh (`INPUTS.size == 1`, `succ.R4[Int].isEmpty`,
  *         canonical miner fee output `<= 0.002 ERG` with `tokens.size == 0`, zero signatures;
  *         permissionless once the refresher holds the standalone verifier AST from backup or prior reveal).
  *
  *   - **11b. `StatelessSlhDsaHybridVault` (Experimental Scheme `101`, Dual-Signature Hybrid + Separate-Cold-Escape):**
  *       * Mode `0` (Normal Dual-Signature Hybrid): `proveDlog(classicalPk) && SLH-DSA-SHA2-128s(primaryPqPk, txDigest)`
  *         (requires two signatures; independent two-factor security requires independent custody of the signing keys).
  *         `escapePqPk` remains hidden behind `blake2b256(escapePqPk) == escapePqPkHash` until Q-Day.
  *       * Mode `1` (Hidden Q-Day Escape): `blake2b256(escapePqPk) == escapePqPkHash && SLH-DSA-SHA2-128s(escapePqPk, txDigest)`
  *         (`0 B` Schnorr, zero `secp256k1`).
  *       * **Mandatory R1 Custody Rule:** Mode `1` has no timelock. To preserve dual-signature security
  *         before Q-Day, `escapePqPk` MUST be derived from an INDEPENDENT cold backup seed or offline
  *         device (NEVER from the same hot wallet mnemonic as `classicalPk` and `primaryPqPk`).
  *         Under Rule B, derive `primaryPqPk` under isolated `scheme = 101` (`pq/429'/account'/101'/0'/index'`).
  *         Once Mode `1` reveals `escapePqPk` on chain, sweep all remaining UTXOs at that address.
  *       * **H3 Threat Model (either-seed spend authority):** the dual signature of Mode `0` is a
  *         single-primitive CRYPTOGRAPHIC defense (a break of ECDLP alone, or of SLH-DSA alone, does not
  *         authorize Mode `0`). It is NOT a two-device PHYSICAL defense by itself: with the required
  *         public recovery material (the counterparty's public commitment / AST), a thief holding
  *         `S_hot` (which derives both `classicalPk` and `primaryPqPk` in the default layout) can spend
  *         through Mode `0` (unless `classicalPk` is held on separate hardware), and a thief holding
  *         `S_cold` can spend immediately through Mode `1` (no timelock). Spend authority is therefore
  *         "either seed". Wallets SHOULD keep `classicalPk` on separate hardware (for example a Ledger
  *         EIP-3 key that never shares a device with the `primaryPqPk` signer) and protect `S_cold` with
  *         a BIP39 passphrase or SLIP-39 shares.
  *         A future v2 template may add a timelocked or announce-then-cancel escape (Mode `1` usable only
  *         after a public delay during which a Mode `0` spend cancels it); this v1 template has none.
  *       * **Recovery dependency:** the cold mnemonic alone cannot rebuild this AST (it also commits
  *         `classicalPk` and `primaryPqPk` from `S_hot`). Retain a public recovery card
  *         (`classicalPk`, `primaryPqPk`, `escapePqPkHash`) or rely on an AST already revealed in
  *         var `7` of a prior spend; without one of them, losing `S_hot` makes Mode `1` unreachable.
  *       * Mode `2` & Mode `3`: identical batch delegation and solo rent refresh invariants as Pure.
  *
  *   - **Mandatory R3 Operational Rules:**
  *       1. **Transaction ID Malleability (`M1`):** `txDigest` binds `INPUTS`, `CONTEXT.dataInputs`,
  *          `OUTPUTS`, `SELF.id`, `SELF.propositionBytes`, `mode`, and the network-specific
  *          `vaultDomainTag`, but ErgoScript cannot inspect arbitrary unused `ContextExtension` keys.
  *          Whenever no input carries a classical Schnorr signature authenticating full `messageToSign`
  *          (i.e. Pure Mode `0`, Hybrid Mode `1`, Mode `3`, and Mode `2` batches anchored by Pure Mode `0`
  *          or Hybrid Mode `1`), relayers/miners can attach an unused var (e.g. `var(99)`) and alter
  *          `tx.id` without altering outputs (Hybrid Mode `0` signs full `messageToSign` before Q-Day).
  *          Wallets MUST NOT pre-sign unconfirmed child transactions chained off non-Schnorr `tx.id`s;
  *          track outputs by content until confirmed.
  *       2. **Small-UTXO / Fee Policy:** Mode 3 enforces `succ.value >= 2,000,000` nanoERG (`0.002 ERG`)
  *          and `succ.value >= SELF.value - 2,000,000` (on-chain fee bound `<= 0.002 ERG`; restricting a
  *          non-zero fee to `0.001..0.002 ERG` is wallet builder policy). At Ergo's default `0.001 ERG`
  *          relay fee, boxes below `0.003 ERG` cannot fund a relayed Mode 3 refresh; enforce a minimum
  *          vault deposit (`>= 0.01 ERG` recommended) or consolidate before year 4 (`1,051,200` blocks).
  *          For `~9.9 KB` spends (or large multi-UTXO batches), scale miner fees proportionally to
  *          transaction bytes. Mode 3 accepts an input box carrying third-party `R4..R9` and emits an
  *          empty-register successor, so register stuffing by depositors cannot brick a vault box.
  *       3. **Batch Ordering:** Place the youngest vault box (`creationHeight` closest to `HEIGHT`)
  *          at `INPUTS(0)` so Mode 2's `< 1,051,200` non-expiry check cannot fail on an aged box.
  *       4. **NIST Security Category Policy (R4):** `SLH-DSA-SHA2-128s` is NIST Category 1 (`n = 16`):
  *          breaking it must be at least as hard as AES-128 key search, against classical and quantum
  *          adversaries, under NIST's cost model that bounds quantum circuit depth (`MAXDEPTH`).
  *          Grover-style search parallelizes poorly under that bound, so Category 1 must not be read
  *          as "64-bit security". This matches EIP-0055 Scheme 2 and native opcode `0xBA`, and is
  *          distinct from this repository's `L5-256` (`n = 32`) default for bespoke stateful
  *          WOTS+/XMSS contracts.
  */
object StatelessSlhDsaVaults {

  val VerifierVarId: Byte         = 7.toByte
  val ConsensusStoragePeriod: Int = QuantumVaultContracts.ConsensusStoragePeriod
  val DefaultStorageRentAge: Int  = QuantumVaultContracts.DefaultStorageRentAge

  val PureTemplateId: String   = "ergo-slhdsa-pure-v1"
  val HybridTemplateId: String = "ergo-slhdsa-hybrid-v1"

  val PureSchemeId: Int   = 2
  val HybridSchemeId: Int = 101

  val PureDomainMainnet: Array[Byte]   = "ergo-slhdsa-pure-vault/v1/mainnet".getBytes(StandardCharsets.US_ASCII)
  val PureDomainTestnet: Array[Byte]   = "ergo-slhdsa-pure-vault/v1/testnet".getBytes(StandardCharsets.US_ASCII)
  val HybridDomainMainnet: Array[Byte] = "ergo-slhdsa-hybrid-vault/v1/mainnet".getBytes(StandardCharsets.US_ASCII)
  val HybridDomainTestnet: Array[Byte] = "ergo-slhdsa-hybrid-vault/v1/testnet".getBytes(StandardCharsets.US_ASCII)

  // Frozen canonical Sigma v6 (`treeVersion = 3`) standalone verifier AST templates verified
  // byte-for-byte identical across `sigma-state 6.0.3` and unmodified `ergo-6.0.8.jar` (`6.0.7`).
  // Allows zero-compiler deterministic wallet reconstruction directly from keys/seeds (closes R2).
  val PureAstLength: Int            = 1660
  val PureInlineLength: Int         = 1963
  val PurePkOffset: Int             = 61
  val PureDomainOffset: Int         = 554 // Start of full 33-byte domain tag ("ergo-slhdsa-pure-vault/v1/mainnet"); 7-byte network suffix starts at 580
  val PureNetworkSuffixOffset: Int  = 580

  val HybridAstLength: Int           = 1799
  val HybridInlineLength: Int        = 2123
  val HybridClassicalPkOffset: Int   = 21
  val HybridEscapePkHashOffset: Int  = 454
  val HybridPrimaryPkOffset: Int     = 506
  val HybridDomainOffset: Int        = 679 // Start of full 35-byte domain tag ("ergo-slhdsa-hybrid-vault/v1/mainnet"); 7-byte network suffix starts at 707
  val HybridNetworkSuffixOffset: Int = 707

  // Zero-compiler canonical 64 B Sigma v6 (`treeVersion = 3`) EIP-0055 Section 7 Rule 2 stub wrapper parts.
  private val StubV6PrefixBytes: Array[Byte] = Base16.decode("1b3e020e20").get
  private val StubV6MidABytes: Array[Byte]   = Base16.decode("0100d801d601e3").get
  private val StubV6MidBBytes: Array[Byte]   = Base16.decode("0e95ede6720193cbe472017300d408").get
  private val StubV6SuffixBytes: Array[Byte] = Base16.decode("d17301").get

  val PureMainnetTemplateHex: String =
    "d805d601e30002d60295e67201e4720102ffd603102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6040e200000000000000000000000000000000000000000000000000000000000000000d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101959372020200d801d606e3010e95eded0101e6720693b1e4720604e07ad810d607b4720404000420d608b372070e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d6098301020200d60ae47206d60bb3b4720a040004207207d60cb4720404200440d60ddb6501fed60eccb3b3720bccb3b3b3720b720c0e020000b0a5b0720db0a4cbb3b3b3b3b3b30e216572676f2d736c686473612d707572652d7661756c742f76312f6d61696e6e65748301027202c5a7c2a7db0406b1a4db0406b1720ddb0406b1a5d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c48c720e027205d60fdc050a7cb37209b4720e042a04380105feffffffffffff3fd610b3b3720872097a720fd6117eb2720e04380004d6127eb2720e043a0004d6139a9c9e958f721104009a721104800472110404048004958f721204009a72120480047212d614db04067213d615b4720504000400d616b3b3721083010202037214d1938cb0b472030400040e8602b4ccb3b3b3b3b372108301020204721472057205b0b472030400041c7215d901174c0ed807d6198c721702d61a9c9d721904040406d61b7eb2720e9a721a04020004d61c958f721b04009a721b048004721bd61d9a9c721904804095939e721904040400d801d61d7eb2720e721a00049a9c958f721d04009a721d048004721d04209d721c0420d801d61d7eb2720e9a721a040400049a9c9e721c0420048004958f721d04009a721d048004721dd61e9a04209c721904a003d61f9a721e0420b38c7217018cb0b47203040004188602b4ccb3b3b372167205db0406721db4720a721e721f04000420721dd901204c4c0ed807d6228c722002d6238c722001d6248c722302d6259d72240404d6268c722301d6279a721f9c72220420d628b4720a72279a722704208602b4ccb3b3b37216db04069a72220402db0406722595939e722404040400b372267228b3722872260400042072250104000420dc0509dc050c720f010412017e721305d901174c4d0ed80ad6198c721702d61a8c721701d61b8c721a02d61cdc050d721b010412d61db3b372088301027d7219027a721cd61e7ddc050a721b0105fe0704d61fdb0406721ed620b0b47203040004208602b47203040004000400d901204c4c10d805d6228c722001d6237eb28c721a018c7220020004d624958f722304009a72230480047223d6259d72240420d6269e722404208602b38c722201830204722572269a8c7222029999043c72257226d6218c722002d6229a04e02d9c721904800b86028cb0b47203040004128602b4ccb3b3b3b3b3721d8301020201721f72057205b072037215d901234c0ed802d6258c722302d6269a72229c72250420b38c722301b0b4b472030400041eb2b38c7220018303049e9d722104800404209e9d7221042004209e72210420722500041eb4720a72269a72260420d901274c0eb4ccb3b3b3b3b3721d7209721fdb04067225db04068c7227028c7227010400042004000420721ed901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a9a722204e0089c72250420d62bb4720a722a9a722a04208602b4ccb3b3b3b3b3721d83010202027205db04069a72250402db0406722895939e722704040400b37229722bb3722b722904000420722801721c01720cd10100d10100"
  val HybridMainnetTemplateHex: String =
    "d805d601e30002d60295e67201e4720102ffd60307000000000000000000000000000000000000000000000000000000000000000000d604102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101d801d606937202020095ec72069372020201d802d607e3020ed608e3010e95eded957206ed9472039fdb6a01dd0601000101edede6720793b1e47207044093cbe472070e200000000000000000000000000000000000000000000000000000000000000000e6720893b1e4720804e07ad811d6099572060e200000000000000000000000000000000000000000000000000000000000000000e47207d60ab4720904000420d60bb3720a0e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d60c8301020200d60de47208d60eb3b4720d04000420720ad60fb4720904200440d610db6501fed611ccb3b3720eccb3b3b3720e720f0e020000b0a5b07210b0a4cbb3b3b3b3b3b30e236572676f2d736c686473612d6879627269642d7661756c742f76312f6d61696e6e65748301027202c5a7c2a7db0406b1a4db0406b17210db0406b1a5d901113c0e63cbb38c721101c58c721102d901113c0e63cbb38c721101c58c721102d901113c0e63cbb38c721101c48c7211027205d612dc050a7cb3720cb47211042a04380105feffffffffffff3fd613b3b3720b720c7a7212d6147eb2721104380004d6157eb27211043a0004d6169a9c9e958f721404009a721404800472140404048004958f721504009a72150480047215d617db04067216d618b4720504000400d619b3b372138301020203721795938cb0b472040400040e8602b4ccb3b3b3b3b372138301020204721772057205b0b472040400041c7218d9011a4c0ed807d61c8c721a02d61d9c9d721c04040406d61e7eb272119a721d04020004d61f958f721e04009a721e048004721ed6209a9c721c04804095939e721c04040400d801d6207eb27211721d00049a9c958f722004009a7220048004722004209d721f0420d801d6207eb272119a721d040400049a9c9e721f0420048004958f722004009a72200480047220d6219a04209c721c04a003d6229a72210420b38c721a018cb0b47204040004188602b4ccb3b3b372197205db04067220b4720d72217222040004207220d901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a72229c72250420d62bb4720d722a9a722a04208602b4ccb3b3b37219db04069a72250402db0406722895939e722704040400b37229722bb3722b72290400042072280104000420dc0509dc050c7212010412017e721605d9011a4c4d0ed80ad61c8c721a02d61d8c721a01d61e8c721d02d61fdc050d721e010412d620b3b3720b8301027d721c027a721fd6217ddc050a721e0105fe0704d622db04067221d623b0b47204040004208602b47204040004000400d901234c4c10d805d6258c722301d6267eb28c721d018c7223020004d627958f722604009a72260480047226d6289d72270420d6299e722704208602b38c722501830204722872299a8c7225029999043c72287229d6248c722302d6259a04e02d9c721c04800b86028cb0b47204040004128602b4ccb3b3b3b3b372208301020201722272057205b072047218d901264c0ed802d6288c722602d6299a72259c72280420b38c722601b0b4b472040400041eb2b38c7223018303049e9d722404800404209e9d7224042004209e72240420722800041eb4720d72299a72290420d9012a4c0eb4ccb3b3b3b3b37220720c7222db04067228db04068c722a028c722a0104000420040004207221d901264c4c0ed807d6288c722602d6298c722601d62a8c722902d62b9d722a0404d62c8c722901d62d9a9a722504e0089c72280420d62eb4720d722d9a722d04208602b4ccb3b3b3b3b3722083010202027205db04069a72280402db0406722b95939e722a04040400b3722c722eb3722e722c04000420722b01721f01720f957206cd7203d10101d10100d10100d10100"
  private lazy val pureMainnetTemplateBytes: Array[Byte]   = Base16.decode(PureMainnetTemplateHex).get
  private lazy val hybridMainnetTemplateBytes: Array[Byte] = Base16.decode(HybridMainnetTemplateHex).get

  /**
    * Single shared exact NIST FIPS 205 SLH-DSA-SHA2-128s Pure Mode (empty context `0x00 || 0x00 || msg`)
    * ErgoScript v6 boolean verifier expression.
    */
  def slhDsaSha2_128sCoreExpr(indent: String): String = {
    val lines = Seq(
      "val pkSeed = activePk.slice(0, 16)",
      "val pkRoot = activePk.slice(16, 32)",
      "val r      = sig.slice(0, 16)",
      "val inner  = sha256(r ++ pkSeed ++ pkRoot ++ z2 ++ msgBytes)",
      "val digest = sha256(r ++ pkSeed ++ inner ++ z4)",
      "val idxTree = byteArrayToLong(Coll(0.toByte) ++ digest.slice(21, 28)).bitwiseAnd(18014398509481983L)",
      "val b28 = digest(28)",
      "val u28 = if (b28 < 0) b28.toInt + 256 else b28.toInt",
      "val b29 = digest(29)",
      "val u29 = if (b29 < 0) b29.toInt + 256 else b29.toInt",
      "val idxLeaf = (u28 % 2) * 256 + u29",
      "val pkPad = pkSeed ++ pad48",
      "val emptyBytes = z4.slice(0, 0)",
      "val emptyInts  = idx35.slice(0, 0)",
      "val idx14 = idx35.slice(0, 14)",
      "val idx12 = idx35.slice(0, 12)",
      "val idx16 = idx35.slice(0, 16)",
      "val idx15 = idx35.slice(0, 15)",
      "val idx9  = idx35.slice(0, 9)",
      "val idx7  = idx35.slice(0, 7)",
      "val tree0Bytes = longToByteArray(idxTree)",
      "val leaf0Bytes = idxLeaf.toBytes",
      "val forsTreePrefix = pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(3.toByte) ++ leaf0Bytes",
      "val forsRoots = idx14.fold(emptyBytes, { (rootsAcc: Coll[Byte], i: Int) =>",
      "  val bOff = (i / 2) * 3",
      "  val raw1 = digest(bOff + 1)",
      "  val u1   = if (raw1 < 0) raw1.toInt + 256 else raw1.toInt",
      "  val fIdx = if ((i % 2) == 0) {",
      "    val raw0 = digest(bOff)",
      "    val u0   = if (raw0 < 0) raw0.toInt + 256 else raw0.toInt",
      "    u0 * 16 + (u1 / 16)",
      "  } else {",
      "    val raw2 = digest(bOff + 2)",
      "    val u2   = if (raw2 < 0) raw2.toInt + 256 else raw2.toInt",
      "    (u1 % 16) * 256 + u2",
      "  }",
      "  val baseIdx = i * 4096 + fIdx",
      "  val tOff    = 16 + i * 208",
      "  val sk      = sig.slice(tOff, tOff + 16)",
      "  val leafN   = sha256(forsTreePrefix ++ z4 ++ baseIdx.toBytes ++ sk).slice(0, 16)",
      "  val treeRes = idx12.fold((leafN, baseIdx), { (st: (Coll[Byte], Int), j: Int) =>",
      "    val curN    = st._1",
      "    val curIdx  = st._2",
      "    val aOff    = tOff + 16 + j * 16",
      "    val auth    = sig.slice(aOff, aOff + 16)",
      "    val nextIdx = curIdx / 2",
      "    val pair    = if ((curIdx % 2) == 0) curN ++ auth else auth ++ curN",
      "    val nextN   = sha256(forsTreePrefix ++ (j + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "    (nextN, nextIdx)",
      "  })",
      "  rootsAcc ++ treeRes._1",
      "})",
      "val forsPk = sha256(pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(4.toByte) ++ leaf0Bytes ++ z4 ++ z4 ++ forsRoots).slice(0, 16)",
      "val initFullIdx = idxTree.shiftLeft(9).bitwiseOr(idxLeaf.toLong)",
      "val htRes = idx7.fold((forsPk, initFullIdx), { (htSt: (Coll[Byte], Long), layer: Int) =>",
      "  val curNode  = htSt._1",
      "  val curFull  = htSt._2",
      "  val curLeaf  = curFull.bitwiseAnd(511L).toInt",
      "  val curTree  = curFull.shiftRight(9)",
      "  val layerOff = 2928 + layer * 704",
      "  val ltPrefix = pkPad ++ Coll(layer.toByte) ++ longToByteArray(curTree)",
      "  val leafB    = curLeaf.toBytes",
      "  val whPrefix = ltPrefix ++ Coll(0.toByte) ++ leafB",
      "  val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>",
      "    val raw = curNode(bi)",
      "    val u   = if (raw < 0) raw.toInt + 256 else raw.toInt",
      "    val hi  = u / 16",
      "    val lo  = u % 16",
      "    (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))",
      "  })",
      "  val csum = digRes._2",
      "  val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)",
      "  val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>",
      "    val d       = allDigits(cIdx)",
      "    val sOff    = layerOff + cIdx * 16",
      "    val sigC    = sig.slice(sOff, sOff + 16)",
      "    val cPrefix = whPrefix ++ cIdx.toBytes",
      "    val endC    = idx15.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>",
      "      sha256(cPrefix ++ s.toBytes ++ x).slice(0, 16)",
      "    })",
      "    pAcc ++ endC",
      "  })",
      "  val wotsPk = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)",
      "  val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4",
      "  val xmssRes = idx9.fold((wotsPk, curLeaf), { (xSt: (Coll[Byte], Int), k: Int) =>",
      "    val nCur    = xSt._1",
      "    val lCur    = xSt._2",
      "    val aOff    = layerOff + 560 + k * 16",
      "    val auth    = sig.slice(aOff, aOff + 16)",
      "    val nextIdx = lCur / 2",
      "    val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur",
      "    val nextN   = sha256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "    (nextN, nextIdx)",
      "  })",
      "  (xmssRes._1, curTree)",
      "})",
      "htRes._1 == pkRoot"
    )
    lines.map(indent + _).mkString("\n")
  }

  private val CommonRefreshAndBatchBlock: String =
    """  val modeOpt = getVar[Byte](0)
      |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
      |
      |  // Mode 3: Permissionless SOLO Storage-Rent Refresh (strictly INPUTS.size == 1, R4 locked empty)
      |  val isSoloRentRefresh = if (mode == 3.toByte) {
      |    val hasSucc = OUTPUTS.size >= 1 && OUTPUTS.size <= 2
      |    if (hasSucc && INPUTS.size == 1 && SELF.creationInfo._1 >= 0 && HEIGHT - SELF.creationInfo._1 >= storageRentRefreshAge) {
      |      val succ = OUTPUTS(0)
      |      val feeOk = OUTPUTS.size == 1 || (blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash && OUTPUTS(1).tokens.size == 0)
      |      feeOk &&
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.tokens == SELF.tokens &&
      |      succ.R4[Int].isEmpty &&
      |      succ.creationInfo._1 >= HEIGHT - 5 &&
      |      succ.value >= SELF.value - 2000000L &&
      |      succ.value <= SELF.value &&
      |      succ.value >= 2000000L &&
      |      succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1
      |    } else {
      |      false
      |    }
      |  } else {
      |    false
      |  }
      |
      |  // Mode 2: Multi-UTXO Batch Delegation to non-expired INPUTS(0) sharing SELF.propositionBytes
      |  val isBatchDelegated = if (mode == 2.toByte) {
      |    INPUTS.size >= 2 &&
      |    INPUTS(0).id != SELF.id &&
      |    INPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    INPUTS(0).creationInfo._1 >= 0 &&
      |    HEIGHT >= INPUTS(0).creationInfo._1 &&
      |    HEIGHT - INPUTS(0).creationInfo._1 < 1051200
      |  } else {
      |    false
      |  }""".stripMargin

  private val CommonTxDigestBlock: String =
    """      val domainInit = blake2b256(
      |        vaultDomainTag ++
      |        Coll(mode) ++
      |        SELF.id ++
      |        SELF.propositionBytes ++
      |        INPUTS.size.toBytes ++
      |        CONTEXT.dataInputs.size.toBytes ++
      |        OUTPUTS.size.toBytes
      |      )
      |      val inputsDig = INPUTS.fold(domainInit, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.id)
      |      })
      |      val dataDig = CONTEXT.dataInputs.fold(inputsDig, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.id)
      |      })
      |      val msgBytes = OUTPUTS.fold(dataDig, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.bytesWithoutRef)
      |      })""".stripMargin

  /** 11a. Pure Stateless NIST FIPS 205 SLH-DSA-SHA2-128s Vault (EIP-0055 Scheme 2, single seed, 0 B Schnorr). */
  val StatelessSlhDsaPureScript: String =
    s"""{
       |$CommonRefreshAndBatchBlock
       |
       |  if (isSoloRentRefresh || isBatchDelegated) {
       |    sigmaProp(true)
       |  } else if (mode == 0.toByte) {
       |    val sigOpt = getVar[Coll[Byte]](1)
       |    if (primaryPqPk.size == 32 && sigOpt.isDefined && sigOpt.get.size == 7856) {
       |      val activePk = primaryPqPk
       |      val sig = sigOpt.get
       |$CommonTxDigestBlock
       |      val slhOk = {
       |${slhDsaSha2_128sCoreExpr("        ")}
       |      }
       |      sigmaProp(slhOk)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** 11b. Hybrid 2FA (ProveDlog && SLH-DSA(primary)) + Hidden Q-Day Escape (independent cold escape key, 0 B Schnorr). */
  val StatelessSlhDsaHybridScript: String =
    s"""{
       |$CommonRefreshAndBatchBlock
       |
       |  if (isSoloRentRefresh || isBatchDelegated) {
       |    sigmaProp(true)
       |  } else if (mode == 0.toByte || mode == 1.toByte) {
       |    val isHybrid = mode == 0.toByte
       |    val sigOpt = getVar[Coll[Byte]](1)
       |    val escOpt = getVar[Coll[Byte]](2)
       |    val pkNonInfinity = classicalPk != groupGenerator.exp(0.toBigInt)
       |    val pkReady =
       |      if (isHybrid) pkNonInfinity && primaryPqPk.size == 32
       |      else escOpt.isDefined && escOpt.get.size == 32 && blake2b256(escOpt.get) == escapePqPkHash
       |
       |    if (pkReady && sigOpt.isDefined && sigOpt.get.size == 7856) {
       |      val activePk = if (isHybrid) primaryPqPk else escOpt.get
       |      val sig = sigOpt.get
       |$CommonTxDigestBlock
       |      val slhOk = {
       |${slhDsaSha2_128sCoreExpr("        ")}
       |      }
       |      if (slhOk) {
       |        if (isHybrid) proveDlog(classicalPk) else sigmaProp(true)
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** Test-only raw `(pk, sig, msg)` verifier sharing the exact `slhDsaSha2_128sCoreExpr` for ACVP / BC cross-checks. */
  private[quantum] val TestOnlyAcvpVerifierScript: String =
    s"""{
       |  val pkOpt  = getVar[Coll[Byte]](0)
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  val msgOpt = getVar[Coll[Byte]](2)
       |  if (pkOpt.isDefined && sigOpt.isDefined && msgOpt.isDefined &&
       |      pkOpt.get.size == 32 && sigOpt.get.size == 7856) {
       |    val activePk = pkOpt.get
       |    val sig      = sigOpt.get
       |    val msgBytes = msgOpt.get
       |    val slhOk = {
       |${slhDsaSha2_128sCoreExpr("      ")}
       |    }
       |    sigmaProp(slhOk)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def baseCryptoEnv: ScriptEnv = Map(
    "pad48" -> CAnyValue(new Array[Byte](48).toColl),
    "z4"    -> CAnyValue(new Array[Byte](4).toColl),
    "z2"    -> CAnyValue(new Array[Byte](2).toColl),
    "idx35" -> CAnyValue((0 until 35).toArray.toColl)
  )

  def pureDomainTag(mainnet: Boolean): Array[Byte] =
    (if (mainnet) PureDomainMainnet else PureDomainTestnet).clone()

  def hybridDomainTag(mainnet: Boolean): Array[Byte] =
    (if (mainnet) HybridDomainMainnet else HybridDomainTestnet).clone()

  def pureEnv(primaryPqPk: Array[Byte], mainnet: Boolean): ScriptEnv = {
    require(primaryPqPk.length == 32, s"primaryPqPk must be 32 bytes, got ${primaryPqPk.length}")
    baseCryptoEnv ++ Map(
      "primaryPqPk"           -> CAnyValue(primaryPqPk.toColl),
      "vaultDomainTag"        -> CAnyValue(pureDomainTag(mainnet).toColl),
      "minerFeePropHash"      -> CAnyValue(QuantumVaultContracts.CanonicalMinerFeePropHash.toColl),
      "storageRentRefreshAge" -> CAnyValue(DefaultStorageRentAge)
    )
  }

  def hybridEnv(
      classicalPk: sigma.GroupElement,
      primaryPqPk: Array[Byte],
      escapePqPkHash: Array[Byte],
      mainnet: Boolean
  ): ScriptEnv = {
    require(!classicalPk.isIdentity, "classicalPk must not be point at infinity")
    require(primaryPqPk.length == 32, s"primaryPqPk must be 32 bytes, got ${primaryPqPk.length}")
    require(escapePqPkHash.length == 32, s"escapePqPkHash must be 32 bytes, got ${escapePqPkHash.length}")
    require(
      !Arrays.equals(Blake2b256.hash(primaryPqPk), escapePqPkHash),
      "escapePqPkHash must not equal blake2b256(primaryPqPk); use an independent cold backup key"
    )
    baseCryptoEnv ++ Map(
      "classicalPk"           -> CAnyValue[sigma.GroupElement](classicalPk),
      "primaryPqPk"           -> CAnyValue(primaryPqPk.toColl),
      "escapePqPkHash"        -> CAnyValue(escapePqPkHash.toColl),
      "vaultDomainTag"        -> CAnyValue(hybridDomainTag(mainnet).toColl),
      "minerFeePropHash"      -> CAnyValue(QuantumVaultContracts.CanonicalMinerFeePropHash.toColl),
      "storageRentRefreshAge" -> CAnyValue(DefaultStorageRentAge)
    )
  }

  /**
    * Zero-compiler deterministic reconstruction of the exact 1,660 B `StatelessSlhDsaPureVault`
    * standalone verifier AST bytes from `primaryPqPk` (32 B) and network.
    */
  def instantiatePureVerifierAst(primaryPqPk: Array[Byte], mainnet: Boolean = true): Array[Byte] = {
    require(primaryPqPk.length == 32, s"primaryPqPk must be 32 bytes, got ${primaryPqPk.length}")
    val out = pureMainnetTemplateBytes.clone()
    require(out.length == PureAstLength)
    System.arraycopy(primaryPqPk, 0, out, PurePkOffset, 32)
    val dom = pureDomainTag(mainnet)
    System.arraycopy(dom, 0, out, PureDomainOffset, dom.length)
    out
  }

  /**
    * Zero-compiler deterministic reconstruction of the exact 1,799 B `StatelessSlhDsaHybridVault`
    * standalone verifier AST bytes from `classicalPkSec1` (33 B compressed `0x02`/`0x03`),
    * `primaryPqPk` (32 B), `escapePqPkHash` (32 B), and network.
    */
  def instantiateHybridVerifierAst(
      classicalPkSec1: Array[Byte],
      primaryPqPk: Array[Byte],
      escapePqPkHash: Array[Byte],
      mainnet: Boolean = true
  ): Array[Byte] = {
    require(
      classicalPkSec1.length == 33 && (classicalPkSec1(0) == 0x02.toByte || classicalPkSec1(0) == 0x03.toByte),
      "classicalPkSec1 must be a 33-byte compressed secp256k1 point (0x02 or 0x03 prefix)"
    )
    val decodedPoint = sigma.serialization.GroupElementSerializer.fromBytes(classicalPkSec1)
    require(!decodedPoint.isInfinity, "classicalPkSec1 must not decode to point at infinity")
    require(primaryPqPk.length == 32, s"primaryPqPk must be 32 bytes, got ${primaryPqPk.length}")
    require(escapePqPkHash.length == 32, s"escapePqPkHash must be 32 bytes, got ${escapePqPkHash.length}")
    require(
      !Arrays.equals(Blake2b256.hash(primaryPqPk), escapePqPkHash),
      "escapePqPkHash must not equal blake2b256(primaryPqPk); use an independent cold backup key"
    )
    val out = hybridMainnetTemplateBytes.clone()
    require(out.length == HybridAstLength)
    System.arraycopy(classicalPkSec1, 0, out, HybridClassicalPkOffset, 33)
    System.arraycopy(escapePqPkHash, 0, out, HybridEscapePkHashOffset, 32)
    System.arraycopy(primaryPqPk, 0, out, HybridPrimaryPkOffset, 32)
    val dom = hybridDomainTag(mainnet)
    System.arraycopy(dom, 0, out, HybridDomainOffset, dom.length)
    out
  }

  /**
    * Zero-compiler deterministic reconstruction of the exact 64 B EIP-0055 Section 7 Rule 2
    * stub ErgoTree (`treeVersion = 3`) wrapping a standalone verifier AST.
    * Enforces `verifierVarId` in `4..124` for new funding; pass `allowLegacyVerifierVarId = true`
    * only when reconstructing legacy `125..126` descriptors during import/recovery.
    */
  def buildStubTreeForAst(
      verifierAstBytes: Array[Byte],
      verifierVarId: Int = VerifierVarId.toInt,
      allowLegacyVerifierVarId: Boolean = false
  ): (ErgoTree, Array[Byte], Array[Byte]) = {
    val maxVarId = if (allowLegacyVerifierVarId) 126 else 124
    require(
      verifierVarId >= 4 && verifierVarId <= maxVarId,
      if (allowLegacyVerifierVarId)
        s"verifierVarId must be in 4..126 for legacy stub reconstruction, got $verifierVarId"
      else
        s"verifierVarId must be in 4..124 for new funding (pass allowLegacyVerifierVarId = true for legacy 125..126 recovery), got $verifierVarId"
    )
    val astHash = Blake2b256.hash(verifierAstBytes)
    val varByte = verifierVarId.toByte
    val stubBytes = new Array[Byte](64)
    var pos = 0
    System.arraycopy(StubV6PrefixBytes, 0, stubBytes, pos, StubV6PrefixBytes.length); pos += StubV6PrefixBytes.length
    System.arraycopy(astHash, 0, stubBytes, pos, 32); pos += 32
    System.arraycopy(StubV6MidABytes, 0, stubBytes, pos, StubV6MidABytes.length); pos += StubV6MidABytes.length
    stubBytes(pos) = varByte; pos += 1
    System.arraycopy(StubV6MidBBytes, 0, stubBytes, pos, StubV6MidBBytes.length); pos += StubV6MidBBytes.length
    stubBytes(pos) = varByte; pos += 1
    System.arraycopy(StubV6SuffixBytes, 0, stubBytes, pos, StubV6SuffixBytes.length); pos += StubV6SuffixBytes.length
    require(pos == 64, s"Stub ErgoTree must be 64 bytes, got $pos")
    val stubTree = VersionContext.withVersions(VersionContext.V6SoftForkVersion, 3.toByte) {
      sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(stubBytes)
    }
    (stubTree, stubBytes, astHash)
  }

  def buildPureStubVault(primaryPqPk: Array[Byte], mainnet: Boolean = true): (ErgoTree, Array[Byte], Array[Byte], String) = {
    val ast = instantiatePureVerifierAst(primaryPqPk, mainnet)
    val (stubTree, stubBytes, _) = buildStubTreeForAst(ast, VerifierVarId.toInt)
    val addr = QuantumVaultContracts.p2sAddress(stubTree, mainnet)
    (stubTree, stubBytes, ast, addr)
  }

  def buildHybridStubVault(
      classicalPk: sigma.GroupElement,
      primaryPqPk: Array[Byte],
      escapePqPkHash: Array[Byte],
      mainnet: Boolean = true
  ): (ErgoTree, Array[Byte], Array[Byte], String) = {
    require(!classicalPk.isIdentity, "classicalPk must not be point at infinity")
    val ast = instantiateHybridVerifierAst(classicalPk.getEncoded.toArray, primaryPqPk, escapePqPkHash, mainnet)
    val (stubTree, stubBytes, _) = buildStubTreeForAst(ast, VerifierVarId.toInt)
    val addr = QuantumVaultContracts.p2sAddress(stubTree, mainnet)
    (stubTree, stubBytes, ast, addr)
  }

  private def intToBe4(v: Int): Array[Byte] = Array(
    ((v >>> 24) & 0xff).toByte,
    ((v >>> 16) & 0xff).toByte,
    ((v >>> 8) & 0xff).toByte,
    (v & 0xff).toByte
  )

  /**
    * Compute the exact injective 32-byte `txDigest` signed by `SLH-DSA-SHA2-128s`:
    *   `domainInit = blake2b256(domainTag || mode || SELF.id || SELF.propositionBytes || |INPUTS| || |dataInputs| || |OUTPUTS|)`
    *   folded sequentially over `INPUTS.map(_.id)`, `dataInputs.map(_.id)`, and `OUTPUTS.map(_.bytesWithNoRef)`.
    */
  def computeTxDigest(
      domainTag: Array[Byte],
      mode: Byte,
      selfBox: ErgoBox,
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate]
  ): Array[Byte] = {
    var acc = Blake2b256.hash(
      domainTag ++
      Array(mode) ++
      selfBox.id ++
      selfBox.propositionBytes ++
      intToBe4(inputs.size) ++
      intToBe4(dataInputs.size) ++
      intToBe4(outputs.size)
    )
    inputs.foreach { b => acc = Blake2b256.hash(acc ++ b.id) }
    dataInputs.foreach { b => acc = Blake2b256.hash(acc ++ b.id) }
    outputs.foreach { b => acc = Blake2b256.hash(acc ++ b.bytesWithNoRef) }
    acc
  }
}
