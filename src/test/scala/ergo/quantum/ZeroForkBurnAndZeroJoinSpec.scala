package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7}
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.{Colls, Header, VersionContext}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Arrays
import scala.util.{Failure, Success, Try}

private object ZeroForkBurnAndZeroJoinSpec {
  final case class InputOutcome(ok: Boolean, error: Option[Throwable])
  final case class TxRun(id: String, accepted: Boolean, outcomes: IndexedSeq[InputOutcome], wireBytes: Int, tx: ErgoLikeTransaction)
  final case class Participant(
      pkBytes: Array[Byte],
      sign: (Int, Array[Byte], Array[Byte]) => ZeroForkBurnAndZeroJoin.W16Sig,
      j1Tree: ErgoTree,
      j2Tree: ErgoTree,
      outTree: ErgoTree,
      outHash: Array[Byte]
  )

  /**
    * `h = 4` Blake2b WOTS+C tree with the secret derivation used by the recorded evidence keys: the secret
    * chain start uses address type byte `0x06` instead of the FIPS 205 `WOTS_PRF` value `0x05` used by
    * `ZeroForkShrincsVaults.wotsSkElem`. Only the signer-side secret derivation differs; chain, leaf
    * compression, tree hashing and the on-chain verifier are identical, so it reproduces the exact recorded
    * public keys, per-participant trees and transactions.
    */
  final class EvidenceW16Tree(val pkSeed: Array[Byte], skSeed: Array[Byte]) {
    import ZeroForkShrincsVaults.{Blake2bFamily, MaxStep, N, WotsLen1, chainWalk, hash16, int4, treeNodeH, wotsPkCompress}
    private val EvidencePrfType: Byte = 0x06.toByte

    def skElem(leafIdx: Int, chainIdx: Int): Array[Byte] =
      hash16(Blake2bFamily, pkSeed, Array(EvidencePrfType), int4(leafIdx), int4(chainIdx), skSeed)

    private val levels: Array[Array[Array[Byte]]] = {
      val lv = new Array[Array[Array[Byte]]](ZeroForkBurnAndZeroJoin.W16Height + 1)
      lv(0) = Array.tabulate(ZeroForkBurnAndZeroJoin.W16Leaves) { leaf =>
        val ends = new Array[Byte](WotsLen1 * N)
        var c = 0
        while (c < WotsLen1) {
          System.arraycopy(chainWalk(Blake2bFamily, pkSeed, leaf, c, 0, MaxStep, skElem(leaf, c)), 0, ends, c * N, N)
          c += 1
        }
        wotsPkCompress(Blake2bFamily, pkSeed, leaf, ends)
      }
      var h = 1
      while (h <= ZeroForkBurnAndZeroJoin.W16Height) {
        val prev = lv(h - 1)
        lv(h) = Array.tabulate(prev.length / 2)(i => treeNodeH(Blake2bFamily, pkSeed, h, i, prev(2 * i), prev(2 * i + 1)))
        h += 1
      }
      lv
    }
    val pkRoot: Array[Byte]  = levels(ZeroForkBurnAndZeroJoin.W16Height)(0)
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot

    def authPath(leafIdx: Int): Array[Byte] = {
      val out = new Array[Byte](ZeroForkBurnAndZeroJoin.W16PathBytes)
      var idx = leafIdx
      var h   = 0
      while (h < ZeroForkBurnAndZeroJoin.W16Height) {
        System.arraycopy(levels(h)(idx ^ 1), 0, out, h * N, N)
        idx >>>= 1
        h += 1
      }
      out
    }

    def sign(leafIdx: Int, msg: Array[Byte], r12: Array[Byte]): ZeroForkBurnAndZeroJoin.W16Sig =
      ZeroForkBurnAndZeroJoin.signW16WithSecret(pkSeed, pkRoot, authPath(leafIdx), leafIdx, msg, r12, (c: Int) => skElem(leafIdx, c))
  }
  final case class JTx(
      ins: IndexedSeq[ErgoBox],
      outs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      outIdxOf: Array[Int],
      sigs: IndexedSeq[ZeroForkBurnAndZeroJoin.W16Sig],
      ps: IndexedSeq[Participant]
  )

  /**
    * Oracle fixtures: exact serialized length and full transaction id of every transaction this suite rebuilds,
    * as recorded by the unmodified `ergo-6.0.8` node pipeline (`statefulValidity`) and replayed by `sigma-rust`.
    */
  val Oracle: Map[String, (Int, String)] = Map(
    "A_P0_unarmed_leaf1_slhdsa_rest_reclaim"                  -> ((9602, "c6025491b5818c9b0c39106be0071870794b324a1b324a1806928d8ecdbc6b8e")),
    "A_P1_arm_E_owner_100erg_bond_20erg"                      -> ((753, "2ce96f7890425f1586164fbd8e6231d7dcb909597715da1cdd950d3daf0086a6")),
    "A_P1_arm_T_owner_0.1erg_100k_tokens_bond_20erg"          -> ((786, "5de7f156d4371e60609b5a2ede1214cf451b1aab13ff266605aee628c7d11086")),
    "A_P1_arm_B_owner_5000erg_bond_eq_1pct_50erg"             -> ((755, "09a7c45cd2ff8064a27002624d56394cd38a763f6f386521c8d240df39cd5999")),
    "A_P1_arm_E2_griefer_garbage_C_permissionless"            -> ((753, "de45fb3bb71d147ac605896bb65b6aae0067225147ded11848525ac40e4fd4b3")),
    "A_P1_arm_T2_griefer_tokens_garbage_C"                    -> ((786, "6d1cfe6fc446cabe0eca9c0b766cba244c8ca00ce36f575070adcbee2badbb76")),
    "A_N01_arm_backdated_R5_eq_HEIGHT-1"                      -> ((753, "b5afa4af3faab536a9740976e69a5c90fbfa90c29fdf46be96389b36766f57ab")),
    "A_N02_arm_backdated_creationHeight_HEIGHT-1"             -> ((753, "a7ca8081b77f783f0b95eb5441c0403a997583a9c5c668ae87d59328bc3427b5")),
    "A_N03_arm_future_R5_eq_HEIGHT+1"                         -> ((753, "5b19dcfa753d71e69dc307acf1e27d6bb4c93e37d48f3dbe4c53f388a49c356b")),
    "A_N04_arm_token_vault_bond_20erg_minus_1"                -> ((786, "ff1132dbc7a6576695e2572658af0f1f781c76853729afe08fb45df3aca390bd")),
    "A_N05_arm_5000erg_bond_1pct_minus_1_above_floor"         -> ((755, "658a924bb5aa8b2dd3c649d7d29c46c70f8b5b771c02c8c327602b55efba4d09")),
    "A_N06_arm_drops_vault_tokens"                            -> ((750, "17ac87744f48516a3e90ba299ea60785c2ddde4614a8c91b11632deda2c287b8")),
    "A_N07_arm_R7_understates_principal"                      -> ((753, "0f24d8936aac883c95d3175f19f37ceee359904a19b55e074276bc6f9799f0cc")),
    "A_N08_arm_output_not_V_armed"                            -> ((651, "160f023dedd6cb50a275e10c9d7683d511016e6d3ab746b463a3dd64e937a4cf")),
    "A_N09_arm_R4_31_bytes"                                   -> ((752, "cf4f7407c2a3b5835d06b25dc2b51d87bebc2ff67b8b5e9387989310d6a1299a")),
    "A_N10_arm_two_same_address_vaults_merge_theft"           -> ((1173, "c60dd2b272d1d6603f0176ad9254c029de9c5caf292bc07276500c6eceaaec3f")),
    "A_P2_reveal_E_32B_s_at_R5+30"                            -> ((883, "6f904aac41654824cd51c1cb2a15ace9a530267947c6ccaaa45bd2732bf6fda9")),
    "A_P2_reveal_T_tokens_at_R5+2159_last_block"              -> ((917, "6a3e2d75348285d0b6fbe298444f2a3ea2911707fcbacfb8815261b13054e101")),
    "A_P2_reveal_committed_fee_eq_maxFee"                     -> ((884, "d0ffc219348354c98a6b1e0d7db987bdea2905e8ef9e1789624c1a655dced4ff")),
    "A_N11_reveal_at_R5+29_too_early"                         -> ((883, "6f904aac41654824cd51c1cb2a15ace9a530267947c6ccaaa45bd2732bf6fda9")),
    "A_N12_reveal_at_R5+2160_expired"                         -> ((883, "6f904aac41654824cd51c1cb2a15ace9a530267947c6ccaaa45bd2732bf6fda9")),
    "A_N13_reveal_wrong_s_bitflip"                            -> ((883, "3da9371fb9aa6335a43654fc9364e15e04ab7f4ace268c1b039f5dd79be0ea88")),
    "A_N14_reveal_mempool_payout_redirected"                  -> ((781, "bbb56192bf91c16843049a703890c0d6c594f791714ae3da1b0d2e992b452641")),
    "A_N15_reveal_mempool_payout_skim_1nanoerg_to_fee"        -> ((883, "226a4f9132803a583ed11dd100efbf4bd94c5bb2e8a9fa8ac3b0e4f76bbf7c78")),
    "A_N16_reveal_mempool_bond_refund_redirected"             -> ((883, "571d9203abe262fedf3d3953ca3794ef3adb590e2d7fef277ee338676d34ada0")),
    "A_N17_reveal_mempool_injected_output_structurally_valid" -> ((927, "338cd82046631ddfdd71fb4347a00e888aa6239f4e3f52c60fb567815184b0cb")),
    "A_N18_reveal_committed_bond_refund_not_R6"               -> ((883, "378bdc26dea28ca19f5a681ea2d859275292a8e93eb69a039c293646dea22e45")),
    "A_N19_reveal_committed_bond_amount_minus_1"              -> ((883, "ff02f348acf928b70e8052a58c992a908129547d0cb6fb3af48aac4540bd7a5f")),
    "A_N20_reveal_committed_fee_output_not_canonical"         -> ((814, "b68695fa8d6ce3a0003a5a1ae324ca56411b44004dde54a46be3aecf891af4ae")),
    "A_N21_reveal_committed_fee_maxFee_plus_1"                -> ((884, "3f3b7800097e1fe7867c7913aa4533d3603283f4c38d82da35c6d4a4e10f5763")),
    "A_N22_reveal_committed_only_2_outputs_bond_swallowed"    -> ((837, "4465490d98a837f0ed67b0c933c84a9605945fa1ee225085e897c0401bc73b0d")),
    "A_N23_reveal_on_griefer_armed_box_owner_s"               -> ((883, "9df182195f4453e50eade04e69c886f8212ccc9fbe50596480074c627d390cc2")),
    "A_P3_burn_E2_at_R5+2160_bond_slashed_into_vault"         -> ((728, "ad7a77bac610940ffd50561b519f6b1f9a23302d59aed960b47272a475a63c7b")),
    "A_P3_burn_T2_tokens_at_R5+2160"                          -> ((763, "b38e36a453b1c8865d700123ab006a338191c027f7f64554f230ceebc8010ea8")),
    "A_P3_burn_E2_haircut_eq_maxFee"                          -> ((729, "c4b6c9cac8ad69f4377ac6785705e15aaf142c46ae7519882397bc07a0bd04e7")),
    "A_P5_V_slhdsa_only_64B_stub_spend_after_burn"            -> ((9564, "5459dcf4a0b5a3d20983273269f5a37cf8fb520939642d5f1bfd769d8fa06713")),
    "A_N24_burn_at_R5+2159_too_early"                         -> ((728, "416bd3d6e31f8feddd37bbf76fee9b1cc866f502bd0a92142b5f1b83fd081373")),
    "A_N25_burn_keeps_V_unarmed_instead_of_V_slhdsa_only"     -> ((802, "0096421e898026b59be86a65c2791ff8f9e8984b9d68bed3766b86e044e2ae53")),
    "A_N26_burn_skims_bond_to_attacker"                       -> ((774, "c3774eac3ac9c8161fc89ca2fe75cb7bd73726f79ee9382e7d482ec73e311eb5")),
    "A_N27_burn_drops_tokens"                                 -> ((727, "585b4487c1af0415211ba6a3d04ac8fdb61318d6ca7630b441974b8eadc4d799")),
    "A_N28_burn_haircut_maxFee_plus_1"                        -> ((729, "5b290de34c7b9fb0c71ba56a47bcbfea8e7939afecd46d54ccc415110c8b61e9")),
    "A_N29_burn_two_armed_boxes_merge_theft"                  -> ((1311, "4cfbcf2c7222949f08f390def9ab9306a5f32cc547bee3f59dce01c19973070d")),
    "A_P4_armed_leaf1_slhdsa_immediate_reclaim_E2"            -> ((9602, "864a22819639ebceb3173d4de39d5205e790c59f1072a157275b03791482bd25")),
    "A_N30_armed_leaf1_slhdsa_sig_bitflip"                    -> ((9602, "77ce0d2fc915690cb50f885dd46fee6fd133b3fdc184462b2d9ca8af6eb2cfd9")),
    "A_N31_armed_leaf1_slhdsa_outputs_redirected"             -> ((9500, "952bbd290229763d8243889a7d9399ae3746ef407873087a1e960f99aff2907b")),
    "A_I_P1_arm_inline_armed_owner"                           -> ((2624, "2f27da0b25324805f35381702a827a3f9da68bf2c0d2fe5125e4f3bbf4aec256")),
    "A_I_N1_arm_inline_backdated_R5"                          -> ((2624, "c486c9bdf5fd974a05f4f10eb4275d3cf48f5846b696b06dafad0509e0c19f71")),
    "A_I_P2_reveal_inline_s_only_32B_at_R5+30"                -> ((381, "2d810bb4b0fbce51c021f1e1d3773cde63b1c5a6236edd17f36891b92c1246a6")),
    "A_I_N2_reveal_inline_wrong_s"                            -> ((381, "6871d37e893c65183c06a4fb98cc3f4a48ddc0fdf1cb27314ab3dc2ae8f17247")),
    "A_I_N3_reveal_inline_mempool_bond_redirected"            -> ((381, "70251af7831c1ef66238ddf67b141f34a14567ecbb720cd5e5cf38a60fdb6fae")),
    "A_I_N4_reveal_inline_at_R5+2160_expired"                 -> ((381, "2d810bb4b0fbce51c021f1e1d3773cde63b1c5a6236edd17f36891b92c1246a6")),
    "A_I_P3_burn_inline_at_R5+2160"                           -> ((226, "cd1fd3e3d9d1ed8d2d62c23f688d3f84b7eb060886f82cb0c8e12703f79a029f")),
    "A_I_N5_burn_inline_at_R5+2159"                           -> ((226, "05f3361bf533884e22be04783019507d5510270fcab9bd3cf683115b9be9bfb9")),
    "A_I_P4_inline_armed_slhdsa_reclaim"                      -> ((8160, "739bbbe8a19156c0c0d04ce949228aa4179e1c2a470684788764f9d4667eec85")),
    "A_I_N6_inline_armed_slhdsa_bitflip"                      -> ((8160, "32c2f01b68d0208c4909c78047f74d58cfb53f84dc0e90dbd3ba9281a469d5ae")),
    "B_J1_P_k8_full_outputs_hash"                             -> ((6374, "a089322f736828a43f8ccd353e4397e3d88bedc6935ded5fc5ef4d346313514b")),
    "B_J1_sweep_k16"                                          -> ((12630, "f0d56c2b727afdfa8b18fecbd9f97b9e866ad16b7ba0ca005a5eb0358b88338e")),
    "B_J1_N2_altered_output_value_denom_minus_1"              -> ((6374, "e02931c93766db249133d182f7d3622702e44100ebf9db8b6b4efbfb14cdcdc1")),
    "B_J1_N3_output_redirected_same_length_stub"              -> ((6374, "0a54aff1a930f66e836ee2e483f0b0cb5680c09316730e36cb5c3345e9de837d")),
    "B_J1_N4_wotsc_chain_bitflip"                             -> ((6374, "19cca5a495a37d05164ede34551def80b7ebb3df5e5577f054904e8f4bece635")),
    "B_J1_N5_auth_path_bitflip_node3"                         -> ((6374, "254c846f85f6d3353e8645fdb2717366a053cf2440dc6914105f8e3abbf18f36")),
    "B_J1_N6_wrong_leafIdx_9"                                 -> ((6374, "829024eea419fd70ef46a6472e3970c4932dfc5fdc7aeac585fd87f13cd8f50a")),
    "B_J1_N7_two_denom_outputs_swapped"                       -> ((6374, "fd1cbc01829ff1a1726102df526c79a15c73a275db7d4857f77ca9ff7bfcbb2b")),
    "B_J1_N8_injected_output_from_fee"                        -> ((6418, "759e9ecf64a872f077dbf5f5025a212c64b61517b18efa648695ae7c549b54c8")),
    "B_J2_P_k8_equal_denom_count"                             -> ((6790, "3644b27abace6983d5374db454565883be3c006534aae7c5db8973fea5f2e6dd")),
    "B_J2_sweep_k16"                                          -> ((13462, "24c4362618475d128e2e6472ba897406ba922500466ef9afcd33fd5ccb177afb")),
    "B_J2_sweep_k32"                                          -> ((26806, "0ae9270a272498f1f9e2b713637e7f8f8af73e299c38114511ea96640aa78861")),
    "B_J2_N1_anonymity_stripping_7_of_kMin_8"                 -> ((5956, "c0f1053d1d485f6d1652abf9152c9c392d3c4e40169e5dea87d9ec76c190147d")),
    "B_J2_P_control_7_inputs_kMin_7"                          -> ((5956, "b8fc80cce91e44145c50b675d4d2d0e6fb2181656f3ec6b78b6a97c493ea0bfb")),
    "B_J2_N2_altered_own_output_value_denom_minus_1"          -> ((6790, "183d73a50414c766ccb6765f91af2100fef161f0c87266abd6bd7b77cc0f5ae5")),
    "B_J2_N3a_own_output_redirected_same_length_stub"         -> ((6790, "f9c10cca3cb51672de01620de0560695966c7c4065797ae1610c7cb3a7dd3953")),
    "B_J2_N3b_redirected_and_var2_myOutHash_replaced"         -> ((6790, "ac43f599cd4a060cb9c5acd5d8602749949754dcbe9c579c34265f4f0d2e3483")),
    "B_J2_N4a_wotsc_chain_bitflip"                            -> ((6790, "1f12014ffc78831f00f9b5b7f45d924799ba30e15c853ccbea6455a965ea4e1a")),
    "B_J2_N4b_wotsc_ctr_bitflip"                              -> ((6790, "b517f256a8010e7ecd42987a6fff6f90ec22c47afed07ac309dfcab75d89bfbe")),
    "B_J2_N5_auth_path_bitflip_node0"                         -> ((6790, "518742854ce59858d426b355c59e39f12e7a5cbddd85647510693bcd4ac895f7")),
    "B_J2_N6a_wrong_leafIdx_9_signed_8"                       -> ((6790, "ea299d50cc8461eb4c089a9fffce9531173e0cc44785010ea14ee22f2d6ab1e3")),
    "B_J2_N6b_leafIdx_16_out_of_range"                        -> ((6790, "5af2fbaa72159931cbb79fab3e2f32a40b67c27fdcb86e904c23c2d0f9f9f523")),
    "B_J2_N7_var4_kMin_forged_7_signed_8"                     -> ((6790, "00571e92a23e1f49c0d405f2a4240659c570ce78fcec32dcac470179aabb3d66")),
    "B_J2_N8_var1_points_to_other_participant_output"         -> ((6790, "e303a15570ee161e5c634fd98bc25cef800b7136393b1e30d4207b9c7b62f194"))
  )

  /** Exact serialized length and Blake2b-256 of every promoted ErgoTree / leaf AST under `ergo-6.0.8`. */
  val TreeParity: Seq[(String, Int, String)] = Seq(
    ("CanonicalMinerFee", 105, "e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375"),
    ("SlhLeafVariantC", 1400, "3182142705236e5ee2cd262526b62a4c8be414b4e657764b6d5a8acb1750ca74"),
    ("E.ArmLeaf", 297, "99e3d549dba03ef89a09bdc5fa61b03093fe54d1af65ae42339e0adf13775403"),
    ("E.ArmedLeaf", 460, "e276bc5267167d9fc52cf65b7f7afa4fd5ed9143aa63fe09927326d10510570a"),
    ("E.V_unarmed", 138, "65c6bbd9be047e9cb12c8aa9a34e6479f424037b20a86ee4311f2020352b5d4d"),
    ("E.V_armed", 138, "834e8a7fe66cded4a914086d5868d9f5f97b17ad5756ec5eb04fa4070a121ed0"),
    ("E.V_slhdsa_only", 64, "7782c32ba9f8693a32fa7c59180dc90fcbf78408bc35fc101db8d8a27031c3c5"),
    ("T.ArmLeaf", 297, "c08d70ba486cfd9e749f4005949e74f969328861c85e74950b3aea9fb75d0583"),
    ("T.ArmedLeaf", 460, "6af7c3de80870dd5bb047d9af725056500f74864e87ad470d161786be68c8ab8"),
    ("T.V_unarmed", 138, "a97ca0a29d3c9cc030727d4d82e43f85df1d174e46830b3bfcb7e53fe5e5057c"),
    ("T.V_armed", 138, "81e6e95a982d534ee0884dedca440121b56d8c6c82105e74ab45541edd49b5bc"),
    ("B.ArmLeaf", 297, "b78e4a45c6e9a168e3bcd5d3cf9bc8116f8525d0cc1d2debde2236ae76749baf"),
    ("B.ArmedLeaf", 460, "93c9aeb8e3a2969eaa20fece9ec2a4c9a30df2a4878422190b993520f4a678ba"),
    ("B.V_unarmed", 138, "19f832d5863a0adbe52984da0d02f3921750b5671de9d1561760e2ee609b049e"),
    ("B.V_armed", 138, "c6cdce1f34a5bd52bcf8605dc3309317446f057acca32a4b721ea9ffea88bb5f"),
    ("I.ArmLeafHashed", 191, "5b950d94bc10fa477ef9cdc4d3cd13782f4c1f0eadbb314e7a1c8d9f2e2ace43"),
    ("I.V_unarmed", 138, "9ce3f52f5176a928bbd971c1fa8f65c96cb26845a59180a1615e57c1f3de44cf"),
    ("I.V_armed_inline", 2115, "e8fd5c8a45e1d7a9f9129ce918b4a3d8564ab03c9e824e2f16e7276a5341b66d"),
    ("J1.template", 841, "1268679e6744f29080049b24f1b84e50a605bce972b59c50d2dbddcad735d94d"),
    ("J2.template", 998, "290eefbbe9e3b8916dd9410a94186d509d67fb9f561301231859bd37edc3c559"),
    ("Stub.template", 138, "a9f424fdf99d10425607811730ab0eadc45eeb9daeefb32cd13b9b39f4b111a0"),
    ("p0.pk", 32, "0e28665b805fba77e00c7758d9561fae712a7e7f767e12eaaae88279a68fbe0f"),
    ("p0.J1", 841, "6335651b828ecf7dde0b790063e7c1764bacabb7698140dc5872b83978b99bf1"),
    ("p0.J2", 998, "d1a1d356f38fdff5eaad762d0308d6c5317479ecbea0dd1ba9bda3f1cd98f704"),
    ("p0.out", 138, "d3b6e8e583c896ccf9089ec718b5e89b21969d5c4bc3c775abdd4000d62895cb"),
    ("p31.pk", 32, "6ec507783fd04901e7bb780d49bd8aa7cf895a0440788d706f94e033e57b70ba"),
    ("p31.J1", 841, "42e029cbe3d00da3f33e2f6138f5a5389f41d7c9c4f1d0634ffd4386e3aae23e"),
    ("p31.J2", 998, "f0f47b7c92af6bd9fd45f737c3ff5fa994067684a48590d5842c1899e96fb642"),
    ("p31.out", 138, "de59f2e1e124d3be3e647bade58162b53e96a9c9b1b289e4fd7b8799f4049878")
  )
}

/**
  * Burn-On-Expire bonded commit-reveal vault and PQ-ZeroJoin (`W_16shot` J1 / J2) under `sigma-state`
  * (Sigma v6 / `ErgoTree v3`). Every rebuilt transaction is pinned to the exact serialized length and
  * full transaction id that the unmodified `ergo-6.0.8` node pipeline recorded, so the promoted contracts,
  * box layouts, commitments and witnesses are byte-identical to the node-validated evidence.
  */
class ZeroForkBurnAndZeroJoinSpec extends AnyFunSuite {
  import ZeroForkBurnAndZeroJoin._
  import ZeroForkBurnAndZeroJoinSpec._
  import ZeroForkShrincsVaults.{Blake2bFamily, DomainSlhFall, FullXmssTree, SlhDsaEngine, WotsLen1, detBytes, int4, slhFallbackAst, spendDigest}

  private val H         = 1934400
  private val CreateH   = H - 100
  private val FeeVal    = 1100000L
  private val CostLimit = 8001091L

  private val feeTree  = ErgoTreePredef.feeProposition(720)
  private val feeBytes = feeTree.bytes

  private def hex(a: Array[Byte]): String = Base16.encode(a)
  private def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)
  private def bytesC(a: Array[Byte]): EvaluatedValue[SType] = ByteArrayConstant(a).asInstanceOf[EvaluatedValue[SType]]
  private def boolC(x: Boolean): EvaluatedValue[SType]     = BooleanConstant(x).asInstanceOf[EvaluatedValue[SType]]
  private def intC(x: Int): EvaluatedValue[SType]          = IntConstant(x).asInstanceOf[EvaluatedValue[SType]]
  private def longC(x: Long): EvaluatedValue[SType]        = LongConstant(x).asInstanceOf[EvaluatedValue[SType]]
  private def ext(kv: (Int, EvaluatedValue[SType])*): ContextExtension =
    ContextExtension(kv.map { case (k, v) => k.toByte -> v }.toMap)
  private val emptyExt: ContextExtension = ContextExtension.empty

  private def flipBit(a: Array[Byte], byteIdx: Int, bitMask: Int = 1): Array[Byte] = {
    val c = a.clone()
    c(byteIdx) = (c(byteIdx) ^ bitMask).toByte
    c
  }

  private def makeBox(
      value: Long,
      tree: ErgoTree,
      created: Int,
      label: String,
      tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBox = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs).toBox(bytesToId(Blake2b256.hash(ascii(label))), 0.toShort)
  }

  private def makeCand(
      value: Long,
      tree: ErgoTree,
      created: Int,
      tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBoxCandidate = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs)
  }

  private def feeCand(v: Long, h: Int): ErgoBoxCandidate = new ErgoBoxCandidate(v, feeTree, h)

  private def preHeader(h: Int): CPreHeader = CPreHeader(
    version = 4.toByte,
    parentId = Colls.fromArray(new Array[Byte](32)),
    timestamp = 1796801771591L,
    nBits = 104407069L,
    height = h,
    minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
    votes = Colls.fromArray(Array[Byte](0, 0, 0))
  )

  private def evalTx(
      id: String,
      inputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      height: Int
  ): TxRun = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
    require(inputs.size == exts.size)
    val utx      = new UnsignedErgoLikeTransaction(inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) }, IndexedSeq.empty, outputs)
    val proofs   = exts.map(e => ProverResult(Array.emptyByteArray, e))
    val stx      = utx.toSigned(proofs)
    val wireLen  = ErgoLikeTransactionSerializer.toBytes(stx).length
    val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
    val outcomes = inputs.indices.map { i =>
      val ctx = new ErgoLikeContext(
        AvlTreeData.dummy,
        Colls.emptyColl[Header],
        preHeader(height),
        IndexedSeq.empty,
        inputs,
        stx,
        i,
        exts(i),
        org.ergoplatform.validation.ValidationRules.currentSettings,
        CostLimit,
        0L,
        VersionContext.V6SoftForkVersion
      )
      Try(verifier.verify(inputs(i).ergoTree, ctx, proofs(i), stx.messageToSign).get) match {
        case Success((ok, _)) => InputOutcome(ok, None)
        case Failure(ex)      => InputOutcome(ok = false, Some(ex))
      }
    }
    TxRun(id, outcomes.forall(_.ok), outcomes, wireLen, stx)
  }

  private def conserved(ins: IndexedSeq[ErgoBox], outs: IndexedSeq[ErgoBoxCandidate]): Boolean = {
    def tokenSums(bs: Seq[ErgoBoxCandidate]): Map[String, Long] =
      bs.flatMap(_.additionalTokens.toArray.toSeq.map { case (tid, amt) => (hex(tid.toArray), amt) })
        .groupBy(_._1).map { case (k, v) => k -> v.map(_._2).sum }
    ins.map(_.value).sum == outs.map(_.value).sum && tokenSums(ins) == tokenSums(outs)
  }

  /** Evaluates one oracle-pinned transaction and asserts outcome, exact wire length and full transaction id. */
  private def run(
      id: String,
      ins: IndexedSeq[ErgoBox],
      outs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      expect: Boolean,
      height: Int = H
  ): TxRun = {
    val r = evalTx(id, ins, outs, exts, height)
    val (len, txId) = Oracle.getOrElse(id, fail(s"$id has no oracle fixture"))
    assert(r.accepted == expect, s"$id: expected accept=$expect, outcomes=${r.outcomes}")
    assert(r.wireBytes == len, s"$id: wire ${r.wireBytes} B != oracle $len B")
    assert(r.tx.id == txId, s"$id: txId ${r.tx.id} != oracle $txId")
    if (expect) assert(conserved(ins, outs), s"$id: ERG or token conservation violated")
    r
  }

  // ===============================================================================================
  // Construction A fixtures (labels, keys and amounts identical to the node-validated evidence)
  // ===============================================================================================

  private val Harm       = H
  private val tokenId    = detBytes("wave4b/mock-token-id", 32)
  private val PrincipalE = 100L * Erg
  private val PrincipalT = Erg / 10
  private val PrincipalB = 5000L * Erg
  private val tokensT    = Seq(tokenId -> 100000L)

  private lazy val slhKp   = SlhDsaEngine.keygen("wave4b-slh-owner")
  private lazy val slhLeaf = slhFallbackAst(slhKp.pkBytes, DomainSlhFall)
  private def secretOf(label: String): Array[Byte] = detBytes(s"$label/secret-s", 32)
  private lazy val vE = buildBurnVault(secretOf("wave4b/vault-E"), slhLeaf, feeBytes)
  private lazy val vT = buildBurnVault(secretOf("wave4b/vault-T"), slhLeaf, feeBytes)
  private lazy val vB = buildBurnVault(secretOf("wave4b/vault-B"), slhLeaf, feeBytes)
  private lazy val vI = buildInlineBurnVault(secretOf("wave4b/vault-I"), slhKp.pkBytes, slhLeaf, feeBytes)

  private lazy val trueTree      = ZeroForkShrincsVaults.compileV6("{ sigmaProp(true) }")._1
  private val bonderTree         = ErgoTree.fromSigmaBoolean(DLogProverInput(BigInteger.valueOf(31337L)).publicImage)
  private val attackerTree       = ErgoTree.fromSigmaBoolean(DLogProverInput(BigInteger.valueOf(99999999L)).publicImage)
  private lazy val ownerDestTree = stubTree(detBytes("wave4b/owner-dest-root", 32))._1
  private lazy val payoutTree    = stubTree(detBytes("wave4b/payout-root", 32))._1
  private lazy val attackerStub  = stubTree(detBytes("wave4b/attacker-root", 32))._1
  private val bonderHash         = Blake2b256.hash(bonderTree.bytes)
  private val attackerHash       = Blake2b256.hash(attackerTree.bytes)
  private val bondE = minBondFor(PrincipalE)
  private val bondT = minBondFor(PrincipalT)
  private val bondB = minBondFor(PrincipalB)
  private val garbageC = detBytes("wave4b/griefer-garbage-commitment", 32)

  private def armRegs(c: Array[Byte], r5: Int, bondH: Array[Byte], r7: Long): Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] =
    Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](
      R4 -> ByteArrayConstant(c), R5 -> IntConstant(r5), R6 -> ByteArrayConstant(bondH), R7 -> LongConstant(r7))

  private def armExt(v: BurnVault): ContextExtension = ext(7 -> bytesC(v.armLeafAst), 8 -> bytesC(v.unarmed.leaf1Hash), 9 -> boolC(false))
  private def unarmedSlhExt(v: BurnVault, sig: Array[Byte]): ContextExtension =
    ext(1 -> bytesC(sig), 7 -> bytesC(v.slhLeafAst), 8 -> bytesC(v.unarmed.leaf0Hash), 9 -> boolC(true))
  private def revealExt(v: BurnVault, s: Array[Byte]): ContextExtension =
    ext(0 -> bytesC(s), 7 -> bytesC(v.armedLeafAst), 8 -> bytesC(v.armed.leaf1Hash), 9 -> boolC(false))
  private def burnExt(v: BurnVault): ContextExtension = ext(7 -> bytesC(v.armedLeafAst), 8 -> bytesC(v.armed.leaf1Hash), 9 -> boolC(false))
  private def armedSlhExt(v: BurnVault, sig: Array[Byte]): ContextExtension =
    ext(1 -> bytesC(sig), 7 -> bytesC(v.slhLeafAst), 8 -> bytesC(v.armed.leaf0Hash), 9 -> boolC(true))
  private def slhOnlyExt(v: BurnVault, sig: Array[Byte]): ContextExtension = ext(1 -> bytesC(sig), 7 -> bytesC(v.slhLeafAst))
  private def slhSign(box: ErgoBox, outs: IndexedSeq[ErgoBoxCandidate]): Array[Byte] =
    slhKp.sign(spendDigest(DomainSlhFall, 0.toByte, box, IndexedSeq(box), IndexedSeq.empty, outs))

  private def armedCand(v: BurnVault, value: Long, tokens: Seq[(Array[Byte], Long)], c: Array[Byte], r5: Int, bondH: Array[Byte], r7: Long,
                        created: Int = Harm, tree: Option[ErgoTree] = None): ErgoBoxCandidate =
    makeCand(value, tree.getOrElse(v.armed.tree), created, tokens, armRegs(c, r5, bondH, r7))

  /** Phase 1 transaction: vault (+ optional extra inputs) + an always-true funding input standing in for the bonder. */
  private def armRun(id: String, ae: ContextExtension, vault: ErgoBox, armedOut: ErgoBoxCandidate, expect: Boolean,
                     extraIns: IndexedSeq[(ErgoBox, ContextExtension)] = IndexedSeq.empty,
                     extraOuts: IndexedSeq[ErgoBoxCandidate] = IndexedSeq.empty, pinned: Boolean = true): TxRun = {
    val outs    = (IndexedSeq(armedOut) ++ extraOuts) :+ feeCand(FeeVal, Harm)
    val fundVal = outs.map(_.value).sum - vault.value - extraIns.map(_._1.value).sum
    val fund    = makeBox(fundVal, trueTree, CreateH, s"A/fund/$id")
    val ins     = (IndexedSeq(vault) ++ extraIns.map(_._1)) :+ fund
    val exts    = (IndexedSeq(ae) ++ extraIns.map(_._2)) :+ emptyExt
    if (pinned) run(id, ins, outs, exts, expect, Harm) else evalTx(id, ins, outs, exts, Harm)
  }

  private def revealOuts(principal: Long, tokens: Seq[(Array[Byte], Long)], bond: Long, payTree: ErgoTree = payoutTree,
                         bondTree: ErgoTree = bonderTree, fee: Long = FeeVal, feeT: ErgoTree = feeTree): IndexedSeq[ErgoBoxCandidate] =
    IndexedSeq(makeCand(principal, payTree, Harm, tokens), makeCand(bond - fee, bondTree, Harm), makeCand(fee, feeT, Harm))

  /** Arms a fresh vault box through an unpinned Phase 1 transaction with `C` committed over `outs`. */
  private def armedWith(label: String, v: BurnVault, principal: Long, tokens: Seq[(Array[Byte], Long)], bond: Long, c: Array[Byte],
                        bondH: Array[Byte] = bonderHash): ErgoBox = {
    val vb = makeBox(principal, v.unarmed.tree, CreateH, s"A/vault/$label", tokens)
    val r  = armRun(s"setup-arm-$label", armExt(v), vb, armedCand(v, principal + bond, tokens, c, Harm, bondH, principal), expect = true, pinned = false)
    assert(r.accepted, s"setup arm $label failed: ${r.outcomes}")
    r.tx.outputs(0)
  }

  private lazy val vaultE  = makeBox(PrincipalE, vE.unarmed.tree, CreateH, "A/vault-E")
  private lazy val vaultE2 = makeBox(PrincipalE, vE.unarmed.tree, CreateH, "A/vault-E2")
  private lazy val vaultEd = makeBox(PrincipalE, vE.unarmed.tree, CreateH, "A/vault-E-dup")
  private lazy val vaultT  = makeBox(PrincipalT, vT.unarmed.tree, CreateH, "A/vault-T", tokensT)
  private lazy val vaultT2 = makeBox(PrincipalT, vT.unarmed.tree, CreateH, "A/vault-T2", tokensT)
  private lazy val vaultB  = makeBox(PrincipalB, vB.unarmed.tree, CreateH, "A/vault-B")

  private lazy val revOutsE = revealOuts(PrincipalE, Seq.empty, bondE)
  private lazy val cE       = commitC(vE.s, revOutsE)
  private lazy val revOutsT = revealOuts(PrincipalT, tokensT, bondT)
  private lazy val cT       = commitC(vT.s, revOutsT)
  private lazy val cB       = commitC(vB.s, revealOuts(PrincipalB, Seq.empty, bondB))

  private lazy val armedE: ErgoBox = armRun("A_P1_arm_E_owner_100erg_bond_20erg", armExt(vE), vaultE,
    armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm, bonderHash, PrincipalE), expect = true).tx.outputs(0)
  private lazy val armedT: ErgoBox = armRun("A_P1_arm_T_owner_0.1erg_100k_tokens_bond_20erg", armExt(vT), vaultT,
    armedCand(vT, PrincipalT + bondT, tokensT, cT, Harm, bonderHash, PrincipalT), expect = true).tx.outputs(0)
  private lazy val armedE2: ErgoBox = armRun("A_P1_arm_E2_griefer_garbage_C_permissionless", armExt(vE), vaultE2,
    armedCand(vE, PrincipalE + bondE, Seq.empty, garbageC, Harm, attackerHash, PrincipalE), expect = true).tx.outputs(0)
  private lazy val armedT2: ErgoBox = armRun("A_P1_arm_T2_griefer_tokens_garbage_C", armExt(vT), vaultT2,
    armedCand(vT, PrincipalT + bondT, tokensT, garbageC, Harm, attackerHash, PrincipalT), expect = true).tx.outputs(0)

  private val hRev = Harm + KMature
  private val hB   = Harm + TExpire
  private val h4   = Harm + 1

  private def burnOuts(box: ErgoBox, v: BurnVault, h: Int, tokens: Seq[(Array[Byte], Long)], fee: Long = FeeVal,
                       tree: Option[ErgoTree] = None): IndexedSeq[ErgoBoxCandidate] =
    IndexedSeq(makeCand(box.value - fee, tree.getOrElse(v.slhOnlyTree), h, tokens), feeCand(fee, h))

  private lazy val outs4 = IndexedSeq(makeCand(armedE2.value - FeeVal, ownerDestTree, h4), feeCand(FeeVal, h4))
  private lazy val sig4  = slhSign(armedE2, outs4)

  // ===============================================================================================
  // 1. Exact tree parity
  // ===============================================================================================

  test("1. promoted ErgoTrees and leaf ASTs match the ergo-6.0.8 evidence byte length and Blake2b-256") {
    val p0  = new EvidenceW16Tree(detBytes("zj/p0/pkSeed", 16), detBytes("zj/p0/skSeed", 16))
    val p31 = new EvidenceW16Tree(detBytes("zj/p31/pkSeed", 16), detBytes("zj/p31/skSeed", 16))
    val actual: Map[String, Array[Byte]] = Map(
      "CanonicalMinerFee" -> feeBytes,
      "SlhLeafVariantC"   -> slhLeaf,
      "E.ArmLeaf"         -> vE.armLeafAst,
      "E.ArmedLeaf"       -> vE.armedLeafAst,
      "E.V_unarmed"       -> vE.unarmed.treeBytes,
      "E.V_armed"         -> vE.armed.treeBytes,
      "E.V_slhdsa_only"   -> vE.slhOnlyBytes,
      "T.ArmLeaf"         -> vT.armLeafAst,
      "T.ArmedLeaf"       -> vT.armedLeafAst,
      "T.V_unarmed"       -> vT.unarmed.treeBytes,
      "T.V_armed"         -> vT.armed.treeBytes,
      "B.ArmLeaf"         -> vB.armLeafAst,
      "B.ArmedLeaf"       -> vB.armedLeafAst,
      "B.V_unarmed"       -> vB.unarmed.treeBytes,
      "B.V_armed"         -> vB.armed.treeBytes,
      "I.ArmLeafHashed"   -> vI.armLeafAst,
      "I.V_unarmed"       -> vI.unarmed.treeBytes,
      "I.V_armed_inline"  -> vI.armedBytes,
      "J1.template"       -> j1TemplateBytes,
      "J2.template"       -> j2TemplateBytes,
      "Stub.template"     -> stubTemplateBytes,
      "p0.pk"             -> p0.pkBytes,
      "p0.J1"             -> zjTree(1, p0.pkBytes)._2,
      "p0.J2"             -> zjTree(2, p0.pkBytes)._2,
      "p0.out"            -> stubTree(detBytes("zj/p0/out-root", 32))._2,
      "p31.pk"            -> p31.pkBytes,
      "p31.J1"            -> zjTree(1, p31.pkBytes)._2,
      "p31.J2"            -> zjTree(2, p31.pkBytes)._2,
      "p31.out"           -> stubTree(detBytes("zj/p31/out-root", 32))._2
    )
    assert(actual.keySet == TreeParity.map(_._1).toSet)
    TreeParity.foreach { case (name, len, h) =>
      val b = actual(name)
      assert(b.length == len, s"$name: ${b.length} B != $len B")
      assert(hex(Blake2b256.hash(b)) == h, s"$name: Blake2b-256 mismatch")
    }
    // Shared V_slhdsa_only across vaults, compiled trees equal their parsed forms, per-participant trees differ only in pk.
    assert(Arrays.equals(vE.slhOnlyBytes, vT.slhOnlyBytes) && Arrays.equals(vE.slhOnlyBytes, vB.slhOnlyBytes))
    assert(Arrays.equals(vE.unarmed.tree.bytes, vE.unarmed.treeBytes) && Arrays.equals(vI.armedTree.bytes, vI.armedBytes))
    val diff = j1TemplateBytes.indices.count(i => j1TemplateBytes(i) != zjTree(1, p0.pkBytes)._2(i))
    assert(diff > 0 && diff <= 32)
    // Parameters and witness layout
    assert(KMature == 30 && TExpire == 2160 && MinBondFloor == 20L * Erg && MaxFeeA == 10000000L)
    assert(bondE == 20L * Erg && bondT == 20L * Erg && bondB == 50L * Erg)
    assert(W16WitBytes == W16SigBytes + W16PathBytes + 4 && W16PathBytes == W16Height * 16)
    // Fail-closed API guards
    assertThrows[IllegalArgumentException](buildBurnVault(new Array[Byte](31), slhLeaf, feeBytes))
    assertThrows[IllegalArgumentException](zjTree(3, p0.pkBytes))
    assertThrows[IllegalArgumentException](substitute(stubTemplateBytes, PkPlaceholder, PkPlaceholder))
    val wrongTree = new FullXmssTree(Blake2bFamily, WotsLen1, 3, detBytes("zj/bad/pkSeed", 16), detBytes("zj/bad/skSeed", 16))
    assertThrows[IllegalArgumentException](signW16(wrongTree, 0, new Array[Byte](32), new Array[Byte](12)))
    // R1A-I4: signW16 / grindW16 targetSum guard (must equal W16TargetSum = 320) and bounded counter exhaustion
    val okTree = new FullXmssTree(Blake2bFamily, WotsLen1, W16Height, detBytes("zj/r1a-i4/pkSeed", 16), detBytes("zj/r1a-i4/skSeed", 16))
    val okMsg  = detBytes("zj/r1a-i4/msg", 32)
    val okR12  = detBytes("zj/r1a-i4/r12", 12)
    for (badTarget <- Seq(240, 300, 160, 481, -1)) {
      assertThrows[IllegalArgumentException](grindW16(okTree.pkSeed, okTree.pkRoot, okMsg, okR12, badTarget))
      assertThrows[IllegalArgumentException](signW16(okTree, 0, okMsg, okR12, badTarget))
    }
    assertThrows[IllegalArgumentException](grindW16(okTree.pkSeed, okTree.pkRoot, okMsg, okR12, W16TargetSum, maxAttempts = 0))
    assertThrows[IllegalArgumentException](signW16(okTree, 0, okMsg, okR12, W16TargetSum, maxAttempts = 0))
    assertThrows[IllegalArgumentException](signW16(okTree, 0, okMsg, okR12, W16TargetSum, maxAttempts = -1))
    assertThrows[IllegalStateException](grindW16(okTree.pkSeed, okTree.pkRoot, okMsg, okR12, W16TargetSum, maxAttempts = 1))
    assertThrows[IllegalStateException](signW16(okTree, 0, okMsg, okR12, W16TargetSum, maxAttempts = 1))
  }

  // ===============================================================================================
  // 2. Construction A positive transitions P0..P5
  // ===============================================================================================

  test("2. Burn-On-Expire P0..P5 positive transitions (rest reclaim, arm, reveal, burn, armed reclaim, slhdsa-only spend)") {
    // P0: resting Leaf 1 SLH-DSA reclaim of V_unarmed
    val outs0 = IndexedSeq(makeCand(PrincipalE - FeeVal, ownerDestTree, Harm), feeCand(FeeVal, Harm))
    run("A_P0_unarmed_leaf1_slhdsa_rest_reclaim", IndexedSeq(vaultE), outs0, IndexedSeq(unarmedSlhExt(vE, slhSign(vaultE, outs0))), expect = true)

    // P1: owner arms (ERG, token, 5,000 ERG with 1% bond) and permissionless griefer arms
    assert(armedE.value == PrincipalE + bondE && armedT.value == PrincipalT + bondT)
    armRun("A_P1_arm_B_owner_5000erg_bond_eq_1pct_50erg", armExt(vB), vaultB,
      armedCand(vB, PrincipalB + bondB, Seq.empty, cB, Harm, bonderHash, PrincipalB), expect = true)
    assert(armedE2.value == PrincipalE + bondE && armedT2.additionalTokens.size == 1)

    // P2: reveal at armHeight + 30 (ERG) and at the last valid block armHeight + 2159 (token vault), fee == maxFee
    run("A_P2_reveal_E_32B_s_at_R5+30", IndexedSeq(armedE), revOutsE, IndexedSeq(revealExt(vE, vE.s)), expect = true, hRev)
    run("A_P2_reveal_T_tokens_at_R5+2159_last_block", IndexedSeq(armedT), revOutsT, IndexedSeq(revealExt(vT, vT.s)), expect = true, Harm + TExpire - 1)
    val outsFeeMax  = revealOuts(PrincipalE, Seq.empty, bondE, fee = MaxFeeA)
    val armedFeeMax = armedWith("feemax", vE, PrincipalE, Seq.empty, bondE, commitC(vE.s, outsFeeMax))
    run("A_P2_reveal_committed_fee_eq_maxFee", IndexedSeq(armedFeeMax), outsFeeMax, IndexedSeq(revealExt(vE, vE.s)), expect = true, hRev)

    // P3: permissionless burn-on-expire at armHeight + 2160 slashes B_grief into V_slhdsa_only
    val rBurnE2 = run("A_P3_burn_E2_at_R5+2160_bond_slashed_into_vault", IndexedSeq(armedE2), burnOuts(armedE2, vE, hB, Seq.empty),
      IndexedSeq(burnExt(vE)), expect = true, hB)
    run("A_P3_burn_T2_tokens_at_R5+2160", IndexedSeq(armedT2), burnOuts(armedT2, vT, hB, tokensT), IndexedSeq(burnExt(vT)), expect = true, hB)
    run("A_P3_burn_E2_haircut_eq_maxFee", IndexedSeq(armedE2), burnOuts(armedE2, vE, hB, Seq.empty, fee = MaxFeeA), IndexedSeq(burnExt(vE)), expect = true, hB)
    val slhOnlyBox = rBurnE2.tx.outputs(0)
    assert(slhOnlyBox.value == PrincipalE + bondE - FeeVal && Arrays.equals(slhOnlyBox.propositionBytes, vE.slhOnlyBytes))

    // P4: immediate Leaf 1 SLH-DSA reclaim while armed (owner defeats the griefer and keeps its bond)
    run("A_P4_armed_leaf1_slhdsa_immediate_reclaim_E2", IndexedSeq(armedE2), outs4, IndexedSeq(armedSlhExt(vE, sig4)), expect = true, h4)

    // P5: 64 B V_slhdsa_only stub spend after the burn
    val outs5 = IndexedSeq(makeCand(slhOnlyBox.value - FeeVal, ownerDestTree, hB + 1), feeCand(FeeVal, hB + 1))
    run("A_P5_V_slhdsa_only_64B_stub_spend_after_burn", IndexedSeq(slhOnlyBox), outs5, IndexedSeq(slhOnlyExt(vE, slhSign(slhOnlyBox, outs5))),
      expect = true, hB + 1)
  }

  // ===============================================================================================
  // 3. Construction A Phase 1 negatives
  // ===============================================================================================

  test("3. Burn-On-Expire arm negatives: backdated R5, underfunded bond, token drop, wrong script, merged two-vault double satisfaction") {
    def armNeg(id: String, v: BurnVault, vault: ErgoBox, out: ErgoBoxCandidate): Unit = { armRun(id, armExt(v), vault, out, expect = false); () }
    armNeg("A_N01_arm_backdated_R5_eq_HEIGHT-1", vE, vaultE, armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm - 1, bonderHash, PrincipalE))
    armNeg("A_N02_arm_backdated_creationHeight_HEIGHT-1", vE, vaultE,
      armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm, bonderHash, PrincipalE, created = Harm - 1))
    armNeg("A_N03_arm_future_R5_eq_HEIGHT+1", vE, vaultE, armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm + 1, bonderHash, PrincipalE))
    armNeg("A_N04_arm_token_vault_bond_20erg_minus_1", vT, vaultT, armedCand(vT, PrincipalT + bondT - 1, tokensT, cT, Harm, bonderHash, PrincipalT))
    armNeg("A_N05_arm_5000erg_bond_1pct_minus_1_above_floor", vB, vaultB, armedCand(vB, PrincipalB + bondB - 1, Seq.empty, cB, Harm, bonderHash, PrincipalB))
    armNeg("A_N06_arm_drops_vault_tokens", vT, vaultT, armedCand(vT, PrincipalT + bondT, Seq.empty, cT, Harm, bonderHash, PrincipalT))
    armNeg("A_N07_arm_R7_understates_principal", vE, vaultE, armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm, bonderHash, PrincipalE - bondE))
    armNeg("A_N08_arm_output_not_V_armed", vE, vaultE,
      armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm, bonderHash, PrincipalE, tree = Some(attackerTree)))
    armNeg("A_N09_arm_R4_31_bytes", vE, vaultE, armedCand(vE, PrincipalE + bondE, Seq.empty, cE.take(31), Harm, bonderHash, PrincipalE))
    val rMerge = armRun("A_N10_arm_two_same_address_vaults_merge_theft", armExt(vE), vaultE,
      armedCand(vE, PrincipalE + bondE, Seq.empty, cE, Harm, bonderHash, PrincipalE), expect = false,
      extraIns = IndexedSeq(vaultEd -> armExt(vE)), extraOuts = IndexedSeq(makeCand(PrincipalE, attackerTree, Harm)))
    // INPUTS(0).id == SELF.id: input 0 arms correctly; the second same-address vault cannot double-satisfy OUTPUTS(0).
    assert(rMerge.outcomes(0).ok, "merge isolation: input 0 must arm")
    assert(!rMerge.outcomes(1).ok && rMerge.outcomes(1).error.isEmpty, "merge isolation: input 1 must reduce cleanly to false")
  }

  // ===============================================================================================
  // 4. Construction A Phase 2 negatives
  // ===============================================================================================

  test("4. Burn-On-Expire reveal negatives: early/expired reveal, wrong s, tampered payout/bond/fee/extra output, griefer box") {
    run("A_N11_reveal_at_R5+29_too_early", IndexedSeq(armedE), revOutsE, IndexedSeq(revealExt(vE, vE.s)), expect = false, Harm + KMature - 1)
    run("A_N12_reveal_at_R5+2160_expired", IndexedSeq(armedE), revOutsE, IndexedSeq(revealExt(vE, vE.s)), expect = false, Harm + TExpire)
    run("A_N13_reveal_wrong_s_bitflip", IndexedSeq(armedE), revOutsE, IndexedSeq(revealExt(vE, flipBit(vE.s, 0))), expect = false, hRev)
    run("A_N14_reveal_mempool_payout_redirected", IndexedSeq(armedE), revOutsE.updated(0, makeCand(PrincipalE, attackerTree, Harm)),
      IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
    run("A_N15_reveal_mempool_payout_skim_1nanoerg_to_fee", IndexedSeq(armedE),
      IndexedSeq(makeCand(PrincipalE - 1, payoutTree, Harm), revOutsE(1), makeCand(FeeVal + 1, feeTree, Harm)),
      IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
    run("A_N16_reveal_mempool_bond_refund_redirected", IndexedSeq(armedE), revOutsE.updated(1, makeCand(bondE - FeeVal, attackerTree, Harm)),
      IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
    run("A_N17_reveal_mempool_injected_output_structurally_valid", IndexedSeq(armedE),
      IndexedSeq(makeCand(PrincipalE - 100000L, payoutTree, Harm), makeCand(100000L, attackerTree, Harm), revOutsE(1), revOutsE(2)),
      IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
    // Commitment-consistent but structurally invalid outputs isolate the bond / fee predicates.
    def committedNeg(id: String, label: String, outs: IndexedSeq[ErgoBoxCandidate]): Unit = {
      run(id, IndexedSeq(armedWith(label, vE, PrincipalE, Seq.empty, bondE, commitC(vE.s, outs))), outs, IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
      ()
    }
    committedNeg("A_N18_reveal_committed_bond_refund_not_R6", "r6", revealOuts(PrincipalE, Seq.empty, bondE, bondTree = attackerTree))
    committedNeg("A_N19_reveal_committed_bond_amount_minus_1", "amt",
      IndexedSeq(makeCand(PrincipalE + 1, payoutTree, Harm), makeCand(bondE - FeeVal - 1, bonderTree, Harm), makeCand(FeeVal, feeTree, Harm)))
    committedNeg("A_N20_reveal_committed_fee_output_not_canonical", "feeprop", revealOuts(PrincipalE, Seq.empty, bondE, feeT = attackerTree))
    committedNeg("A_N21_reveal_committed_fee_maxFee_plus_1", "feehi", revealOuts(PrincipalE, Seq.empty, bondE, fee = MaxFeeA + 1))
    committedNeg("A_N22_reveal_committed_only_2_outputs_bond_swallowed", "two",
      IndexedSeq(makeCand(PrincipalE + bondE - FeeVal, payoutTree, Harm), makeCand(FeeVal, feeTree, Harm)))
    run("A_N23_reveal_on_griefer_armed_box_owner_s", IndexedSeq(armedE2), revOutsE, IndexedSeq(revealExt(vE, vE.s)), expect = false, hRev)
  }

  // ===============================================================================================
  // 5. Construction A Phase 3 and armed-reclaim negatives
  // ===============================================================================================

  test("5. Burn-On-Expire burn negatives: early burn, wrong script, bond skim, token drop, haircut cap, merged boxes; armed SLH-DSA negatives") {
    run("A_N24_burn_at_R5+2159_too_early", IndexedSeq(armedE2), burnOuts(armedE2, vE, hB - 1, Seq.empty), IndexedSeq(burnExt(vE)), expect = false, hB - 1)
    run("A_N25_burn_keeps_V_unarmed_instead_of_V_slhdsa_only", IndexedSeq(armedE2), burnOuts(armedE2, vE, hB, Seq.empty, tree = Some(vE.unarmed.tree)),
      IndexedSeq(burnExt(vE)), expect = false, hB)
    run("A_N26_burn_skims_bond_to_attacker", IndexedSeq(armedE2),
      IndexedSeq(makeCand(PrincipalE, vE.slhOnlyTree, hB), makeCand(bondE - FeeVal, attackerTree, hB), feeCand(FeeVal, hB)),
      IndexedSeq(burnExt(vE)), expect = false, hB)
    run("A_N27_burn_drops_tokens", IndexedSeq(armedT2), burnOuts(armedT2, vT, hB, Seq.empty), IndexedSeq(burnExt(vT)), expect = false, hB)
    run("A_N28_burn_haircut_maxFee_plus_1", IndexedSeq(armedE2), burnOuts(armedE2, vE, hB, Seq.empty, fee = MaxFeeA + 1), IndexedSeq(burnExt(vE)),
      expect = false, hB)
    val armedE2b = armedWith("e2b", vE, PrincipalE, Seq.empty, bondE, garbageC, attackerHash)
    val rBurnMerge = run("A_N29_burn_two_armed_boxes_merge_theft", IndexedSeq(armedE2, armedE2b),
      IndexedSeq(makeCand(armedE2.value - FeeVal, vE.slhOnlyTree, hB), makeCand(armedE2b.value, attackerTree, hB), feeCand(FeeVal, hB)),
      IndexedSeq(burnExt(vE), burnExt(vE)), expect = false, hB)
    // Burn branch requires SELF == INPUTS(0): the second armed box cannot ride on the first box's V_slhdsa_only output.
    assert(rBurnMerge.outcomes(0).ok && !rBurnMerge.outcomes(1).ok && rBurnMerge.outcomes(1).error.isEmpty)

    run("A_N30_armed_leaf1_slhdsa_sig_bitflip", IndexedSeq(armedE2), outs4, IndexedSeq(armedSlhExt(vE, flipBit(sig4, 100))), expect = false, h4)
    run("A_N31_armed_leaf1_slhdsa_outputs_redirected", IndexedSeq(armedE2), outs4.updated(0, makeCand(armedE2.value - FeeVal, attackerTree, h4)),
      IndexedSeq(armedSlhExt(vE, sig4)), expect = false, h4)
  }

  // ===============================================================================================
  // 6. Variant A-inline
  // ===============================================================================================

  test("6. Burn-On-Expire A-inline: 381 B reveal carrying only the 32 B secret, burn and SLH-DSA reclaim, with negatives") {
    val vaultI   = makeBox(PrincipalE, vI.unarmed.tree, CreateH, "A/vault-I")
    val armExtI  = ext(7 -> bytesC(vI.armLeafAst), 8 -> bytesC(vI.unarmed.leaf1Hash), 9 -> boolC(false))
    val revOutsI = revealOuts(PrincipalE, Seq.empty, bondE)
    val cI       = commitC(vI.s, revOutsI)
    val rArmI = armRun("A_I_P1_arm_inline_armed_owner", armExtI, vaultI,
      makeCand(PrincipalE + bondE, vI.armedTree, Harm, Seq.empty, armRegs(cI, Harm, bonderHash, PrincipalE)), expect = true)
    armRun("A_I_N1_arm_inline_backdated_R5", armExtI, vaultI,
      makeCand(PrincipalE + bondE, vI.armedTree, Harm, Seq.empty, armRegs(cI, Harm - 1, bonderHash, PrincipalE)), expect = false)
    val armedI = rArmI.tx.outputs(0)
    assert(armedI.bytes.length == 2239, "inline V_armed box must be 2,239 B")

    val rRev = run("A_I_P2_reveal_inline_s_only_32B_at_R5+30", IndexedSeq(armedI), revOutsI, IndexedSeq(ext(0 -> bytesC(vI.s))), expect = true, hRev)
    assert(rRev.tx.inputs(0).spendingProof.extension.values.size == 1 && rRev.wireBytes == 381)
    run("A_I_N2_reveal_inline_wrong_s", IndexedSeq(armedI), revOutsI, IndexedSeq(ext(0 -> bytesC(flipBit(vI.s, 31)))), expect = false, hRev)
    run("A_I_N3_reveal_inline_mempool_bond_redirected", IndexedSeq(armedI), revOutsI.updated(1, makeCand(bondE - FeeVal, attackerTree, Harm)),
      IndexedSeq(ext(0 -> bytesC(vI.s))), expect = false, hRev)
    run("A_I_N4_reveal_inline_at_R5+2160_expired", IndexedSeq(armedI), revOutsI, IndexedSeq(ext(0 -> bytesC(vI.s))), expect = false, Harm + TExpire)
    run("A_I_P3_burn_inline_at_R5+2160", IndexedSeq(armedI), IndexedSeq(makeCand(armedI.value - FeeVal, vI.slhOnlyTree, hB), feeCand(FeeVal, hB)),
      IndexedSeq(emptyExt), expect = true, hB)
    run("A_I_N5_burn_inline_at_R5+2159", IndexedSeq(armedI), IndexedSeq(makeCand(armedI.value - FeeVal, vI.slhOnlyTree, hB - 1), feeCand(FeeVal, hB - 1)),
      IndexedSeq(emptyExt), expect = false, hB - 1)
    val outs4i = IndexedSeq(makeCand(armedI.value - FeeVal, ownerDestTree, h4), feeCand(FeeVal, h4))
    val sig4i  = slhSign(armedI, outs4i)
    run("A_I_P4_inline_armed_slhdsa_reclaim", IndexedSeq(armedI), outs4i, IndexedSeq(ext(1 -> bytesC(sig4i))), expect = true, h4)
    run("A_I_N6_inline_armed_slhdsa_bitflip", IndexedSeq(armedI), outs4i, IndexedSeq(ext(1 -> bytesC(flipBit(sig4i, 7000)))), expect = false, h4)
  }

  // ===============================================================================================
  // Construction B fixtures
  // ===============================================================================================

  private val Denom    = Erg
  private val FeeShare = 1100000L
  private val PropLen  = 138

  private def participant(i: Int, pk: Array[Byte], sign: (Int, Array[Byte], Array[Byte]) => W16Sig): Participant = {
    val (oT, oB) = stubTree(detBytes(s"zj/p$i/out-root", 32))
    Participant(pk, sign, zjTree(1, pk)._1, zjTree(2, pk)._1, oT, Blake2b256.hash(oB))
  }

  /** Evidence participants: reproduce the recorded keys, trees and transactions exactly. */
  private lazy val parts: IndexedSeq[Participant] = (0 until 32).map { i =>
    val x = new EvidenceW16Tree(detBytes(s"zj/p$i/pkSeed", 16), detBytes(s"zj/p$i/skSeed", 16))
    participant(i, x.pkBytes, (leaf: Int, msg: Array[Byte], r: Array[Byte]) => x.sign(leaf, msg, r))
  }

  /** Production participants: FIPS 205 secret derivation through `FullXmssTree` and `signW16`. */
  private lazy val prodParts: IndexedSeq[Participant] = (0 until 8).map { i =>
    val x = new FullXmssTree(Blake2bFamily, WotsLen1, W16Height, detBytes(s"zj/p$i/pkSeed", 16), detBytes(s"zj/p$i/skSeed", 16))
    participant(i, x.pkBytes, (leaf: Int, msg: Array[Byte], r: Array[Byte]) => signW16(x, leaf, msg, r))
  }

  private def j2Ext(w: Array[Byte], outIdx: Int, outHash: Array[Byte], denom: Long, kMin: Int, propLen: Int): ContextExtension =
    ext(0 -> bytesC(w), 1 -> intC(outIdx), 2 -> bytesC(outHash), 3 -> longC(denom), 4 -> intC(kMin), 5 -> intC(propLen))

  private def buildJ(mode: Int, k: Int, tag: String, nIn: Int = -1, kMin: Int = -1, pool: => IndexedSeq[Participant] = parts): JTx = {
    val nn  = if (nIn < 0) k else nIn
    val km  = if (kMin < 0) k else kMin
    val pp  = pool
    val ps  = (0 until nn).map(pp)
    val ins = ps.indices.map(j => makeBox(Denom + FeeShare, if (mode == 1) ps(j).j1Tree else ps(j).j2Tree, CreateH, s"zj/$tag/m$mode/k$k/in$j"))
    val perm = (0 until nn).sortBy(j => hex(Blake2b256.hash(ascii(s"zj/perm/$tag/$k/$j")))).toArray
    val outIdxOf = new Array[Int](nn)
    perm.zipWithIndex.foreach { case (j, pos) => outIdxOf(j) = pos }
    val outs = perm.map(j => makeCand(Denom, ps(j).outTree, H)).toIndexedSeq :+ makeCand(nn * FeeShare, feeTree, H)
    val sigs = (0 until nn).map { j =>
      val msg = if (mode == 1) j1Msg(ins(j).id, outs) else j2Msg(ins(j).id, ps(j).outHash, Denom, km, PropLen)
      ps(j).sign((k + j) % 16, msg, detBytes(s"zj/$tag/m$mode/k$k/r$j", 12))
    }
    val exts = (0 until nn).map { j =>
      if (mode == 1) ext(0 -> bytesC(sigs(j).witness)) else j2Ext(sigs(j).witness, outIdxOf(j), ps(j).outHash, Denom, km, PropLen)
    }
    JTx(ins, outs, exts, outIdxOf, sigs, ps)
  }

  private def withVar(jt: JTx, j: Int, id: Int, v: EvaluatedValue[SType]): IndexedSeq[ContextExtension] =
    jt.exts.updated(j, ContextExtension(jt.exts(j).values.toMap + (id.toByte -> v)))
  private def withW(jt: JTx, j: Int, w: Array[Byte]): IndexedSeq[ContextExtension] = withVar(jt, j, 0, bytesC(w))
  private def withLeaf(w: Array[Byte], leaf: Int): Array[Byte] = {
    val c = w.clone()
    System.arraycopy(int4(leaf), 0, c, W16SigBytes + W16PathBytes, 4)
    c
  }

  private lazy val j1p = buildJ(1, 8, "pos")
  private lazy val j2p = buildJ(2, 8, "pos")

  // ===============================================================================================
  // 7. PQ-ZeroJoin Mode J1
  // ===============================================================================================

  test("7. PQ-ZeroJoin J1 (k = 8, 16) atomic equal-denomination spends and full-output-binding negatives") {
    val r8 = run("B_J1_P_k8_full_outputs_hash", j1p.ins, j1p.outs, j1p.exts, expect = true)
    assert(j1p.sigs.forall(_.witness.length == W16WitBytes) && r8.tx.outputs.count(_.value == Denom) == 8)
    val j16 = buildJ(1, 16, "sweep")
    run("B_J1_sweep_k16", j16.ins, j16.outs, j16.exts, expect = true)

    val outsVal = j1p.outs.updated(j1p.outIdxOf(0), makeCand(Denom - 1, j1p.ps(0).outTree, H)).updated(8, makeCand(8 * FeeShare + 1, feeTree, H))
    run("B_J1_N2_altered_output_value_denom_minus_1", j1p.ins, outsVal, j1p.exts, expect = false)
    run("B_J1_N3_output_redirected_same_length_stub", j1p.ins, j1p.outs.updated(j1p.outIdxOf(0), makeCand(Denom, attackerStub, H)), j1p.exts, expect = false)
    run("B_J1_N4_wotsc_chain_bitflip", j1p.ins, j1p.outs, withW(j1p, 0, flipBit(j1p.sigs(0).witness, 16 + 5)), expect = false)
    run("B_J1_N5_auth_path_bitflip_node3", j1p.ins, j1p.outs, withW(j1p, 0, flipBit(j1p.sigs(0).witness, W16SigBytes + 63)), expect = false)
    val leaf1 = j1p.sigs(0).leafIdx
    run(s"B_J1_N6_wrong_leafIdx_${leaf1 ^ 1}", j1p.ins, j1p.outs, withW(j1p, 0, withLeaf(j1p.sigs(0).witness, leaf1 ^ 1)), expect = false)
    run("B_J1_N7_two_denom_outputs_swapped", j1p.ins, j1p.outs.updated(0, j1p.outs(1)).updated(1, j1p.outs(0)), j1p.exts, expect = false)
    run("B_J1_N8_injected_output_from_fee", j1p.ins,
      j1p.outs.updated(8, makeCand(8 * FeeShare - 100000L, feeTree, H)) :+ makeCand(100000L, attackerTree, H), j1p.exts, expect = false)
  }

  // ===============================================================================================
  // 8. PQ-ZeroJoin Mode J2
  // ===============================================================================================

  test("8. PQ-ZeroJoin J2 (k = 8, 16, 32) non-anonymous O(k) batching spends and kMin / binding / signature negatives") {
    run("B_J2_P_k8_equal_denom_count", j2p.ins, j2p.outs, j2p.exts, expect = true)
    // J2 publishes (outIdx, myOutHash) in var(1)/var(2), exposing the full permutation on chain (non-anonymous benchmark).
    assert(j2p.outIdxOf.toSeq == Seq(2, 7, 1, 6, 5, 0, 3, 4))
    val j16 = buildJ(2, 16, "sweep")
    run("B_J2_sweep_k16", j16.ins, j16.outs, j16.exts, expect = true)
    val j32 = buildJ(2, 32, "sweep")
    run("B_J2_sweep_k32", j32.ins, j32.outs, j32.exts, expect = true)

    // Threshold stripping: k - 1 = 7 equal-denomination outputs while every input signed kMin = 8.
    val jAnon = buildJ(2, 8, "neg-anon", nIn = 7, kMin = 8)
    val rAnon = run("B_J2_N1_anonymity_stripping_7_of_kMin_8", jAnon.ins, jAnon.outs, jAnon.exts, expect = false)
    assert(rAnon.outcomes.forall(o => !o.ok && o.error.isEmpty), "every input must reduce cleanly to false")
    val jAnonOk = buildJ(2, 8, "neg-anon-ctl", nIn = 7, kMin = 7)
    run("B_J2_P_control_7_inputs_kMin_7", jAnonOk.ins, jAnonOk.outs, jAnonOk.exts, expect = true)

    // denom - 1 on the victim's own output (kMin = 7 isolates the own-output predicate).
    val jVal    = buildJ(2, 8, "neg-val", kMin = 7)
    val outsVal = jVal.outs.updated(jVal.outIdxOf(0), makeCand(Denom - 1, jVal.ps(0).outTree, H)).updated(8, makeCand(8 * FeeShare + 1, feeTree, H))
    val rVal    = run("B_J2_N2_altered_own_output_value_denom_minus_1", jVal.ins, outsVal, jVal.exts, expect = false)
    assert(!rVal.outcomes(0).ok && rVal.outcomes(1).ok)

    // Altered myOutHash: own output redirected to a same-length attacker stub, then var(2) replaced too.
    val jH    = buildJ(2, 8, "neg-hash")
    val outsH = jH.outs.updated(jH.outIdxOf(0), makeCand(Denom, attackerStub, H))
    val rH    = run("B_J2_N3a_own_output_redirected_same_length_stub", jH.ins, outsH, jH.exts, expect = false)
    assert(!rH.outcomes(0).ok && rH.outcomes(1).ok)
    run("B_J2_N3b_redirected_and_var2_myOutHash_replaced", jH.ins, outsH, withVar(jH, 0, 2, bytesC(Blake2b256.hash(attackerStub.bytes))), expect = false)

    // WOTS+C chain and counter bit flips, wrong Merkle path, wrong / out-of-range leafIdx.
    run("B_J2_N4a_wotsc_chain_bitflip", j2p.ins, j2p.outs, withW(j2p, 0, flipBit(j2p.sigs(0).witness, 16 + 5)), expect = false)
    run("B_J2_N4b_wotsc_ctr_bitflip", j2p.ins, j2p.outs, withW(j2p, 0, flipBit(j2p.sigs(0).witness, 15)), expect = false)
    run("B_J2_N5_auth_path_bitflip_node0", j2p.ins, j2p.outs, withW(j2p, 0, flipBit(j2p.sigs(0).witness, W16SigBytes + 3)), expect = false)
    val leaf0 = j2p.sigs(0).leafIdx
    run(s"B_J2_N6a_wrong_leafIdx_${leaf0 ^ 1}_signed_$leaf0", j2p.ins, j2p.outs, withW(j2p, 0, withLeaf(j2p.sigs(0).witness, leaf0 ^ 1)), expect = false)
    val rOob = run("B_J2_N6b_leafIdx_16_out_of_range", j2p.ins, j2p.outs, withW(j2p, 0, withLeaf(j2p.sigs(0).witness, 16)), expect = false)
    assert(!rOob.outcomes(0).ok && rOob.outcomes(0).error.isEmpty, "leafIdx = 16 must reduce to sigmaProp(false) without an exception")

    // Forged public variables.
    run("B_J2_N7_var4_kMin_forged_7_signed_8", j2p.ins, j2p.outs, withVar(j2p, 0, 4, intC(7)), expect = false)
    run("B_J2_N8_var1_points_to_other_participant_output", j2p.ins, j2p.outs, withVar(j2p, 0, 1, intC(j2p.outIdxOf(1))), expect = false)
  }

  // ===============================================================================================
  // 9. Production key derivation path
  // ===============================================================================================

  test("9. production FIPS 205 key derivation (FullXmssTree + signW16) spends J1 / J2 with the oracle wire sizes and rejects forgeries") {
    val evidencePk = parts(0).pkBytes
    assert(!Arrays.equals(prodParts(0).pkBytes, evidencePk), "secret derivation differs, so public keys must differ")
    val pos      = indexOfUnique(j1TemplateBytes, PkPlaceholder)
    val prodTree = zjTree(1, prodParts(0).pkBytes)._2
    assert(prodTree.length == j1TemplateBytes.length && Arrays.equals(Arrays.copyOfRange(prodTree, pos, pos + 32), prodParts(0).pkBytes))
    assert(prodTree.indices.forall(i => (i >= pos && i < pos + 32) || prodTree(i) == j1TemplateBytes(i)))
    val j1 = buildJ(1, 8, "pos", pool = prodParts)
    val r1 = evalTx("prod-J1-k8", j1.ins, j1.outs, j1.exts, H)
    assert(r1.accepted && r1.wireBytes == Oracle("B_J1_P_k8_full_outputs_hash")._1 && conserved(j1.ins, j1.outs))
    val j2 = buildJ(2, 8, "pos", pool = prodParts)
    val r2 = evalTx("prod-J2-k8", j2.ins, j2.outs, j2.exts, H)
    assert(r2.accepted && r2.wireBytes == Oracle("B_J2_P_k8_equal_denom_count")._1 && conserved(j2.ins, j2.outs))
    // An evidence-key witness never verifies under a production-key tree, and chain / leafIdx forgeries fail cleanly.
    val crossed = evalTx("prod-J2-k8-evidence-witness", j2.ins, j2.outs, j2.exts.updated(0, j2p.exts(0)), H)
    assert(!crossed.outcomes(0).ok)
    val flipped = evalTx("prod-J1-k8-bitflip", j1.ins, j1.outs, withW(j1, 3, flipBit(j1.sigs(3).witness, 16 + 31 * 16)), H)
    assert(!flipped.outcomes(3).ok && flipped.outcomes(3).error.isEmpty && flipped.outcomes(2).ok)
    assert(j1.sigs.forall(sg => sg.trials == sg.ctr + 1 && sg.witness.length == W16WitBytes))
  }

  // ===============================================================================================
  // 10. Oracle coverage
  // ===============================================================================================

  test("10. oracle fixture pin coverage: 79 fixtures (76 distinct txIds, 79 distinct (txId, height) pairs)") {
    assert(Oracle.size == 79)
    assert(Oracle.values.forall { case (len, id) => len > 0 && id.length == 64 && id.forall(c => Character.digit(c, 16) >= 0) })
    assert(Oracle.values.map(_._2).toSet.size == 76)
    // Only the reveal timing negatives legitimately share the positive reveal transaction bytes at distinct heights.
    val shared = Oracle.groupBy(_._2._2).filter(_._2.size > 1).map(_._2.keySet)
    assert(shared.toSet == Set(
      Set("A_P2_reveal_E_32B_s_at_R5+30", "A_N11_reveal_at_R5+29_too_early", "A_N12_reveal_at_R5+2160_expired"),
      Set("A_I_P2_reveal_inline_s_only_32B_at_R5+30", "A_I_N4_reveal_inline_at_R5+2160_expired")
    ))
    // Every shared-txId group evaluates at strictly distinct validation heights, yielding 79 distinct (txId, height) pairs.
    val sharedHeights: Map[String, Int] = Map(
      "A_P2_reveal_E_32B_s_at_R5+30"             -> hRev,
      "A_N11_reveal_at_R5+29_too_early"          -> (Harm + KMature - 1),
      "A_N12_reveal_at_R5+2160_expired"          -> (Harm + TExpire),
      "A_I_P2_reveal_inline_s_only_32B_at_R5+30" -> hRev,
      "A_I_N4_reveal_inline_at_R5+2160_expired"  -> (Harm + TExpire)
    )
    val txIdHeightPairs = Oracle.toSeq.map { case (k, (_, txId)) => (txId, sharedHeights.getOrElse(k, H)) }.toSet
    assert(txIdHeightPairs.size == 79)
  }
}
