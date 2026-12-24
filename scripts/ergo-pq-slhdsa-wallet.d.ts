export const SLHDSA_N: 16;
export const SLHDSA_H: 63;
export const SLHDSA_D: 7;
export const SLHDSA_H_PRIME: 9;
export const SLHDSA_A: 12;
export const SLHDSA_K: 14;
export const SLHDSA_W: 16;
export const SLHDSA_LEN1: 32;
export const SLHDSA_LEN2: 3;
export const SLHDSA_LEN: 35;
export const SLHDSA_M: 30;
export const SLHDSA_PK_BYTES: 32;
export const SLHDSA_SEED_BYTES: 48;
export const SLHDSA_SIG_BYTES: 7856;

export const CONSENSUS_STORAGE_PERIOD: 1051200;
export const DEFAULT_STORAGE_RENT_REFRESH_AGE: 788400;
export const MIN_REFRESH_BOX_VALUE_NANO: bigint;
export const MAX_REFRESH_FEE_NANO: bigint;
export const MIN_FEE_BOX_VALUE_NANO: bigint;
export const DEFAULT_MAX_OWN_STUB_BOX_BYTES: 858;
/** Ergo consensus MaxBoxSize (full serialized box); enforced on every output, never overridable. */
export const CONSENSUS_MAX_BOX_SIZE_BYTES: 4096;
export const VERIFIER_VAR_ID: 7;
export const MINER_FEE_ERGO_TREE_HEX: string;
/** Default wallet-side cap on the summed miner fee outputs of one spend (100,000,000 nanoERG = 0.1 ERG). */
export const DEFAULT_MAX_FEE_NANO: bigint;
/** Recommended minAnchorRemainingBlocks for Mode 2 batches (720 blocks, about one day). */
export const RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS: 720;
export const DEFAULT_FEE_PER_BYTE_NANO: bigint;
/** Largest transaction which a node takes from its API or from a peer by default (`maxTransactionSize`). */
export const P2P_RELAY_TX_CAP_BYTES: 98304;

export const PURE_DOMAIN_MAINNET: "ergo-slhdsa-pure-vault/v1/mainnet";
export const PURE_DOMAIN_TESTNET: "ergo-slhdsa-pure-vault/v1/testnet";
export const HYBRID_DOMAIN_MAINNET: "ergo-slhdsa-hybrid-vault/v1/mainnet";
export const HYBRID_DOMAIN_TESTNET: "ergo-slhdsa-hybrid-vault/v1/testnet";

export type AmountInput = number | bigint | string;
export type AmountFormat = "number" | "string";

export interface SlhDsaKeyPair {
  seed48: Uint8Array;
  skSeed: Uint8Array;
  skPrf: Uint8Array;
  pkSeed: Uint8Array;
  pkRoot: Uint8Array;
  pkBytes: Uint8Array;
  publicKeyHex: string;
}

export interface ErgoTokenAmount {
  tokenId: string;
  amount: AmountInput;
}

export interface ErgoBoxCandidateInput {
  value: AmountInput;
  ergoTree?: string;
  ergoTreeHex?: string;
  creationHeight: number;
  assets?: ErgoTokenAmount[];
  additionalRegisters?: Record<string, string>;
}

/**
 * Full input box. `transactionId` and `index` are mandatory on every builder: the SDK recomputes the
 * consensus `ErgoBox.id` from all fields and fails closed if it differs from `boxId`.
 */
export interface VaultInputBox extends ErgoBoxCandidateInput {
  boxId: string;
  transactionId: string;
  index: number;
}

export interface Eip12VaultInputBox extends ErgoBoxCandidateInput {
  boxId: string;
  transactionId: string;
  index: number;
}

export interface NodeSignedInput {
  boxId: string;
  spendingProof: {
    proofBytes: string;
    extension: Record<string, string>;
  };
}

export interface Eip12UnsignedInput {
  boxId: string;
  transactionId: string;
  index: number;
  value: string;
  ergoTree: string;
  creationHeight: number;
  assets: Array<{ tokenId: string; amount: string }>;
  additionalRegisters: Record<string, string>;
  extension: Record<string, string>;
}

export interface Eip12BoxData {
  boxId: string;
  transactionId?: string;
  index?: number;
  value?: string;
  ergoTree?: string;
  creationHeight?: number;
  assets?: Array<{ tokenId: string; amount: string }>;
  additionalRegisters?: Record<string, string>;
}

export interface NodeOutput {
  value: number | string;
  ergoTree: string;
  creationHeight: number;
  assets: Array<{ tokenId: string; amount: number | string }>;
  additionalRegisters: Record<string, string>;
}

export interface Eip12Output {
  value: string;
  ergoTree: string;
  creationHeight: number;
  assets: Array<{ tokenId: string; amount: string }>;
  additionalRegisters: Record<string, string>;
}

export interface SpendSafetyOptions {
  allowTokenBurn?: string[];
  /** Positive safe integer (strings, NaN and non-integers are rejected). Default 858 (ergo#2251 cap). */
  maxOwnStubOutputBytes?: number;
  /**
   * Explicit opt-in (strict boolean) required whenever maxOwnStubOutputBytes exceeds 858
   * (DEFAULT_MAX_OWN_STUB_BOX_BYTES). Default false: a cap above 858 is rejected. Even when true,
   * the cap may not exceed the consensus MaxBoxSize (CONSENSUS_MAX_BOX_SIZE_BYTES = 4096), so only
   * 859..4096 is accepted as an opt-in override.
   */
  allowOversizedStub?: boolean;
  requireFeeOutput?: boolean;
  minFeeNano?: AmountInput;
  /**
   * Strict boolean. When true, caller must also supply `externalInputs` whose full boxes are
   * committed into the SLH-DSA `txDigest` before signing (and balanced against `outputs`).
   */
  allowExternalFunding?: boolean;
  /** Optional external (non-vault) full input boxes bound into `txDigest` when `allowExternalFunding: true`. */
  externalInputs?: VaultInputBox[];
  /** Cap on the summed miner fee outputs. Default DEFAULT_MAX_FEE_NANO (0.1 ERG). */
  maxFeeNano?: AmountInput;
  /** Explicit opt-in to exceed maxFeeNano. */
  allowHighFee?: boolean;
  /** Mode 2 batches: minimum blocks INPUTS(0) must have left before its 1,051,200-block expiry. Default 0. */
  minAnchorRemainingBlocks?: number;
}

export interface PureSpendTxResult {
  vaultKind: "pure";
  schemeId: 2;
  templateId: "ergo-slhdsa-pure-v1";
  network: "mainnet" | "testnet";
  mode: 0;
  p2sAddress: string;
  stubErgoTreeHex: string;
  verifierAstHashHex: string;
  /** Blocks left before INPUTS(0) expires for Mode 2 delegation (null for single-input spends). */
  anchorRemainingBlocks: number | null;
  txDigestHex: string;
  signatureHex: string;
  requiresSchnorrCoSign: boolean;
  tx: {
    inputs: NodeSignedInput[];
    dataInputs: Array<{ boxId: string }>;
    outputs: NodeOutput[];
  };
}

export interface HybridMode0TxResult {
  vaultKind: "hybrid";
  schemeId: 101;
  templateId: "ergo-slhdsa-hybrid-v1";
  network: "mainnet" | "testnet";
  mode: 0;
  p2sAddress: string;
  stubErgoTreeHex: string;
  verifierAstHashHex: string;
  anchorRemainingBlocks: number | null;
  classicalPkHex: string;
  txDigestHex: string;
  signatureHex: string;
  requiresSchnorrCoSign: true;
  unsignedTx: {
    inputs: Eip12UnsignedInput[];
    dataInputs: Eip12BoxData[];
    outputs: Eip12Output[];
  };
}

export interface HybridEscapeTxResult {
  vaultKind: "hybrid";
  schemeId: 101;
  templateId: "ergo-slhdsa-hybrid-v1";
  network: "mainnet" | "testnet";
  mode: 1;
  p2sAddress: string;
  stubErgoTreeHex: string;
  verifierAstHashHex: string;
  anchorRemainingBlocks: number | null;
  escapeColdPkHex: string;
  escapePqPkHashHex: string;
  txDigestHex: string;
  signatureHex: string;
  requiresSchnorrCoSign: boolean;
  tx: {
    inputs: NodeSignedInput[];
    dataInputs: Array<{ boxId: string }>;
    outputs: NodeOutput[];
  };
}

export interface RentRefreshTxResult {
  vaultKind: "pure" | "hybrid";
  network: "mainnet" | "testnet";
  mode: 3;
  p2sAddress: string;
  stubErgoTreeHex: string;
  verifierAstHashHex: string;
  requiresSchnorrCoSign: boolean;
  tx: {
    inputs: NodeSignedInput[];
    dataInputs: [];
    outputs: NodeOutput[];
  };
}

export function keygenSlhDsaSha2_128s(seed48: Uint8Array | string): SlhDsaKeyPair;
export function signSlhDsaSha2_128s(
  seed48OrKp: Uint8Array | string | SlhDsaKeyPair,
  msg: Uint8Array | string,
  /** verifySelf (default true) verifies the signature before release and throws on any fault. */
  options?: { deterministic?: boolean; optRand?: Uint8Array | string; verifySelf?: boolean }
): Uint8Array;
export function verifySlhDsaSha2_128s(
  pk32: Uint8Array | string,
  msg: Uint8Array | string,
  sig7856: Uint8Array | string
): boolean;
/**
 * Throws unless `regBytes` is exactly one canonically encoded Sigma constant (zero trailing bytes, no
 * truncated payload, supported type): Boolean, Byte, Short, Int, Long, BigInt, GroupElement, SigmaProp, Unit,
 * AvlTree, and Coll and tuples of those. Applied to the registers of every output and to every context variable,
 * but not to the registers of a spent box, which are only hashed into its id.
 */
export function assertValidSigmaConstantBytes(regBytes: Uint8Array, label?: string): void;
/** Every `additionalRegisters` value must be exactly one canonical Sigma constant. */
export function serializeBoxCandidateBytesWithoutRefForDigest(out: ErgoBoxCandidateInput): Uint8Array;
export function computeErgoBoxIdHex(
  candidate: ErgoBoxCandidateInput,
  transactionIdHex: string,
  index: number
): string;
export function computeStatelessSlhDsaTxDigest(params: {
  vaultKind: "pure" | "hybrid";
  network: "mainnet" | "testnet";
  mode: 0 | 1;
  selfBoxIdHex: string;
  selfErgoTreeHex: string;
  inputBoxIdsHex: string[];
  dataInputBoxIdsHex?: string[];
  outputs: ErgoBoxCandidateInput[];
}): Uint8Array;
export function buildStatelessSlhDsaPureSpendTx(
  params: {
    seed48: Uint8Array | string;
    network?: "mainnet" | "testnet";
    height: number;
    vaultInputs: VaultInputBox[];
    dataInputs?: Array<string | Eip12VaultInputBox | { boxId: string }>;
    outputs: ErgoBoxCandidateInput[];
    deterministic?: boolean;
    optRand?: Uint8Array | string;
    amountFormat?: AmountFormat;
  } & SpendSafetyOptions
): PureSpendTxResult;
export function buildStatelessSlhDsaHybridMode0Tx(
  params: {
    primarySeed48: Uint8Array | string;
    classicalPkHex: string;
    escapePqPkHashHex: string;
    network?: "mainnet" | "testnet";
    height: number;
    vaultInputs: Eip12VaultInputBox[];
    dataInputs?: Array<string | Eip12VaultInputBox | { boxId: string }>;
    outputs: ErgoBoxCandidateInput[];
    deterministic?: boolean;
    optRand?: Uint8Array | string;
  } & SpendSafetyOptions
): HybridMode0TxResult;
export function buildStatelessSlhDsaHybridEscapeTx(
  params: {
    escapeColdSeed48: Uint8Array | string;
    classicalPkHex: string;
    primaryPqPkHex: string;
    escapeKeyCustody: "separate-cold-seed";
    network?: "mainnet" | "testnet";
    height: number;
    vaultInputs: VaultInputBox[];
    dataInputs?: Array<string | Eip12VaultInputBox | { boxId: string }>;
    outputs: ErgoBoxCandidateInput[];
    deterministic?: boolean;
    optRand?: Uint8Array | string;
    amountFormat?: AmountFormat;
  } & SpendSafetyOptions
): HybridEscapeTxResult;
export function buildStatelessSlhDsaRentRefreshTx(params: {
  vaultKind: "pure" | "hybrid";
  network?: "mainnet" | "testnet";
  height: number;
  vaultBox: VaultInputBox;
  verifierAstBytesHex: string;
  feeNano?: AmountInput;
  amountFormat?: AmountFormat;
}): RentRefreshTxResult;

export interface StatelessSlhDsaFeeEstimate {
  vaultKind: "pure" | "hybrid";
  mode: 0 | 1 | 3;
  inputCount: number;
  outputCount: number;
  estimatedTxBytes: number;
  feePerByteNano: bigint;
  recommendedFeeNano: bigint;
  /** 2,000,000n for Mode 3 (on-chain bound), otherwise null. */
  consensusMaxFeeNano: bigint | null;
  exceedsRelayCap: boolean;
}
export function estimateStatelessSlhDsaFee(params: {
  vaultKind: "pure" | "hybrid";
  mode: 0 | 1 | 3;
  inputCount?: number;
  outputCount?: number;
  /** Each dataInput adds 32 B. */
  dataInputCount?: number;
  /** Token (~40 B each) and register payload bytes not covered by the base measurement. */
  extraBytes?: number;
  feePerByteNano?: AmountInput;
  minFeeNano?: AmountInput;
}): StatelessSlhDsaFeeEstimate;

/** The earlier name of {@link NodeSignedInput}. */
export type SignedTxInputLike = NodeSignedInput;
/** One output in the JSON form of a node. Numbers may be decimal strings. */
export interface SignedTxOutputLike {
  value: AmountInput;
  ergoTree: string;
  creationHeight: number | string;
  assets: ErgoTokenAmount[];
  additionalRegisters: Record<string, string>;
}
/**
 * A signed transaction in the JSON form which a node reads. Every field a node requires is required
 * here too: a transaction which a node can not decode is refused.
 */
export interface SignedTxLike {
  id?: string | null;
  inputs: NodeSignedInput[];
  dataInputs: Array<{ boxId: string }>;
  outputs: SignedTxOutputLike[];
}
export function assertEip12CosignExtensionParity(
  unsignedTx: { inputs: Eip12UnsignedInput[]; dataInputs?: Eip12BoxData[]; outputs: ErgoBoxCandidateInput[] },
  signedTx: SignedTxLike
): { ok: true; inputCount: number; outputCount: number };

export interface StatelessSlhDsaTxVerification {
  ok: boolean;
  mode: 0 | 1 | 3 | number | null;
  vaultKind: "pure" | "hybrid" | null;
  network: "mainnet" | "testnet" | string;
  txDigestHex: string | null;
  inputCount: number;
  requiresSchnorrCoSign: boolean;
  /** Always false: the classical Schnorr proof is presence-checked only. */
  classicalSchnorrVerified: false;
  anchorRemainingBlocks: number | null;
  /** Size of the transaction as nodes send it; above P2P_RELAY_TX_CAP_BYTES it is refused. */
  sizeBytes: number | null;
  stubErgoTreeHex: string | null;
  verifierAstHashHex: string | null;
  /** What consensus allows and a wallet should show: a high or a low miner fee, a token burn, an output script this library can not read. */
  warnings: string[];
  reason: string | null;
}
export function verifyStatelessSlhDsaTx(params: {
  signedTx: SignedTxLike;
  inputBoxes: VaultInputBox[];
  dataInputBoxes?: VaultInputBox[];
  height: number;
  vaultKind: "pure" | "hybrid";
  network?: "mainnet" | "testnet";
}): StatelessSlhDsaTxVerification;
