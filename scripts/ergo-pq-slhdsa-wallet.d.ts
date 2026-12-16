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
export const VERIFIER_VAR_ID: 7;
export const MINER_FEE_ERGO_TREE_HEX: string;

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

export interface VaultInputBox extends ErgoBoxCandidateInput {
  boxId: string;
  transactionId?: string;
  index?: number;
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
  maxOwnStubOutputBytes?: number;
  requireFeeOutput?: boolean;
  minFeeNano?: AmountInput;
  allowExternalFunding?: boolean;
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
  txDigestHex: string;
  signatureHex: string;
  requiresSchnorrCoSign: false;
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
  escapeColdPkHex: string;
  escapePqPkHashHex: string;
  txDigestHex: string;
  signatureHex: string;
  requiresSchnorrCoSign: false;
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
  requiresSchnorrCoSign: false;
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
  options?: { deterministic?: boolean; optRand?: Uint8Array | string }
): Uint8Array;
export function verifySlhDsaSha2_128s(
  pk32: Uint8Array | string,
  msg: Uint8Array | string,
  sig7856: Uint8Array | string
): boolean;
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
    dataInputs?: Array<string | { boxId: string }>;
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
    dataInputs?: Array<string | { boxId: string }>;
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
