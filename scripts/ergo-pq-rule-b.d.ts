export const RULE_B_DOMAIN_KEY_ASCII: "ergo-pq/v1";
export const DESCRIPTOR_FORMAT_V1: "ergo-pq-descriptor/v1";
export const ERGO_COIN_TYPE: 429;
export const HARDENED_BIT: 0x80000000;
export const STATELESS_SLHDSA_PURE_TEMPLATE_ID: "ergo-slhdsa-pure-v1";
export const STATELESS_SLHDSA_HYBRID_TEMPLATE_ID: "ergo-slhdsa-hybrid-v1";
export const STATELESS_SLHDSA_NATIVE_TEMPLATE_ID: "ergo-slhdsa-native-v1";

export interface Slip10Node {
  key: Uint8Array;
  chainCode: Uint8Array;
}

export interface Scheme1FlagVaultMaterial {
  secretHex: string;
  pkSeedHex: string;
  commitmentHex: string;
}

export interface Scheme2SlhDsaMaterial {
  leafHex: string;
  seed48Hex: string;
  skSeedHex: string;
  skPrfHex: string;
  pkSeedHex: string;
  pkRootHex: string;
  publicKeyHex: string;
}

export interface Scheme101ColdEscapeMaterial extends Scheme2SlhDsaMaterial {
  publicKeyHashHex: string;
}

export interface Scheme3ScheduleMaterial {
  pkSeedHex: string;
  leafHexes: string[];
  scheduleRootHex: string;
}

export interface Scheme100VaultSeedMaterial {
  vaultSeedHex: string;
}

export interface ErgoPqDescriptorV1 {
  format: "ergo-pq-descriptor/v1";
  ruleVersion: "ergo-pq/v1";
  network: "mainnet" | "testnet";
  schemeId: number;
  schemeParams?: Record<string, unknown> | null;
  account: number;
  index: number;
  stateful: boolean;
  vaultNftId: string | null;
  expectedMerkleRootHex?: string | null;
  expectedCommitmentHex?: string | null;
  expectedPublicKeyHex?: string | null;
  expectedErgoTreeHashHex: string;
  isStubWrapped: boolean;
  verifierVarId: number | null;
  verifierAstBytesHex: string | null;
  verifierAstHashHex: string | null;
  highWaterLeafIndex: number | null;
}

export interface DescriptorSchemaResult {
  ok: boolean;
  scope: "schema-only";
  reason?: string;
}

export interface DescriptorImportOptions {
  /** Wallet-selected Ergo network required for seed-only full authentication of frozen templates. */
  expectedNetwork?: "mainnet" | "testnet";
  /** Wallet-derived inline ErgoTree bytes (hex) for non-stub descriptors. */
  expectedErgoTreeHex?: string;
  /** Wallet-derived 32-byte Blake2b-256 hash (hex) of the resting ErgoTree. */
  expectedErgoTreeHashHex?: string;
  /** Wallet-derived standalone verifier AST bytes (hex) for stub-wrapped descriptors. */
  expectedVerifierAstBytesHex?: string;
  /** Wallet-derived 32-byte Blake2b-256 hash (hex) of the standalone verifier AST. */
  expectedVerifierAstHashHex?: string;
  /** Wallet-derived 33-byte compressed secp256k1 classical public key (hex) for Scheme 101 full authentication. */
  expectedClassicalPkHex?: string;
  /** Wallet-derived 32-byte Blake2b-256 hash (hex) of the independent cold escape PQ public key for Scheme 101. */
  expectedEscapePqPkHashHex?: string;
  /**
   * Optional 64-byte BIP39 seed to re-derive and verify descriptor key material.
   * For Scheme 101, verifies ONLY the isolated Scheme 101 primary PQ key (`pq/429'/account'/101'/0'/index'`),
   * NOT the external classical public key or independent cold escape hash.
   */
  seed64?: Uint8Array;
  /**
   * Optional independent 64-byte cold BIP39 seed for Scheme 101 (`pq/429'/account'/101'/1'/index'`).
   * Must differ from `seed64`; authenticates `schemeParams.escapePqPkHashHex` directly.
   */
  coldSeed64?: Uint8Array;
  /** Safety ceiling on Scheme 100 XMSS treeDepth during seed verification (default 12). */
  maxTreeDepth?: number;
  /** Explicit activation gate required to authorize display of Layer 2 native `0xBA` (`ergo-slhdsa-native-v1`) addresses (default `false`, fail-closed pre-activation). */
  nativeSlhDsaActivated?: boolean;
  /**
   * Supply the ID and issuance for each non-null `vaultNftId` and each Scheme 1 `flagNftId`.
   * For a flag-only descriptor, omit `vaultNftId` and `mintedSupply`.
   * Read total issuance from the verified mint transaction on the selected network.
   * Confirm a durable backup of this exact descriptor. Never copy evidence from the descriptor.
   */
  singletonEvidence?: {
    network: "mainnet" | "testnet";
    ergoTreeHashHex: string;
    backupConfirmed: boolean;
  } & (
    | { vaultNftId: string; mintedSupply: number; flagNftId?: never; flagMintedSupply?: never }
    | { flagNftId: string; flagMintedSupply: number; vaultNftId?: never; mintedSupply?: never }
    | { vaultNftId: string; mintedSupply: number; flagNftId: string; flagMintedSupply: number }
  );
}

export interface DescriptorImportResult {
  ok: boolean;
  /** True ONLY when `scope === "section-5-full-authenticated"`. */
  authenticated: boolean;
  /**
   * Receive display requires authentication, non-null verified ErgoTree bytes, and for stubs `verifierVarId <= 124`.
   * A non-null `vaultNftId` and a Scheme 1 `flagNftId` each need matching `singletonEvidence`,
   * issuance of exactly `1`, and `backupConfirmed === true`. The wallet verifies the selected template
   * and any additional singleton roles before offering a deposit.
   * Authenticated legacy `125..126` stub descriptors return `authenticated: true` with `displayAddressAllowed: false`.
   * So do Scheme 1, 3 and 100 descriptors whose `highWaterLeafIndex` has reached key capacity (`1`, `8`, `2^treeDepth`).
   */
  displayAddressAllowed: boolean;
  scope:
    | "section-5-full-authenticated"
    | "section-5-stub-binding-only"
    | "section-5-rejected";
  network: "mainnet" | "testnet" | null;
  schemeId: number | null;
  /** Null for hash-only inline authentication. Supply `expectedErgoTreeHex` to obtain an address and enable display. */
  p2sAddress: string | null;
  ergoTreeHashHex: string | null;
  stubErgoTreeHex: string | null;
  seedVerified: boolean;
  coldSeedVerified: boolean;
  reason: string | null;
}

export function isHexOfLengths(val: unknown, allowedLengths: number[]): boolean;
export function isEvenNonEmptyHex(val: unknown): boolean;
export function isValidCompressedSecp256k1Hex(hex: unknown): boolean;
export function fromHexStrict(hex: string, label?: string): Uint8Array;
export function toHex(bytes: Uint8Array): string;
/** Encode non-empty serialized ErgoTree bytes in hexadecimal. */
export function encodeP2SAddress(ergoTreeHex: string, network?: "mainnet" | "testnet"): string;
export interface BuildStubErgoTreeOptions {
  /** Allow reconstructing legacy `verifierVarId` `125..126` stubs issued before the `4..124` new-funding restriction during import/recovery only (never for new funding). */
  allowLegacyVerifierVarId?: boolean;
}
export function buildStubErgoTreeHex(
  verifierAstHashHex: string,
  verifierVarId?: number,
  options?: BuildStubErgoTreeOptions
): string;
export function buildStatelessSlhDsaPureAstHex(
  primaryPqPkHex: string,
  network?: "mainnet" | "testnet"
): string;
export function buildStatelessSlhDsaPureStubDescriptor(
  primaryPqPkHex: string,
  options?: {
    network?: "mainnet" | "testnet";
    account?: number;
    index?: number;
    verifierVarId?: 7;
  }
): ErgoPqDescriptorV1;
export function buildStatelessSlhDsaHybridAstHex(
  classicalPkHex: string,
  primaryPqPkHex: string,
  escapePqPkHashHex: string,
  network?: "mainnet" | "testnet"
): string;
export function buildStatelessSlhDsaHybridStubDescriptor(
  classicalPkHex: string,
  primaryPqPkHex: string,
  escapePqPkHashHex: string,
  options: {
    network?: "mainnet" | "testnet";
    account?: number;
    index?: number;
    verifierVarId?: 7;
    /** Unverified BIP-32/EIP-3 recovery hint (syntax/bounds checked, including `"m"`, not committed inside the AST). */
    classicalDerivationPath?: string;
    /** Optional unverified classical Ergo derivation dialect hint for recovery scans. */
    classicalDerivationDialect?: ClassicalErgoDialect;
    escapeKeyCustody: "separate-cold-seed";
  }
): ErgoPqDescriptorV1;
export function bip39Seed(mnemonic: string, passphrase?: string): Uint8Array;
export function deriveRoot(seed64: Uint8Array): Slip10Node;
export function deriveHardenedChild(parent: Slip10Node, index: number): Slip10Node;
export function deriveHardenedPath(seed64: Uint8Array, indices: number[]): Slip10Node;
/** Canonical Rule B leaf. `scheme` must be an integer in `1..255`. Use `deriveHardenedPath` for arbitrary indices. */
export function deriveLeaf(
  seed64: Uint8Array,
  account: number,
  scheme: number,
  use: number,
  index: number
): Uint8Array;
export function expand(leaf32: Uint8Array, labelAscii: string, lengthBytes: number): Uint8Array;
/** Secret-returning key-derivation APIs: keep leafHex/seed48Hex/skSeedHex/skPrfHex/secretHex strictly inside signer memory and never serialize or log them. */
export function deriveScheme1FlagVault(
  seed64: Uint8Array,
  account?: number,
  vaultIdx?: number
): Scheme1FlagVaultMaterial;
export function deriveSlhDsaSha2_128sPkFromSeed48(seed48: Uint8Array): Uint8Array;
/** Secret-returning key-derivation API (returns leafHex/seed48Hex/skSeedHex/skPrfHex). Never log or export. */
export function deriveScheme2SlhDsaSha2_128s(
  seed64: Uint8Array,
  account?: number,
  index?: number
): Scheme2SlhDsaMaterial;
/** Secret-returning key-derivation API (returns leafHexes). Never log or export. */
export function deriveScheme3Schedule(seed64: Uint8Array, account?: number): Scheme3ScheduleMaterial;
/** Secret-returning key-derivation API (returns vaultSeedHex). Never log or export. */
export function deriveScheme100VaultSeed(
  seed64: Uint8Array,
  account?: number,
  vaultIndex?: number
): Scheme100VaultSeedMaterial;
/** Secret-returning key-derivation API (returns leafHex/seed48Hex/skSeedHex/skPrfHex). Never log or export. */
export function deriveScheme101SlhDsaPrimary(
  seed64: Uint8Array,
  account?: number,
  index?: number
): Scheme2SlhDsaMaterial;
/** Secret-returning cold-device key-derivation API (returns leafHex/seed48Hex/skSeedHex/skPrfHex). Run only on independent cold/air-gapped device; never log or export. */
export function deriveScheme101SlhDsaColdEscape(
  coldSeed64: Uint8Array,
  account?: number,
  index?: number
): Scheme101ColdEscapeMaterial;
export function validateDescriptorSchemaV1(d: unknown): DescriptorSchemaResult;
export function verifyDescriptorImportV1(
  d: unknown,
  options?: DescriptorImportOptions
): DescriptorImportResult;

export type ClassicalErgoDialect = "canonical-eip3" | "pre-1627-eip3" | "pre-eip3-legacy";
export const CLASSICAL_ERGO_DIALECTS: readonly ClassicalErgoDialect[];
export const RECOVERY_CARD_FORMAT_V1: "ergo-pq-recovery-card/v1";

export interface ClassicalDerivationOptions {
  dialect?: ClassicalErgoDialect;
  account?: number;
  change?: 0 | 1;
  index?: number;
}

/** Public-only classical key derivation (returns the 66-hex compressed SEC1 public key, never a scalar). */
export function deriveClassicalErgoPublicKeyHex(seed64: Uint8Array, options?: ClassicalDerivationOptions): string;
/** Returns `"m"` for `pre-eip3-legacy` index zero. Preserve it when rebuilding a descriptor. */
export function classicalDerivationPathFor(options?: ClassicalDerivationOptions): string;

export interface StatelessSlhDsaVerifierAstInfo {
  vaultKind: "pure" | "hybrid";
  network: "mainnet" | "testnet";
  primaryPqPkHex: string;
  classicalPkHex: string | null;
  escapePqPkHashHex: string | null;
  verifierAstHashHex: string;
  stubErgoTreeHex: string;
}
export function parseStatelessSlhDsaVerifierAst(
  astBytesOrHex: Uint8Array | string,
  options: { vaultKind: "pure" | "hybrid"; network?: "mainnet" | "testnet" }
): StatelessSlhDsaVerifierAstInfo;

export interface Scheme101RecoveryCandidate {
  account: number;
  index: number;
  dialect: ClassicalErgoDialect;
  equivalentDialects: ClassicalErgoDialect[];
  change: 0 | 1;
  classicalDerivationPath: string;
  classicalPkHex: string;
  primaryPqPkHex: string;
  escapePqPkHashHex: string;
  stubErgoTreeHex: string;
  p2sAddress: string;
  verifierAstHashHex: string;
}
/**
 * Public-only Scheme 101 candidate enumeration. Supply `coldSeed64` (offline recovery device) or
 * `escapePqPkHashHexByPath` (`{ "account/index": hash }` exported from the cold device).
 */
export function recoverScheme101Candidates(params: {
  hotSeed64: Uint8Array;
  coldSeed64?: Uint8Array;
  escapePqPkHashHexByPath?: Record<string, string>;
  network?: "mainnet" | "testnet";
  accounts?: number[];
  gapLimit?: number;
  dialects?: ClassicalErgoDialect[];
  changes?: Array<0 | 1>;
}): Scheme101RecoveryCandidate[];

export interface SpentInputRecord {
  boxId?: string;
  spendingProof?: { proofBytes?: string; extension?: Record<string, string> };
  extension?: Record<string, string>;
}
export type RecoverAstFromChainResult =
  | {
      found: true;
      vaultKind: "pure" | "hybrid";
      network: "mainnet" | "testnet";
      inputIndex: number;
      verifierAstBytesHex: string;
      verifierAstHashHex: string;
      classicalPkHex: string | null;
      primaryPqPkHex: string | null;
      escapePqPkHashHex: string | null;
    }
  | { found: false; reason: string };
export function recoverAstFromChain(
  expectedStubHex: string,
  spentInputs: SpentInputRecord[],
  options: { vaultKind: "pure" | "hybrid"; network?: "mainnet" | "testnet" }
): RecoverAstFromChainResult;

export interface Scheme101RecoveryCardV1 {
  format: "ergo-pq-recovery-card/v1";
  network: "mainnet" | "testnet";
  account: number;
  index: number;
  templateId: "ergo-slhdsa-hybrid-v1";
  p2sAddress: string;
  stubErgoTreeHex: string;
  verifierAstHashHex: string;
  classicalPkHex: string;
  primaryPqPkHex: string;
  escapePqPkHashHex: string;
  classicalDerivationPath: string | null;
  classicalDerivationDialect?: ClassicalErgoDialect | null;
}
export function buildScheme101RecoveryCard(descriptor: ErgoPqDescriptorV1): Scheme101RecoveryCardV1;
export function verifyScheme101RecoveryCard(
  card: unknown
):
  | { ok: true; verifierAstBytesHex: string; verifierAstHashHex: string; stubErgoTreeHex: string; p2sAddress: string; reason: null }
  | { ok: false; reason: string };
