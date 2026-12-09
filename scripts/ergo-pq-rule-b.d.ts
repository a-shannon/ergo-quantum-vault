export const RULE_B_DOMAIN_KEY_ASCII: "ergo-pq/v1";
export const DESCRIPTOR_FORMAT_V1: "ergo-pq-descriptor/v1";
export const ERGO_COIN_TYPE: 429;
export const HARDENED_BIT: 0x80000000;

export interface Slip10Node {
  key: Buffer;
  chainCode: Buffer;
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
  /** Wallet-derived inline ErgoTree bytes (hex) for non-stub descriptors. */
  expectedErgoTreeHex?: string;
  /** Wallet-derived 32-byte Blake2b-256 hash (hex) of the resting ErgoTree. */
  expectedErgoTreeHashHex?: string;
  /** Wallet-derived standalone verifier AST bytes (hex) for stub-wrapped descriptors. */
  expectedVerifierAstBytesHex?: string;
  /** Wallet-derived 32-byte Blake2b-256 hash (hex) of the standalone verifier AST. */
  expectedVerifierAstHashHex?: string;
  /** Optional 64-byte BIP39 seed to re-derive and verify descriptor key material. */
  seed64?: Uint8Array;
  /** Safety ceiling on Scheme 100 XMSS treeDepth during seed verification (default 12). */
  maxTreeDepth?: number;
}

export interface DescriptorImportResult {
  ok: boolean;
  scope:
    | "section-5-full-authenticated"
    | "section-5-stub-binding-only"
    | "section-5-rejected";
  network: "mainnet" | "testnet" | null;
  schemeId: number | null;
  p2sAddress: string | null;
  ergoTreeHashHex: string | null;
  stubErgoTreeHex: string | null;
  seedVerified: boolean;
  reason: string | null;
}

export function isHexOfLengths(val: unknown, allowedLengths: number[]): boolean;
export function isEvenNonEmptyHex(val: unknown): boolean;
export function fromHexStrict(hex: string, label?: string): Uint8Array;
export function toHex(bytes: Uint8Array): string;
export function encodeP2SAddress(ergoTreeHex: string, network?: "mainnet" | "testnet"): string;
export function buildStubErgoTreeHex(verifierAstHashHex: string, verifierVarId?: number): string;
export function bip39Seed(mnemonic: string, passphrase?: string): Buffer;
export function deriveRoot(seed64: Uint8Array): Slip10Node;
export function deriveHardenedChild(parent: Slip10Node, index: number): Slip10Node;
export function deriveHardenedPath(seed64: Uint8Array, indices: number[]): Slip10Node;
export function deriveLeaf(
  seed64: Uint8Array,
  account: number,
  scheme: number,
  use: number,
  index: number
): Buffer;
export function expand(leaf32: Uint8Array, labelAscii: string, lengthBytes: number): Buffer;
export function deriveScheme1FlagVault(
  seed64: Uint8Array,
  account?: number,
  vaultIdx?: number
): Scheme1FlagVaultMaterial;
export function deriveSlhDsaSha2_128sPkFromSeed48(seed48: Uint8Array): Buffer;
export function deriveScheme2SlhDsaSha2_128s(
  seed64: Uint8Array,
  account?: number,
  index?: number
): Scheme2SlhDsaMaterial;
export function deriveScheme3Schedule(seed64: Uint8Array, account?: number): Scheme3ScheduleMaterial;
export function deriveScheme100VaultSeed(
  seed64: Uint8Array,
  account?: number,
  vaultIndex?: number
): Scheme100VaultSeedMaterial;
export function validateDescriptorSchemaV1(d: unknown): DescriptorSchemaResult;
export function verifyDescriptorImportV1(
  d: unknown,
  options?: DescriptorImportOptions
): DescriptorImportResult;
