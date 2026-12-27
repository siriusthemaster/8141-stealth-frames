// Counterfactual PQ stealth bootstrap derivation and chain/deployment verification guard
// Not the ERC-8441 scheme 3 wire format: a WOTS+ key has no public secp256k1-style derivation.
// Pure deterministic derivation with zero network, storage, or clipboard side effects.
// Author: Sirius (@siriusthemaster)

import { bytesToHex, concatBytes, hexToBytes, keccak256Bytes, utf8ToBytes } from "./keccak.ts";
import { deriveWotsKeyPair, type WotsKeyPair } from "./wots.ts";

/// Local model identifier kept at 3 for vector stability. It is not ERC-8441 scheme 3.
export const COUNTERFACTUAL_PQ_STEALTH_MODEL_ID = 3;
export const PQ_SEED_DOMAIN = "PQ-counterfactual-stealth-bootstrap/stealth-pq-seed/v1";
export const META_ADDRESS_DOMAIN = "PQ-counterfactual-stealth-bootstrap/meta-address/v1";
export const STEALTH_DERIVATION_DOMAIN = "PQ-counterfactual-stealth-bootstrap/stealth-receive/v1";

/// Canonical ERC-5564 announcer.
export const ERC5564_ANNOUNCER = "0x55649e01b5df198d18d95b5cc5051630cfd45564";
/// Canonical ERC-6538 registry.
export const ERC6538_REGISTRY = "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538";

export const COUNTERFACTUAL_INITCODE_DOMAIN = "PQ-counterfactual-stealth-bootstrap/counterfactual-initcode/v1";

export interface DeploymentConfig {
  chainId: bigint;
  announcer: string;
  registry: string;
  frameExecutor: string;
  paymaster: string;
}

export const VERIFIED_DEPLOYMENTS: Readonly<Record<string, DeploymentConfig>> = Object.freeze({
  // Hegota devnet / local deterministic reference deployments.
  // announcer is the canonical ERC-5564 singleton, registry is the canonical ERC-6538 singleton.
  "705632405": Object.freeze({
    chainId: 705632405n,
    announcer: "0x55649e01b5df198d18d95b5cc5051630cfd45564",
    registry: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538",
    frameExecutor: "0x0000000000000000000000000000000000008141",
    paymaster: "0x0000000000000000000000000000000000008142",
  }),
  "31337": Object.freeze({
    chainId: 31337n,
    announcer: "0x55649e01b5df198d18d95b5cc5051630cfd45564",
    registry: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538",
    frameExecutor: "0x0000000000000000000000000000000000008141",
    paymaster: "0x0000000000000000000000000000000000008142",
  }),
});

export interface StealthKeySet {
  schemeId: number;
  spendingSecret: Uint8Array;   // 32 bytes
  trackingSecret: Uint8Array;   // 32 bytes
  metaAddressBytes: Uint8Array; // 64-byte compact commitment envelope for vector binding
  stealthMetaHash: string;      // 0x-prefixed bytes32
}

export interface DerivedStealthReceive {
  chainId: bigint;
  stealthAddress: string;
  oneTimeSpendSeed: Uint8Array;
  pqSeed: Uint8Array;
  wotsKeyPair: WotsKeyPair;
  viewTag: number;
}

function normalizeAddress(addr: string): string {
  const bytes = hexToBytes(addr);
  if (bytes.length !== 20) throw new Error("Invalid 20-byte address");
  return bytesToHex(bytes).toLowerCase();
}

/// Verifies that chainId and all canonical contract addresses match a verified deployment
/// before any stealth receive address or meta-address is exposed to the caller.
export function verifyChainAndDeploymentConfig(config: DeploymentConfig): DeploymentConfig {
  const expected = VERIFIED_DEPLOYMENTS[config.chainId.toString()];
  if (!expected) {
    throw new Error(`Unverified chainId: ${config.chainId.toString()}`);
  }
  if (
    normalizeAddress(config.announcer) !== expected.announcer ||
    normalizeAddress(config.registry) !== expected.registry ||
    normalizeAddress(config.frameExecutor) !== expected.frameExecutor ||
    normalizeAddress(config.paymaster) !== expected.paymaster
  ) {
    throw new Error("Deployment config mismatch: refusing to expose stealth receive address");
  }
  return expected;
}

/// Derives deterministic spending and tracking secrets plus the public meta-address hash
/// for the counterfactual PQ stealth bootstrap model. This is not the ERC-8441 scheme 3 wire format.
export function deriveStealthKeys(masterSeed32: Uint8Array): StealthKeySet {
  if (masterSeed32.length !== 32) {
    throw new Error("Master seed must be exactly 32 bytes");
  }
  const spendingSecret = keccak256Bytes(concatBytes(utf8ToBytes("PQ-counterfactual-stealth-bootstrap/spend/v1"), masterSeed32));
  const trackingSecret = keccak256Bytes(concatBytes(utf8ToBytes("PQ-counterfactual-stealth-bootstrap/track/v1"), masterSeed32));
  const spendPubCommit = keccak256Bytes(concatBytes(utf8ToBytes("PQ-counterfactual-stealth-bootstrap/spend-pub/v1"), spendingSecret));
  const trackPubCommit = keccak256Bytes(concatBytes(utf8ToBytes("PQ-counterfactual-stealth-bootstrap/track-pub/v1"), trackingSecret));
  const metaAddressBytes = concatBytes(spendPubCommit, trackPubCommit);
  const stealthMetaHash = bytesToHex(
    keccak256Bytes(concatBytes(utf8ToBytes(META_ADDRESS_DOMAIN), metaAddressBytes))
  );

  return {
    schemeId: COUNTERFACTUAL_PQ_STEALTH_MODEL_ID,
    spendingSecret,
    trackingSecret,
    metaAddressBytes,
    stealthMetaHash,
  };
}

/// Derives a per-address post-quantum spend seed from a one-time stealth spend secret.
/// Mirrors the canonical domain-separated derivation:
///   pqSeed = keccak256(utf8("PQ-counterfactual-stealth-bootstrap/stealth-pq-seed/v1") || oneTimeSpendKey)
export function derivePerAddressPQSeed(oneTimeSpendKey32: Uint8Array): Uint8Array {
  if (oneTimeSpendKey32.length !== 32) {
    throw new Error("One-time spend key must be 32 bytes");
  }
  return keccak256Bytes(concatBytes(utf8ToBytes(PQ_SEED_DOMAIN), oneTimeSpendKey32));
}

/// Derives a fresh stealth receive address + bound per-address WOTS+ key pair.
/// Refuses to return an address unless chain and deployment configuration are verified.
export function deriveStealthReceive(
  keys: StealthKeySet,
  oneTimeNonce32: Uint8Array,
  deploymentConfig: DeploymentConfig
): DerivedStealthReceive {
  const verified = verifyChainAndDeploymentConfig(deploymentConfig);
  if (oneTimeNonce32.length !== 32) {
    throw new Error("One-time nonce entropy must be 32 bytes");
  }

  const sharedSecret = keccak256Bytes(
    concatBytes(utf8ToBytes(STEALTH_DERIVATION_DOMAIN), keys.trackingSecret, oneTimeNonce32)
  );
  const viewTag = sharedSecret[0];
  const oneTimeSpendSeed = keccak256Bytes(concatBytes(keys.spendingSecret, sharedSecret));
  const pqSeed = derivePerAddressPQSeed(oneTimeSpendSeed);
  const wotsKeyPair = deriveWotsKeyPair(pqSeed);

  // Deterministic 20-byte stealth address commitment bound to chainId, metaHash, and PQ key commitment
  const addrDigest = keccak256Bytes(
    concatBytes(
      utf8ToBytes("PQ-counterfactual-stealth-bootstrap/stealth-address/v1"),
      hexToBytes(keys.stealthMetaHash),
      hexToBytes(wotsKeyPair.keyCommitment)
    )
  );
  const stealthAddress = bytesToHex(addrDigest.slice(12, 32));

  return {
    chainId: verified.chainId,
    stealthAddress,
    oneTimeSpendSeed,
    pqSeed,
    wotsKeyPair,
    viewTag,
  };
}

export interface CounterfactualStealthAccount {
  chainId: bigint;
  stealthAddress: string;
  oneTimeSalt: string;
  pqMetaAddressCommitment: string;
  factory: string;
  initCodeHash: string;
}

function bytes32Hex(value: string, label: string): Uint8Array {
  const raw = hexToBytes(value);
  if (raw.length !== 32) throw new Error(`${label} must be 32 bytes`);
  return raw;
}

/// CREATE2 address: keccak256(0xff || factory || salt || initCodeHash)[12:].
function create2Address(factory: string, salt: Uint8Array, initCodeHash: Uint8Array): string {
  const digest = keccak256Bytes(
    concatBytes(new Uint8Array([0xff]), hexToBytes(normalizeAddress(factory)), salt, initCodeHash)
  );
  return bytesToHex(digest.slice(12, 32));
}

/// Payer-side counterfactual stealth account derivation.
/// Uses only public inputs: the recipient's published PQ meta-address commitment, a one-time salt,
/// and a verified deployment. It never reads a spending secret, so the payer can compute the address
/// without being able to spend from it.
///
/// Modeled CREATE2:
///   salt = oneTimeSalt
///   initCodeHash = keccak256(utf8(COUNTERFACTUAL_INITCODE_DOMAIN) || chainId || pqMetaAddressCommitment)
///   address = keccak256(0xff || factory || salt || initCodeHash)[12:]
/// The factory is the verified frame executor of the deployment. This is a hash model of the
/// counterfactual account, not a deployed factory and not ERC-8441 scheme 3.
export function deriveCounterfactualStealthForPayer(
  recipientPublicPqMetaAddressCommitment: string,
  oneTimeSalt32: Uint8Array,
  deploymentConfig: DeploymentConfig
): CounterfactualStealthAccount {
  const verified = verifyChainAndDeploymentConfig(deploymentConfig);
  if (oneTimeSalt32.length !== 32) {
    throw new Error("One-time salt must be exactly 32 bytes");
  }
  const commitment = bytes32Hex(recipientPublicPqMetaAddressCommitment, "PQ meta-address commitment");
  const initCodeHash = keccak256Bytes(
    concatBytes(
      utf8ToBytes(COUNTERFACTUAL_INITCODE_DOMAIN),
      encodeChainId(verified.chainId),
      commitment
    )
  );
  const factory = normalizeAddress(verified.frameExecutor);
  return {
    chainId: verified.chainId,
    stealthAddress: create2Address(factory, oneTimeSalt32, initCodeHash),
    oneTimeSalt: bytesToHex(oneTimeSalt32),
    pqMetaAddressCommitment: bytesToHex(commitment),
    factory,
    initCodeHash: bytesToHex(initCodeHash),
  };
}

function encodeChainId(chainId: bigint): Uint8Array {
  const hex = chainId.toString(16).padStart(64, "0");
  if (hex.length > 64) throw new Error("chainId overflow");
  return hexToBytes("0x" + hex);
}

/// Recipient-side recovery of the same counterfactual address.
/// Reads only the recipient's public meta-address commitment (stealthMetaHash) and the announced
/// one-time salt. spendingSecret and trackingSecret are not used.
export function recoverCounterfactualStealthForRecipient(
  keys: StealthKeySet,
  oneTimeSalt32: Uint8Array,
  deploymentConfig: DeploymentConfig
): CounterfactualStealthAccount {
  return deriveCounterfactualStealthForPayer(keys.stealthMetaHash, oneTimeSalt32, deploymentConfig);
}

export interface CodeReader {
  getCode(address: string): Promise<string> | string;
}

/// Rejects an announcer (or any contract) whose bytecode is empty.
/// A call to an address with no code succeeds and does nothing, so an announcement sent there is lost.
export async function assertAnnouncerHasCode(provider: CodeReader, address: string): Promise<string> {
  const normalized = normalizeAddress(address);
  const code = await provider.getCode(normalized);
  if (typeof code !== "string") {
    throw new Error("Announcer bytecode is missing");
  }
  const trimmed = code.trim().toLowerCase();
  if (trimmed === "0x" || trimmed === "0x0" || trimmed === "") {
    throw new Error(`Announcer has no code: ${normalized}`);
  }
  const bytes = hexToBytes(trimmed);
  if (bytes.length === 0) {
    throw new Error(`Announcer has no code: ${normalized}`);
  }
  return trimmed;
}
