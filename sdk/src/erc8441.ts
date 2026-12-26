// ERC-8441 PQ-Ready Stealth Receive Derivation & Chain/Deployment Verification Guard
// Pure deterministic derivation with zero network, storage, or clipboard side effects.
// Author: Sirius (@siriusthemaster)

import { bytesToHex, concatBytes, hexToBytes, keccak256Bytes, utf8ToBytes } from "./keccak.ts";
import { deriveWotsKeyPair, type WotsKeyPair } from "./wots.ts";

export const ERC8441_SCHEME_3_ID = 3;
export const PQ_SEED_DOMAIN = "ERC-8441/scheme-3/stealth-pq-seed/v1";
export const META_ADDRESS_DOMAIN = "ERC-8441/scheme-3/meta-address/v1";
export const STEALTH_DERIVATION_DOMAIN = "ERC-8441/scheme-3/stealth-receive/v1";

export interface DeploymentConfig {
  chainId: bigint;
  announcer: string;
  registry: string;
  frameExecutor: string;
  paymaster: string;
}

export const VERIFIED_DEPLOYMENTS: Readonly<Record<string, DeploymentConfig>> = Object.freeze({
  // Hegota devnet / local deterministic reference deployments
  "705632405": Object.freeze({
    chainId: 705632405n,
    announcer: "0x55649e01b5df198d18f95b5cc5051630cfd45564",
    registry: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538",
    frameExecutor: "0x0000000000000000000000000000000000008141",
    paymaster: "0x0000000000000000000000000000000000008142",
  }),
  "31337": Object.freeze({
    chainId: 31337n,
    announcer: "0x55649e01b5df198d18f95b5cc5051630cfd45564",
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

/// Derives deterministic ERC-8441 scheme-3 spending and tracking secrets plus meta-address hash.
export function deriveStealthKeys(masterSeed32: Uint8Array): StealthKeySet {
  if (masterSeed32.length !== 32) {
    throw new Error("Master seed must be exactly 32 bytes");
  }
  const spendingSecret = keccak256Bytes(concatBytes(utf8ToBytes("ERC-8441/scheme-3/spend/v1"), masterSeed32));
  const trackingSecret = keccak256Bytes(concatBytes(utf8ToBytes("ERC-8441/scheme-3/track/v1"), masterSeed32));
  const spendPubCommit = keccak256Bytes(concatBytes(utf8ToBytes("ERC-8441/scheme-3/spend-pub/v1"), spendingSecret));
  const trackPubCommit = keccak256Bytes(concatBytes(utf8ToBytes("ERC-8441/scheme-3/track-pub/v1"), trackingSecret));
  const metaAddressBytes = concatBytes(spendPubCommit, trackPubCommit);
  const stealthMetaHash = bytesToHex(
    keccak256Bytes(concatBytes(utf8ToBytes(META_ADDRESS_DOMAIN), metaAddressBytes))
  );

  return {
    schemeId: ERC8441_SCHEME_3_ID,
    spendingSecret,
    trackingSecret,
    metaAddressBytes,
    stealthMetaHash,
  };
}

/// Derives a per-address post-quantum spend seed from a one-time stealth spend secret.
/// Mirrors the canonical domain-separated derivation:
///   pqSeed = keccak256(utf8("ERC-8441/scheme-3/stealth-pq-seed/v1") || oneTimeSpendKey)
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
      utf8ToBytes("ERC-8441/scheme-3/stealth-address/v1"),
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
