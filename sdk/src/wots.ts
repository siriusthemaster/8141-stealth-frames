// Pure-TypeScript Winternitz One-Time Signature (WOTS+, Keccak-256, w=16, L=67)
// Exact 1:1 parity with src/verifiers/WinternitzOTSVerifier.sol
// Author: Sirius (@siriusthemaster)

import { bytesToHex, concatBytes, hexToBytes, keccak256Bytes, utf8ToBytes } from "./keccak.ts";

export const WOTS_W = 16;
export const WOTS_MAX_STEP = 15;
export const WOTS_L1 = 64;
export const WOTS_L2 = 3;
export const WOTS_TOTAL_CHAINS = 67;
export const WOTS_SIG_LENGTH = 2144;
export const WOTS_PUBKEY_LENGTH = 64;

export interface WotsKeyPair {
  seed: Uint8Array;        // 32 bytes
  domainSeed: Uint8Array;  // 32 bytes
  secretChains: Uint8Array[]; // 67 x 32 bytes (step 0)
  publicTips: Uint8Array[];   // 67 x 32 bytes (step 15)
  pkRoot: Uint8Array;      // 32 bytes = keccak256(pk_0 || ... || pk_66)
  pubKey: Uint8Array;      // 64 bytes = domainSeed || pkRoot
  keyCommitment: string;   // 0x-prefixed keccak256(pubKey)
}

function walkChain(
  domainSeed: Uint8Array,
  chainIdx: number,
  startStep: number,
  endStep: number,
  startNode: Uint8Array
): Uint8Array {
  let current = startNode;
  const buf = new Uint8Array(66);
  buf.set(domainSeed, 0);
  buf[32] = chainIdx & 0xff;
  for (let s = startStep; s < endStep; s++) {
    buf[33] = s & 0xff;
    buf.set(current, 34);
    current = keccak256Bytes(buf);
  }
  return current;
}

export function deriveWotsKeyPair(seed32: Uint8Array, domainTag = "EIP-8141/WOTS-W16/v1"): WotsKeyPair {
  if (seed32.length !== 32) {
    throw new Error("WOTS seed must be 32 bytes");
  }
  const domainSeed = keccak256Bytes(concatBytes(utf8ToBytes(domainTag), seed32));
  const secretChains: Uint8Array[] = [];
  const publicTips: Uint8Array[] = [];

  for (let c = 0; c < WOTS_TOTAL_CHAINS; c++) {
    const sk = keccak256Bytes(concatBytes(seed32, new Uint8Array([c]), domainSeed));
    const pk = walkChain(domainSeed, c, 0, WOTS_MAX_STEP, sk);
    secretChains.push(sk);
    publicTips.push(pk);
  }

  const pkBuffer = concatBytes(...publicTips);
  const pkRoot = keccak256Bytes(pkBuffer);
  const pubKey = concatBytes(domainSeed, pkRoot);
  const keyCommitment = bytesToHex(keccak256Bytes(pubKey));

  return {
    seed: new Uint8Array(seed32),
    domainSeed,
    secretChains,
    publicTips,
    pkRoot,
    pubKey,
    keyCommitment,
  };
}

export function signWots(keyPair: WotsKeyPair, digestHex: string): Uint8Array {
  const digest = hexToBytes(digestHex);
  if (digest.length !== 32) {
    throw new Error("Digest must be 32 bytes");
  }

  const sigChunks: Uint8Array[] = [];
  let checksum = 0;

  for (let c = 0; c < WOTS_L1; c++) {
    const b = digest[c >> 1];
    const nib = (c & 1) === 0 ? (b >> 4) & 0x0f : b & 0x0f;
    checksum += WOTS_MAX_STEP - nib;
    sigChunks.push(walkChain(keyPair.domainSeed, c, 0, nib, keyPair.secretChains[c]));
  }

  const csNibbles = [(checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f];
  for (let i = 0; i < WOTS_L2; i++) {
    const c = 64 + i;
    sigChunks.push(walkChain(keyPair.domainSeed, c, 0, csNibbles[i], keyPair.secretChains[c]));
  }

  return concatBytes(...sigChunks);
}

export function verifyWots(digestHex: string, pubKey: Uint8Array, signature: Uint8Array): boolean {
  if (pubKey.length !== WOTS_PUBKEY_LENGTH || signature.length !== WOTS_SIG_LENGTH) {
    return false;
  }
  const digest = hexToBytes(digestHex);
  if (digest.length !== 32) return false;

  const domainSeed = pubKey.slice(0, 32);
  const expectedRoot = pubKey.slice(32, 64);

  const tips: Uint8Array[] = [];
  let checksum = 0;

  for (let c = 0; c < WOTS_L1; c++) {
    const b = digest[c >> 1];
    const nib = (c & 1) === 0 ? (b >> 4) & 0x0f : b & 0x0f;
    checksum += WOTS_MAX_STEP - nib;
    const word = signature.slice(c * 32, (c + 1) * 32);
    tips.push(walkChain(domainSeed, c, nib, WOTS_MAX_STEP, word));
  }

  const csNibbles = [(checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f];
  for (let i = 0; i < WOTS_L2; i++) {
    const c = 64 + i;
    const word = signature.slice(c * 32, (c + 1) * 32);
    tips.push(walkChain(domainSeed, c, csNibbles[i], WOTS_MAX_STEP, word));
  }

  const computedRoot = keccak256Bytes(concatBytes(...tips));
  for (let i = 0; i < 32; i++) {
    if (computedRoot[i] !== expectedRoot[i]) return false;
  }
  return true;
}
