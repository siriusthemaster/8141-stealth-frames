// EIP-8141 Frame-Transaction Builder, Envelope Encoder, and SigHash Calculator
// Exact 1:1 parity with src/FrameExecutorHarness.sol and src/StealthFramePaymaster.sol
// Author: Sirius (@siriusthemaster)

import {
  bytesToHex,
  concatBytes,
  encodeAddress,
  encodeBytes1,
  encodeBytes32,
  encodeUint256,
  hexToBytes,
  keccak256Bytes,
  keccak256Hex,
} from "./keccak.ts";

export const FrameMode = Object.freeze({
  DEFAULT: 0,
  VERIFY: 1,
  SENDER: 2,
} as const);

export type FrameModeValue = (typeof FrameMode)[keyof typeof FrameMode];

export interface Frame {
  mode: FrameModeValue;
  target: string;
  gasLimit: bigint;
  data: string; // 0x-prefixed hex
}

export interface FrameTransaction {
  chainId: bigint;
  nonce: bigint;
  sender: string;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  maxFeePerBlobGas: bigint;
  frames: Frame[];
}

export interface BuildStealthFrameTxParams {
  chainId: bigint;
  nonce: bigint;
  stealthAccount: string;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  maxFeePerBlobGas?: bigint;
  verifyFrameData: string;
  verifyGasLimit?: bigint;
  paymaster?: {
    address: string;
    paymasterFrameData: string;
    gasLimit?: bigint;
  };
  senderFrameData: string;
  senderGasLimit?: bigint;
}

const EMPTY_BYTES_HASH = keccak256Hex(new Uint8Array(0));

/// Builds a canonical EIP-8141 stealth FrameTransaction:
/// - Sponsored mode:  [VERIFY(sender), VERIFY(paymaster), SENDER(sender)]
/// - Self-funded mode: [VERIFY(sender), SENDER(sender)]
export function buildStealthFrameTx(params: BuildStealthFrameTxParams): FrameTransaction {
  const frames: Frame[] = [
    {
      mode: FrameMode.VERIFY,
      target: params.stealthAccount,
      gasLimit: params.verifyGasLimit ?? 650_000n,
      data: params.verifyFrameData,
    },
  ];

  if (params.paymaster) {
    frames.push({
      mode: FrameMode.VERIFY,
      target: params.paymaster.address,
      gasLimit: params.paymaster.gasLimit ?? 150_000n,
      data: params.paymaster.paymasterFrameData,
    });
  }

  frames.push({
    mode: FrameMode.SENDER,
    target: params.stealthAccount,
    gasLimit: params.senderGasLimit ?? 250_000n,
    data: params.senderFrameData,
  });

  return {
    chainId: params.chainId,
    nonce: params.nonce,
    sender: params.stealthAccount,
    maxPriorityFeePerGas: params.maxPriorityFeePerGas,
    maxFeePerGas: params.maxFeePerGas,
    maxFeePerBlobGas: params.maxFeePerBlobGas ?? 0n,
    frames,
  };
}

/// Computes canonical EIP-8141 signature hash matching FrameExecutorHarness.computeSigHash().
/// All VERIFY frames have their data cleared to empty bytes before hashing.
export function computeFrameSigHash(txn: FrameTransaction): string {
  const frameHashes: Uint8Array[] = [];
  for (const f of txn.frames) {
    const dataHash = f.mode === FrameMode.VERIFY ? EMPTY_BYTES_HASH : keccak256Hex(hexToBytes(f.data));
    const encodedFrame = concatBytes(
      encodeUint256(BigInt(f.mode)),
      encodeAddress(f.target),
      encodeUint256(f.gasLimit),
      encodeBytes32(dataHash)
    );
    frameHashes.push(keccak256Bytes(encodedFrame));
  }

  const framesDigest = keccak256Hex(concatBytes(...frameHashes));
  const envelopePreimage = concatBytes(
    encodeBytes1(0x06),
    encodeUint256(txn.chainId),
    encodeUint256(txn.nonce),
    encodeAddress(txn.sender),
    encodeUint256(txn.maxPriorityFeePerGas),
    encodeUint256(txn.maxFeePerGas),
    encodeUint256(txn.maxFeePerBlobGas),
    encodeBytes32(framesDigest)
  );
  return keccak256Hex(envelopePreimage);
}

/// Computes canonical replay-protected paymaster commitment hash matching
/// StealthFramePaymaster.computeFrameCommitment().
export function computeFrameCommitment(
  chainId: bigint,
  sender: string,
  nonce: bigint,
  sigHash: string
): string {
  return keccak256Hex(
    concatBytes(
      encodeUint256(chainId),
      encodeAddress(sender),
      encodeUint256(nonce),
      encodeBytes32(sigHash)
    )
  );
}

/// Encodes a deterministic Type 6 EIP-8141 wire envelope (0x06 || header || frame count || frames).
export function encodeFrameEnvelope(txn: FrameTransaction): string {
  const parts: Uint8Array[] = [
    new Uint8Array([0x06]),
    encodeUint256(txn.chainId),
    encodeUint256(txn.nonce),
    encodeAddress(txn.sender),
    encodeUint256(txn.maxPriorityFeePerGas),
    encodeUint256(txn.maxFeePerGas),
    encodeUint256(txn.maxFeePerBlobGas),
    encodeUint256(BigInt(txn.frames.length)),
  ];

  for (const f of txn.frames) {
    const dataBytes = hexToBytes(f.data);
    parts.push(
      new Uint8Array([f.mode & 0xff]),
      hexToBytes(f.target),
      encodeUint256(f.gasLimit),
      encodeUint256(BigInt(dataBytes.length)),
      dataBytes
    );
  }

  return bytesToHex(concatBytes(...parts));
}

/// Computes EIP-7623 / EIP-8141 calldata floor gas matching FrameExecutorHarness.computeCalldataGas().
export function computeCalldataGas(txn: FrameTransaction): bigint {
  let zeroBytes = 0n;
  let nonZeroBytes = 0n;
  for (const f of txn.frames) {
    const d = hexToBytes(f.data);
    for (let i = 0; i < d.length; i++) {
      if (d[i] === 0) zeroBytes++;
      else nonZeroBytes++;
    }
  }
  const standard = zeroBytes * 4n + nonZeroBytes * 16n;
  const floorCost = zeroBytes * 10n + nonZeroBytes * 40n;
  return floorCost > standard ? floorCost : standard;
}

/// Digest that PQStealthAccount.validateFrame verifies.
/// VERIFY frame data is elided from sigHash in this harness model, so selfFund is bound here:
/// keccak256(abi.encode(sigHash, selfFund)).
export function computeAccountSignedDigest(sigHash: string, selfFund: boolean): string {
  const flag = new Uint8Array(32);
  if (selfFund) flag[31] = 1;
  return keccak256Hex(concatBytes(encodeBytes32(sigHash), flag));
}
