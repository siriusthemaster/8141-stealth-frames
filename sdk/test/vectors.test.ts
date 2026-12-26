import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  bytesToHex,
  computeCalldataGas,
  computeFrameCommitment,
  computeFrameSigHash,
  derivePerAddressPQSeed,
  deriveStealthKeys,
  deriveStealthReceive,
  encodeFrameEnvelope,
  FrameMode,
  hexToBytes,
  signWots,
  VERIFIED_DEPLOYMENTS,
  verifyWots,
  type FrameTransaction,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const vectorPath = resolve(__dirname, "../../vectors/eip8141-stealth-vectors.json");
const vec = JSON.parse(readFileSync(vectorPath, "utf8"));

test("ERC-8441 vector derivation matches deterministically", () => {
  const keys = deriveStealthKeys(hexToBytes(vec.erc8441.masterSeed));
  assert.equal(keys.schemeId, vec.erc8441.schemeId);
  assert.equal(keys.stealthMetaHash, vec.erc8441.stealthMetaHash);

  const recv = deriveStealthReceive(keys, hexToBytes(vec.erc8441.oneTimeNonce), VERIFIED_DEPLOYMENTS["31337"]);
  assert.equal(recv.stealthAddress, vec.erc8441.stealthAddress);
  assert.equal(bytesToHex(recv.oneTimeSpendSeed), vec.erc8441.oneTimeSpendSeed);
  assert.equal(bytesToHex(recv.pqSeed), vec.erc8441.pqSeed);
  assert.equal(bytesToHex(derivePerAddressPQSeed(recv.oneTimeSpendSeed)), vec.erc8441.pqSeedRecomputed);
  assert.equal(recv.viewTag, vec.erc8441.viewTag);
});

test("EIP-8141 frame sigHash clears VERIFY calldata and matches vector", () => {
  const txn: FrameTransaction = {
    chainId: BigInt(vec.frameTx.chainId),
    nonce: BigInt(vec.frameTx.nonce),
    sender: vec.frameTx.sender,
    maxPriorityFeePerGas: BigInt(vec.frameTx.maxPriorityFeePerGas),
    maxFeePerGas: BigInt(vec.frameTx.maxFeePerGas),
    maxFeePerBlobGas: BigInt(vec.frameTx.maxFeePerBlobGas),
    frames: vec.frameTx.frames.map((f: { mode: number; target: string; gasLimit: string; data: string }) => ({
      mode: f.mode as 0 | 1 | 2,
      target: f.target,
      gasLimit: BigInt(f.gasLimit),
      data: f.data,
    })),
  };

  assert.equal(computeFrameSigHash(txn), vec.frameTx.sigHash);
  assert.equal(
    computeFrameCommitment(txn.chainId, txn.sender, txn.nonce, vec.frameTx.sigHash),
    vec.frameTx.frameCommitment
  );
  assert.equal(computeCalldataGas(txn).toString(), vec.frameTx.calldataGas);
  assert.equal(encodeFrameEnvelope(txn), vec.frameTx.envelopeHex);

  // Mutating VERIFY frame calldata MUST NOT change sigHash (EIP-8141 invariant)
  const mutatedVerify: FrameTransaction = {
    ...txn,
    frames: txn.frames.map((f) => (f.mode === FrameMode.VERIFY ? { ...f, data: "0x1122334455667788" } : f)),
  };
  assert.equal(computeFrameSigHash(mutatedVerify), vec.frameTx.sigHash);

  // Mutating SENDER frame calldata MUST change sigHash
  const mutatedSender: FrameTransaction = {
    ...txn,
    frames: txn.frames.map((f) => (f.mode === FrameMode.SENDER ? { ...f, data: "0x9999" } : f)),
  };
  assert.notEqual(computeFrameSigHash(mutatedSender), vec.frameTx.sigHash);
});

test("WOTS+ vector signature verifies and 1-bit tampered signature fails", () => {
  const pubKey = hexToBytes(vec.wots.pubKey);
  const validSig = hexToBytes(vec.wots.validSignature);
  const tamperedSig = hexToBytes(vec.wots.tamperedSignature);

  assert.equal(verifyWots(vec.wots.digest, pubKey, validSig), true);
  assert.equal(verifyWots(vec.wots.digest, pubKey, tamperedSig), false);

  // Re-signing from derived keys produces bit-identical signature
  const keys = deriveStealthKeys(hexToBytes(vec.erc8441.masterSeed));
  const recv = deriveStealthReceive(keys, hexToBytes(vec.erc8441.oneTimeNonce), VERIFIED_DEPLOYMENTS["31337"]);
  assert.equal(bytesToHex(signWots(recv.wotsKeyPair, vec.wots.digest)), vec.wots.validSignature);
});
