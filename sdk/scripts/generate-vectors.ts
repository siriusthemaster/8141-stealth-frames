// Deterministic generator for vectors/eip8141-stealth-vectors.json
// Validated by BOTH sdk/test/vectors.test.ts and Foundry test/VectorParity.t.sol
// Author: Sirius (@siriusthemaster)

import { writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { bytesToHex, hexToBytes } from "../src/keccak.ts";
import {
  derivePerAddressPQSeed,
  deriveStealthKeys,
  deriveStealthReceive,
  VERIFIED_DEPLOYMENTS,
} from "../src/erc8441.ts";
import { signWots, verifyWots } from "../src/wots.ts";
import {
  buildStealthFrameTx,
  computeCalldataGas,
  computeFrameCommitment,
  computeFrameSigHash,
  encodeFrameEnvelope,
} from "../src/frames.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const outPath = resolve(__dirname, "../../vectors/eip8141-stealth-vectors.json");

const masterSeedHex = "0x1111111111111111111111111111111111111111111111111111111111111111";
const oneTimeNonceHex = "0x2222222222222222222222222222222222222222222222222222222222222222";
const chainConfig = VERIFIED_DEPLOYMENTS["31337"];

const keys = deriveStealthKeys(hexToBytes(masterSeedHex));
const receive = deriveStealthReceive(keys, hexToBytes(oneTimeNonceHex), chainConfig);

// Deterministic sponsored EIP-8141 Frame Transaction
const txn = buildStealthFrameTx({
  chainId: 31337n,
  nonce: 0n,
  stealthAccount: receive.stealthAddress,
  maxPriorityFeePerGas: 1_000_000_000n,
  maxFeePerGas: 20_000_000_000n,
  maxFeePerBlobGas: 0n,
  verifyFrameData: "0xdeadbeef", // Excluded from sigHash because mode == VERIFY
  verifyGasLimit: 650_000n,
  paymaster: {
    address: chainConfig.paymaster,
    paymasterFrameData: "0xcafebabe", // Excluded from sigHash because mode == VERIFY
    gasLimit: 150_000n,
  },
  senderFrameData: "0xb61d27f6000000000000000000000000000000000000000000000000000000000000beef",
  senderGasLimit: 250_000n,
});

const sigHash = computeFrameSigHash(txn);
const frameCommitment = computeFrameCommitment(txn.chainId, txn.sender, txn.nonce, sigHash);
const envelopeHex = encodeFrameEnvelope(txn);
const calldataGas = computeCalldataGas(txn);

const wotsSig = signWots(receive.wotsKeyPair, sigHash);
if (!verifyWots(sigHash, receive.wotsKeyPair.pubKey, wotsSig)) {
  throw new Error("Self-check failed for generated WOTS+ signature");
}

// Create a 1-bit tampered signature for negative cross-language verification
const tamperedSig = new Uint8Array(wotsSig);
tamperedSig[0] ^= 0x01;
if (verifyWots(sigHash, receive.wotsKeyPair.pubKey, tamperedSig)) {
  throw new Error("Tampered signature unexpectedly verified");
}

const vectorPayload = {
  version: "1.0.0",
  spec: "EIP-8141 + counterfactual PQ stealth bootstrap model + WOTS-KECCAK256-W16",
  erc8441: {
    masterSeed: masterSeedHex,
    oneTimeNonce: oneTimeNonceHex,
    schemeId: keys.schemeId,
    stealthMetaHash: keys.stealthMetaHash,
    stealthAddress: receive.stealthAddress,
    oneTimeSpendSeed: bytesToHex(receive.oneTimeSpendSeed),
    pqSeed: bytesToHex(receive.pqSeed),
    pqSeedRecomputed: bytesToHex(derivePerAddressPQSeed(receive.oneTimeSpendSeed)),
    viewTag: receive.viewTag,
  },
  wots: {
    domainSeed: bytesToHex(receive.wotsKeyPair.domainSeed),
    pkRoot: bytesToHex(receive.wotsKeyPair.pkRoot),
    pubKey: bytesToHex(receive.wotsKeyPair.pubKey),
    keyCommitment: receive.wotsKeyPair.keyCommitment,
    digest: sigHash,
    validSignature: bytesToHex(wotsSig),
    tamperedSignature: bytesToHex(tamperedSig),
  },
  frameTx: {
    chainId: txn.chainId.toString(),
    nonce: txn.nonce.toString(),
    sender: txn.sender,
    maxPriorityFeePerGas: txn.maxPriorityFeePerGas.toString(),
    maxFeePerGas: txn.maxFeePerGas.toString(),
    maxFeePerBlobGas: txn.maxFeePerBlobGas.toString(),
    frames: txn.frames.map((f) => ({
      mode: f.mode,
      target: f.target,
      gasLimit: f.gasLimit.toString(),
      data: f.data,
    })),
    sigHash,
    frameCommitment,
    calldataGas: calldataGas.toString(),
    envelopeHex,
  },
};

writeFileSync(outPath, JSON.stringify(vectorPayload, null, 2) + "\n", "utf8");
console.log("Generated vectors at:", outPath);
console.log("stealthAddress:", receive.stealthAddress);
console.log("sigHash:", sigHash);
console.log("frameCommitment:", frameCommitment);
console.log("wots.pkRoot:", bytesToHex(receive.wotsKeyPair.pkRoot));
