import test from "node:test";
import assert from "node:assert/strict";
import {
  buildStealthFrameTx,
  computeFrameSigHash,
  derivePerAddressPQSeed,
  deriveStealthKeys,
  deriveStealthReceive,
  deriveCounterfactualStealthForPayer,
  recoverCounterfactualStealthForRecipient,
  encodeFrameEnvelope,
  hexToBytes,
  signWots,
  VERIFIED_DEPLOYMENTS,
  verifyChainAndDeploymentConfig,
  verifyWots,
} from "../src/index.ts";

test("stealth meta-address, receive address, and PQ key derivation make 0 outbound calls and 0 storage/clipboard writes", () => {
  const events: string[] = [];
  const origFetch = globalThis.fetch;
  const origLocalStorage = (globalThis as Record<string, unknown>).localStorage;
  const origSessionStorage = (globalThis as Record<string, unknown>).sessionStorage;
  const origIndexedDB = (globalThis as Record<string, unknown>).indexedDB;
  const origWebSocket = (globalThis as Record<string, unknown>).WebSocket;
  const origNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  const makeStorageTrap = (name: string) => ({
    getItem(k: string) { events.push(`${name}.getItem:${k}`); return null; },
    setItem(k: string) { events.push(`${name}.setItem:${k}`); },
    removeItem(k: string) { events.push(`${name}.removeItem:${k}`); },
    clear() { events.push(`${name}.clear`); },
  });

  (globalThis as Record<string, unknown>).fetch = () => {
    events.push("fetch");
    throw new Error("fetch forbidden during key derivation");
  };
  (globalThis as Record<string, unknown>).localStorage = makeStorageTrap("localStorage");
  (globalThis as Record<string, unknown>).sessionStorage = makeStorageTrap("sessionStorage");
  (globalThis as Record<string, unknown>).indexedDB = {
    open(name: string) { events.push(`indexedDB.open:${name}`); throw new Error("indexedDB forbidden"); },
  };
  (globalThis as Record<string, unknown>).WebSocket = class {
    constructor(url: string) {
      events.push(`WebSocket:${url}`);
      throw new Error("WebSocket forbidden");
    }
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText() { events.push("clipboard.writeText"); throw new Error("clipboard forbidden"); },
        write() { events.push("clipboard.write"); throw new Error("clipboard forbidden"); },
        readText() { events.push("clipboard.readText"); throw new Error("clipboard forbidden"); },
      },
    },
  });

  try {
    const masterSeed = hexToBytes("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const oneTimeNonce = hexToBytes("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    const cfg = VERIFIED_DEPLOYMENTS["705632405"];

    const keys = deriveStealthKeys(masterSeed);
    const recv = deriveStealthReceive(keys, oneTimeNonce, cfg);
    const pqSeed = derivePerAddressPQSeed(recv.oneTimeSpendSeed);
    assert.equal(pqSeed.length, 32);
    const payer = deriveCounterfactualStealthForPayer(keys.stealthMetaHash, oneTimeNonce, cfg);
    const recovered = recoverCounterfactualStealthForRecipient(keys, oneTimeNonce, cfg);
    assert.equal(payer.stealthAddress, recovered.stealthAddress);

    const txn = buildStealthFrameTx({
      chainId: cfg.chainId,
      nonce: 0n,
      stealthAccount: recv.stealthAddress,
      maxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGas: 10_000_000_000n,
      verifyFrameData: "0x1234",
      paymaster: { address: cfg.paymaster, paymasterFrameData: "0x5678" },
      senderFrameData: "0x9abc",
    });
    const sigHash = computeFrameSigHash(txn);
    const sig = signWots(recv.wotsKeyPair, sigHash);
    assert.equal(verifyWots(sigHash, recv.wotsKeyPair.pubKey, sig), true);
    assert.ok(encodeFrameEnvelope(txn).startsWith("0x06"));

    assert.deepEqual(events, [], "Expected 0 outbound calls and 0 storage/clipboard writes");
  } finally {
    (globalThis as Record<string, unknown>).fetch = origFetch;
    (globalThis as Record<string, unknown>).localStorage = origLocalStorage;
    (globalThis as Record<string, unknown>).sessionStorage = origSessionStorage;
    (globalThis as Record<string, unknown>).indexedDB = origIndexedDB;
    (globalThis as Record<string, unknown>).WebSocket = origWebSocket;
    if (origNavigatorDescriptor) {
      Object.defineProperty(globalThis, "navigator", origNavigatorDescriptor);
    } else {
      delete (globalThis as Record<string, unknown>).navigator;
    }
  }
});

test("refuses to expose stealth receive address when chainId or deployment config is unverified", () => {
  const keys = deriveStealthKeys(hexToBytes("0x1111111111111111111111111111111111111111111111111111111111111111"));
  const nonceEntropy = hexToBytes("0x2222222222222222222222222222222222222222222222222222222222222222");
  const valid = VERIFIED_DEPLOYMENTS["31337"];

  assert.doesNotThrow(() => verifyChainAndDeploymentConfig(valid));

  // Unverified chainId (e.g. unknown chain 999999)
  assert.throws(
    () => deriveStealthReceive(keys, nonceEntropy, { ...valid, chainId: 999999n }),
    /Unverified chainId/
  );

  // Mismatched paymaster address
  assert.throws(
    () => deriveStealthReceive(keys, nonceEntropy, { ...valid, paymaster: "0x000000000000000000000000000000000000dead" }),
    /Deployment config mismatch/
  );

  // Mismatched announcer address
  assert.throws(
    () => deriveStealthReceive(keys, nonceEntropy, { ...valid, announcer: "0x000000000000000000000000000000000000dead" }),
    /Deployment config mismatch/
  );
});
