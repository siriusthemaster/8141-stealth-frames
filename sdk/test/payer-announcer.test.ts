import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertAnnouncerHasCode,
  computeAccountSignedDigest,
  deriveCounterfactualStealthForPayer,
  deriveStealthKeys,
  ERC5564_ANNOUNCER,
  ERC6538_REGISTRY,
  hexToBytes,
  recoverCounterfactualStealthForRecipient,
  VERIFIED_DEPLOYMENTS,
  verifyChainAndDeploymentConfig,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));

test("payer and recipient derive the same counterfactual stealth address without sharing a secret", () => {
  const keys = deriveStealthKeys(hexToBytes("0x1111111111111111111111111111111111111111111111111111111111111111"));
  const salt = hexToBytes("0x3333333333333333333333333333333333333333333333333333333333333333");
  const cfg = VERIFIED_DEPLOYMENTS["31337"];

  // Payer sees only the published commitment.
  const payer = deriveCounterfactualStealthForPayer(keys.stealthMetaHash, salt, cfg);

  // Recipient recovery must not depend on spending or tracking secrets.
  const blinded = {
    ...keys,
    spendingSecret: new Uint8Array(32),
    trackingSecret: new Uint8Array(32),
  };
  const recipient = recoverCounterfactualStealthForRecipient(blinded, salt, cfg);

  assert.equal(payer.stealthAddress, recipient.stealthAddress);
  assert.equal(payer.initCodeHash, recipient.initCodeHash);
  assert.equal(payer.pqMetaAddressCommitment, keys.stealthMetaHash);
  assert.match(payer.stealthAddress, /^0x[0-9a-f]{40}$/);

  const otherSalt = hexToBytes("0x4444444444444444444444444444444444444444444444444444444444444444");
  const other = deriveCounterfactualStealthForPayer(keys.stealthMetaHash, otherSalt, cfg);
  assert.notEqual(other.stealthAddress, payer.stealthAddress);

  const source = readFileSync(resolve(__dirname, "../src/erc8441.ts"), "utf8");
  const payerFn = source.slice(source.indexOf("export function deriveCounterfactualStealthForPayer"));
  const payerBody = payerFn.slice(0, payerFn.indexOf("export function recoverCounterfactualStealthForRecipient"));
  const payerCode = payerBody.split("\n").filter((line: string) => !line.trim().startsWith("///") && !line.trim().startsWith("//")).join("\n");
  assert.equal(payerCode.includes("spendingSecret"), false);
  assert.equal(source.includes("ERC-8441/scheme-3/"), false);
});

test("VERIFIED_DEPLOYMENTS uses the canonical ERC-5564 announcer and ERC-6538 registry", () => {
  assert.equal(ERC5564_ANNOUNCER, "0x55649e01b5df198d18d95b5cc5051630cfd45564");
  assert.equal(ERC6538_REGISTRY, "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538");
  for (const chain of ["31337", "705632405"]) {
    const cfg = VERIFIED_DEPLOYMENTS[chain];
    assert.equal(cfg.announcer, ERC5564_ANNOUNCER);
    assert.equal(cfg.registry, ERC6538_REGISTRY);
    assert.doesNotThrow(() => verifyChainAndDeploymentConfig(cfg));
  }
  assert.throws(
    () => verifyChainAndDeploymentConfig({
      ...VERIFIED_DEPLOYMENTS["31337"],
      announcer: "0x55649e01b5df198d18f95b5cc5051630cfd45564",
    }),
    /Deployment config mismatch/
  );
});

test("assertAnnouncerHasCode rejects empty bytecode and accepts non-empty bytecode", async () => {
  const empty = { getCode: async () => "0x" };
  await assert.rejects(() => assertAnnouncerHasCode(empty, ERC5564_ANNOUNCER), /no code/);

  const emptySync = { getCode: () => "0x" };
  await assert.rejects(() => assertAnnouncerHasCode(emptySync, ERC5564_ANNOUNCER), /no code/);

  const present = { getCode: async (address: string) => {
    assert.equal(address, ERC5564_ANNOUNCER);
    return "0x6080604052";
  } };
  assert.equal(await assertAnnouncerHasCode(present, ERC5564_ANNOUNCER), "0x6080604052");
});

test("account signed digest binds selfFund", () => {
  const sigHash = "0x" + "11".repeat(32);
  const funded = computeAccountSignedDigest(sigHash, true);
  const sponsored = computeAccountSignedDigest(sigHash, false);
  assert.notEqual(funded, sponsored);
  assert.notEqual(funded, sigHash);
  assert.equal(computeAccountSignedDigest(sigHash, true), funded);
});
