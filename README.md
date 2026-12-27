# 8141-stealth-frames

Reference implementation, cross-language test vectors, stateful invariants, and gas benchmarks for **Native EIP-8141 Frame-Transaction Stealth Paymaster & Post-Quantum Verification**, uniting ERC-8441 PQ-ready stealth receive derivation with stateless EIP-8141 Frame-Transaction PQ spend verification.

Author: **Sirius (@siriusthemaster)**

## Architecture

```text
  Recipient (offline, 0 outbound calls)
    masterSeed32
      |
      +--> counterfactual PQ stealth bootstrap deriveStealthKeys() --> stealthMetaHash
      +--> per-payment deriveStealthReceive(oneTimeNonce32)
             |
             +--> oneTimeSpendSeed
             +--> pqSeed = keccak256("PQ-counterfactual-stealth-bootstrap/stealth-pq-seed/v1" || oneTimeSpendSeed)
             +--> WOTS+ (Keccak-256, w=16, L=67) keypair --> pkCommitment = keccak256(domainSeed || pkRoot)

  EIP-8141 Type 6 Frame Transaction (Sponsored Mode: Zero-ETH Stealth Account)
  +------------------------------------------------------------------------------------+
  | Frame 0 [VERIFY, STATICCALL]  target = PQStealthAccount                            |
  |   TXPARAMLOAD(0x08) -> txSigHash (VERIFY frame calldata excluded)                  |
  |   One-time scheme: Merkle proof that keccak256(pqPubKey) is leaf tx.nonce          |
  |   Reusable scheme: keccak256(pqPubKey) == activePqKeyCommitment                    |
  |   IPQVerifier.verify(keccak256(abi.encode(txSigHash, selfFund)), pqPubKey, pqSignature)                             |
  |   No storage write and no log. Returns APPROVE(EXECUTION) or APPROVE(BOTH)         |
  +------------------------------------------------------------------------------------+
  | Frame 1 [VERIFY, STATICCALL]  target = StealthFramePaymaster                       |
  |   Policy check: validUntil, maxGasPerTx, maxFeePerGasCeiling                       |
  |   Sponsor authorization: ECDSA signature by the sponsor's registered signer        |
  |   No replay map, no lock, no storage write. Returns APPROVE(PAYMENT)               |
  +------------------------------------------------------------------------------------+
  | Frame 2 [SENDER]  target = PQStealthAccount                                        |
  |   Requires EXECUTION && PAYMENT approved                                           |
  |   execute() / executeBatch() with per-frame revert isolation                       |
  |   Optional final retirement: executeAndClearActiveKey() retires in the same frame  |
  +------------------------------------------------------------------------------------+
  | Frame 3 [DEFAULT, optional]  target = StealthFramePaymaster                        |
  |   noteSponsor(sponsor): names the sponsor for later reconcile()                    |
  +------------------------------------------------------------------------------------+
  | Protocol settlement (no postOp hook exists in EIP-8141)                            |
  |   On APPROVE(PAYMENT) the protocol collects max_cost from the payer.               |
  |   After the last frame it returns the unused part to the payer.                    |
  +------------------------------------------------------------------------------------+

  Dual-Finish Fallback (Self-Funded Mode: No Paymaster Required)
  [Frame 0: VERIFY -> PQStealthAccount.validateFrame(..., selfFund=true) -> returns APPROVE(BOTH)]
  [Frame 1: SENDER -> PQStealthAccount.execute(...)]

  Pool as Gas Source (4-frame layout, no sponsor)
  [Frame 0: PROOF   -> modeled proof verifier]
  [Frame 1: DEFAULT -> UnmodifiedPrivacyPoolModel.sweepWithInnocenceProof(max_fee to the account)]
  [Frame 2: VERIFY  -> PQStealthAccount.validateFrame(..., selfFund=true) -> returns APPROVE(BOTH)]
  [Frame 3: SENDER  -> PQStealthAccount.execute(...)]
```

## #build

Four-step copyable quickstart:

```bash
# 1. Build all Solidity contracts (Foundry)
forge build

# 2. Run all Foundry unit, fuzz, cross-language vector parity, invariant, and benchmark tests
forge test -vv

# 3. Run the TypeScript SDK unit tests (zero-outbound-call guard, vector parity, llms.txt & hygiene)
cd sdk && npm test && cd ..

# 4. Run commit-SHA-seeded deterministic fuzzing
./scripts/fuzz-ci.sh
```

## EIP-8141 Opcode-to-Harness Mapping

On pre-Hegota EVM chains, `src/FrameExecutorHarness.sol` enforces the same state machine as native EIP-8141:

| Native EIP-8141 Primitive | Harness Equivalent (`IFrameContext` / `FrameExecutorHarness`) |
|---|---|
| `TXPARAMLOAD(0x01)` (nonce) | `txNonce()` |
| `TXPARAMLOAD(0x02)` (sender) | `txSender()` |
| `TXPARAMLOAD(0x04)` (maxFeePerGas) | `txMaxFeePerGas()` |
| `TXPARAMLOAD(0x06)` (maxCost) | `txMaxCost()` |
| `TXPARAMLOAD(0x08)` (sigHash, VERIFY data cleared) | `txSigHash()` / `computeSigHash()` |
| `TXPARAMLOAD(0x09)` (frame count) | `frameCount()` |
| `TXPARAMLOAD(0x10..0x12)` (frame index/target/mode) | `currentFrameIndex()`, `frameTarget(i)`, `frameMode(i)` |
| `APPROVE(0x00 / 0x01 / 0x02)` | Approval scope returned as a 32-byte word by the VERIFY frame; the harness applies it. `approve()` always reverts. |
| `VERIFY` runs as `STATICCALL` | VERIFY targets are called with `staticcall` |
| `PROOF` frame | Leading `PROOF` frames; failure invalidates the transaction; charged its full execution limit |

## Gas Benchmark Summary

Measured directly via `forge test --match-contract FrameGasBenchmarkTest -vv` (full breakdown in `BENCHMARKS.md`):

| Scheme | Verification Path | Calldata (bytes) | EIP-7623 Calldata Gas | VERIFY Frame Gas | Total Modeled Frame Gas |
|---|---|---:|---:|---:|---:|
| ECDSA baseline | `ecrecover` precompile | 98 (pk+sig) | n/a | 3,342 | baseline |
| WOTS+ (`w=16, L=67`) Sponsored | Pure Solidity (real on-chain crypto) | 2,956 | 101,080 | 118,087 | 227,587 |
| WOTS+ (`w=16, L=67`) Self-Funded | Pure Solidity (real on-chain crypto) | 2,696 | 96,260 | 113,523 | 178,996 |
| ML-DSA-44 (FIPS 204) Sponsored | Precompile-modeled adapter | 4,428 | 159,930 | 14,915 | 174,930 |
| Falcon-512 Sponsored | Precompile-modeled adapter | 2,284 | 73,390 | 13,673 | 92,213 |
| SLH-DSA-SHA2-128s Sponsored | Precompile-modeled adapter | 8,588 | 326,150 | 16,295 | 341,150 |

The "EIP-7623 Calldata Gas" column is the floor component max(standard calldata, floor), not a transaction total. Totals use intrinsic + max(standard calldata + frame execution, floor). See `BENCHMARKS.md`.

## One-time keys indexed by nonce, and SENDER-frame revert isolation

For one-time schemes (`isOneTimeScheme == true`, WOTS+), the account stores a Merkle root `pqKeyRoot` over its one-time public key commitments. `validateFrame` is `view`. It requires a Merkle proof that `keccak256(pqPubKey)` is leaf `tx.nonce`. The protocol nonce advances exactly when payment is approved, so consuming a key needs no storage write during VERIFY.

A reverting SENDER frame does not roll back the nonce. The retry runs at the next nonce and uses the next leaf, so a failed sweep never strands funds. The wallet must treat a signed nonce as spent: two different transactions signed at one nonce are two WOTS+ signatures under one key, which can allow forgery. A tree with K leaves per nonce (index `nonce * K + attempt`) is a possible extension and is not implemented.

Final retirement happens only inside the SENDER frame through `clearActiveKey()`, `executeAndClearActiveKey()` or `executeBatchAndClearActiveKey()`. A failed sweep rolls the retirement back.

`test/RevertIsolationRotation.t.sol` covers a wrong leaf for the nonce, a paused sweep target that reverts the SENDER frame followed by a successful retry at the next nonce, and retirement.

## Review fixes for issues #3, #4, #5 and #6

- **#3 Sponsor authorization.** `validatePaymasterFrame` now requires an ECDSA signature from the signer registered by the sponsor (`setSponsorSigner`) over `(chainId, paymaster, sigHash, sponsor, validUntil, maxSponsorGas)`. The legacy `requireAuthHash` value is a hash of public stored values and no longer authorizes anything. `test_StrangerCannotSpendSponsorDeposit` shows that an unrelated account cannot spend a sponsor deposit, including with the legacy auth hash. Open point: a sponsor that co-signs learns the stealth address it sponsors.
- **#4 Settlement.** EIP-8141 has no `postOp` hook. The harness no longer calls `postOp`. It models the protocol rule: `max_cost` is collected from the payer when payment is approved, and the unused part is returned to the payer after the last frame. The protocol does not tell the payer the actual cost, so exact per-sponsor accounting inside a shared paymaster is not guaranteed. The optional trailing `DEFAULT` frame `noteSponsor(sponsor)` plus permissionless `reconcile()` attributes the fee after inclusion. If that frame is missing or reverts, the fee is recorded as `unattributedFees`. Lock, charge actual, refund rest describes what the protocol does for the payer contract as a whole. Guaranteed per-sponsor settlement is a design that needs protocol support, or one payer contract per sponsor.
- **#5 VERIFY is STATICCALL.** The harness calls VERIFY targets with `staticcall`. A VERIFY target returns its approval scope; it cannot call `approve`, which always reverts. `validateFrame` and `validatePaymasterFrame` are `view`. Replay maps and the sponsor lock were removed from the paymaster.
- **#6 Gas accounting.** VERIFY frames no longer include storage writes. The WOTS+ verification cost is reported separately against `MAX_VERIFY_GAS = 100,000`. The calldata floor is applied as a maximum, not added on top of execution.
- **Mempool.** Under the EIP-8141 draft at `ab15ef23`, the public mempool admits only transactions in which the sender approves both execution and payment in one VERIFY frame, and proof frames in that prefix must target protocol verifiers. A sponsored transaction, where the paymaster approves payment, is valid for inclusion but is not propagated by the public mempool. It needs a builder or another private inclusion path. The sender VERIFY frame in the public mempool also may not call contracts other than permitted precompiles, so an external WOTS+ verifier contract is not admissible there.

## Pool as gas source

`test/PoolAsGasSource.t.sol` runs the 4-frame layout `PROOF -> DEFAULT sweepWithInnocenceProof -> VERIFY -> SENDER`. The pool withdrawal sends `max_fee` to the stealth account, which then approves execution and payment itself. No sponsor is trusted. If the proof frame or the VERIFY frame fails, the transaction is invalid and the note stays unspent. The pool model and the proof verifier are models: the innocence check compares an association-set root, and the proof verifier accepts `proof == keccak256(claim)`. The harness does not implement `HASCLAIM`.

## Real pure-EVM hash-based verifiers

| Adapter | Upstream verifier (vendored unmodified) | Public key | Signature | Key use |
|---|---|---:|---:|---|
| `src/verifiers/LeanSPHINCSVerifierAdapter.sol` | `glaux-eth/leansphincs-verifier` v0.1.0, `LeanSphincs160Verifier` | 40 B | 6,772 B | stateless, reusable |
| `src/verifiers/SLHDSAVerifierAdapter.sol` | `glaux-eth/slh-dsa-verifier` v0.2.0, `GlauxSlhVerifier` (FIPS 205) | 32 B | 7,856 B | stateless, reusable |

Both upstream verifiers are MIT licensed; their license and notice files are kept next to the sources under `src/verifiers/vendor/`. Both schemes are stateless, so accounts using these adapters set `isOneTimeScheme = false` and pass `nextPqKeyCommitment = 0`. The SLH-DSA adapter verifies the Pure mode with an empty context string over the 32-byte `txSigHash`. `test/PQVerifierAdapters.t.sol` checks the leanSPHINCS-160 upstream known-answer vector and all 14 NIST ACVP sigVer pure cases for SLH-DSA-SHA2-128s, plus an OpenSSL 3.5 SLH-DSA signature with an empty context through the adapter.

Head-to-head sponsored frame gas, measured by `forge test --match-contract PQVerifierHeadToHeadTest -vv` (forge 1.9.0, solc 0.8.28, optimizer 200 runs, Cancun):

| Scheme | PubKey (B) | Sig (B) | Total frame calldata (B) | EIP-7623 calldata gas | Direct verify gas | VERIFY frame gas | Total modeled gas |
|---|---:|---:|---:|---:|---:|---:|---:|
| WOTS+ (`w=16, L=67`) | 64 | 2,144 | 2,924 | 99,710 | 107,872 | 117,769 | 226,773 |
| leanSPHINCS-160 | 40 | 6,772 | 7,532 | 281,420 | 102,872 | 113,290 | 296,420 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 8,588 | 325,220 | 856,671 | 867,582 | 1,066,832 |

The earlier SLH-DSA-SHA2-128s row in the benchmark summary below is the precompile-modeled adapter, which checks byte lengths and a benchmark tag instead of the signature. The row above runs the real FIPS 205 verification.

## What proofs and tests do not cover

1. **Mainnet L1 spend remains transitional ECDSA until native EIP-8141 activates.** On Ethereum mainnet today, ERC-8441 scheme 3 receive discovery is PQ-ready (hybrid ML-KEM-768 + secp256k1), while L1 spending still relies on transitional ECDSA until EIP-8141 (and EIP-7851 ECDSA disablement) ship in Hegota or a later hard fork. The SDK derivation in this repository is a separate counterfactual PQ stealth bootstrap model. Its domain labels are PQ-counterfactual-stealth-bootstrap. It is not wire compatible with secp256k1 ERC-8441 scheme 3. In ERC-8441 scheme 3 the payer computes `stealth_pk = spending_pk + H(ss) * G` from the public meta-address. A WOTS+ key has no such public derivation, so `deriveStealthReceive` can only be computed by the recipient, who holds the spending secret. The payer side is `deriveCounterfactualStealthForPayer`: it takes the recipient's public PQ meta-address commitment and a one-time salt, and returns a modeled CREATE2 counterfactual address. `recoverCounterfactualStealthForRecipient` recomputes the same address from the recipient's public commitment and that salt, without the spending secret.
2. **Harness vs native consensus opcodes.** `FrameExecutorHarness` models EIP-8141 `TXPARAMLOAD`, approval by return data, `VERIFY` as `STATICCALL`, `VERIFY` calldata clearing, and per-frame revert isolation inside today's EVM. It does not model `HASCLAIM`, the pure context of proof frames, EIP-8037 state gas, or the protocol collection of `max_cost` exactly: the payer transfers `max_cost` through `payMaxCost`. Native consensus clients will execute Type 6 transactions directly in the EVM without a wrapper contract, eliminating wrapper call overhead and `paymasterFrameGas` storage indirection.
3. **Real on-chain WOTS+ vs precompile-modeled lattice/SPHINCS schemes.** `WinternitzOTSVerifier.sol` performs full, unmocked cryptographic verification on-chain using domain-separated Keccak-256 chains. By contrast, `PrecompilePQAdapter.sol` models ML-DSA-44, Falcon-512, and SLH-DSA-SHA2-128s with exact NIST public key and signature byte lengths and a non-mainnet-only benchmark tag check (explicitly forbidden on `chainId == 1`); real lattice/SLH-DSA cryptographic verification requires a native EVM precompile (such as Hegota devnet verifier addresses).
4. **One-time signature operational discipline.** WOTS+ is a one-time signature scheme. While `PQStealthAccount` enforces on-chain one-time consumption per key commitment and rejects key reuse, off-chain signers must never sign two distinct digests with the same WOTS+ secret seed.
5. **Static analysis & symbolic execution coverage.** Foundry unit tests, 256-run fuzzing, and 64-run / 2,048-call stateful invariants ran and passed locally; external Slither and Halmos binaries were not installed in this environment, so symbolic verification and Slither detectors were not executed here. This repository is a protocol reference implementation, not formally verified production custody software.

## Signature binding of selfFund

This harness follows the earlier EIP-8141 rule that replaces VERIFY frame data with empty bytes in the signature hash. `selfFund` is carried in that VERIFY data, so it is not covered by `txSigHash`. `PQStealthAccount.validateFrame` therefore verifies the PQ signature over `keccak256(abi.encode(txSigHash, selfFund))`. Changing `selfFund` after signing fails with `InvalidPQSignature`. The earlier next-key rotation field is gone: one-time keys come from the fixed `pqKeyRoot` Merkle tree indexed by `tx.nonce`.

## Announcer address

`VERIFIED_DEPLOYMENTS` lists the canonical ERC-5564 announcer `0x55649e01b5df198d18d95b5cc5051630cfd45564` and the canonical ERC-6538 registry `0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538`. `assertAnnouncerHasCode` rejects an announcer whose bytecode is empty, because a call to an address with no code succeeds and drops the announcement.
