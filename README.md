# 8141-stealth-frames

Reference implementation, cross-language test vectors, stateful invariants, and gas benchmarks for **Native EIP-8141 Frame-Transaction Stealth Paymaster & Post-Quantum Verification**, uniting ERC-8441 PQ-ready stealth receive derivation with stateless EIP-8141 Frame-Transaction PQ spend verification.

Author: **Sirius (@siriusthemaster)**

## Architecture

```text
  Recipient (offline, 0 outbound calls)
    masterSeed32
      |
      +--> ERC-8441 scheme-3 deriveStealthKeys() --> stealthMetaHash
      +--> per-payment deriveStealthReceive(oneTimeNonce32)
             |
             +--> oneTimeSpendSeed
             +--> pqSeed = keccak256("ERC-8441/scheme-3/stealth-pq-seed/v1" || oneTimeSpendSeed)
             +--> WOTS+ (Keccak-256, w=16, L=67) keypair --> pkCommitment = keccak256(domainSeed || pkRoot)

  EIP-8141 Type 6 Frame Transaction (Sponsored Mode: Zero-ETH Stealth Account)
  +------------------------------------------------------------------------------------+
  | Frame 0 [VERIFY]  target = PQStealthAccount                                        |
  |   TXPARAMLOAD(0x08) -> txSigHash (VERIFY frame calldata excluded)                  |
  |   IPQVerifier.verify(txSigHash, pqPubKey, pqSignature)                             |
  |   Mark one-time key commitment consumed and rotate to non-zero nextPqKeyCommitment |
  |   APPROVE(EXECUTION)                                                               |
  +------------------------------------------------------------------------------------+
  | Frame 1 [VERIFY]  target = StealthFramePaymaster                                   |
  |   Replay check: (chainId, sender, nonce) + frameCommitmentHash                     |
  |   Policy check: validUntil, maxGasPerTx, maxFeePerGasCeiling, optional authHash    |
  |   Lock sponsor deposit for txMaxCost                                               |
  |   APPROVE(PAYMENT)                                                                 |
  +------------------------------------------------------------------------------------+
  | Frame 2 [SENDER]  target = PQStealthAccount                                        |
  |   Requires EXECUTION && PAYMENT approved                                           |
  |   execute() / executeBatch() with per-frame revert isolation                       |
  |   Optional final retirement: executeAndClearActiveKey() clears key in same frame   |
  +------------------------------------------------------------------------------------+
  | Settlement [POST_OP]                                                               |
  |   Exact actualGasCost transferred to feeRecipient; unused maxCost refunded         |
  +------------------------------------------------------------------------------------+

  Dual-Finish Fallback (Self-Funded Mode: No Paymaster Required)
  [Frame 0: VERIFY -> PQStealthAccount.validateFrame(..., selfFund=true) -> APPROVE(BOTH)]
  [Frame 1: SENDER -> PQStealthAccount.execute(...)]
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
| `APPROVE(0x00 / 0x01 / 0x02)` | `approve(EXECUTION / PAYMENT / BOTH)` |

## Gas Benchmark Summary

Measured directly via `forge test --match-contract FrameGasBenchmarkTest -vv` (full breakdown in `BENCHMARKS.md`):

| Scheme | Verification Path | Calldata (bytes) | EIP-7623 Calldata Gas | VERIFY Frame Gas | Total Modeled Frame Gas |
|---|---|---:|---:|---:|---:|
| ECDSA baseline | `ecrecover` precompile | 98 (pk+sig) | n/a | 3,342 | baseline |
| WOTS+ (`w=16, L=67`) Sponsored | Pure Solidity (real on-chain crypto) | 2,764 | 96,130 | 169,097 | 497,298 |
| WOTS+ (`w=16, L=67`) Self-Funded | Pure Solidity (real on-chain crypto) | 2,600 | 93,290 | 161,204 | 281,383 |
| ML-DSA-44 (FIPS 204) Sponsored | Precompile-modeled adapter | 4,300 | 156,610 | 38,637 | 427,331 |
| Falcon-512 Sponsored | Precompile-modeled adapter | 2,156 | 70,100 | 37,343 | 319,608 |
| SLH-DSA-SHA2-128s Sponsored | Precompile-modeled adapter | 8,460 | 322,830 | 40,222 | 575,275 |

## One-time key rotation and SENDER-frame revert isolation

For one-time schemes (`isOneTimeScheme == true`, WOTS+), `validateFrame` rejects `nextPqKeyCommitment == 0` with `ZeroNextKeyCommitment()`. Every one-time VERIFY frame rotates `activePqKeyCommitment` to a non-zero next commitment. Because VERIFY-frame state survives a reverting SENDER frame, the account always keeps a usable key if the sweep fails, and a follow-up frame transaction signed with the rotated key succeeds.

Final key retirement happens only inside the SENDER frame:

- `clearActiveKey()` reverts with `ClearOnlyInSenderFrame()` unless the frame executor calls it while the current frame is a SENDER frame targeting this account.
- `executeAndClearActiveKey()` and `executeBatchAndClearActiveKey()` run the sweep and then clear the key in the same SENDER frame, so a failed sweep rolls the clear back.
- Do not put `clearActiveKey()` in a later SENDER frame: a failed earlier SENDER frame does not stop later frames, so the later clear would still execute.

`test/RevertIsolationRotation.t.sol` covers the zero-rotation rejection, a paused sweep target that reverts the SENDER frame followed by a successful retry with the rotated key, and a successful sweep that clears the key.

## Real pure-EVM hash-based verifiers

| Adapter | Upstream verifier (vendored unmodified) | Public key | Signature | Key use |
|---|---|---:|---:|---|
| `src/verifiers/LeanSPHINCSVerifierAdapter.sol` | `glaux-eth/leansphincs-verifier` v0.1.0, `LeanSphincs160Verifier` | 40 B | 6,772 B | stateless, reusable |
| `src/verifiers/SLHDSAVerifierAdapter.sol` | `glaux-eth/slh-dsa-verifier` v0.2.0, `GlauxSlhVerifier` (FIPS 205) | 32 B | 7,856 B | stateless, reusable |

Both upstream verifiers are MIT licensed; their license and notice files are kept next to the sources under `src/verifiers/vendor/`. Both schemes are stateless, so accounts using these adapters set `isOneTimeScheme = false` and pass `nextPqKeyCommitment = 0`. The SLH-DSA adapter verifies the Pure mode with an empty context string over the 32-byte `txSigHash`. `test/PQVerifierAdapters.t.sol` checks the leanSPHINCS-160 upstream known-answer vector and all 14 NIST ACVP sigVer pure cases for SLH-DSA-SHA2-128s, plus an OpenSSL 3.5 SLH-DSA signature with an empty context through the adapter.

Head-to-head sponsored frame gas, measured by `forge test --match-contract PQVerifierHeadToHeadTest -vv` (forge 1.9.0, solc 0.8.28, optimizer 200 runs, Cancun):

| Scheme | PubKey (B) | Sig (B) | Total frame calldata (B) | EIP-7623 calldata gas | Direct verify gas | VERIFY frame gas | Total modeled gas |
|---|---:|---:|---:|---:|---:|---:|---:|
| WOTS+ (`w=16, L=67`) | 64 | 2,144 | 2,764 | 96,040 | 108,400 | 169,029 | 497,224 |
| leanSPHINCS-160 | 40 | 6,772 | 7,404 | 278,100 | 109,378 | 137,109 | 647,406 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 8,460 | 321,900 | 857,544 | 891,465 | 1,445,572 |

The earlier SLH-DSA-SHA2-128s row in the benchmark summary below is the precompile-modeled adapter, which checks byte lengths and a benchmark tag instead of the signature. The row above runs the real FIPS 205 verification.

## What proofs and tests do not cover

1. **Mainnet L1 spend remains transitional ECDSA until native EIP-8141 activates.** On Ethereum mainnet today, ERC-8441 scheme-3 receive discovery is PQ-ready (hybrid), while L1 spending still relies on transitional ECDSA until EIP-8141 (and EIP-7851 ECDSA disablement) ship in Hegota or a later hard fork.
2. **Harness vs native consensus opcodes.** `FrameExecutorHarness` models EIP-8141 `TXPARAMLOAD`, `APPROVE`, `VERIFY` calldata clearing, and per-frame revert isolation inside today's EVM. Native consensus clients will execute Type 6 transactions directly in the EVM without a wrapper contract, eliminating wrapper call overhead and `paymasterFrameGas` storage indirection.
3. **Real on-chain WOTS+ vs precompile-modeled lattice/SPHINCS schemes.** `WinternitzOTSVerifier.sol` performs full, unmocked cryptographic verification on-chain using domain-separated Keccak-256 chains. By contrast, `PrecompilePQAdapter.sol` models ML-DSA-44, Falcon-512, and SLH-DSA-SHA2-128s with exact NIST public key and signature byte lengths and a non-mainnet-only benchmark tag check (explicitly forbidden on `chainId == 1`); real lattice/SLH-DSA cryptographic verification requires a native EVM precompile (such as Hegota devnet verifier addresses).
4. **One-time signature operational discipline.** WOTS+ is a one-time signature scheme. While `PQStealthAccount` enforces on-chain one-time consumption per key commitment and rejects key reuse, off-chain signers must never sign two distinct digests with the same WOTS+ secret seed.
5. **Static analysis & symbolic execution coverage.** Foundry unit tests, 256-run fuzzing, and 64-run / 2,048-call stateful invariants ran and passed locally; external Slither and Halmos binaries were not installed in this environment, so symbolic verification and Slither detectors were not executed here. This repository is a protocol reference implementation, not formally verified production custody software.
