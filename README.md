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
  |   Mark one-time key commitment consumed (optional rotation to nextPqKeyCommitment) |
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

## What proofs and tests do not cover

1. **Mainnet L1 spend remains transitional ECDSA until native EIP-8141 activates.** On Ethereum mainnet today, ERC-8441 scheme-3 receive discovery is PQ-ready (hybrid), while L1 spending still relies on transitional ECDSA until EIP-8141 (and EIP-7851 ECDSA disablement) ship in Hegota or a later hard fork.
2. **Harness vs native consensus opcodes.** `FrameExecutorHarness` models EIP-8141 `TXPARAMLOAD`, `APPROVE`, `VERIFY` calldata clearing, and per-frame revert isolation inside today's EVM. Native consensus clients will execute Type 6 transactions directly in the EVM without a wrapper contract, eliminating wrapper call overhead and `paymasterFrameGas` storage indirection.
3. **Real on-chain WOTS+ vs precompile-modeled lattice/SPHINCS schemes.** `WinternitzOTSVerifier.sol` performs full, unmocked cryptographic verification on-chain using domain-separated Keccak-256 chains. By contrast, `PrecompilePQAdapter.sol` models ML-DSA-44, Falcon-512, and SLH-DSA-SHA2-128s with exact NIST public key and signature byte lengths and a non-mainnet-only benchmark tag check (explicitly forbidden on `chainId == 1`); real lattice/SLH-DSA cryptographic verification requires a native EVM precompile (such as Hegota devnet verifier addresses).
4. **One-time signature operational discipline.** WOTS+ is a one-time signature scheme. While `PQStealthAccount` enforces on-chain one-time consumption per key commitment and rejects key reuse, off-chain signers must never sign two distinct digests with the same WOTS+ secret seed.
5. **Static analysis & symbolic execution coverage.** Foundry unit tests, 256-run fuzzing, and 64-run / 2,048-call stateful invariants ran and passed locally; external Slither and Halmos binaries were not installed in this environment, so symbolic verification and Slither detectors were not executed here. This repository is a protocol reference implementation, not formally verified production custody software.
