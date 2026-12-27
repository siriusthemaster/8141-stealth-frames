# Gas and Calldata Size Benchmarks

All figures below were measured directly with Foundry (`forge 1.9.0`, `solc 0.8.28`, `optimizer = true`, `optimizer_runs = 200`, `evm_version = "cancun"`) via:

```bash
forge test --match-contract FrameGasBenchmarkTest -vv
forge test --gas-report
```

## End-to-End Frame Transaction Comparison

| Scenario | PubKey (B) | Sig (B) | Total Frame Calldata (B) | EIP-7623 Calldata Gas | VERIFY Frame Gas | Paymaster Frame Gas | SENDER Frame Gas | Total Modeled Gas |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Transitional ECDSA (`ecrecover`) | 33 | 65 | 98 (raw pk+sig) | n/a | 3,342 | n/a | n/a | baseline |
| **WOTS+ Sponsored (Real On-Chain)** | 64 | 2,144 | 2,764 | 96,130 | 169,097 | 188,079 | 28,992 | **497,298** |
| **WOTS+ Self-Funded (Real On-Chain)** | 64 | 2,144 | 2,600 | 93,290 | 161,204 | 0 | 11,889 | **281,383** |
| ML-DSA-44 Sponsored (Precompile-Modeled) | 1,312 | 2,420 | 4,300 | 156,610 | 38,637 | 188,085 | 28,999 | **427,331** |
| Falcon-512 Sponsored (Precompile-Modeled) | 897 | 666 | 2,156 | 70,100 | 37,343 | 188,077 | 9,088 | **319,608** |
| SLH-DSA-SHA2-128s Sponsored (Precompile-Modeled) | 32 | 7,856 | 8,460 | 322,830 | 40,222 | 188,101 | 9,122 | **575,275** |

## Key Observations

1. **Calldata dominates PQ frame cost.** Under EIP-7623 / EIP-8141 calldata floor pricing (40 gas per non-zero byte, 10 gas per zero byte), calldata alone accounts for 96,130 gas for WOTS+, 156,610 gas for ML-DSA-44, 70,100 gas for Falcon-512, and 322,830 gas for SLH-DSA-SHA2-128s.
2. **Pure-Solidity WOTS+ is immediately deployable on EVM.** Real on-chain Keccak-256 WOTS+ verification (`w = 16`, 67 chains, 2,144-byte signature) executes in **161k to 169k gas** inside the `VERIFY` frame with zero precompiles required, making it a practical post-quantum verification path for one-time stealth addresses.
3. **Dual-finish self-funded fallback saves ~216k gas** compared to paymaster sponsorship (281,383 vs 497,298 modeled gas) whenever the stealth account already holds ETH for gas.
4. **Harness overhead note.** `paymasterFrameGas` (~188k) includes first-write cold storage slots for replay protection (`usedCommitments`, `usedSenderNonces`) and sponsor lock accounting inside the EVM harness. Native EIP-8141 consensus execution removes harness wrapper overhead.

## Real Pure-EVM Hash-Based Verifier Head-to-Head

Measured with `forge test --match-contract PQVerifierHeadToHeadTest -vv` on the same sponsored three-frame harness (VERIFY account, VERIFY paymaster, SENDER sweep). Every row performs real signature verification.

| Scheme | PubKey (B) | Sig (B) | Total frame calldata (B) | EIP-7623 calldata gas | Direct verify gas | VERIFY frame gas | Paymaster frame gas | SENDER frame gas | Total modeled gas |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| WOTS+ (`w=16, L=67`), one-time | 64 | 2,144 | 2,764 | 96,040 | 108,400 | 169,029 | 188,130 | 29,025 | 497,224 |
| leanSPHINCS-160, stateless | 40 | 6,772 | 7,404 | 278,100 | 109,378 | 137,109 | 188,148 | 29,049 | 647,406 |
| SLH-DSA-SHA2-128s (FIPS 205), stateless | 32 | 7,856 | 8,460 | 321,900 | 857,544 | 891,465 | 188,152 | 29,055 | 1,445,572 |

Notes:

1. Direct verify gas is the external call to the verifier or adapter from the test, including call overhead and calldata copying into the call.
2. The leanSPHINCS-160 upstream known-answer vector costs 96,623 gas when called directly on `LeanSphincs160Verifier` and 102,888 gas through `LeanSPHINCSVerifierAdapter`. The frame benchmark uses a signature from the upstream test-only signer, which costs 109,378 gas through the adapter. Verification cost varies with the signature.
3. The SLH-DSA-SHA2-128s frame signature was produced with OpenSSL 3.5 for the exact frame `txSigHash`, with an empty context.
4. WOTS+ has the lowest total modeled gas because its calldata is much smaller. leanSPHINCS-160 has similar VERIFY execution gas to WOTS+ but pays for a 6,772-byte signature. Real SLH-DSA-SHA2-128s verification is far more expensive than the precompile-modeled row above.
