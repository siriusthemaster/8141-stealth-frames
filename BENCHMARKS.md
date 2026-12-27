# Gas and Calldata Size Benchmarks

All figures below were measured directly with Foundry (`forge 1.9.0`, `solc 0.8.28`, `optimizer = true`, `optimizer_runs = 200`, `evm_version = "cancun"`) via:

```bash
forge test --match-contract FrameGasBenchmarkTest -vv
forge test --match-contract VerifyGasBreakdownTest -vv
forge test --match-contract PQVerifierHeadToHeadTest -vv
forge test --match-contract PoolAsGasSourceTest -vv
```

VERIFY frames run as `STATICCALL` and write no storage. The paymaster VERIFY frame no longer writes replay maps or a sponsor lock, so its earlier cold writes (about 150,000 gas) are gone. Totals are `15,000 + max(standard calldata + frame execution, EIP-7623 floor)`. The floor is not added on top of execution.

## End-to-End Frame Transaction Comparison

| Scenario | PubKey (B) | Sig (B) | Total Frame Calldata (B) | EIP-7623 Floor Component | Account VERIFY Frame Gas | Paymaster VERIFY Frame Gas | SENDER Frame Gas | Total Modeled Gas |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Transitional ECDSA (`ecrecover`) | 33 | 65 | 98 (raw pk+sig) | n/a | 3,342 | n/a | n/a | baseline |
| **WOTS+ Sponsored (Real On-Chain)** | 64 | 2,144 | 2,956 | 101,080 | 118,087 | 24,998 | 29,070 | **227,587** |
| **WOTS+ Self-Funded (Real On-Chain)** | 64 | 2,144 | 2,696 | 96,260 | 113,523 | 0 | 11,969 | **178,996** |
| ML-DSA-44 Sponsored (Precompile-Modeled) | 1,312 | 2,420 | 4,428 | 159,930 | 14,915 | 25,024 | 29,075 | **174,930** |
| Falcon-512 Sponsored (Precompile-Modeled) | 897 | 666 | 2,284 | 73,390 | 13,673 | 25,015 | 9,169 | **92,213** |
| SLH-DSA-SHA2-128s Sponsored (Precompile-Modeled) | 32 | 7,856 | 8,588 | 326,150 | 16,295 | 25,043 | 9,188 | **341,150** |

Sponsored rows use three frames and do not include the optional trailing `noteSponsor` frame. Calldata grew versus the previous revision because the one-time key Merkle proof and the 65-byte sponsor signature are part of the VERIFY frame data.

## WOTS+ verification against MAX_VERIFY_GAS

Direct external call to `WinternitzOTSVerifier.verify` over 40 digests, including call overhead:

| min | median | max | MAX_VERIFY_GAS |
|---:|---:|---:|---:|
| 99,228 | 114,736 | 132,536 | 100,000 |

The minimum is just under 100,000. The median and maximum are above it. The public mempool limits the declared execution gas of the whole validation prefix to `MAX_VERIFY_GAS = 100,000`, and a sender VERIFY frame there may not call a contract other than a permitted precompile. A WOTS+ check in a separate verifier contract therefore does not fit the public mempool path.

## Calldata floor correction (WOTS+ sponsored, issue #6)

| Item | Gas |
|---|---:|
| Zero bytes / non-zero bytes | 573 / 2,351 |
| Standard calldata (4 / 16 per byte) | 39,908 |
| EIP-7623 floor (10 / 40 per byte) | 99,770 |
| Account VERIFY frame | 108,709 |
| Paymaster VERIFY frame | 24,998 |
| SENDER frame | 29,071 |
| Frame execution sum | 162,778 |
| Corrected total: 15,000 + max(39,908 + 162,778, 99,770) | 217,686 |
| Previous method: 15,000 + floor + execution | 277,548 |
| Draft EIP-8141 floor estimate (9,000 + 64 per encoded frame byte, approximate) | 200,744 |

The draft prices the floor at 64 gas per encoded byte of every frame. The estimate adds 24 envelope bytes per frame and does not count outer transaction fields, so it is approximate. It is below the corrected execution-side total here, so the floor does not bind for this transaction.

## Real Pure-EVM Hash-Based Verifier Head-to-Head

Measured with `forge test --match-contract PQVerifierHeadToHeadTest -vv` on the sponsored three-frame harness (VERIFY account, VERIFY paymaster, SENDER sweep). Every row performs real signature verification.

| Scheme | PubKey (B) | Sig (B) | Total frame calldata (B) | EIP-7623 floor component | Direct verify gas | VERIFY frame gas | Paymaster frame gas | SENDER frame gas | Total modeled gas |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| WOTS+ (`w=16, L=67`), one-time | 64 | 2,144 | 2,924 | 99,710 | 107,872 | 117,769 | 25,049 | 29,071 | 226,773 |
| leanSPHINCS-160, stateless | 40 | 6,772 | 7,532 | 281,420 | 102,872 | 113,290 | 25,069 | 29,084 | 296,420 |
| SLH-DSA-SHA2-128s (FIPS 205), stateless | 32 | 7,856 | 8,588 | 325,220 | 856,671 | 867,582 | 25,074 | 29,088 | 1,066,832 |

## leanSPHINCS-160 in a PROOF frame

The real vendored leanSPHINCS-160 verifier (v0.1.0) runs as a leading PROOF frame in `test_LeanSphincs160ProofFrame`. The draft charges a proof frame its full execution limit, and the harness does the same. With a 400,000 limit:

| PROOF frame charged | VERIFY frame | SENDER frame | Total modeled gas |
|---:|---:|---:|---:|
| 400,000 | 108,922 | 29,104 | 773,146 |

The VERIFY frame in this test calls the adapter again, because the harness does not implement `HASCLAIM`. The native protocol verifier `LEANSPHINCS_VERIFIER` is the public mempool path. A contract verifier in a PROOF frame is valid for inclusion but is not admitted by the public mempool.

## Four-frame Privacy Pool as gas source

`PROOF -> DEFAULT sweepWithInnocenceProof -> VERIFY -> SENDER`, measured by `test_PoolAsGasSourceSucceedsWithoutSponsor`:

| PROOF frame charged (full limit) | DEFAULT withdrawal | VERIFY frame | SENDER frame | Total modeled gas |
|---:|---:|---:|---:|---:|
| 100,000 | 37,539 | 120,120 | 9,170 | 322,913 |

The proof verifier and the pool innocence check are models. No sponsor is used. A failed PROOF or VERIFY frame invalidates the transaction and leaves the note unspent.
