// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {
    Frame,
    FrameMode,
    FrameTransaction,
    TxExecutionResult
} from "../../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../../src/verifiers/WinternitzOTSVerifier.sol";
import {PrecompilePQAdapter} from "../../src/verifiers/PrecompilePQAdapter.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "../helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "../helpers/MerkleTestHelper.sol";

contract BenchSink {
    uint256 public value;
    function set(uint256 v) external payable {
        value = v;
    }
}

/// @title FrameGasBenchmarkTest
/// @notice Measures real EVM execution gas, EIP-7623 calldata floor gas, and calldata byte size across:
///         1. Transitional ECDSA ecrecover baseline
///         2. Pure-Solidity WOTS+ (w=16, 67 chains, 2,144 B sig) sponsored & self-funded
///         3. Precompile-modeled ML-DSA-44 (1,312 B pk, 2,420 B sig)
///         4. Precompile-modeled Falcon-512 (897 B pk, 666 B sig)
///         5. Precompile-modeled SLH-DSA-SHA2-128s (32 B pk, 7,856 B sig)
contract FrameGasBenchmarkTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    BenchSink internal sink;
    bytes32[] internal cs;

    address payable internal feeRecipient = payable(address(0xFEEB));
    address internal sponsor = address(0x59050B);

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new BenchSink();

        vm.deal(sponsor, 20 ether);
        vm.prank(sponsor);
        paymaster.setSponsorSigner(vm.addr(0x5B05));
        vm.prank(sponsor);
        paymaster.deposit{value: 10 ether}();
    }

    function test_Benchmark_ECDSA_Baseline() public view {
        uint256 sk = 0xBEEF1234;
        address signer = vm.addr(sk);
        bytes32 digest = keccak256("ecdsa-stealth-spend");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, digest);

        uint256 g0 = gasleft();
        address recovered = ecrecover(digest, v, r, s);
        uint256 verifyGas = g0 - gasleft();
        assertEq(recovered, signer);

        console2.log("BENCH|ECDSA_BASELINE|pkBytes=33|sigBytes=65|verifyGas=", verifyGas);
    }

    function test_Benchmark_WOTS_Sponsored_And_SelfFunded() public {
        cs = new bytes32[](4);
        WotsTestHelper.WotsKeys memory k0 = WotsTestHelper.deriveKeys(keccak256("bench-wots-0"));
        WotsTestHelper.WotsKeys memory k1 = WotsTestHelper.deriveKeys(keccak256("bench-wots-1"));
        cs[0] = k0.commitment;
        cs[1] = k1.commitment;
        cs[2] = WotsTestHelper.deriveKeys(keccak256("bench-wots-2")).commitment;
        cs[3] = WotsTestHelper.deriveKeys(keccak256("bench-wots-3")).commitment;
        PQStealthAccount acct = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("bench-meta"),
            3,
            MerkleTestHelper.root(cs),
            true,
            true
        );

        // 1. Sponsored WOTS+ frame tx
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(BenchSink.set, (42))))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(acct),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig0 = WotsTestHelper.sign(k0, acct.accountSignedDigest(sigHash, false));

        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (k0.pubKey, sig0, MerkleTestHelper.proof(cs, 0), false));
        txn.frames[1].data = _pmData(sigHash, 2_000_000);

        uint256 cdBytes = txn.frames[0].data.length + txn.frames[1].data.length + txn.frames[2].data.length;
        uint256 cdGas = executor.computeCalldataGas(txn);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);

        console2.log("BENCH|WOTS_SPONSORED|calldataBytes=", cdBytes);
        console2.log("BENCH|WOTS_SPONSORED|calldataGas=", cdGas);
        console2.log("BENCH|WOTS_SPONSORED|verifyFrameGas=", res.frameReceipts[0].gasUsed);
        console2.log("BENCH|WOTS_SPONSORED|paymasterFrameGas=", res.frameReceipts[1].gasUsed);
        console2.log("BENCH|WOTS_SPONSORED|senderFrameGas=", res.frameReceipts[2].gasUsed);
        console2.log("BENCH|WOTS_SPONSORED|totalModeledGas=", res.totalGasUsed);

        // 2. Self-funded WOTS+ frame tx (dual-finish fallback)
        vm.deal(address(acct), 1 ether);
        Frame[] memory selfFrames = new Frame[](2);
        selfFrames[0] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 800_000, data: ""});
        selfFrames[1] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(BenchSink.set, (99))))
        });

        FrameTransaction memory selfTx = FrameTransaction({
            chainId: block.chainid,
            nonce: 1,
            sender: address(acct),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: selfFrames
        });

        bytes32 sigHash2 = executor.computeSigHash(selfTx);
        bytes memory sig1 = WotsTestHelper.sign(k1, acct.accountSignedDigest(sigHash2, true));
                selfTx.frames[0].data = _acctData(k1, sig1, MerkleTestHelper.proof(cs, 1), true);

        uint256 selfCdBytes = selfTx.frames[0].data.length + selfTx.frames[1].data.length;
        uint256 selfCdGas = executor.computeCalldataGas(selfTx);
        TxExecutionResult memory selfRes = executor.executeFrameTx(selfTx, address(0));
        assertTrue(selfRes.accepted);

        console2.log("BENCH|WOTS_SELF_FUNDED|calldataBytes=", selfCdBytes);
        console2.log("BENCH|WOTS_SELF_FUNDED|calldataGas=", selfCdGas);
        console2.log("BENCH|WOTS_SELF_FUNDED|verifyFrameGas=", selfRes.frameReceipts[0].gasUsed);
        console2.log("BENCH|WOTS_SELF_FUNDED|senderFrameGas=", selfRes.frameReceipts[1].gasUsed);
        console2.log("BENCH|WOTS_SELF_FUNDED|totalModeledGas=", selfRes.totalGasUsed);
    }

    function test_Benchmark_PrecompileModeled_MLDSA44_Falcon512_SLHDSA() public {
        _benchPrecompile("ML_DSA_44", 2, 1312, 2420);
        _benchPrecompile("FALCON_512", 3, 897, 666);
        _benchPrecompile("SLH_DSA_128S", 4, 32, 7856);
    }

    function _benchPrecompile(
        string memory label,
        uint8 schemeId_,
        uint256 pkLen,
        uint256 sigLen
    ) internal {
        PrecompilePQAdapter adapter = new PrecompilePQAdapter(
            schemeId_,
            label,
            address(0),
            pkLen,
            sigLen,
            true // non-mainnet benchmark stub mode
        );

        bytes memory pk = _fillNonZero(pkLen, byteSeed(schemeId_, 1));
        PQStealthAccount acct = new PQStealthAccount(
            address(executor),
            address(adapter),
            keccak256(abi.encodePacked("meta-", label)),
            3,
            keccak256(pk),
            true,
            false
        );

        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 400_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(BenchSink.set, (77))))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(acct),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = _fillNonZero(sigLen, byteSeed(schemeId_, 2));
        bytes32 tag = keccak256(abi.encodePacked(schemeId_, acct.accountSignedDigest(sigHash, false), keccak256(pk)));
        assembly {
            mstore(add(sig, 32), tag)
        }

        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (pk, sig, new bytes32[](0), false));
        txn.frames[1].data = _pmData(sigHash, 2_000_000);

        uint256 cdBytes = txn.frames[0].data.length + txn.frames[1].data.length + txn.frames[2].data.length;
        uint256 cdGas = executor.computeCalldataGas(txn);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);

        console2.log(string.concat("BENCH|", label, "|calldataBytes="), cdBytes);
        console2.log(string.concat("BENCH|", label, "|calldataGas="), cdGas);
        console2.log(string.concat("BENCH|", label, "|verifyFrameGas="), res.frameReceipts[0].gasUsed);
        console2.log(string.concat("BENCH|", label, "|paymasterFrameGas="), res.frameReceipts[1].gasUsed);
        console2.log(string.concat("BENCH|", label, "|senderFrameGas="), res.frameReceipts[2].gasUsed);
        console2.log(string.concat("BENCH|", label, "|totalModeledGas="), res.totalGasUsed);
    }

    function _acctData(WotsTestHelper.WotsKeys memory k, bytes memory sig, bytes32[] memory proof, bool selfFund)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(PQStealthAccount.validateFrame, (k.pubKey, sig, proof, selfFund));
    }

    function _pmData(bytes32 sigHash, uint256 maxSponsorGas) internal view returns (bytes memory) {
        uint256 validUntil = block.timestamp + 3600;
        bytes32 digest = paymaster.sponsorAuthDigest(sigHash, sponsor, validUntil, maxSponsorGas);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0x5B05, digest);
        return abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, validUntil, maxSponsorGas, abi.encodePacked(r, s, v))
        );
    }

    function byteSeed(uint8 a, uint8 b) internal pure returns (uint8) {
        return uint8((a * 37 + b * 17) | 1);
    }

    function _fillNonZero(uint256 len, uint8 seed) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ) {
            out[i] = bytes1(uint8(((i + seed) % 255) + 1));
            unchecked {
                ++i;
            }
        }
    }
}
