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
import {LeanSPHINCSVerifierAdapter} from "../../src/verifiers/LeanSPHINCSVerifierAdapter.sol";
import {LeanSphincs160Verifier} from "../../src/verifiers/vendor/leansphincs/LeanSphincs160Verifier.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "../helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "../helpers/MerkleTestHelper.sol";
import {LeanSphincsTestSigner} from "../helpers/LeanSphincsTestSigner.sol";

contract GasSink {
    uint256 public value;
    function set(uint256 v) external payable {
        value = v;
    }
}

/// @title VerifyGasBreakdownTest
/// @notice Issue #6 measurements: WOTS+ verification cost range against MAX_VERIFY_GAS, frame gas without
///         VERIFY storage writes, corrected calldata floor totals, and the real leanSPHINCS-160 verifier
///         executed as a PROOF frame.
contract VerifyGasBreakdownTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    GasSink internal sink;
    address payable internal feeRecipient = payable(address(0xFEE6));
    address internal sponsor = address(0x590506);

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new GasSink();
        vm.deal(sponsor, 20 ether);
        vm.prank(sponsor);
        paymaster.setSponsorSigner(vm.addr(0x5B05));
        vm.prank(sponsor);
        paymaster.deposit{value: 10 ether}();
    }

    function _sort(uint256[] memory a) internal pure {
        for (uint256 i = 1; i < a.length; i++) {
            uint256 v = a[i];
            uint256 j = i;
            while (j > 0 && a[j - 1] > v) {
                a[j] = a[j - 1];
                j--;
            }
            a[j] = v;
        }
    }

    function test_WotsVerifyRangeAgainstMaxVerifyGas() public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(keccak256("range-wots"));
        uint256 n = 40;
        uint256[] memory samples = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            bytes32 digest = keccak256(abi.encode("wots-range", i));
            bytes memory sig = WotsTestHelper.sign(k, digest);
            uint256 g0 = gasleft();
            bool ok = wots.verify(digest, k.pubKey, sig);
            samples[i] = g0 - gasleft();
            require(ok);
        }
        _sort(samples);
        uint256 median = (samples[n / 2 - 1] + samples[n / 2]) / 2;
        console2.log("WOTS_RANGE|samples=", n);
        console2.log("WOTS_RANGE|min=", samples[0]);
        console2.log("WOTS_RANGE|median=", median);
        console2.log("WOTS_RANGE|max=", samples[n - 1]);
        console2.log("WOTS_RANGE|MAX_VERIFY_GAS=", executor.MAX_VERIFY_GAS());
    }

    function _sponsored(PQStealthAccount acct, bytes32[] memory cs, WotsTestHelper.WotsKeys memory k)
        internal
        returns (FrameTransaction memory txn, TxExecutionResult memory res)
    {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 300_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(GasSink.set, (42))))
        });
        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(acct),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame, (k.pubKey, WotsTestHelper.sign(k, acct.accountSignedDigest(sigHash, false)), MerkleTestHelper.proof(cs, 0), false)
        );
        uint256 validUntil = block.timestamp + 3600;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0x5B05, paymaster.sponsorAuthDigest(sigHash, sponsor, validUntil, 2_000_000));
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, validUntil, 2_000_000, abi.encodePacked(r, s, v))
        );
        res = executor.executeFrameTx(txn, sponsor);
    }

    function test_SponsoredWotsCalldataFloorBreakdown() public {
        bytes32[] memory cs = new bytes32[](2);
        WotsTestHelper.WotsKeys memory k0 = WotsTestHelper.deriveKeys(keccak256("floor-wots-0"));
        cs[0] = k0.commitment;
        cs[1] = WotsTestHelper.deriveKeys(keccak256("floor-wots-1")).commitment;
        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(wots), keccak256("floor-meta"), 3, MerkleTestHelper.root(cs), true, true
        );
        (FrameTransaction memory txn, TxExecutionResult memory res) = _sponsored(acct, cs, k0);
        assertTrue(res.accepted);

        (uint256 z, uint256 nz) = executor.countCalldataBytes(txn);
        uint256 execution = res.frameReceipts[0].gasUsed + res.frameReceipts[1].gasUsed + res.frameReceipts[2].gasUsed;
        uint256 standard = executor.computeStandardCalldataGas(txn);
        uint256 floor = executor.computeCalldataFloorGas(txn);
        uint256 corrected = executor.applyCalldataFloor(txn, execution);
        uint256 oldDoubleCounted = 15_000 + floor + execution;

        console2.log("FLOOR|zeroBytes=", z);
        console2.log("FLOOR|nonZeroBytes=", nz);
        console2.log("FLOOR|standardCalldata=", standard);
        console2.log("FLOOR|eip7623Floor=", floor);
        console2.log("FLOOR|accountVerifyFrame=", res.frameReceipts[0].gasUsed);
        console2.log("FLOOR|paymasterVerifyFrame=", res.frameReceipts[1].gasUsed);
        console2.log("FLOOR|senderFrame=", res.frameReceipts[2].gasUsed);
        console2.log("FLOOR|executionFrames=", execution);
        console2.log("FLOOR|correctedTotal=", corrected);
        console2.log("FLOOR|reportedTotal=", res.totalGasUsed);
        console2.log("FLOOR|oldDoubleCountedTotal=", oldDoubleCounted);
        console2.log("FLOOR|draftEip8141FloorEstimate=", executor.estimateDraftFloorGas(txn));
        assertEq(corrected, res.totalGasUsed);
    }

    /// @notice Real leanSPHINCS-160 verifier (vendored v0.1.0) executed as a leading PROOF frame.
    function test_LeanSphincs160ProofFrame() public {
        LeanSPHINCSVerifierAdapter lean = new LeanSPHINCSVerifierAdapter(address(new LeanSphincs160Verifier()));
        LeanSphincsTestSigner.Key memory key = LeanSphincsTestSigner.keygen(keccak256("proof-lean-0"), bytes20(uint160(0x1ea4)));
        bytes memory pk = abi.encodePacked(key.p, key.root);
        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(lean), keccak256("proof-meta"), 3, keccak256(pk), true, false
        );
        vm.deal(address(acct), 1 ether);

        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.PROOF, target: address(lean), gasLimit: 400_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 300_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(GasSink.set, (7))))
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
        txn.frames[0].data = abi.encodeCall(LeanSPHINCSVerifierAdapter.verify, (bytes32(0), pk, new bytes(6772)));
        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = LeanSphincsTestSigner.sign(key, acct.accountSignedDigest(sigHash, true));
        txn.frames[0].data = abi.encodeCall(LeanSPHINCSVerifierAdapter.verify, (acct.accountSignedDigest(sigHash, true), pk, sig));
        // The VERIFY frame still checks the reusable key and approves execution and payment.
        // It calls the adapter again here because the harness does not implement HASCLAIM.
        txn.frames[1].data = abi.encodeCall(
            PQStealthAccount.validateFrame, (pk, sig, new bytes32[](0), true)
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[0].success);
        assertEq(sink.value(), 7);
        console2.log("PROOF|leanSphincsProofFrameChargedFullLimit=", res.frameReceipts[0].gasUsed);
        console2.log("PROOF|verifyFrameGas=", res.frameReceipts[1].gasUsed);
        console2.log("PROOF|senderFrameGas=", res.frameReceipts[2].gasUsed);
        console2.log("PROOF|totalModeledGas=", res.totalGasUsed);

        // An invalid proof invalidates the transaction.
        txn.frames[0].data = abi.encodeCall(LeanSPHINCSVerifierAdapter.verify, (sigHash, pk, new bytes(6772)));
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
    }
}
