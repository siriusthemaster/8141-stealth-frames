// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {
    Frame,
    FrameMode,
    FrameTransaction,
    TxExecutionResult
} from "../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../src/verifiers/WinternitzOTSVerifier.sol";
import {PQStealthAccount} from "../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "./helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "./helpers/MerkleTestHelper.sol";

/// @dev Sweep target that can be paused, modeling a paused downstream contract that makes the SENDER frame revert.
contract PausableSink {
    error Paused();
    bool public paused;
    uint256 public sweeps;

    function setPaused(bool p) external {
        paused = p;
    }

    function sweep() external payable {
        if (paused) revert Paused();
        sweeps += 1;
    }
}

/// @title RevertIsolationRotationTest
/// @notice Regression tests for SENDER-frame revert isolation with nonce-indexed one-time keys (issue #5).
///         VERIFY writes no key state. The key for nonce n is Merkle leaf n, and the nonce advances when
///         payment is approved, even if the SENDER frame reverts. A failed sweep therefore never strands
///         funds: the retry at nonce n + 1 uses leaf n + 1.
contract RevertIsolationRotationTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal account;
    PausableSink internal sink;

    address payable internal feeRecipient = payable(address(0xFEE2));
    address internal sponsor = address(0x59050C);
    uint256 internal sponsorPk = 0xC0FFEE;
    bytes32 internal root;

    WotsTestHelper.WotsKeys[4] internal keys;
    bytes32[] internal commitments;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new PausableSink();

        commitments = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) {
            keys[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("revert-iso-key-", i)));
            commitments[i] = keys[i].commitment;
        }
        root = MerkleTestHelper.root(commitments);

        account = new PQStealthAccount(address(executor), address(wots), keccak256("erc8441-meta-hash"), 3, root, true, true);
        vm.deal(address(account), 1 ether);

        vm.deal(sponsor, 10 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
        vm.prank(sponsor);
        paymaster.setSponsorSigner(vm.addr(sponsorPk));
    }

    function _tx(bool sponsored, bytes memory senderData) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](sponsored ? 3 : 2);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        if (sponsored) {
            frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 300_000, data: ""});
            frames[2] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 300_000, data: senderData});
        } else {
            frames[1] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 300_000, data: senderData});
        }
        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: executor.nonces(address(account)),
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
    }

    function _sweepData() internal view returns (bytes memory) {
        return abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(PausableSink.sweep, ())));
    }

    function _sweepAndClearData() internal view returns (bytes memory) {
        return abi.encodeCall(
            PQStealthAccount.executeAndClearActiveKey, (address(sink), 0, abi.encodeCall(PausableSink.sweep, ()))
        );
    }

    /// @dev Signs with keys[keyIndex] and proves leaf proofIndex.
    function _sign(FrameTransaction memory txn, bool sponsored, uint256 keyIndex, uint256 proofIndex) internal view {
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (
                keys[keyIndex].pubKey,
                WotsTestHelper.sign(keys[keyIndex], account.accountSignedDigest(sigHash, !sponsored)),
                MerkleTestHelper.proof(commitments, proofIndex),
                !sponsored
            )
        );
        if (sponsored) {
            uint256 validUntil = block.timestamp + 3600;
            bytes32 digest = paymaster.sponsorAuthDigest(sigHash, sponsor, validUntil, 2_000_000);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(sponsorPk, digest);
            txn.frames[1].data = abi.encodeCall(
                StealthFramePaymaster.validatePaymasterFrame, (sponsor, validUntil, 2_000_000, abi.encodePacked(r, s, v))
            );
        }
    }

    function test_WrongLeafForNonceIsRejected() public {
        FrameTransaction memory txn = _tx(true, _sweepData());
        // Key 1 signed, but nonce 0 requires leaf 0.
        _sign(txn, true, 1, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                FrameExecutorHarness.VerifyFrameFailed.selector,
                uint256(0),
                abi.encodeWithSelector(PQStealthAccount.InvalidPQKeyCommitment.selector)
            )
        );
        executor.executeFrameTx(txn, sponsor);
        assertEq(account.pqKeyRoot(), root);
        assertEq(executor.nonces(address(account)), 0);
    }

    function test_SenderRevertAdvancesNonceAndFollowUpSweepSucceeds() public {
        sink.setPaused(true);

        FrameTransaction memory txn = _tx(true, _sweepAndClearData());
        _sign(txn, true, 0, 0);

        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertFalse(res.frameReceipts[2].success, "SENDER frame must revert while paused");
        assertEq(sink.sweeps(), 0);
        assertEq(address(account).balance, 1 ether);
        assertFalse(account.retired(), "clear inside the reverted SENDER frame rolled back");
        assertEq(executor.nonces(address(account)), 1);

        // Old key at the new nonce is rejected.
        FrameTransaction memory stale = _tx(true, _sweepData());
        _sign(stale, true, 0, 1);
        vm.expectRevert();
        executor.executeFrameTx(stale, sponsor);

        sink.setPaused(false);
        FrameTransaction memory retry = _tx(true, _sweepData());
        _sign(retry, true, 1, 1);
        TxExecutionResult memory res2 = executor.executeFrameTx(retry, sponsor);
        assertTrue(res2.accepted);
        assertTrue(res2.frameReceipts[2].success);
        assertEq(sink.sweeps(), 1);
    }

    function test_SelfFundedSenderRevertKeepsFundsSpendable() public {
        sink.setPaused(true);
        FrameTransaction memory txn = _tx(false, _sweepAndClearData());
        _sign(txn, false, 0, 0);
        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertFalse(res.frameReceipts[1].success);
        assertFalse(account.retired());

        sink.setPaused(false);
        FrameTransaction memory retry = _tx(false, _sweepData());
        _sign(retry, false, 1, 1);
        TxExecutionResult memory res2 = executor.executeFrameTx(retry, address(0));
        assertTrue(res2.frameReceipts[1].success);
        assertEq(sink.sweeps(), 1);
    }

    function test_SuccessfulSweepThenClearActiveKeyInSenderFrame() public {
        FrameTransaction memory txn = _tx(true, _sweepAndClearData());
        _sign(txn, true, 0, 0);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[2].success);
        assertEq(sink.sweeps(), 1);
        assertTrue(account.retired());

        FrameTransaction memory again = _tx(true, _sweepData());
        _sign(again, true, 1, 1);
        vm.expectRevert();
        executor.executeFrameTx(again, sponsor);
    }

    function test_StandaloneClearActiveKeyInSenderFrame() public {
        FrameTransaction memory txn = _tx(false, abi.encodeCall(PQStealthAccount.clearActiveKey, ()));
        _sign(txn, false, 0, 0);
        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.frameReceipts[1].success);
        assertTrue(account.retired());
    }

    function test_ClearActiveKeyRejectedOutsideSenderFrame() public {
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.clearActiveKey();

        vm.prank(address(executor));
        vm.expectRevert(PQStealthAccount.ClearOnlyInSenderFrame.selector);
        account.clearActiveKey();
        assertFalse(account.retired());
    }

    function test_ClearActiveKeyInVerifyFrameFailsValidation() public {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({
            mode: FrameMode.VERIFY,
            target: address(account),
            gasLimit: 100_000,
            data: abi.encodeCall(PQStealthAccount.clearActiveKey, ())
        });
        frames[2] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 300_000, data: _sweepData()});
        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
        _sign(txn, false, 0, 0);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertFalse(account.retired());
    }
}
