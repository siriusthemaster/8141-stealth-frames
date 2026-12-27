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

/// @dev Sweep target that can be paused, modeling a paused downstream contract (for example a paused
///      association-set registry or vault) that makes the SENDER frame revert.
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
/// @notice Regression tests for the WOTS+ revert-isolation bricking bug: a zero nextPqKeyCommitment in the
///         VERIFY frame used to clear activePqKeyCommitment, so a reverting SENDER frame stranded funds.
contract RevertIsolationRotationTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal account;
    PausableSink internal sink;

    address payable internal feeRecipient = payable(address(0xFEE2));
    address internal sponsor = address(0x59050C);

    WotsTestHelper.WotsKeys internal key0;
    WotsTestHelper.WotsKeys internal key1;
    WotsTestHelper.WotsKeys internal key2;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new PausableSink();

        key0 = WotsTestHelper.deriveKeys(keccak256("revert-iso-key-0"));
        key1 = WotsTestHelper.deriveKeys(keccak256("revert-iso-key-1"));
        key2 = WotsTestHelper.deriveKeys(keccak256("revert-iso-key-2"));

        account = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("erc8441-meta-hash"),
            3,
            key0.commitment,
            true,
            true
        );
        vm.deal(address(account), 1 ether);

        vm.deal(sponsor, 10 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
    }

    // ------------------------------------------------------------------ helpers

    function _selfFundedTx(bytes memory senderData) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 300_000, data: senderData});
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

    function _sponsoredTx(bytes memory senderData) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 300_000, data: senderData});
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

    function _signSelf(
        FrameTransaction memory txn,
        WotsTestHelper.WotsKeys memory k,
        bytes32 next
    ) internal view {
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data =
            abi.encodeCall(PQStealthAccount.validateFrame, (k.pubKey, WotsTestHelper.sign(k, sigHash), next, true));
    }

    function _signSponsored(
        FrameTransaction memory txn,
        WotsTestHelper.WotsKeys memory k,
        bytes32 next
    ) internal view {
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data =
            abi.encodeCall(PQStealthAccount.validateFrame, (k.pubKey, WotsTestHelper.sign(k, sigHash), next, false));
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, block.timestamp + 3600, 2_000_000, "")
        );
    }

    // ------------------------------------------------------------------ (a)

    function test_ZeroNextKeyCommitmentInVerifyReverts() public {
        FrameTransaction memory txn = _selfFundedTx(_sweepData());
        _signSelf(txn, key0, bytes32(0));

        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));

        // Nothing consumed, nothing cleared.
        assertEq(account.activePqKeyCommitment(), key0.commitment);
        assertFalse(account.consumedKeyCommitments(key0.commitment));
        assertEq(executor.nonces(address(account)), 0);
    }

    function test_ZeroNextKeyCommitmentReturnsCustomError() public {
        FrameTransaction memory txn = _sponsoredTx(_sweepData());
        _signSponsored(txn, key0, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(
                FrameExecutorHarness.VerifyFrameFailed.selector,
                uint256(0),
                abi.encodeWithSelector(PQStealthAccount.ZeroNextKeyCommitment.selector)
            )
        );
        executor.executeFrameTx(txn, sponsor);
        assertEq(account.activePqKeyCommitment(), key0.commitment);
    }

    // ------------------------------------------------------------------ (b)

    function test_SenderRevertKeepsRotatedKeyAndFollowUpSweepSucceeds() public {
        sink.setPaused(true);

        // Sponsored layout: Frame 0 VERIFY account, Frame 1 VERIFY paymaster, Frame 2 SENDER.
        FrameTransaction memory txn = _sponsoredTx(_sweepAndClearData());
        _signSponsored(txn, key0, key1.commitment);

        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertFalse(res.frameReceipts[2].success, "SENDER frame must revert while paused");
        assertEq(sink.sweeps(), 0);

        // key0 consumed, rotated key1 is active and NOT consumed; the clear inside Frame 2 rolled back.
        assertTrue(account.consumedKeyCommitments(key0.commitment));
        assertEq(account.activePqKeyCommitment(), key1.commitment);
        assertFalse(account.consumedKeyCommitments(key1.commitment));
        assertEq(address(account).balance, 1 ether);

        // Follow-up sweep with the rotated key succeeds once the target is unpaused.
        sink.setPaused(false);
        FrameTransaction memory retry = _sponsoredTx(_sweepData());
        _signSponsored(retry, key1, key2.commitment);
        TxExecutionResult memory res2 = executor.executeFrameTx(retry, sponsor);
        assertTrue(res2.accepted);
        assertTrue(res2.frameReceipts[2].success);
        assertEq(sink.sweeps(), 1);
        assertEq(account.activePqKeyCommitment(), key2.commitment);
    }

    function test_SelfFundedSenderRevertKeepsRotatedKey() public {
        sink.setPaused(true);
        FrameTransaction memory txn = _selfFundedTx(_sweepAndClearData());
        _signSelf(txn, key0, key1.commitment);
        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertFalse(res.frameReceipts[1].success);
        assertEq(account.activePqKeyCommitment(), key1.commitment);
        assertFalse(account.consumedKeyCommitments(key1.commitment));

        sink.setPaused(false);
        FrameTransaction memory retry = _selfFundedTx(_sweepData());
        _signSelf(retry, key1, key2.commitment);
        TxExecutionResult memory res2 = executor.executeFrameTx(retry, address(0));
        assertTrue(res2.frameReceipts[1].success);
        assertEq(sink.sweeps(), 1);
    }

    // ------------------------------------------------------------------ (c)

    function test_SuccessfulSweepThenClearActiveKeyInSenderFrame() public {
        FrameTransaction memory txn = _sponsoredTx(_sweepAndClearData());
        _signSponsored(txn, key0, key1.commitment);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[2].success);
        assertEq(sink.sweeps(), 1);

        assertEq(account.activePqKeyCommitment(), bytes32(0));
        assertTrue(account.consumedKeyCommitments(key0.commitment));
        assertTrue(account.consumedKeyCommitments(key1.commitment));

        // Retired account cannot be spent again with the rotated key.
        FrameTransaction memory again = _sponsoredTx(_sweepData());
        _signSponsored(again, key1, key2.commitment);
        vm.expectRevert();
        executor.executeFrameTx(again, sponsor);
    }

    function test_StandaloneClearActiveKeyInSenderFrame() public {
        FrameTransaction memory txn = _selfFundedTx(abi.encodeCall(PQStealthAccount.clearActiveKey, ()));
        _signSelf(txn, key0, key1.commitment);
        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.frameReceipts[1].success);
        assertEq(account.activePqKeyCommitment(), bytes32(0));
        assertTrue(account.consumedKeyCommitments(key1.commitment));
    }

    function test_ClearActiveKeyRejectedOutsideSenderFrame() public {
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.clearActiveKey();

        vm.prank(address(executor));
        vm.expectRevert(PQStealthAccount.ClearOnlyInSenderFrame.selector);
        account.clearActiveKey();
        assertEq(account.activePqKeyCommitment(), key0.commitment);
    }

    function test_ClearActiveKeyInVerifyFrameFailsValidation() public {
        // A VERIFY frame that calls clearActiveKey cannot clear: the frame mode is VERIFY.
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
        _signSelf(txn, key0, key1.commitment);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertEq(account.activePqKeyCommitment(), key0.commitment);
    }
}
