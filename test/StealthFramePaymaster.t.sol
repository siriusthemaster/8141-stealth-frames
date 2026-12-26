// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {
    ApproveScope,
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

contract SinkTarget {
    uint256 public totalReceived;
    function deposit() external payable {
        totalReceived += msg.value;
    }
    function alwaysReverts() external pure {
        revert("SINK_REVERT");
    }
}

contract MaliciousApprover {
    FrameExecutorHarness public executor;
    constructor(FrameExecutorHarness e) {
        executor = e;
    }
    function tryStealExecutionApproval() external {
        executor.approve(ApproveScope.EXECUTION);
    }
}

contract StealthFramePaymasterTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal zeroEthStealth;
    SinkTarget internal sink;

    address payable internal feeRecipient = payable(address(0xFEE2));
    address internal sponsor = address(0x590501);
    WotsTestHelper.WotsKeys internal key0;
    WotsTestHelper.WotsKeys internal key1;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new SinkTarget();

        key0 = WotsTestHelper.deriveKeys(keccak256("sponsored-stealth-0"));
        key1 = WotsTestHelper.deriveKeys(keccak256("sponsored-stealth-1"));

        zeroEthStealth = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("erc8441-meta-sponsored"),
            3,
            key0.commitment,
            true,
            true
        );

        vm.deal(sponsor, 10 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
    }

    function _buildSponsoredTx(
        uint256 nonce,
        bytes memory senderCalldata,
        WotsTestHelper.WotsKeys memory k,
        bytes32 nextCommitment,
        uint256 maxFeePerGas,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bytes memory sponsorAuth
    ) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(zeroEthStealth), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({mode: FrameMode.SENDER, target: address(zeroEthStealth), gasLimit: 200_000, data: senderCalldata});

        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: nonce,
            sender: address(zeroEthStealth),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: maxFeePerGas,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(k, sigHash);

        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (k.pubKey, sig, nextCommitment, false)
        );
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sponsor, validUntil, maxSponsorGas, sponsorAuth)
        );
    }

    function test_ZeroEthStealthSponsoredExecutionAndRefund() public {
        // Stealth account has 0 ETH for gas; sponsor pays exact gas and receives unused refund
        assertEq(address(zeroEthStealth).balance, 0);

        FrameTransaction memory txn = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ()))),
            key0,
            key1.commitment,
            20 gwei,
            block.timestamp + 3600,
            2_000_000,
            ""
        );

        uint256 sponsorBefore = paymaster.availableBalance(sponsor);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);

        assertTrue(res.accepted);
        assertEq(res.feePayer, address(paymaster));
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertTrue(res.frameReceipts[2].success);
        assertEq(paymaster.totalLocked(), 0);
        assertEq(paymaster.lockedBalance(sponsor), 0);
        assertEq(sponsorBefore - paymaster.availableBalance(sponsor), res.actualFeeCharged);
        assertEq(feeRecipient.balance, res.actualFeeCharged);
        assertEq(address(paymaster).balance, paymaster.totalAvailable());
    }

    function test_FrameRevertIsolationStillSettlesPaymasterFee() public {
        FrameTransaction memory txn = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.alwaysReverts, ()))),
            key0,
            key1.commitment,
            15 gwei,
            block.timestamp + 3600,
            2_000_000,
            ""
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);

        // Tx is accepted, VERIFY frames succeeded, SENDER frame failed cleanly, paymaster settled
        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertFalse(res.frameReceipts[2].success);
        assertEq(paymaster.totalLocked(), 0);
        assertEq(feeRecipient.balance, res.actualFeeCharged);
        assertEq(executor.nonces(address(zeroEthStealth)), 1);
    }

    function test_RejectsReplayAndExpiredAndCeilingExceeded() public {
        // 1. Expired sponsorship
        FrameTransaction memory expiredTx = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ()))),
            key0,
            key1.commitment,
            10 gwei,
            1, // validUntil in the past once warped
            2_000_000,
            ""
        );
        vm.warp(100);
        vm.expectRevert();
        executor.executeFrameTx(expiredTx, sponsor);

        // 2. Gas ceiling exceeded
        FrameTransaction memory overCapTx = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ()))),
            key0,
            key1.commitment,
            10 gwei,
            block.timestamp + 1000,
            100_000, // far below totalGasLimit
            ""
        );
        vm.expectRevert();
        executor.executeFrameTx(overCapTx, sponsor);

        // 3. Valid tx succeeds, then exact replay reverts on nonce
        FrameTransaction memory validTx = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ()))),
            key0,
            key1.commitment,
            10 gwei,
            block.timestamp + 1000,
            2_000_000,
            ""
        );
        executor.executeFrameTx(validTx, sponsor);

        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(validTx, sponsor);
    }

    function test_SponsorPolicyAuthHashEnforcement() public {
        bytes32 secretCommit = keccak256("sponsor-secret-policy");
        vm.prank(sponsor);
        paymaster.setSponsorPolicy(2_000_000, 50 gwei, true, secretCommit);

        uint256 validUntil = block.timestamp + 3600;
        uint256 maxSponsorGas = 2_000_000;

        FrameTransaction memory txn = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ()))),
            key0,
            key1.commitment,
            20 gwei,
            validUntil,
            maxSponsorGas,
            abi.encode(bytes32(uint256(123))) // wrong auth
        );

        vm.expectRevert();
        executor.executeFrameTx(txn, sponsor);

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes32 commitment = paymaster.computeFrameCommitment(block.chainid, address(zeroEthStealth), 0, sigHash);
        bytes32 goodAuth = keccak256(abi.encode(secretCommit, commitment, validUntil, maxSponsorGas));

        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sponsor, validUntil, maxSponsorGas, abi.encode(goodAuth))
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
    }

    function test_UnauthorizedApproveRejected() public {
        MaliciousApprover attacker = new MaliciousApprover(executor);
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame({
            mode: FrameMode.VERIFY,
            target: address(attacker),
            gasLimit: 100_000,
            data: abi.encodeCall(MaliciousApprover.tryStealExecutionApproval, ())
        });
        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(zeroEthStealth),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
    }

    function test_WithdrawAndDepositAccounting() public {
        vm.prank(sponsor);
        paymaster.withdraw(payable(sponsor), 2 ether);
        assertEq(paymaster.availableBalance(sponsor), 3 ether);
        assertEq(paymaster.totalAvailable(), 3 ether);
        assertEq(address(paymaster).balance, 3 ether);
    }
}
