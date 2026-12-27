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
import {MerkleTestHelper} from "./helpers/MerkleTestHelper.sol";

contract SinkTarget {
    uint256 public totalReceived;
    function deposit() external payable {
        totalReceived += msg.value;
    }
    function alwaysReverts() external pure {
        revert("SINK_REVERT");
    }
}

/// @dev Unrelated contract account that approves its own execution and burns gas.
contract StrangerAccount {
    FrameExecutorHarness public immutable executor;
    constructor(FrameExecutorHarness e) { executor = e; }
    receive() external payable {}
    function validate() external view returns (ApproveScope) {
        return ApproveScope.EXECUTION;
    }
    function burn(uint256 iterations) external pure returns (uint256 x) {
        for (uint256 i = 0; i < iterations; i++) {
            x = uint256(keccak256(abi.encode(x, i)));
        }
    }
    function payMaxCost(address payable recipient, uint256 amount) external {
        (bool ok, ) = recipient.call{value: amount}("");
        require(ok);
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
    uint256 internal sponsorSignerPk = 0xA11CE55;
    address internal sponsorSigner;

    WotsTestHelper.WotsKeys[4] internal keys;
    bytes32[] internal commitments;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new SinkTarget();
        sponsorSigner = vm.addr(sponsorSignerPk);

        commitments = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) {
            keys[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("sponsored-stealth-", i)));
            commitments[i] = keys[i].commitment;
        }

        zeroEthStealth = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("erc8441-meta-sponsored"),
            3,
            MerkleTestHelper.root(commitments),
            true,
            true
        );

        vm.deal(sponsor, 10 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
        vm.prank(sponsor);
        paymaster.setSponsorSigner(sponsorSigner);
    }

    function _sweep() internal view returns (bytes memory) {
        return abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.deposit, ())));
    }

    function _buildSponsoredTx(
        uint256 nonce,
        bytes memory senderCalldata,
        uint256 keyIndex,
        uint256 maxFeePerGas,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bool withNote
    ) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](withNote ? 4 : 3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(zeroEthStealth), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 300_000, data: ""});
        frames[2] = Frame({mode: FrameMode.SENDER, target: address(zeroEthStealth), gasLimit: 200_000, data: senderCalldata});
        if (withNote) {
            frames[3] = Frame({
                mode: FrameMode.DEFAULT,
                target: address(paymaster),
                gasLimit: 150_000,
                data: abi.encodeCall(StealthFramePaymaster.noteSponsor, (sponsor))
            });
        }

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
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (keys[keyIndex].pubKey, WotsTestHelper.sign(keys[keyIndex], zeroEthStealth.accountSignedDigest(sigHash, false)), MerkleTestHelper.proof(commitments, nonce), false)
        );
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sponsor, validUntil, maxSponsorGas, _sponsorSig(sigHash, sponsor, validUntil, maxSponsorGas, sponsorSignerPk))
        );
    }

    function _sponsorSig(
        bytes32 sigHash,
        address sponsor_,
        uint256 validUntil,
        uint256 maxSponsorGas,
        uint256 pk
    ) internal view returns (bytes memory) {
        bytes32 digest = paymaster.sponsorAuthDigest(sigHash, sponsor_, validUntil, maxSponsorGas);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_ZeroEthStealthSponsoredExecutionAndSettlement() public {
        assertEq(address(zeroEthStealth).balance, 0);

        FrameTransaction memory txn = _buildSponsoredTx(0, _sweep(), 0, 20 gwei, block.timestamp + 3600, 2_000_000, true);

        uint256 sponsorBefore = paymaster.availableBalance(sponsor);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        paymaster.reconcile();

        assertTrue(res.accepted);
        assertEq(res.feePayer, address(paymaster));
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertTrue(res.frameReceipts[2].success);
        assertTrue(res.frameReceipts[3].success);
        assertEq(sponsorBefore - paymaster.availableBalance(sponsor), res.actualFeeCharged);
        assertEq(feeRecipient.balance, res.actualFeeCharged);
        assertEq(address(paymaster).balance, paymaster.totalAvailable());
        assertEq(paymaster.unattributedFees(), 0);
    }

    function test_FrameRevertIsolationStillSettlesPaymasterFee() public {
        FrameTransaction memory txn = _buildSponsoredTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(SinkTarget.alwaysReverts, ()))),
            0,
            15 gwei,
            block.timestamp + 3600,
            2_000_000,
            true
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        paymaster.reconcile();

        assertTrue(res.accepted);
        assertTrue(res.frameReceipts[0].success);
        assertTrue(res.frameReceipts[1].success);
        assertFalse(res.frameReceipts[2].success);
        assertEq(feeRecipient.balance, res.actualFeeCharged);
        assertEq(executor.nonces(address(zeroEthStealth)), 1);
        assertEq(address(paymaster).balance, paymaster.totalAvailable());
    }

    /// @notice Issue #4: without the optional trailing frame, the protocol still refunds the paymaster,
    ///         but the fee cannot be attributed to a sponsor. Nothing stays locked.
    function test_MissingTrailingNoteLeavesFeeUnattributedAndNothingLocked() public {
        FrameTransaction memory txn = _buildSponsoredTx(0, _sweep(), 0, 20 gwei, block.timestamp + 3600, 2_000_000, false);
        uint256 sponsorBefore = paymaster.availableBalance(sponsor);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        paymaster.reconcile();

        assertTrue(res.accepted);
        assertEq(paymaster.availableBalance(sponsor), sponsorBefore);
        assertEq(paymaster.unattributedFees(), res.actualFeeCharged);
        assertEq(paymaster.totalLocked(), 0);
        assertEq(address(paymaster).balance + paymaster.unattributedFees(), paymaster.totalAvailable());

        // The sponsor can still withdraw, bounded by the contract balance.
        vm.prank(sponsor);
        paymaster.withdraw(payable(sponsor), 1 ether);
    }

    function test_RejectsReplayAndExpiredAndCeilingExceeded() public {
        FrameTransaction memory expiredTx = _buildSponsoredTx(0, _sweep(), 0, 10 gwei, 1, 2_000_000, true);
        vm.warp(100);
        vm.expectRevert();
        executor.executeFrameTx(expiredTx, sponsor);

        FrameTransaction memory overCapTx = _buildSponsoredTx(0, _sweep(), 0, 10 gwei, block.timestamp + 1000, 100_000, true);
        vm.expectRevert();
        executor.executeFrameTx(overCapTx, sponsor);

        FrameTransaction memory validTx = _buildSponsoredTx(0, _sweep(), 0, 10 gwei, block.timestamp + 1000, 2_000_000, true);
        executor.executeFrameTx(validTx, sponsor);

        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(validTx, sponsor);
    }

    /// @notice Issue #3: a stranger cannot name a funded sponsor, with or without the legacy auth hash.
    function test_StrangerCannotSpendSponsorDeposit() public {
        StrangerAccount stranger = new StrangerAccount(executor);
        vm.deal(address(stranger), 1 ether);

        bytes32 secretCommit = keccak256("sponsor-secret-policy");
        vm.prank(sponsor);
        paymaster.setSponsorPolicy(2_000_000, 500 gwei, true, secretCommit);

        uint256 validUntil = block.timestamp + 3600;
        uint256 maxSponsorGas = 2_000_000;
        uint256 depositBefore = paymaster.availableBalance(sponsor);
        uint256 contractBefore = address(paymaster).balance;

        for (uint256 mode = 0; mode < 3; mode++) {
            Frame[] memory frames = new Frame[](3);
            frames[0] = Frame({
                mode: FrameMode.VERIFY,
                target: address(stranger),
                gasLimit: 100_000,
                data: abi.encodeCall(StrangerAccount.validate, ())
            });
            frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 300_000, data: ""});
            frames[2] = Frame({
                mode: FrameMode.SENDER,
                target: address(stranger),
                gasLimit: 300_000,
                data: abi.encodeCall(StrangerAccount.burn, (200))
            });
            FrameTransaction memory txn = FrameTransaction({
                chainId: block.chainid,
                nonce: 0,
                sender: address(stranger),
                maxPriorityFeePerGas: 1 gwei,
                maxFeePerGas: 500 gwei,
                maxFeePerBlobGas: 0,
                frames: frames
            });

            bytes memory auth = "";
            if (mode == 1) {
                // Legacy requireAuthHash value, computable from public getters.
                bytes32 sigHash = executor.computeSigHash(txn);
                bytes32 commitment = paymaster.computeFrameCommitment(block.chainid, address(stranger), 0, sigHash);
                auth = abi.encode(keccak256(abi.encode(secretCommit, commitment, validUntil, maxSponsorGas)));
            } else if (mode == 2) {
                // Signature by a key that is not the sponsor's signer.
                auth = _sponsorSig(executor.computeSigHash(txn), sponsor, validUntil, maxSponsorGas, 0xBAD);
            }
            txn.frames[1].data = abi.encodeCall(
                StealthFramePaymaster.validatePaymasterFrame, (sponsor, validUntil, maxSponsorGas, auth)
            );

            vm.expectRevert();
            executor.executeFrameTx(txn, sponsor);
        }

        assertEq(paymaster.availableBalance(sponsor), depositBefore);
        assertEq(address(paymaster).balance, contractBefore);
    }

    function test_SponsorSignatureAuthorizesSponsoredExecution() public {
        FrameTransaction memory txn = _buildSponsoredTx(0, _sweep(), 0, 20 gwei, block.timestamp + 3600, 2_000_000, true);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted);
    }

    function test_UnauthorizedApproveRejected() public {
        vm.expectRevert(FrameExecutorHarness.ApproveIsAnOpcode.selector);
        executor.approve(ApproveScope.EXECUTION);
    }

    function test_WithdrawAndDepositAccounting() public {
        vm.prank(sponsor);
        paymaster.withdraw(payable(sponsor), 2 ether);
        assertEq(paymaster.availableBalance(sponsor), 3 ether);
        assertEq(paymaster.totalAvailable(), 3 ether);
        assertEq(address(paymaster).balance, 3 ether);
    }
}
