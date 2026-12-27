// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {
    Frame,
    FrameMode,
    FrameTransaction,
    TxExecutionResult
} from "../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../src/verifiers/WinternitzOTSVerifier.sol";
import {PQStealthAccount} from "../src/PQStealthAccount.sol";
import {FrameExecutorHarness} from "../src/FrameExecutorHarness.sol";
import {UnmodifiedPrivacyPoolModel} from "../src/UnmodifiedPrivacyPoolModel.sol";
import {ModeledProofVerifier} from "../src/ModeledProofVerifier.sol";
import {WotsTestHelper} from "./helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "./helpers/MerkleTestHelper.sol";

contract PoolSink {
    uint256 public received;
    function sweep() external payable {
        received += msg.value;
    }
}

/// @title PoolAsGasSourceTest
/// @notice 4-frame layout that uses an unmodified Privacy Pool withdrawal as the gas source:
///         PROOF -> DEFAULT sweepWithInnocenceProof(max_fee to the stealth account) -> VERIFY (APPROVE BOTH) -> SENDER.
///         No sponsor is involved. If the PROOF or VERIFY frame fails, the transaction is invalid and the
///         note stays unspent.
contract PoolAsGasSourceTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    UnmodifiedPrivacyPoolModel internal pool;
    ModeledProofVerifier internal proofVerifier;
    PQStealthAccount internal account;
    PoolSink internal sink;

    address payable internal feeRecipient = payable(address(0xFEE4));
    bytes32 internal constant ASSOCIATION_ROOT = keccak256("association-set-root");
    bytes32 internal constant NULLIFIER = keccak256("note-nullifier-0");

    WotsTestHelper.WotsKeys[4] internal keys;
    bytes32[] internal commitments;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        proofVerifier = new ModeledProofVerifier();
        pool = new UnmodifiedPrivacyPoolModel(ASSOCIATION_ROOT);
        vm.deal(address(pool), 10 ether);
        sink = new PoolSink();

        commitments = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) {
            keys[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("pool-gas-key-", i)));
            commitments[i] = keys[i].commitment;
        }
        account = new PQStealthAccount(
            address(executor), address(wots), keccak256("pool-gas-meta"), 3, MerkleTestHelper.root(commitments), true, true
        );
        assertEq(address(account).balance, 0);
    }

    function _layout(uint256 withdrawAmount, bytes32 innocenceRoot, bool validProof, bool badSignature)
        internal
        view
        returns (FrameTransaction memory txn)
    {
        bytes32 claim = keccak256("innocence-claim");
        Frame[] memory frames = new Frame[](4);
        frames[0] = Frame({
            mode: FrameMode.PROOF,
            target: address(proofVerifier),
            gasLimit: 100_000,
            data: abi.encodeCall(
                ModeledProofVerifier.verifyClaim, (claim, validProof ? keccak256(abi.encode(claim)) : bytes32(uint256(1)))
            )
        });
        frames[1] = Frame({
            mode: FrameMode.DEFAULT,
            target: address(pool),
            gasLimit: 200_000,
            data: abi.encodeCall(
                UnmodifiedPrivacyPoolModel.sweepWithInnocenceProof,
                (NULLIFIER, payable(address(account)), withdrawAmount, innocenceRoot)
            )
        });
        frames[2] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[3] = Frame({
            mode: FrameMode.SENDER,
            target: address(account),
            gasLimit: 200_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(PoolSink.sweep, ())))
        });
        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(keys[0], account.accountSignedDigest(sigHash, true));
        if (badSignature) sig[0] = bytes1(uint8(sig[0]) ^ 0x01);
        txn.frames[2].data = abi.encodeCall(
            PQStealthAccount.validateFrame, (keys[0].pubKey, sig, MerkleTestHelper.proof(commitments, 0), true)
        );
    }

    /// @dev max_cost of the executed layout. The withdrawal amount is part of DEFAULT frame data, so it
    ///      changes the calldata component of max_cost. Iterate until the withdrawn amount covers max_cost.
    function _maxCost() internal view returns (uint256) {
        uint256 amount = executor.maxCostOf(_layout(0, ASSOCIATION_ROOT, true, false));
        for (uint256 i = 0; i < 4; i++) {
            uint256 m = executor.maxCostOf(_layout(amount, ASSOCIATION_ROOT, true, false));
            if (m <= amount) return amount;
            amount = m;
        }
        return amount;
    }

    function test_PoolAsGasSourceSucceedsWithoutSponsor() public {
        uint256 maxCost = _maxCost();
        FrameTransaction memory txn = _layout(maxCost, ASSOCIATION_ROOT, true, false);

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        for (uint256 i = 0; i < 4; i++) assertTrue(res.frameReceipts[i].success);
        assertEq(res.feePayer, address(account));
        assertTrue(pool.nullifiers(NULLIFIER));
        assertEq(sink.received(), 0);
        // Account keeps the withdrawal minus the actual fee minus the swept amount.
        assertEq(address(account).balance, maxCost - res.actualFeeCharged);
        assertEq(feeRecipient.balance, res.actualFeeCharged);
        assertEq(address(pool).balance, 10 ether - maxCost);

        console2.log("POOL4|proofFrameGasChargedFullLimit=", res.frameReceipts[0].gasUsed);
        console2.log("POOL4|withdrawDefaultFrameGas=", res.frameReceipts[1].gasUsed);
        console2.log("POOL4|verifyFrameGas=", res.frameReceipts[2].gasUsed);
        console2.log("POOL4|senderFrameGas=", res.frameReceipts[3].gasUsed);
        console2.log("POOL4|totalModeledGas=", res.totalGasUsed);
        console2.log("POOL4|maxCostWei=", maxCost);
        console2.log("POOL4|actualFeeWei=", res.actualFeeCharged);
    }

    function test_InvalidProofLeavesNoteUnspent() public {
        FrameTransaction memory txn = _layout(_maxCost(), ASSOCIATION_ROOT, false, false);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertFalse(pool.nullifiers(NULLIFIER));
        assertEq(address(pool).balance, 10 ether);
        assertEq(executor.nonces(address(account)), 0);
    }

    function test_InvalidAccountSignatureLeavesNoteUnspent() public {
        FrameTransaction memory txn = _layout(_maxCost(), ASSOCIATION_ROOT, true, true);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertFalse(pool.nullifiers(NULLIFIER), "VERIFY failure invalidates the transaction and rolls back the withdrawal");
        assertEq(address(pool).balance, 10 ether);
        assertEq(address(account).balance, 0);
    }

    function test_FailedWithdrawalCannotPayGas() public {
        // Wrong association root: the DEFAULT withdrawal reverts and the note stays unspent.
        FrameTransaction memory txn = _layout(_maxCost(), keccak256("other-root"), true, false);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertFalse(pool.nullifiers(NULLIFIER));
        assertEq(address(account).balance, 0);
    }

    function test_WithdrawalBelowMaxCostCannotPayGas() public {
        FrameTransaction memory txn = _layout(1, ASSOCIATION_ROOT, true, false);
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertFalse(pool.nullifiers(NULLIFIER));
    }
}
