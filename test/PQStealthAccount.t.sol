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
import {FrameExecutorHarness} from "../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "./helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "./helpers/MerkleTestHelper.sol";

contract CounterTarget {
    uint256 public count;
    function inc(uint256 delta) external payable returns (uint256) {
        count += delta;
        return count;
    }
}

/// @dev VERIFY target that tries to write storage. Must fail under STATICCALL.
contract StateWritingVerifier {
    uint256 public x;
    function validate() external returns (uint256) {
        x = 1;
        return 3;
    }
}

/// @dev VERIFY target that tries to emit a log. Must fail under STATICCALL.
contract LogEmittingVerifier {
    event Ping();
    function validate() external returns (uint256) {
        emit Ping();
        return 3;
    }
}

contract PQStealthAccountTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    PQStealthAccount internal account;
    CounterTarget internal target;
    address payable internal feeRecipient = payable(address(0xFEE1));

    WotsTestHelper.WotsKeys[4] internal keys;
    bytes32[] internal commitments;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        target = new CounterTarget();

        commitments = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) {
            keys[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("stealth-key-", i)));
            commitments[i] = keys[i].commitment;
        }

        account = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("erc8441-meta-hash"),
            3,
            MerkleTestHelper.root(commitments),
            true, // ecdsaDisabled (EIP-7851 style)
            true  // isOneTimeScheme (WOTS+)
        );
    }

    function _selfTx(uint256 nonce, bytes memory senderData) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 250_000, data: senderData});
        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: nonce,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
    }

    function _sign(FrameTransaction memory txn, uint256 keyIndex, uint256 leafIndex) internal view {
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (keys[keyIndex].pubKey, WotsTestHelper.sign(keys[keyIndex], account.accountSignedDigest(sigHash, true)), MerkleTestHelper.proof(commitments, leafIndex), true)
        );
    }

    function test_DualFinishSelfFundedFallbackAndNonceIndexedKeys() public {
        vm.deal(address(account), 1 ether);

        FrameTransaction memory txn = _selfTx(
            0,
            abi.encodeCall(PQStealthAccount.execute, (address(target), 0.1 ether, abi.encodeCall(CounterTarget.inc, (7))))
        );
        _sign(txn, 0, 0);

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertEq(res.feePayer, address(account));
        assertEq(target.count(), 7);
        assertEq(address(target).balance, 0.1 ether);
        assertTrue(feeRecipient.balance > 0);
        assertEq(executor.nonces(address(account)), 1);
        // VERIFY wrote nothing: the root is immutable and the account is not retired.
        assertEq(account.pqKeyRoot(), MerkleTestHelper.root(commitments));
        assertFalse(account.retired());

        // Exact replay reverts on the nonce.
        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(txn, address(0));

        // Key 0 presented again at nonce 1 fails: leaf 1 is key 1.
        FrameTransaction memory txn2 = _selfTx(
            1,
            abi.encodeCall(PQStealthAccount.execute, (address(target), 0.1 ether, abi.encodeCall(CounterTarget.inc, (7))))
        );
        _sign(txn2, 0, 1);
        vm.expectRevert();
        executor.executeFrameTx(txn2, address(0));

        // Key 1 with the proof for leaf 1 succeeds at nonce 1.
        _sign(txn2, 1, 1);
        TxExecutionResult memory res2 = executor.executeFrameTx(txn2, address(0));
        assertTrue(res2.accepted);
        assertEq(target.count(), 14);
        assertEq(executor.nonces(address(account)), 2);
    }

    function test_VerifyFrameRunsAsStaticCall() public {
        vm.deal(address(account), 1 ether);
        StateWritingVerifier writer = new StateWritingVerifier();
        LogEmittingVerifier logger = new LogEmittingVerifier();

        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({
            mode: FrameMode.VERIFY,
            target: address(writer),
            gasLimit: 100_000,
            data: abi.encodeCall(StateWritingVerifier.validate, ())
        });
        frames[1] = Frame({mode: FrameMode.SENDER, target: address(account), gasLimit: 100_000, data: ""});
        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
        assertEq(writer.x(), 0);

        txn.frames[0].target = address(logger);
        txn.frames[0].data = abi.encodeCall(LogEmittingVerifier.validate, ());
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));
    }

    function test_LegacyApproveCallAlwaysReverts() public {
        vm.expectRevert(FrameExecutorHarness.ApproveIsAnOpcode.selector);
        executor.approve(ApproveScope.BOTH);
    }

    function test_ECDSADisabledFlagAndEIP7702DelegatedEOACheck() public {
        vm.expectRevert(PQStealthAccount.ECDSADisabled.selector);
        account.assertECDSAAllowed();

        (bool isEoa1, bool isDel1) = account.isEOAOrDelegatedEOA(address(0xA11CE));
        assertTrue(isEoa1);
        assertFalse(isDel1);

        address delegated7702 = address(0x7702);
        vm.etch(delegated7702, abi.encodePacked(bytes3(0xef0100), address(account)));
        (bool isEoa2, bool isDel2) = account.isEOAOrDelegatedEOA(delegated7702);
        assertTrue(isEoa2);
        assertTrue(isDel2);

        bytes memory code7851 = abi.encodePacked(bytes3(0xef0101), address(account));
        (bool isEoa3, bool isDel3) = account.classifyAccountCode(code7851);
        assertTrue(isEoa3);
        assertTrue(isDel3);

        (bool isEoa4, bool isDel4) = account.isEOAOrDelegatedEOA(address(account));
        assertFalse(isEoa4);
        assertFalse(isDel4);
    }

    function test_AtomicBatchExecution() public {
        vm.deal(address(account), 1 ether);

        address[] memory targets = new address[](2);
        uint256[] memory values = new uint256[](2);
        bytes[] memory datas = new bytes[](2);
        targets[0] = address(target);
        targets[1] = address(target);
        values[0] = 0.05 ether;
        values[1] = 0.05 ether;
        datas[0] = abi.encodeCall(CounterTarget.inc, (3));
        datas[1] = abi.encodeCall(CounterTarget.inc, (4));

        FrameTransaction memory txn = _selfTx(0, abi.encodeCall(PQStealthAccount.executeBatch, (targets, values, datas)));
        _sign(txn, 0, 0);

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertEq(target.count(), 7);
        assertEq(address(target).balance, 0.1 ether);
    }

    /// @notice Issue #2: selfFund lives in VERIFY frame data, which computeSigHash elides.
    ///         The PQ signature covers keccak256(abi.encode(sigHash, selfFund)), so flipping the flag
    ///         on an otherwise valid transaction must fail with InvalidPQSignature.
    function test_FlippingSelfFundReverts() public {
        vm.deal(address(account), 1 ether);
        bytes memory senderData =
            abi.encodeCall(PQStealthAccount.execute, (address(target), 0.1 ether, abi.encodeCall(CounterTarget.inc, (7))));

        // Signed with selfFund = true, then flipped to false.
        FrameTransaction memory txn = _selfTx(0, senderData);
        _sign(txn, 0, 0);
        bytes32 sigHashBefore = executor.computeSigHash(txn);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (keys[0].pubKey, WotsTestHelper.sign(keys[0], account.accountSignedDigest(sigHashBefore, true)), MerkleTestHelper.proof(commitments, 0), false)
        );
        assertEq(executor.computeSigHash(txn), sigHashBefore, "VERIFY data is elided from sigHash");
        vm.expectRevert(
            abi.encodeWithSelector(
                FrameExecutorHarness.VerifyFrameFailed.selector,
                0,
                abi.encodeWithSelector(PQStealthAccount.InvalidPQSignature.selector)
            )
        );
        executor.executeFrameTx(txn, address(0));
        assertEq(target.count(), 0);
        assertEq(executor.nonces(address(account)), 0);

        // Signed with selfFund = false, then flipped to true.
        FrameTransaction memory txn2 = _selfTx(0, senderData);
        bytes32 sigHash2 = executor.computeSigHash(txn2);
        txn2.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (keys[0].pubKey, WotsTestHelper.sign(keys[0], account.accountSignedDigest(sigHash2, false)), MerkleTestHelper.proof(commitments, 0), true)
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                FrameExecutorHarness.VerifyFrameFailed.selector,
                0,
                abi.encodeWithSelector(PQStealthAccount.InvalidPQSignature.selector)
            )
        );
        executor.executeFrameTx(txn2, address(0));
        assertEq(target.count(), 0);

        // Control: the same transaction signed over selfFund = true still executes.
        FrameTransaction memory ok = _selfTx(0, senderData);
        _sign(ok, 0, 0);
        TxExecutionResult memory res = executor.executeFrameTx(ok, address(0));
        assertTrue(res.accepted);
        assertEq(target.count(), 7);
    }
}
