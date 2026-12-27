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
import {FrameExecutorHarness} from "../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "./helpers/WotsTestHelper.sol";

contract CounterTarget {
    uint256 public count;
    function inc(uint256 delta) external payable returns (uint256) {
        count += delta;
        return count;
    }
}

contract PQStealthAccountTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    PQStealthAccount internal account;
    CounterTarget internal target;
    address payable internal feeRecipient = payable(address(0xFEE1));

    WotsTestHelper.WotsKeys internal key0;
    WotsTestHelper.WotsKeys internal key1;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        target = new CounterTarget();

        key0 = WotsTestHelper.deriveKeys(keccak256("stealth-key-0"));
        key1 = WotsTestHelper.deriveKeys(keccak256("stealth-key-1"));

        account = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("erc8441-meta-hash"),
            3,
            key0.commitment,
            true, // ecdsaDisabled (EIP-7851 style)
            true  // isOneTimeScheme (WOTS+)
        );
    }

    function test_DualFinishSelfFundedFallbackAndKeyRotation() public {
        vm.deal(address(account), 1 ether);

        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({
            mode: FrameMode.VERIFY,
            target: address(account),
            gasLimit: 800_000,
            data: ""
        });
        frames[1] = Frame({
            mode: FrameMode.SENDER,
            target: address(account),
            gasLimit: 200_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(target), 0.1 ether, abi.encodeCall(CounterTarget.inc, (7))))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig0 = WotsTestHelper.sign(key0, sigHash);

        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (key0.pubKey, sig0, key1.commitment, true)
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertEq(res.feePayer, address(account));
        assertEq(target.count(), 7);
        assertEq(address(target).balance, 0.1 ether);
        assertTrue(feeRecipient.balance > 0);
        assertTrue(account.consumedKeyCommitments(key0.commitment));
        assertEq(account.activePqKeyCommitment(), key1.commitment);
        assertEq(executor.nonces(address(account)), 1);

        // Attempting to reuse consumed key0 must revert in VERIFY frame
        txn.nonce = 1;
        bytes32 sigHash2 = executor.computeSigHash(txn);
        bytes memory sig0Again = WotsTestHelper.sign(key0, sigHash2);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (key0.pubKey, sig0Again, bytes32(0), true)
        );
        vm.expectRevert();
        executor.executeFrameTx(txn, address(0));

        // Rotating to key1 succeeds for second spend
        bytes memory sig1 = WotsTestHelper.sign(key1, sigHash2);
        bytes32 key2Commitment = WotsTestHelper.deriveKeys(keccak256("stealth-key-2")).commitment;
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (key1.pubKey, sig1, key2Commitment, true)
        );
        TxExecutionResult memory res2 = executor.executeFrameTx(txn, address(0));
        assertTrue(res2.accepted);
        assertEq(target.count(), 14);
        // One-time VERIFY frames always rotate to a non-zero next commitment.
        assertEq(account.activePqKeyCommitment(), key2Commitment);
    }

    function test_ECDSADisabledFlagAndEIP7702DelegatedEOACheck() public {
        vm.expectRevert(PQStealthAccount.ECDSADisabled.selector);
        account.assertECDSAAllowed();

        // Plain EOA
        (bool isEoa1, bool isDel1) = account.isEOAOrDelegatedEOA(address(0xA11CE));
        assertTrue(isEoa1);
        assertFalse(isDel1);

        // EIP-7702 delegated EOA (0xef0100 || 20-byte target)
        address delegated7702 = address(0x7702);
        vm.etch(delegated7702, abi.encodePacked(bytes3(0xef0100), address(account)));
        (bool isEoa2, bool isDel2) = account.isEOAOrDelegatedEOA(delegated7702);
        assertTrue(isEoa2);
        assertTrue(isDel2);

        // EIP-7851 ECDSA-disabled delegated EOA bytecode (0xef0101 || 20-byte target)
        // Classified via pure code parser because pre-Hegota revm rejects 0xef0101 in vm.etch.
        bytes memory code7851 = abi.encodePacked(bytes3(0xef0101), address(account));
        (bool isEoa3, bool isDel3) = account.classifyAccountCode(code7851);
        assertTrue(isEoa3);
        assertTrue(isDel3);

        // Regular contract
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

        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({
            mode: FrameMode.SENDER,
            target: address(account),
            gasLimit: 250_000,
            data: abi.encodeCall(PQStealthAccount.executeBatch, (targets, values, datas))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig0 = WotsTestHelper.sign(key0, sigHash);
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig0, key1.commitment, true));

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        assertTrue(res.accepted);
        assertEq(target.count(), 7);
        assertEq(address(target).balance, 0.1 ether);
    }
}
