// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Frame, FrameMode, FrameTransaction} from "../../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../../src/verifiers/WinternitzOTSVerifier.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "../helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "../helpers/MerkleTestHelper.sol";

contract AdvSink {
    function ping() external {}
}

library AdvKeys {
    // Public, well known test-only sponsor signing key.
    uint256 internal constant sponsorSignerPk = 0xA11CE55;
    uint256 internal constant COUNT = 8;

    function key(uint256 i) internal pure returns (WotsTestHelper.WotsKeys memory) {
        if (i == 0) return WotsTestHelper.deriveKeys(keccak256("adv-init"));
        return WotsTestHelper.deriveKeys(keccak256(abi.encode("adv", i)));
    }
}

/// @notice Mixes honest sponsored txs with hostile submissions (replay, wrong chain, truncated signature,
///         insolvent sponsor, tampered sender data). Hostile submissions must never change ledger state.
contract AdversaryHandler is Test {
    FrameExecutorHarness public executor;
    StealthFramePaymaster public paymaster;
    PQStealthAccount public account;
    AdvSink public sink;
    address public sponsor = address(0xAD01);
    address public broke = address(0xAD02);

    WotsTestHelper.WotsKeys internal cur;
    bytes32[] internal commitments;
    uint256 public keyIdx;
    FrameTransaction internal lastAccepted;
    bool public haveLast;

    uint256 public accepted;
    uint256 public hostileAccepted; // must stay 0
    uint256 public hostileAttempts;
    uint256 public deposited;
    uint256 public withdrawn;
    uint256 public feesPaid;

    constructor(
        FrameExecutorHarness e,
        StealthFramePaymaster p,
        PQStealthAccount a,
        AdvSink s,
        WotsTestHelper.WotsKeys memory k
    ) {
        executor = e;
        paymaster = p;
        account = a;
        sink = s;
        cur = k;
        commitments = new bytes32[](AdvKeys.COUNT);
        for (uint256 i = 0; i < AdvKeys.COUNT; i++) commitments[i] = AdvKeys.key(i).commitment;
    }

    function _sponsorData(bytes32 h, address sp) internal view returns (bytes memory) {
        uint256 validUntil = block.timestamp + 3600;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AdvKeys.sponsorSignerPk, paymaster.sponsorAuthDigest(h, sp, validUntil, 2_000_000));
        return abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sp, validUntil, 2_000_000, abi.encodePacked(r, s, v))
        );
    }

    function _txn(uint256 chainId, uint256 nonce, address sp, WotsTestHelper.WotsKeys memory, bool truncate)
        internal
        view
        returns (FrameTransaction memory t)
    {
        Frame[] memory f = new Frame[](4);
        f[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        f[1] = Frame(FrameMode.VERIFY, address(paymaster), 200_000, "");
        f[2] = Frame(
            FrameMode.SENDER,
            address(account),
            200_000,
            abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(AdvSink.ping, ())))
        );
        f[3] = Frame(FrameMode.DEFAULT, address(paymaster), 150_000, abi.encodeCall(StealthFramePaymaster.noteSponsor, (sp)));
        t = FrameTransaction(chainId, nonce, address(account), 1 gwei, 10 gwei, 0, f);
        bytes32 h = executor.computeSigHash(t);
        WotsTestHelper.WotsKeys memory signingKey = nonce == keyIdx ? cur : AdvKeys.key(nonce % AdvKeys.COUNT);
        bytes memory sig = WotsTestHelper.sign(signingKey, account.accountSignedDigest(h, false));
        if (truncate) {
            assembly { mstore(sig, sub(mload(sig), 1)) }
        }
        bytes32[] memory proof = MerkleTestHelper.proof(commitments, nonce % AdvKeys.COUNT);
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (signingKey.pubKey, sig, proof, false));
        t.frames[1].data = _sponsorData(h, sp);
    }

    function _try(FrameTransaction memory t, address sp) internal returns (bool ok, uint256 fee) {
        (bool success, bytes memory ret) =
            address(executor).call(abi.encodeCall(FrameExecutorHarness.executeFrameTx, (t, sp)));
        ok = success;
        paymaster.reconcile();
        if (ok) {
            // actualFeeCharged is the 3rd static word of the TxExecutionResult head (accepted,gas,fee,...)
            uint256 f;
            assembly { f := mload(add(ret, 0x80)) }
            fee = f;
        }
    }

    function deposit(uint96 raw) external {
        uint256 amt = bound(uint256(raw), 0.1 ether, 3 ether);
        vm.deal(sponsor, sponsor.balance + amt);
        vm.prank(sponsor);
        paymaster.deposit{value: amt}();
        deposited += amt;
    }

    function withdraw(uint96 raw) external {
        uint256 avail = paymaster.availableBalance(sponsor);
        if (avail == 0) return;
        uint256 amt = bound(uint256(raw), 1, avail);
        vm.prank(sponsor);
        paymaster.withdraw(payable(sponsor), amt);
        withdrawn += amt;
    }

    function honestTx() external {
        // The precommitted Merkle tree contains a fixed number of one-time keys.
        if (keyIdx >= AdvKeys.COUNT) return;
        WotsTestHelper.WotsKeys memory next = AdvKeys.key(++keyIdx);
        FrameTransaction memory t = _txn(block.chainid, executor.nonces(address(account)), sponsor, next, false);
        (bool ok, uint256 fee) = _try(t, sponsor);
        if (ok) {
            accepted++;
            feesPaid += fee;
            cur = next;
            lastAccepted.chainId = t.chainId; // only fields needed for replay are rebuilt below
            haveLast = true;
        } else {
            --keyIdx;
        }
    }

    /// kind: 0 replay of a consumed nonce, 1 wrong chain id, 2 truncated sig, 3 insolvent sponsor, 4 future nonce
    function hostileTx(uint8 kind) external {
        hostileAttempts++;
        WotsTestHelper.WotsKeys memory next = WotsTestHelper.deriveKeys(keccak256(abi.encode("hostile", keyIdx)));
        uint256 nonce = executor.nonces(address(account));
        uint256 chainId = block.chainid;
        address sp = sponsor;
        bool trunc;
        kind = kind % 5;
        if (kind == 0) {
            if (nonce == 0) return;
            nonce = nonce - 1;
        } else if (kind == 1) {
            chainId = block.chainid + 1;
        } else if (kind == 2) {
            trunc = true;
        } else if (kind == 3) {
            sp = broke;
        } else {
            nonce = nonce + 1;
        }
        FrameTransaction memory t = _txn(chainId, nonce, sp, next, trunc);
        (bool ok,) = _try(t, sp);
        if (ok) hostileAccepted++;
    }
}

contract EdgeAdversaryInvariantTest is StdInvariant, Test {
    FrameExecutorHarness internal executor;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal account;
    AdversaryHandler internal handler;
    address payable internal feeRecipient = payable(address(0xFEE7));

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        WinternitzOTSVerifier wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        WotsTestHelper.WotsKeys memory k0 = WotsTestHelper.deriveKeys(keccak256("adv-init"));
        bytes32[] memory commitments = new bytes32[](AdvKeys.COUNT);
        for (uint256 i = 0; i < AdvKeys.COUNT; i++) commitments[i] = AdvKeys.key(i).commitment;
        account = new PQStealthAccount(
            address(executor), address(wots), keccak256("adv-meta"), 3, MerkleTestHelper.root(commitments), true, true
        );
        vm.startPrank(address(0xAD01));
        paymaster.setSponsorSigner(vm.addr(AdvKeys.sponsorSignerPk));
        vm.stopPrank();
        vm.prank(address(0xAD02));
        paymaster.setSponsorSigner(vm.addr(AdvKeys.sponsorSignerPk));
        handler = new AdversaryHandler(executor, paymaster, account, new AdvSink(), k0);
        targetContract(address(handler));
    }

    function invariant_hostileSubmissionsNeverAccepted() public view {
        assertEq(handler.hostileAccepted(), 0);
    }

    function invariant_nonceEqualsAcceptedCount() public view {
        assertEq(executor.nonces(address(account)), handler.accepted());
    }

    function invariant_ethConservedAndNoLocks() public view {
        assertEq(address(paymaster).balance, paymaster.totalAvailable() + paymaster.totalLocked());
        assertEq(paymaster.totalLocked(), 0);
        assertEq(
            handler.deposited(), handler.withdrawn() + paymaster.totalAvailable() + paymaster.totalFeesPaid()
        );
    }

    function invariant_feeAccountingExact() public view {
        assertEq(paymaster.totalFeesPaid(), handler.feesPaid());
        assertEq(feeRecipient.balance, handler.feesPaid());
        assertEq(paymaster.availableBalance(handler.broke()), 0);
    }

    /// @dev Guards against vacuous invariants: honest txs really land and every hostile kind is refused.
    function test_handlerIsNotVacuous() public {
        handler.deposit(type(uint96).max);
        handler.honestTx();
        handler.honestTx();
        assertEq(handler.accepted(), 2);
        assertGt(handler.feesPaid(), 0);
        for (uint8 k = 0; k < 5; k++) handler.hostileTx(k);
        assertEq(handler.hostileAccepted(), 0);
        assertEq(handler.hostileAttempts(), 5);
        assertEq(feeRecipient.balance, handler.feesPaid());
    }
}
