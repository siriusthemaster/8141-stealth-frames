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
import {MockFrameCtx, AcceptingSink, RejectingSink} from "./helpers/MockFrameCtx.sol";

contract EdgeSink {
    uint256 public hits;
    function ping() external { hits++; }
    /// @dev Returns a large payload to exercise the harness return-data cap.
    function bomb() external pure returns (bytes memory) {
        return new bytes(20_000);
    }
}

contract ReentrantTarget {
    FrameExecutorHarness public immutable executor;
    constructor(FrameExecutorHarness e) { executor = e; }
    function attack() external {
        FrameTransaction memory t;
        t.frames = new Frame[](1);
        executor.executeFrameTx(t, address(0));
    }
}

/// @title EdgeCasesTest
/// @author Sirius (@siriusthemaster)
/// @notice D-121 edge-case suite for EIP-8141 stealth frames: malformed frames, sponsor insolvency,
///         replay across chain ids, and EIP-7702 delegated account classification.
contract EdgeCasesTest is Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal account;
    EdgeSink internal sink;

    address payable internal feeRecipient = payable(address(0xFEE3));
    address internal sponsor = address(0x590502);
    WotsTestHelper.WotsKeys internal key0;
    WotsTestHelper.WotsKeys internal key1;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new EdgeSink();
        key0 = WotsTestHelper.deriveKeys(keccak256("edge-0"));
        key1 = WotsTestHelper.deriveKeys(keccak256("edge-1"));
        account = new PQStealthAccount(
            address(executor), address(wots), keccak256("edge-meta"), 3, key0.commitment, true, true
        );
        vm.deal(sponsor, 100 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
    }

    // ------------------------------------------------------------------ builders

    function _pingData() internal view returns (bytes memory) {
        return abi.encodeCall(
            PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(EdgeSink.ping, ()))
        );
    }

    /// @dev Builds and signs a [VERIFY account, VERIFY paymaster, SENDER account] tx.
    function _build(uint256 chainId, uint256 nonce, uint256 maxFee, address sp, bytes memory senderData)
        internal
        view
        returns (FrameTransaction memory txn)
    {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        frames[1] = Frame(FrameMode.VERIFY, address(paymaster), 200_000, "");
        frames[2] = Frame(FrameMode.SENDER, address(account), 200_000, senderData);
        txn = FrameTransaction(chainId, nonce, address(account), 1 gwei, maxFee, 0, frames);
        _signInPlace(txn, key0, key1.commitment, sp);
    }

    function _signInPlace(
        FrameTransaction memory txn,
        WotsTestHelper.WotsKeys memory k,
        bytes32 next,
        address sp
    ) internal view {
        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(k, sigHash);
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (k.pubKey, sig, next, false));
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sp, block.timestamp + 3600, 2_000_000, "")
        );
    }

    function _maxCost(FrameTransaction memory txn) internal view returns (uint256 total) {
        total = executor.INTRINSIC_FRAME_TX_GAS() + executor.computeCalldataGas(txn);
        for (uint256 i = 0; i < txn.frames.length; i++) total += txn.frames[i].gasLimit;
        total *= txn.maxFeePerGas;
    }


    /// @dev Runs the tx and requires VerifyFrameFailed(frameIdx, reason); returns both for precise asserts.
    function _verifyFailure(FrameTransaction memory txn, address sp)
        internal
        returns (uint256 idx, bytes memory reason)
    {
        (bool ok, bytes memory ret) =
            address(executor).call(abi.encodeCall(FrameExecutorHarness.executeFrameTx, (txn, sp)));
        assertFalse(ok, "tx unexpectedly accepted");
        assertEq(bytes4(ret), FrameExecutorHarness.VerifyFrameFailed.selector, "not a VERIFY failure");
        bytes memory body = new bytes(ret.length - 4);
        for (uint256 i = 0; i < body.length; i++) body[i] = ret[i + 4];
        (idx, reason) = abi.decode(body, (uint256, bytes));
    }

    function _expectVerifyFailure(FrameTransaction memory txn, address sp, uint256 wantIdx, bytes4 wantReason) internal {
        (uint256 idx, bytes memory reason) = _verifyFailure(txn, sp);
        assertEq(idx, wantIdx, "failing frame index");
        assertEq(reason.length >= 4 ? bytes4(reason) : bytes4(0), wantReason, "inner reason");
    }

    function _assertLedger() internal view {
        assertEq(address(paymaster).balance, paymaster.totalAvailable() + paymaster.totalLocked());
        assertEq(paymaster.totalLocked(), 0);
    }

    function _assertUntouched() internal view {
        assertEq(executor.nonces(address(account)), 0);
        assertFalse(account.consumedKeyCommitments(key0.commitment));
        assertEq(account.activePqKeyCommitment(), key0.commitment);
        assertEq(sink.hits(), 0);
        _assertLedger();
    }

    // ------------------------------------------------------------------ malformed frames

    function test_malformed_emptyFrames() public {
        FrameTransaction memory t;
        t.chainId = block.chainid;
        t.sender = address(account);
        vm.expectRevert(FrameExecutorHarness.EmptyFrames.selector);
        executor.executeFrameTx(t, sponsor);
    }

    function test_malformed_senderFrameFirst() public {
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame(FrameMode.SENDER, address(account), 100_000, _pingData());
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 1 gwei, 0, frames);
        vm.expectRevert(FrameExecutorHarness.ExecutionNotApproved.selector);
        executor.executeFrameTx(t, sponsor);
        assertEq(sink.hits(), 0);
    }

    function test_malformed_verifyWithoutPaymentApproval() public {
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 1 gwei, 0, frames);
        bytes memory sig = WotsTestHelper.sign(key0, executor.computeSigHash(t));
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, key1.commitment, false));
        vm.expectRevert(FrameExecutorHarness.PaymentNotApproved.selector);
        executor.executeFrameTx(t, sponsor);
        _assertUntouched();
    }

    function test_malformed_verifyTargetsEOAWithNoApprove() public {
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame(FrameMode.VERIFY, address(0xdead), 100_000, "");
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 1 gwei, 0, frames);
        vm.expectRevert(FrameExecutorHarness.ExecutionNotApproved.selector);
        executor.executeFrameTx(t, sponsor);
    }

    function test_malformed_truncatedSignature() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        bytes memory sig = WotsTestHelper.sign(key0, executor.computeSigHash(t));
        assembly { mstore(sig, sub(mload(sig), 1)) }
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, key1.commitment, false));
        _expectVerifyFailure(t, sponsor, 0, PQStealthAccount.InvalidPQSignature.selector);
        _assertUntouched();
    }

    function test_malformed_garbageVerifyCalldata() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        t.frames[0].data = hex"deadbeef";
        _expectVerifyFailure(t, sponsor, 0, bytes4(0));
        _assertUntouched();
    }

    function test_malformed_zeroGasVerifyFrame() public {
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 0, "");
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 1 gwei, 0, frames);
        bytes memory sig = WotsTestHelper.sign(key0, executor.computeSigHash(t));
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, key1.commitment, true));
        _expectVerifyFailure(t, address(0), 0, bytes4(0));
        _assertUntouched();
    }

    function test_malformed_senderCalldataTamperedAfterSigning() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        t.frames[2].data = abi.encodeCall(
            PQStealthAccount.execute, (address(0xBEEF), 1 ether, "")
        );
        _expectVerifyFailure(t, sponsor, 0, PQStealthAccount.InvalidPQSignature.selector);
        _assertUntouched();
    }

    /// @dev VERIFY frame data is excluded from sigHash, so the sponsor choice is NOT bound by the user
    ///      signature. Documented property, asserted so a future change is noticed.
    function test_malformed_sponsorNotBoundBySignature() public {
        address other = address(0x590503);
        vm.deal(other, 5 ether);
        vm.prank(other);
        paymaster.deposit{value: 1 ether}();

        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        t.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (other, block.timestamp + 3600, 2_000_000, "")
        );
        TxExecutionResult memory res = executor.executeFrameTx(t, other);
        assertTrue(res.accepted);
        assertEq(paymaster.availableBalance(sponsor), 5 ether);
        assertLt(paymaster.availableBalance(other), 1 ether);
        _assertLedger();
    }

    function test_malformed_returnBombIsCapped() public {
        bytes memory data = abi.encodeCall(
            PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(EdgeSink.bomb, ()))
        );
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, data);
        t.frames[2].gasLimit = 700_000;
        _signInPlace(t, key0, key1.commitment, sponsor);
        TxExecutionResult memory res = executor.executeFrameTx(t, sponsor);
        assertTrue(res.frameReceipts[2].success);
        assertEq(res.frameReceipts[2].returnData.length, 1024);
        _assertLedger();
    }

    function test_malformed_reentrantExecuteBlocked() public {
        ReentrantTarget re = new ReentrantTarget(executor);
        bytes memory data = abi.encodeCall(
            PQStealthAccount.execute, (address(re), 0, abi.encodeCall(ReentrantTarget.attack, ()))
        );
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, data);
        TxExecutionResult memory res = executor.executeFrameTx(t, sponsor);
        assertFalse(res.frameReceipts[2].success, "reentry must fail the sender frame");
        assertEq(executor.nonces(address(account)), 1, "tx still settles");
        _assertLedger();
    }

    function test_malformed_duplicateAccountVerifyFrame() public {
        Frame[] memory frames = new Frame[](4);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        frames[1] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        frames[2] = Frame(FrameMode.VERIFY, address(paymaster), 200_000, "");
        frames[3] = Frame(FrameMode.SENDER, address(account), 200_000, _pingData());
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 20 gwei, 0, frames);
        bytes memory sig = WotsTestHelper.sign(key0, executor.computeSigHash(t));
        bytes memory v = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, key1.commitment, false));
        t.frames[0].data = v;
        t.frames[1].data = v;
        t.frames[2].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, block.timestamp + 3600, 2_000_000, "")
        );
        _expectVerifyFailure(t, sponsor, 1, PQStealthAccount.InvalidPQKeyCommitment.selector);
        _assertUntouched();
    }

    function test_malformed_twoPaymasterFramesRejected() public {
        Frame[] memory frames = new Frame[](4);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        frames[1] = Frame(FrameMode.VERIFY, address(paymaster), 200_000, "");
        frames[2] = Frame(FrameMode.VERIFY, address(paymaster), 200_000, "");
        frames[3] = Frame(FrameMode.SENDER, address(account), 200_000, _pingData());
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 20 gwei, 0, frames);
        bytes memory sig = WotsTestHelper.sign(key0, executor.computeSigHash(t));
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, key1.commitment, false));
        bytes memory pm = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, block.timestamp + 3600, 2_000_000, "")
        );
        t.frames[1].data = pm;
        t.frames[2].data = pm;
        _expectVerifyFailure(t, sponsor, 2, StealthFramePaymaster.ReplayDetected.selector);
        _assertUntouched();
    }

    function test_malformed_outsiderCannotCallPaymasterOrAccount() public {
        vm.expectRevert(StealthFramePaymaster.OnlyFrameExecutor.selector);
        paymaster.validatePaymasterFrame(sponsor, 0, 0, "");
        vm.expectRevert(StealthFramePaymaster.OnlyFrameExecutor.selector);
        paymaster.postOp(sponsor, 1, true);
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.validateFrame("", "", bytes32(0), false);
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.execute(address(sink), 0, "");
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.payFrameFee(payable(address(this)), 1);
    }

    function test_malformed_batchLengthMismatchAndZeroTarget() public {
        FrameTransaction memory t = _build(
            block.chainid,
            0,
            20 gwei,
            sponsor,
            abi.encodeCall(
                PQStealthAccount.executeBatch, (new address[](2), new uint256[](1), new bytes[](2))
            )
        );
        TxExecutionResult memory res = executor.executeFrameTx(t, sponsor);
        assertFalse(res.frameReceipts[2].success, "length mismatch fails sender frame only");
        assertEq(executor.nonces(address(account)), 1);
        _assertLedger();
    }

    // ------------------------------------------------------------------ sponsor insolvency

    function test_insolvent_sponsorWithNoDeposit() public {
        address broke = address(0xB0B0);
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, broke, _pingData());
        _expectVerifyFailure(t, broke, 1, StealthFramePaymaster.InsufficientAvailableBalance.selector);
        _assertUntouched();
    }

    function test_insolvent_sponsorWithdrawsBeforeInclusion() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        vm.prank(sponsor);
        paymaster.withdraw(payable(sponsor), 5 ether);
        _expectVerifyFailure(t, sponsor, 1, StealthFramePaymaster.InsufficientAvailableBalance.selector);
        _assertUntouched();
        assertEq(address(paymaster).balance, 0);
    }

    /// @dev Success iff available >= maxCost, and failure leaves every ledger and key untouched.
    function testFuzz_insolvent_depositBoundary(uint256 dep) public {
        address sp = address(0xC0DE);
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sp, _pingData());
        uint256 maxCost = _maxCost(t);
        dep = bound(dep, 1, maxCost * 2);
        vm.deal(sp, dep);
        vm.prank(sp);
        paymaster.deposit{value: dep}();
        uint256 before = address(paymaster).balance;

        try executor.executeFrameTx(t, sp) returns (TxExecutionResult memory res) {
            assertGe(dep, maxCost, "accepted with insufficient deposit");
            assertEq(paymaster.availableBalance(sp), dep - res.actualFeeCharged);
        } catch {
            assertLt(dep, maxCost, "rejected despite sufficient deposit");
            assertEq(executor.nonces(address(account)), 0);
            assertFalse(account.consumedKeyCommitments(key0.commitment));
            assertEq(address(paymaster).balance, before);
        }
        assertEq(address(paymaster).balance, paymaster.totalAvailable() + paymaster.totalLocked());
        assertEq(paymaster.totalLocked(), 0);
    }

    function test_insolvent_exactMaxCostSucceeds() public {
        address sp = address(0xC0DF);
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sp, _pingData());
        uint256 maxCost = _maxCost(t);
        vm.deal(sp, maxCost);
        vm.prank(sp);
        paymaster.deposit{value: maxCost}();
        TxExecutionResult memory res = executor.executeFrameTx(t, sp);
        assertTrue(res.accepted);
        assertEq(paymaster.availableBalance(sp) + res.actualFeeCharged, maxCost);
    }

    function test_insolvent_feeRecipientRejectsRevertsWholeTx() public {
        StealthFramePaymaster pm2 =
            new StealthFramePaymaster(address(executor), payable(address(new RejectingSink())));
        vm.prank(sponsor);
        pm2.deposit{value: 1 ether}();
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        t.frames[1].target = address(pm2);
        _signInPlace(t, key0, key1.commitment, sponsor);
        vm.expectRevert(StealthFramePaymaster.FeeTransferFailed.selector);
        executor.executeFrameTx(t, sponsor);
        assertEq(pm2.totalLocked(), 0);
        assertEq(pm2.availableBalance(sponsor), 1 ether);
        assertEq(executor.nonces(address(account)), 0);
    }

    /// @dev Direct paymaster fuzz: for any deposit, maxCost, actual cost, ledger conserves ETH and
    ///      charged = min(actual, locked).
    function testFuzz_insolvent_postOpConservation(uint96 dep, uint96 maxCostRaw, uint96 actual) public {
        MockFrameCtx ctx = new MockFrameCtx();
        AcceptingSink fr = new AcceptingSink();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(fr)));
        uint256 d = bound(uint256(dep), 1, type(uint96).max);
        uint256 mc = bound(uint256(maxCostRaw), 1, d); // validate requires maxCost <= available
        address sp = address(0x5151);
        vm.deal(sp, d);
        vm.prank(sp);
        pm.deposit{value: d}();

        // policy: gas cap * fee must cover mc. use fee 1 gwei, set policy so allowedMaxCost >= mc.
        uint256 fee = 1 gwei;
        vm.prank(sp);
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        // keep mc within the u64 gas cap * fee
        mc = bound(mc, 1, uint256(type(uint64).max) * fee);
        if (mc > d) return;

        ctx.set(address(0xAA), 7, keccak256("h"), mc, fee);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assertTrue(ok, "validate");
        assertEq(pm.totalLocked(), mc);
        assertEq(address(pm).balance, pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, actual, true)));
        assertTrue(ok, "postOp");
        uint256 charged = actual > mc ? mc : actual;
        assertEq(pm.totalLocked(), 0);
        assertEq(pm.totalFeesPaid(), charged);
        assertEq(address(fr).balance, charged);
        assertEq(pm.availableBalance(sp), d - charged);
        assertEq(address(pm).balance, pm.totalAvailable());
    }

    function test_insolvent_postOpWithoutLockOrWrongSponsor() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        (bool ok, bytes memory ret) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sponsor, 1, true)));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.NoActiveLock.selector);

        vm.prank(sponsor);
        pm.deposit{value: 1 ether}();
        ctx.set(address(0xAA), 0, keccak256("x"), 1 gwei, 1 gwei);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertTrue(ok);
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (address(0xBAD), 1, true)));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.NoActiveLock.selector);
        // settle once, then a second postOp must fail (no double settle)
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sponsor, 1, true)));
        assertTrue(ok);
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sponsor, 1, true)));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.NoActiveLock.selector);
    }

    function test_insolvent_policyCeilingsAndExpiry() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.prank(sponsor);
        pm.deposit{value: 10 ether}();
        // fee above default 500 gwei ceiling
        ctx.set(address(0xAA), 0, keccak256("a"), 1 ether, 501 gwei);
        (bool ok, bytes memory ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.MaxFeePerGasExceeded.selector);
        // maxCost above gasCap * fee
        ctx.set(address(0xAA), 0, keccak256("b"), 2_000_001 * 1 gwei, 1 gwei);
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.GasCeilingExceeded.selector);
        // expired
        vm.warp(1000);
        ctx.set(address(0xAA), 0, keccak256("c"), 1 gwei, 1 gwei);
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 999, 0, "")));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.SponsorshipExpired.selector);
        // zero sponsor
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (address(0), 0, 0, "")));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.ZeroAddress.selector);
    }

    function test_insolvent_sponsorAuthHashEnforced() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        bytes32 secret = keccak256("secret");
        vm.startPrank(sponsor);
        pm.deposit{value: 1 ether}();
        pm.setSponsorPolicy(0, 0, true, secret);
        vm.stopPrank();
        ctx.set(address(0xAA), 0, keccak256("d"), 1 gwei, 1 gwei);
        bytes32 commitment = pm.computeFrameCommitment(block.chainid, address(0xAA), 0, keccak256("d"));
        // missing / wrong length / wrong value
        bytes[3] memory bad = [bytes(""), hex"1234", abi.encode(bytes32(uint256(1)))];
        for (uint256 i = 0; i < 3; i++) {
            (bool ok, bytes memory ret) =
                ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, bad[i])));
            assertFalse(ok);
            assertEq(bytes4(ret), StealthFramePaymaster.InvalidSponsorAuth.selector);
        }
        bytes memory good = abi.encode(keccak256(abi.encode(secret, commitment, uint256(0), uint256(0))));
        (bool ok2,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, good)));
        assertTrue(ok2);
    }

    // ------------------------------------------------------------------ replay across chain ids

    function test_replay_sameSignedTxTwice() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        executor.executeFrameTx(t, sponsor);
        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(t, sponsor);
    }

    function testFuzz_replay_wrongChainIdRejected(uint64 other) public {
        vm.assume(other != block.chainid);
        FrameTransaction memory t = _build(other, 0, 20 gwei, sponsor, _pingData());
        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidChainId.selector, block.chainid, uint256(other)));
        executor.executeFrameTx(t, sponsor);
        _assertUntouched();
    }

    /// @dev Signature made for chain A, chainId field rewritten to chain B on chain B: sigHash differs,
    ///      so the WOTS+ check fails even though the harness chain id check passes.
    function test_replay_chainIdRewrittenAfterSigning() public {
        uint256 chainA = block.chainid;
        FrameTransaction memory t = _build(chainA, 0, 20 gwei, sponsor, _pingData());
        vm.chainId(chainA + 1);
        t.chainId = chainA + 1;
        _expectVerifyFailure(t, sponsor, 0, PQStealthAccount.InvalidPQSignature.selector);
        _assertUntouched();
    }

    function testFuzz_replay_sigHashAndCommitmentBindChainId(uint64 a, uint64 b, uint64 nonce) public view {
        vm.assume(a != b);
        FrameTransaction memory t = _build(a, nonce, 20 gwei, sponsor, _pingData());
        bytes32 ha = executor.computeSigHash(t);
        t.chainId = b;
        bytes32 hb = executor.computeSigHash(t);
        assertTrue(ha != hb);
        assertTrue(
            paymaster.computeFrameCommitment(a, address(account), nonce, ha)
                != paymaster.computeFrameCommitment(b, address(account), nonce, hb)
        );
    }

    function test_replay_usedCommitmentIsChainScoped() public {
        uint256 chainA = block.chainid;
        FrameTransaction memory t = _build(chainA, 0, 20 gwei, sponsor, _pingData());
        bytes32 h = executor.computeSigHash(t);
        executor.executeFrameTx(t, sponsor);
        assertTrue(paymaster.usedCommitments(paymaster.computeFrameCommitment(chainA, address(account), 0, h)));
        assertFalse(paymaster.usedCommitments(paymaster.computeFrameCommitment(chainA + 1, address(account), 0, h)));
        assertTrue(paymaster.usedSenderNonces(address(account), 0));
    }

    function test_replay_paymasterRejectsReusedSenderNonceAndCommitment() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.prank(sponsor);
        pm.deposit{value: 10 ether}();
        ctx.set(address(0xAA), 5, keccak256("one"), 1 gwei, 1 gwei);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertTrue(ok);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sponsor, 1, true)));
        assertTrue(ok);
        // same sender+nonce, different sigHash
        ctx.set(address(0xAA), 5, keccak256("two"), 1 gwei, 1 gwei);
        (bool ok2, bytes memory ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertFalse(ok2);
        assertEq(bytes4(ret), StealthFramePaymaster.ReplayDetected.selector);
        // same sender+nonce+sigHash on another chain id: still blocked by the sender-nonce ledger
        vm.chainId(block.chainid + 1);
        ctx.set(address(0xAA), 5, keccak256("one"), 1 gwei, 1 gwei);
        (ok2, ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertFalse(ok2);
        assertEq(bytes4(ret), StealthFramePaymaster.ReplayDetected.selector);
    }

    // ------------------------------------------------------------------ EIP-7702 designators

    function _designator(bytes3 prefix, address target) internal pure returns (bytes memory) {
        return abi.encodePacked(prefix, target);
    }

    function testFuzz_7702_validDesignatorIsDelegatedEOA(address target) public view {
        (bool eoa, bool del) = account.classifyAccountCode(_designator(0xef0100, target));
        assertTrue(eoa);
        assertTrue(del);
    }

    function testFuzz_7702_wrongPrefixIsNotEOA(bytes3 prefix, address target) public view {
        vm.assume(prefix != 0xef0100 && prefix != 0xef0101);
        (bool eoa, bool del) = account.classifyAccountCode(_designator(prefix, target));
        assertFalse(eoa);
        assertFalse(del);
    }

    function testFuzz_7702_wrongLengthIsNotEOA(uint8 len, bytes32 seed) public view {
        len = uint8(bound(len, 1, 64));
        vm.assume(len != 23);
        bytes memory code = new bytes(len);
        for (uint256 i = 0; i < len; i++) code[i] = seed[i % 32];
        // force the designator prefix where it fits, to show length alone rejects it
        if (len >= 3) {
            code[0] = 0xef;
            code[1] = 0x01;
            code[2] = 0x00;
        }
        (bool eoa, bool del) = account.classifyAccountCode(code);
        assertFalse(eoa);
        assertFalse(del);
    }

    function test_7702_emptyCodeIsPlainEOA() public view {
        (bool eoa, bool del) = account.classifyAccountCode("");
        assertTrue(eoa);
        assertFalse(del);
    }

    function test_7702_etchedDesignatorAndRealContract() public {
        address a = address(0x7702);
        vm.etch(a, _designator(0xef0100, address(sink)));
        (bool eoa, bool del) = account.isEOAOrDelegatedEOA(a);
        assertTrue(eoa);
        assertTrue(del);
        // a deployed contract is not an EOA
        (eoa, del) = account.isEOAOrDelegatedEOA(address(sink));
        assertFalse(eoa);
        assertFalse(del);
    }

    /// @dev 0xef0101 (EIP-7851 style) is classified delegated here, but the EELS osaka fork only
    ///      recognises 0xef0100. Pinned so the divergence stays visible. See report.
    function test_7702_ef0101DivergesFromEelsOsaka() public view {
        (bool eoa, bool del) = account.classifyAccountCode(_designator(0xef0101, address(sink)));
        assertTrue(eoa);
        assertTrue(del);
    }

    /// @dev A stealth account whose own address carries a designator is still callable only by the executor.
    function test_7702_delegatedAccountStillExecutorGated() public {
        address a = address(0x7703);
        vm.etch(a, _designator(0xef0100, address(account)));
        vm.expectRevert();
        PQStealthAccount(payable(a)).execute(address(sink), 0, "");
    }
}
