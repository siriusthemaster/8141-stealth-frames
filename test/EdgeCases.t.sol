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
import {ApproveScope} from "../src/interfaces/IEIP8141Frames.sol";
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

/// @dev Mutable mock context that can switch into a DEFAULT frame for sponsor settlement notes.
contract EdgeSettlementCtx {
    FrameMode public mode;
    bytes32 public sigHash;
    uint256 public maxCost;
    uint256 public maxFee;

    function set(FrameMode mode_, bytes32 sigHash_, uint256 maxCost_, uint256 maxFee_) external {
        mode = mode_;
        sigHash = sigHash_;
        maxCost = maxCost_;
        maxFee = maxFee_;
    }

    function call(address target, bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call(data);
    }

    function txSigHash() external view returns (bytes32) { return sigHash; }
    function txSender() external pure returns (address) { return address(0xAA); }
    function txNonce() external pure returns (uint256) { return 0; }
    function txMaxCost() external view returns (uint256) { return maxCost; }
    function txMaxFeePerGas() external view returns (uint256) { return maxFee; }
    function currentFrameIndex() external pure returns (uint256) { return 0; }
    function frameCount() external pure returns (uint256) { return 1; }
    function frameMode(uint256) external view returns (FrameMode) { return mode; }
    function frameTarget(uint256) external pure returns (address) { return address(0); }
    function frameDataHash(uint256) external pure returns (bytes32) { return bytes32(0); }
    function approve(ApproveScope) external pure {}

    function settle(address pm, address fr, uint256 charged) external {
        uint256 total = address(this).balance;
        if (charged > 0) {
            (bool ok,) = fr.call{value: charged}("");
            require(ok);
        }
        uint256 refund = total - charged;
        if (refund > 0) {
            (bool ok2,) = pm.call{value: refund}("");
            require(ok2);
        }
    }

    receive() external payable {}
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
    bytes32[] internal commitments;
    // Public, well known test-only sponsor signing key.
    uint256 internal constant sponsorSignerPk = 0xA11CE55;

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new EdgeSink();
        key0 = WotsTestHelper.deriveKeys(keccak256("edge-0"));
        key1 = WotsTestHelper.deriveKeys(keccak256("edge-1"));
        commitments = new bytes32[](2);
        commitments[0] = key0.commitment;
        commitments[1] = key1.commitment;
        account = new PQStealthAccount(
            address(executor), address(wots), keccak256("edge-meta"), 3, MerkleTestHelper.root(commitments), true, true
        );
        vm.deal(sponsor, 100 ether);
        vm.prank(sponsor);
        paymaster.deposit{value: 5 ether}();
        _register(paymaster, sponsor);
        _register(paymaster, address(0x590503));
        _register(paymaster, address(0xB0B0));
        _register(paymaster, address(0xC0DE));
        _register(paymaster, address(0xC0DF));
    }

    // ------------------------------------------------------------------ builders

    function _pingData() internal view returns (bytes memory) {
        return abi.encodeCall(
            PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(EdgeSink.ping, ()))
        );
    }

    function _register(StealthFramePaymaster pm, address sp) internal {
        vm.prank(sp);
        pm.setSponsorSigner(vm.addr(sponsorSignerPk));
    }

    function _proof(uint256 nonce) internal view returns (bytes32[] memory) {
        return MerkleTestHelper.proof(commitments, nonce % commitments.length);
    }

    function _key(uint256 nonce) internal view returns (WotsTestHelper.WotsKeys memory) {
        return nonce % commitments.length == 0 ? key0 : key1;
    }

    function _userSig(WotsTestHelper.WotsKeys memory k, FrameTransaction memory txn, bool selfFund)
        internal
        view
        returns (bytes memory)
    {
        return WotsTestHelper.sign(k, account.accountSignedDigest(executor.computeSigHash(txn), selfFund));
    }

    function _sponsorAuth(StealthFramePaymaster pm, bytes32 sigHash, address sp, uint256 validUntil, uint256 maxGas)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sponsorSignerPk, pm.sponsorAuthDigest(sigHash, sp, validUntil, maxGas));
        return abi.encodePacked(r, s, v);
    }

    function _paymasterData(StealthFramePaymaster pm, FrameTransaction memory txn, address sp)
        internal
        view
        returns (bytes memory)
    {
        uint256 validUntil = block.timestamp + 3600;
        return abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sp, validUntil, 2_000_000, _sponsorAuth(pm, executor.computeSigHash(txn), sp, validUntil, 2_000_000))
        );
    }

    function _mockData(StealthFramePaymaster pm, address sp, uint256 validUntil, bytes32 sigHash)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sp, validUntil, 0, _sponsorAuth(pm, sigHash, sp, validUntil, 0))
        );
    }

    /// @dev Builds and signs a [VERIFY account, VERIFY paymaster, SENDER account, DEFAULT sponsor note] tx.
    function _build(uint256 chainId, uint256 nonce, uint256 maxFee, address sp, bytes memory senderData)
        internal
        view
        returns (FrameTransaction memory txn)
    {
        Frame[] memory frames = new Frame[](4);
        frames[0] = Frame(FrameMode.VERIFY, address(account), 800_000, "");
        frames[1] = Frame(FrameMode.VERIFY, address(paymaster), 300_000, "");
        frames[2] = Frame(FrameMode.SENDER, address(account), 200_000, senderData);
        frames[3] = Frame(FrameMode.DEFAULT, address(paymaster), 150_000, abi.encodeCall(StealthFramePaymaster.noteSponsor, (sp)));
        txn = FrameTransaction(chainId, nonce, address(account), 1 gwei, maxFee, 0, frames);
        _signInPlace(txn, _key(nonce), key1.commitment, sp);
    }

    function _signInPlace(
        FrameTransaction memory txn,
        WotsTestHelper.WotsKeys memory k,
        bytes32,
        address sp
    ) internal view {
        bytes memory sig = _userSig(k, txn, false);
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (k.pubKey, sig, _proof(txn.nonce), false));
        txn.frames[1].data = _paymasterData(StealthFramePaymaster(payable(txn.frames[1].target)), txn, sp);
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

    function _assertLedger() internal {
        paymaster.reconcile();
        assertEq(address(paymaster).balance + paymaster.unattributedFees(), paymaster.totalAvailable() + paymaster.totalLocked());
        assertEq(paymaster.totalLocked(), 0);
    }

    function _assertUntouched() internal {
        assertEq(executor.nonces(address(account)), 0);
        assertFalse(account.consumedKeyCommitments(key0.commitment));
        assertEq(account.activePqKeyCommitment(), MerkleTestHelper.root(commitments));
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
        bytes memory sig = _userSig(key0, t, false);
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, _proof(0), false));
        vm.expectRevert(FrameExecutorHarness.PaymentNotApproved.selector);
        executor.executeFrameTx(t, sponsor);
        _assertUntouched();
    }

    function test_malformed_verifyTargetsEOAWithNoApprove() public {
        Frame[] memory frames = new Frame[](1);
        frames[0] = Frame(FrameMode.VERIFY, address(0xdead), 100_000, "");
        FrameTransaction memory t =
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 1 gwei, 0, frames);
        vm.expectRevert(FrameExecutorHarness.InvalidApproveScope.selector);
        executor.executeFrameTx(t, sponsor);
        _assertUntouched();
    }

    function test_malformed_truncatedSignature() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        bytes memory sig = _userSig(key0, t, false);
        assembly { mstore(sig, sub(mload(sig), 1)) }
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, _proof(0), false));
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
            FrameTransaction(block.chainid, 0, address(account), 1 gwei, 20 gwei, 0, frames);
        bytes memory sig = _userSig(key0, t, true);
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, _proof(0), true));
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

    /// @dev VERIFY frame data is excluded from sigHash, so another sponsor can replace the paymaster data,
    ///      but only with that sponsor's own authorization. An unauthorized replacement is rejected.
    function test_malformed_sponsorNotBoundBySignature() public {
        address other = address(0x590503);
        vm.deal(other, 5 ether);
        vm.prank(other);
        paymaster.deposit{value: 1 ether}();

        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        t.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (other, block.timestamp + 3600, 2_000_000, "")
        );
        t.frames[3].data = abi.encodeCall(StealthFramePaymaster.noteSponsor, (other));
        _signInPlace(t, key0, key1.commitment, sponsor);
        t.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (other, block.timestamp + 3600, 2_000_000, "")
        );
        _expectVerifyFailure(t, other, 1, StealthFramePaymaster.InvalidSponsorAuth.selector);
        _assertUntouched();
        t.frames[1].data = _paymasterData(paymaster, t, other);
        TxExecutionResult memory res = executor.executeFrameTx(t, other);
        assertTrue(res.accepted);
        assertEq(paymaster.availableBalance(sponsor), 5 ether);
        paymaster.reconcile();
        assertLt(paymaster.availableBalance(other), 1 ether);
        _assertLedger();
    }

    function test_malformed_returnBombIsCapped() public {
        bytes memory data = abi.encodeCall(
            PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(EdgeSink.bomb, ()))
        );
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, data);
        t.frames[2].gasLimit = 700_000;
        vm.prank(sponsor);
        paymaster.setSponsorPolicy(3_000_000, 0, false, bytes32(0));
        _signInPlace(t, key0, key1.commitment, sponsor);
        t.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sponsor, 0, 3_000_000, _sponsorAuth(paymaster, executor.computeSigHash(t), sponsor, 0, 3_000_000))
        );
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
        bytes memory sig = _userSig(key0, t, false);
        bytes memory v = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, _proof(0), false));
        t.frames[0].data = v;
        t.frames[1].data = v;
        t.frames[2].data = _paymasterData(paymaster, t, sponsor);
        vm.expectRevert(FrameExecutorHarness.ExecutionAlreadyApproved.selector);
        executor.executeFrameTx(t, sponsor);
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
        bytes memory sig = _userSig(key0, t, false);
        t.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (key0.pubKey, sig, _proof(0), false));
        bytes memory pm = _paymasterData(paymaster, t, sponsor);
        t.frames[1].data = pm;
        t.frames[2].data = pm;
        vm.expectRevert(FrameExecutorHarness.PaymentAlreadyApproved.selector);
        executor.executeFrameTx(t, sponsor);
        _assertUntouched();
    }

    function test_malformed_outsiderCannotCallPaymasterOrAccount() public {
        vm.expectRevert(StealthFramePaymaster.OnlyFrameExecutor.selector);
        paymaster.validatePaymasterFrame(sponsor, 0, 0, "");
        vm.expectRevert(StealthFramePaymaster.OnlyFrameExecutor.selector);
        paymaster.payMaxCost(payable(address(this)), 1);
        vm.expectRevert(PQStealthAccount.OnlyFrameExecutor.selector);
        account.validateFrame("", "", new bytes32[](0), false);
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
            paymaster.reconcile();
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
        paymaster.reconcile();
        assertEq(paymaster.availableBalance(sp) + res.actualFeeCharged, maxCost);
    }

    function test_insolvent_feeRecipientRejectsRevertsWholeTx() public {
        address rejecting = address(new RejectingSink());
        FrameExecutorHarness ex2 = new FrameExecutorHarness(payable(rejecting));
        StealthFramePaymaster pm2 = new StealthFramePaymaster(address(ex2), payable(rejecting));
        PQStealthAccount a2 = new PQStealthAccount(
            address(ex2), address(wots), keccak256("edge-meta"), 3, MerkleTestHelper.root(commitments), true, true
        );
        vm.prank(sponsor);
        pm2.deposit{value: 1 ether}();
        _register(pm2, sponsor);

        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame(FrameMode.VERIFY, address(a2), 800_000, "");
        frames[1] = Frame(FrameMode.VERIFY, address(pm2), 300_000, "");
        frames[2] = Frame(FrameMode.SENDER, address(a2), 200_000, _pingData());
        FrameTransaction memory t = FrameTransaction(block.chainid, 0, address(a2), 1 gwei, 20 gwei, 0, frames);
        bytes32 h = ex2.computeSigHash(t);
        t.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (key0.pubKey, WotsTestHelper.sign(key0, a2.accountSignedDigest(h, false)), _proof(0), false)
        );
        uint256 validUntil = block.timestamp + 3600;
        t.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sponsor, validUntil, 2_000_000, _sponsorAuth(pm2, h, sponsor, validUntil, 2_000_000))
        );
        (bool ok, bytes memory ret) =
            address(ex2).call(abi.encodeCall(FrameExecutorHarness.executeFrameTx, (t, sponsor)));
        assertFalse(ok, "fee rejection must revert the whole tx");
        assertEq(bytes4(ret), FrameExecutorHarness.PayerCannotCoverMaxCost.selector);
        bytes memory body = new bytes(ret.length - 4);
        for (uint256 i = 0; i < body.length; i++) body[i] = ret[i + 4];
        (address who, uint256 amount, uint256 requiredAmount) = abi.decode(body, (address, uint256, uint256));
        assertEq(who, rejecting);
        assertGt(amount, 0);
        assertEq(requiredAmount, ex2.maxCostOf(t));
        assertLt(amount, requiredAmount);
        assertEq(pm2.totalLocked(), 0);
        assertEq(address(pm2).balance, 1 ether);
        assertEq(pm2.availableBalance(sponsor), 1 ether);
        assertEq(ex2.nonces(address(a2)), 0);
        assertEq(sink.hits(), 0);
    }

    /// @dev Direct paymaster fuzz: for any deposit, maxCost, actual cost, ledger conserves ETH and
    ///      charged = min(actual, locked).
    function testFuzz_insolvent_postOpConservation(uint96 dep, uint96 maxCostRaw, uint96 actual) public {
        EdgeSettlementCtx ctx = new EdgeSettlementCtx();
        AcceptingSink fr = new AcceptingSink();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(fr)));
        uint256 d = bound(uint256(dep), 1, type(uint96).max);
        uint256 mc = bound(uint256(maxCostRaw), 1, d); // validate requires maxCost <= available
        address sp = address(0x5151);
        vm.deal(sp, d);
        vm.prank(sp);
        pm.deposit{value: d}();
        _register(pm, sp);

        uint256 fee = 1 gwei;
        vm.prank(sp);
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        mc = bound(mc, 1, uint256(type(uint64).max) * fee);
        if (mc > d) return;

        ctx.set(FrameMode.VERIFY, keccak256("h"), mc, fee);
        (bool ok,) = ctx.call(address(pm), _mockData(pm, sp, 0, keccak256("h")));
        assertTrue(ok, "validate");
        assertEq(pm.totalLocked(), 0);
        assertEq(address(pm).balance, pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.payMaxCost, (payable(address(ctx)), mc)));
        assertTrue(ok, "collect max cost");
        uint256 charged = actual > mc ? mc : actual;
        ctx.settle(address(pm), address(fr), charged);
        ctx.set(FrameMode.DEFAULT, keccak256("h"), mc, fee);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.noteSponsor, (sp)));
        assertTrue(ok, "note sponsor");
        pm.reconcile();

        assertEq(pm.totalLocked(), 0);
        assertEq(pm.totalFeesPaid(), charged);
        assertEq(address(fr).balance, charged);
        assertEq(pm.availableBalance(sp), d - charged);
        assertEq(address(pm).balance, pm.totalAvailable());
    }

    function test_insolvent_postOpWithoutLockOrWrongSponsor() public {
        EdgeSettlementCtx ctx = new EdgeSettlementCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.prank(sponsor);
        pm.deposit{value: 1 ether}();
        _register(pm, sponsor);

        // A settlement note is valid only in a DEFAULT frame.
        ctx.set(FrameMode.VERIFY, keccak256("x"), 1 gwei, 1 gwei);
        (bool ok, bytes memory ret) = ctx.call(address(pm), abi.encodeCall(pm.noteSponsor, (sponsor)));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.NoteOnlyInDefaultFrame.selector);
        pm.reconcile();
        assertEq(pm.availableBalance(sponsor), 1 ether);
        assertEq(pm.totalFeesPaid(), 0);

        ctx.set(FrameMode.VERIFY, keccak256("x"), 1 gwei, 1 gwei);
        (ok,) = ctx.call(address(pm), _mockData(pm, sponsor, 0, keccak256("x")));
        assertTrue(ok);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.payMaxCost, (payable(address(ctx)), 1 gwei)));
        assertTrue(ok);

        // A note cannot name the zero address.
        ctx.set(FrameMode.DEFAULT, keccak256("x"), 1 gwei, 1 gwei);
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.noteSponsor, (address(0))));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.ZeroAddress.selector);

        ctx.settle(address(pm), address(new AcceptingSink()), 1);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.noteSponsor, (sponsor)));
        assertTrue(ok);
        pm.reconcile();
        assertEq(pm.availableBalance(sponsor), 1 ether - 1);
        assertEq(pm.totalFeesPaid(), 1);

        // A second reconciliation is a no op and does not charge the sponsor again.
        pm.reconcile();
        assertEq(pm.availableBalance(sponsor), 1 ether - 1);
        assertEq(pm.totalFeesPaid(), 1);
        assertEq(address(pm).balance, pm.totalAvailable());
    }

    function test_insolvent_policyCeilingsAndExpiry() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.prank(sponsor);
        pm.deposit{value: 10 ether}();
        _register(pm, sponsor);
        // fee above default 500 gwei ceiling
        ctx.set(address(0xAA), 0, keccak256("a"), 1 ether, 501 gwei);
        (bool ok, bytes memory ret) = ctx.call(address(pm), _mockData(pm, sponsor, 0, ctx.sigHash()));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.MaxFeePerGasExceeded.selector);
        // maxCost above gasCap * fee
        ctx.set(address(0xAA), 0, keccak256("b"), 2_000_001 * 1 gwei, 1 gwei);
        (ok, ret) = ctx.call(address(pm), _mockData(pm, sponsor, 0, ctx.sigHash()));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.GasCeilingExceeded.selector);
        // expired
        vm.warp(1000);
        ctx.set(address(0xAA), 0, keccak256("c"), 1 gwei, 1 gwei);
        (ok, ret) = ctx.call(address(pm), _mockData(pm, sponsor, 999, ctx.sigHash()));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.SponsorshipExpired.selector);
        // zero sponsor
        (ok, ret) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (address(0), 0, 0, "")));
        assertFalse(ok);
        assertEq(bytes4(ret), StealthFramePaymaster.ZeroAddress.selector);
    }

    function _badSponsorAuth(StealthFramePaymaster pm) internal view returns (bytes[5] memory bad) {
        bytes32 commitment = pm.computeFrameCommitment(block.chainid, address(0xAA), 0, keccak256("d"));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xBAD5, pm.sponsorAuthDigest(keccak256("d"), sponsor, 0, 0));
        bad[0] = bytes("");
        bad[1] = hex"1234";
        bad[2] = abi.encode(bytes32(uint256(1)));
        bad[3] = abi.encode(keccak256(abi.encode(keccak256("secret"), commitment, uint256(0), uint256(0))));
        bad[4] = abi.encodePacked(r, s, v);
    }

    function test_insolvent_sponsorAuthHashEnforced() public {
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.startPrank(sponsor);
        pm.deposit{value: 1 ether}();
        pm.setSponsorPolicy(0, 0, true, keccak256("secret"));
        vm.stopPrank();
        ctx.set(address(0xAA), 0, keccak256("d"), 1 gwei, 1 gwei);

        // No registered signer: the legacy stored policy cannot authorize sponsorship.
        (bool ok0, bytes memory ret0) =
            ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, "")));
        assertFalse(ok0);
        assertEq(bytes4(ret0), StealthFramePaymaster.SponsorSignerNotSet.selector);
        _register(pm, sponsor);

        bytes[5] memory bad = _badSponsorAuth(pm);
        for (uint256 i = 0; i < bad.length; i++) {
            (bool ok, bytes memory ret) =
                ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sponsor, 0, 0, bad[i])));
            assertFalse(ok);
            assertEq(bytes4(ret), StealthFramePaymaster.InvalidSponsorAuth.selector);
        }
        (bool ok2,) = ctx.call(address(pm), _mockData(pm, sponsor, 0, ctx.sigHash()));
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
        assertEq(executor.nonces(address(account)), 1);
        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(t, sponsor);

        // Moving the same signed transaction to another chain must not make it valid there.
        vm.chainId(chainA + 1);
        vm.expectRevert(
            abi.encodeWithSelector(FrameExecutorHarness.InvalidChainId.selector, chainA + 1, chainA)
        );
        executor.executeFrameTx(t, sponsor);
        bytes32 hb = executor.computeSigHash(t);
        vm.chainId(chainA);
        assertTrue(
            paymaster.computeFrameCommitment(chainA, address(account), 0, h)
                != paymaster.computeFrameCommitment(chainA + 1, address(account), 0, hb)
        );
        assertEq(executor.nonces(address(account)), 1);
    }

    function _checkSponsorAuthNotReusable(bytes32 h1, bytes32 h2) internal {
        // The original sponsor authorization is invalid on another chain too.
        MockFrameCtx ctx = new MockFrameCtx();
        StealthFramePaymaster pm = new StealthFramePaymaster(address(ctx), payable(address(new AcceptingSink())));
        vm.prank(sponsor);
        pm.deposit{value: 10 ether}();
        _register(pm, sponsor);
        ctx.set(address(account), 0, h1, 1 gwei, 1 gwei);
        bytes memory auth = _mockData(pm, sponsor, 0, ctx.sigHash());
        (bool ok,) = ctx.call(address(pm), auth);
        assertTrue(ok);

        ctx.set(address(account), 0, h2, 1 gwei, 1 gwei);
        (bool ok2, bytes memory ret) = ctx.call(address(pm), auth);
        assertFalse(ok2);
        assertEq(bytes4(ret), StealthFramePaymaster.InvalidSponsorAuth.selector);

        vm.chainId(block.chainid + 1);
        ctx.set(address(account), 0, h1, 1 gwei, 1 gwei);
        (ok2, ret) = ctx.call(address(pm), auth);
        assertFalse(ok2);
        assertEq(bytes4(ret), StealthFramePaymaster.InvalidSponsorAuth.selector);

    }

    function test_replay_paymasterRejectsReusedSenderNonceAndCommitment() public {
        FrameTransaction memory t = _build(block.chainid, 0, 20 gwei, sponsor, _pingData());
        // Same sender and nonce, different signed transaction.
        bytes memory otherData = abi.encodeCall(
            PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(EdgeSink.ping, ()))
        );
        FrameTransaction memory alternative = _build(block.chainid, 0, 21 gwei, sponsor, otherData);
        bytes memory oldSponsorAuth = t.frames[1].data;
        executor.executeFrameTx(t, sponsor);
        paymaster.reconcile();
        uint256 sponsorAfter = paymaster.availableBalance(sponsor);

        // Same sender and nonce with a different transaction is rejected by the protocol nonce.
        vm.expectRevert(abi.encodeWithSelector(FrameExecutorHarness.InvalidNonce.selector, 1, 0));
        executor.executeFrameTx(alternative, sponsor);

        // Advancing the nonce without a new authorization also fails.
        FrameTransaction memory advanced = _build(block.chainid, 1, 20 gwei, sponsor, _pingData());
        advanced.frames[1].data = oldSponsorAuth;
        _expectVerifyFailure(advanced, sponsor, 1, StealthFramePaymaster.InvalidSponsorAuth.selector);

        _checkSponsorAuthNotReusable(executor.computeSigHash(t), executor.computeSigHash(alternative));

        assertEq(paymaster.availableBalance(sponsor), sponsorAfter);
        assertEq(executor.nonces(address(account)), 1);
        assertEq(sink.hits(), 1);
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
