// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {
    Frame,
    FrameMode,
    FrameTransaction,
    TxExecutionResult
} from "../../src/interfaces/IEIP8141Frames.sol";
import {IPQVerifier} from "../../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../../src/verifiers/WinternitzOTSVerifier.sol";
import {LeanSPHINCSVerifierAdapter} from "../../src/verifiers/LeanSPHINCSVerifierAdapter.sol";
import {SLHDSAVerifierAdapter} from "../../src/verifiers/SLHDSAVerifierAdapter.sol";
import {LeanSphincs160Verifier} from "../../src/verifiers/vendor/leansphincs/LeanSphincs160Verifier.sol";
import {GlauxSlhVerifier} from "../../src/verifiers/vendor/slhdsa/GlauxSlhVerifier.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "../helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "../helpers/MerkleTestHelper.sol";
import {LeanSphincsTestSigner} from "../helpers/LeanSphincsTestSigner.sol";

contract H2HSink {
    uint256 public value;
    function set(uint256 v) external payable {
        value = v;
    }
}

/// @title PQVerifierHeadToHeadTest
/// @notice Head-to-head gas comparison of three real pure-EVM hash-based verifiers on the same
///         sponsored EIP-8141 frame harness: WOTS+ (w=16), leanSPHINCS-160 and FIPS 205 SLH-DSA-SHA2-128s.
/// @dev Every row runs a real cryptographic verification. No stub or modeled verifier is used.
///      leanSPHINCS-160 frame signatures come from the upstream test-only LeanSphincsTestSigner
///      (glaux-eth/leansphincs-verifier v0.1.0), whose signatures satisfy every verification equation.
///      SLH-DSA-SHA2-128s frame signatures are produced by OpenSSL 3.5 and stored in
///      vectors/pq/slhdsa-frame-bench.json, bound to the exact frame txSigHash asserted below.
contract PQVerifierHeadToHeadTest is Test {
    FrameExecutorHarness internal executor;
    StealthFramePaymaster internal paymaster;
    H2HSink internal sink;
    WinternitzOTSVerifier internal wots;
    LeanSPHINCSVerifierAdapter internal lean;
    SLHDSAVerifierAdapter internal slh;

    address payable internal feeRecipient = payable(address(0xFEEB));
    address internal sponsor = address(0x59050B);

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new H2HSink();
        wots = new WinternitzOTSVerifier();
        lean = new LeanSPHINCSVerifierAdapter(address(new LeanSphincs160Verifier()));
        slh = new SLHDSAVerifierAdapter(address(new GlauxSlhVerifier()));

        vm.deal(sponsor, 20 ether);
        vm.prank(sponsor);
        paymaster.setSponsorSigner(vm.addr(0x5B05));
        vm.prank(sponsor);
        paymaster.deposit{value: 19 ether}();
        vm.prank(sponsor);
        paymaster.setSponsorPolicy(10_000_000, 500 gwei, false, bytes32(0));
    }

    function _sponsoredTx(PQStealthAccount acct) internal view returns (FrameTransaction memory txn) {
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(acct), gasLimit: 1_500_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(acct),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(H2HSink.set, (42))))
        });
        txn = FrameTransaction({
            chainId: block.chainid,
            nonce: 0,
            sender: address(acct),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: 10 gwei,
            maxFeePerBlobGas: 0,
            frames: frames
        });
    }

    function _auth(FrameTransaction memory txn) internal view returns (bytes memory) {
        bytes32 digest = paymaster.sponsorAuthDigest(executor.computeSigHash(txn), sponsor, block.timestamp + 3600, 8_000_000);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0x5B05, digest);
        return abi.encodePacked(r, s, v);
    }

    function _fillPaymaster(FrameTransaction memory txn) internal view {
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame, (sponsor, block.timestamp + 3600, 8_000_000, _auth(txn))
        );
    }

    function _report(string memory label, FrameTransaction memory txn, TxExecutionResult memory res, uint256 directVerifyGas)
        internal
        view
    {
        uint256 cdBytes = txn.frames[0].data.length + txn.frames[1].data.length + txn.frames[2].data.length;
        console2.log(string.concat("H2H|", label, "|verifyFrame0CalldataBytes="), txn.frames[0].data.length);
        console2.log(string.concat("H2H|", label, "|totalFrameCalldataBytes="), cdBytes);
        console2.log(string.concat("H2H|", label, "|calldataGas="), executor.computeCalldataGas(txn));
        console2.log(string.concat("H2H|", label, "|directAdapterVerifyGas="), directVerifyGas);
        console2.log(string.concat("H2H|", label, "|verifyFrameGas="), res.frameReceipts[0].gasUsed);
        console2.log(string.concat("H2H|", label, "|paymasterFrameGas="), res.frameReceipts[1].gasUsed);
        console2.log(string.concat("H2H|", label, "|senderFrameGas="), res.frameReceipts[2].gasUsed);
        console2.log(string.concat("H2H|", label, "|totalModeledGas="), res.totalGasUsed);
    }

    function _directGas(IPQVerifier v, bytes32 digest, bytes memory pk, bytes memory sig) internal view returns (uint256) {
        uint256 g0 = gasleft();
        bool ok = v.verify(digest, pk, sig);
        uint256 used = g0 - gasleft();
        assertTrue(ok);
        return used;
    }

    function test_H2H_WOTSPlus() public {
        WotsTestHelper.WotsKeys memory k0 = WotsTestHelper.deriveKeys(keccak256("h2h-wots-0"));
        bytes32[] memory cs = new bytes32[](2);
        cs[0] = k0.commitment;
        cs[1] = WotsTestHelper.deriveKeys(keccak256("h2h-wots-1")).commitment;
        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(wots), keccak256("h2h-meta"), 3, MerkleTestHelper.root(cs), true, true
        );
        FrameTransaction memory txn = _sponsoredTx(acct);
        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(k0, acct.accountSignedDigest(sigHash, false));
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (k0.pubKey, sig, MerkleTestHelper.proof(cs, 0), false));
        _fillPaymaster(txn);

        uint256 direct = _directGas(IPQVerifier(address(wots)), acct.accountSignedDigest(sigHash, false), k0.pubKey, sig);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted && res.frameReceipts[0].success && res.frameReceipts[2].success);
        assertEq(sink.value(), 42);
        _report("WOTS_PLUS", txn, res, direct);
    }

    function test_H2H_LeanSphincs160() public {
        LeanSphincsTestSigner.Key memory key =
            LeanSphincsTestSigner.keygen(keccak256("h2h-lean-0"), bytes20(uint160(0x1ea4)));
        bytes memory pk = abi.encodePacked(key.p, key.root);
        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(lean), keccak256("h2h-meta"), 3, keccak256(pk), true, false
        );
        FrameTransaction memory txn = _sponsoredTx(acct);
        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = LeanSphincsTestSigner.sign(key, acct.accountSignedDigest(sigHash, false));
        assertEq(sig.length, 6772);
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (pk, sig, new bytes32[](0), false));
        _fillPaymaster(txn);

        uint256 direct = _directGas(IPQVerifier(address(lean)), acct.accountSignedDigest(sigHash, false), pk, sig);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted && res.frameReceipts[0].success && res.frameReceipts[2].success);
        assertEq(sink.value(), 42);
        _report("LEANSPHINCS_160", txn, res, direct);
    }

    function test_H2H_SlhDsaSha2_128s() public {
        string memory json = vm.readFile("vectors/pq/slhdsa-frame-bench.json");
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        bytes memory sig = vm.parseJsonBytes(json, ".sig");
        bytes32 expectedSigHash = vm.parseJsonBytes32(json, ".sigHash");

        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(slh), keccak256("h2h-meta"), 3, keccak256(pk), true, false
        );
        FrameTransaction memory txn = _sponsoredTx(acct);
        bytes32 sigHash = executor.computeSigHash(txn);
        assertEq(sigHash, expectedSigHash, "fixture signature is bound to this frame txSigHash");
        bytes32 signedDigest = acct.accountSignedDigest(sigHash, false);
        assertEq(signedDigest, vm.parseJsonBytes32(json, ".signedDigest"), "fixture signs keccak256(abi.encode(sigHash, selfFund))");
        txn.frames[0].data = abi.encodeCall(PQStealthAccount.validateFrame, (pk, sig, new bytes32[](0), false));
        _fillPaymaster(txn);

        uint256 direct = _directGas(IPQVerifier(address(slh)), signedDigest, pk, sig);
        TxExecutionResult memory res = executor.executeFrameTx(txn, sponsor);
        assertTrue(res.accepted && res.frameReceipts[0].success && res.frameReceipts[2].success);
        assertEq(sink.value(), 42);
        _report("SLH_DSA_SHA2_128S", txn, res, direct);
    }

    /// @notice Prints the SLH-DSA frame txSigHash so the OpenSSL fixture can be regenerated.
    function test_H2H_SlhDsa_PrintSigHash() public {
        string memory json = vm.readFile("vectors/pq/slhdsa-frame-bench.json");
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        PQStealthAccount acct = new PQStealthAccount(
            address(executor), address(slh), keccak256("h2h-meta"), 3, keccak256(pk), true, false
        );
        console2.log("SLH_FRAME_SIGHASH");
        console2.logBytes32(executor.computeSigHash(_sponsoredTx(acct)));
        console2.log("SLH_ACCOUNT", address(acct));
    }
}
