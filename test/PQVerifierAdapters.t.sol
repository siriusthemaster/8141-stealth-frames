// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IPQVerifier} from "../src/interfaces/IEIP8141Frames.sol";
import {LeanSPHINCSVerifierAdapter} from "../src/verifiers/LeanSPHINCSVerifierAdapter.sol";
import {SLHDSAVerifierAdapter} from "../src/verifiers/SLHDSAVerifierAdapter.sol";
import {LeanSphincs160Verifier} from "../src/verifiers/vendor/leansphincs/LeanSphincs160Verifier.sol";
import {GlauxSlhVerifier} from "../src/verifiers/vendor/slhdsa/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/verifiers/vendor/slhdsa/ISlhDsaVerifier.sol";

/// @title PQVerifierAdaptersTest
/// @notice Real-vector tests for the leanSPHINCS-160 (glaux-eth/leansphincs-verifier v0.1.0) and
///         FIPS 205 SLH-DSA-SHA2-128s (glaux-eth/slh-dsa-verifier v0.2.0) IPQVerifier adapters.
contract PQVerifierAdaptersTest is Test {
    LeanSPHINCSVerifierAdapter internal lean;
    SLHDSAVerifierAdapter internal slh;
    GlauxSlhVerifier internal slhVerifier;

    function setUp() public {
        lean = new LeanSPHINCSVerifierAdapter(address(new LeanSphincs160Verifier()));
        slhVerifier = new GlauxSlhVerifier();
        slh = new SLHDSAVerifierAdapter(address(slhVerifier));
    }

    // ------------------------------------------------------------ leanSPHINCS-160 upstream KAT

    function _leanKat() internal view returns (bytes memory pk, bytes32 digest, bytes memory sig) {
        string memory json = vm.readFile("vectors/pq/upstream_leansphincs_kat.json");
        pk = vm.parseJsonBytes(json, ".pk");
        digest = bytes32(vm.parseJsonBytes(json, ".digest"));
        sig = vm.parseJsonBytes(json, ".sig");
        assertEq(pk.length, 40);
        assertEq(sig.length, 6772);
    }

    function test_LeanSphincs_UpstreamKatVerifies() public view {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _leanKat();
        assertTrue(lean.verify(digest, pk, sig));
        assertEq(lean.schemeId(), 5);
        assertEq(lean.schemeName(), "leanSPHINCS-160");
    }

    function test_LeanSphincs_UpstreamKatTamperRejected() public view {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _leanKat();
        assertFalse(lean.verify(digest ^ bytes32(uint256(1)), pk, sig));
        sig[100] ^= 0x01;
        assertFalse(lean.verify(digest, pk, sig));
        sig[100] ^= 0x01;
        pk[0] ^= 0x01;
        assertFalse(lean.verify(digest, pk, sig));
    }

    function test_LeanSphincs_WrongLengthsRejected() public view {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _leanKat();
        assertFalse(lean.verify(digest, bytes.concat(pk, hex"00"), sig));
        assertFalse(lean.verify(digest, pk, bytes.concat(sig, hex"00")));
    }

    // ------------------------------------------------------------ SLH-DSA-SHA2-128s NIST ACVP sigVer

    function test_SlhDsa_AcvpPureSigVerVectors() public view {
        string memory json = vm.readFile("vectors/pq/slhdsa-acvp-sigver-tg19.json");
        uint256 accepted;
        for (uint256 i = 0; i < 14; ++i) {
            string memory path = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(path, ".pk"));
            bytes memory ctx = vm.parseJsonBytes(json, string.concat(path, ".context"));
            bytes memory msg_ = vm.parseJsonBytes(json, string.concat(path, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));
            bool expected = vm.parseJsonBool(json, string.concat(path, ".testPassed"));
            bool verdict = slhVerifier.verifyPure(pk, ctx, msg_, sig);
            assertEq(verdict, expected, path);
            if (verdict) ++accepted;
        }
        assertEq(accepted, 2);
    }

    /// @dev The ACVP pure vectors use non-empty contexts and long messages, while the adapter binds the
    ///      32-byte txSigHash with an empty context. This checks the adapter against the vendored verifier
    ///      on the ACVP inputs by calling the verifier directly, and checks adapter rejection paths.
    function test_SlhDsa_AdapterRejectsAcvpVectorWithNonEmptyContext() public view {
        string memory json = vm.readFile("vectors/pq/slhdsa-acvp-sigver-tg19.json");
        string memory path = ".vectors[5]"; // tcId 0x102, valid, 151-byte context
        bytes memory pk = vm.parseJsonBytes(json, string.concat(path, ".pk"));
        bytes memory msg_ = vm.parseJsonBytes(json, string.concat(path, ".message"));
        bytes memory sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));
        assertTrue(msg_.length != 32);
        // Adapter only accepts a 32-byte digest message, so a long ACVP message cannot be expressed;
        // passing any digest must not verify this signature.
        assertFalse(slh.verify(keccak256(msg_), pk, sig));
    }

    function test_SlhDsa_AdapterVerifiesOpenSslEmptyContextSignature() public view {
        string memory json = vm.readFile("vectors/pq/slhdsa-sha2-128s-openssl-empty-ctx.json");
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        bytes32 digest = bytes32(vm.parseJsonBytes(json, ".digest"));
        bytes memory sig = vm.parseJsonBytes(json, ".sig");
        assertEq(pk.length, 32);
        assertEq(sig.length, 7856);
        assertTrue(slh.verify(digest, pk, sig));

        assertFalse(slh.verify(digest ^ bytes32(uint256(1)), pk, sig));
        sig[40] ^= 0x01;
        assertFalse(slh.verify(digest, pk, sig));
    }

    function test_SlhDsa_AdapterMetadataAndLengths() public view {
        assertEq(slh.schemeId(), 6);
        assertEq(slh.schemeName(), "SLH-DSA-SHA2-128s");
        assertFalse(slh.verify(bytes32(uint256(1)), new bytes(31), new bytes(7856)));
        assertFalse(slh.verify(bytes32(uint256(1)), new bytes(32), new bytes(7855)));
    }
}
