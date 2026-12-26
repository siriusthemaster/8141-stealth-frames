// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {WinternitzOTSVerifier} from "../src/verifiers/WinternitzOTSVerifier.sol";
import {WotsTestHelper} from "./helpers/WotsTestHelper.sol";

contract WinternitzOTSTest is Test {
    WinternitzOTSVerifier internal verifier;

    function setUp() public {
        verifier = new WinternitzOTSVerifier();
    }

    function test_SchemeMetadata() public view {
        assertEq(verifier.schemeId(), 1);
        assertEq(verifier.schemeName(), "WOTS-KECCAK256-W16");
    }

    function test_ValidSignatureVerifies() public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(keccak256("seed-1"));
        bytes32 digest = keccak256("eip-8141-frame-tx-digest");
        bytes memory sig = WotsTestHelper.sign(k, digest);

        assertTrue(verifier.verify(digest, k.pubKey, sig));
    }

    function test_RejectsWrongDigest() public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(keccak256("seed-2"));
        bytes32 digest = keccak256("digest-a");
        bytes memory sig = WotsTestHelper.sign(k, digest);

        assertFalse(verifier.verify(keccak256("digest-b"), k.pubKey, sig));
    }

    function test_RejectsSingleBitFlipInSignature() public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(keccak256("seed-3"));
        bytes32 digest = keccak256("digest-flip");
        bytes memory sig = WotsTestHelper.sign(k, digest);

        sig[1024] = bytes1(uint8(sig[1024]) ^ 0x01);
        assertFalse(verifier.verify(digest, k.pubKey, sig));
    }

    function test_RejectsWrongDomainSeedOrLengths() public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(keccak256("seed-4"));
        bytes32 digest = keccak256("digest-len");
        bytes memory sig = WotsTestHelper.sign(k, digest);

        bytes memory badPubKey = abi.encodePacked(bytes32(uint256(k.domainSeed) ^ 1), k.pkRoot);
        assertFalse(verifier.verify(digest, badPubKey, sig));
        assertFalse(verifier.verify(digest, hex"1234", sig));
        assertFalse(verifier.verify(digest, k.pubKey, hex"1234"));
    }

    function testFuzz_SignVerifyAndTamper(bytes32 seed, bytes32 digest, uint16 flipByteIdx) public view {
        WotsTestHelper.WotsKeys memory k = WotsTestHelper.deriveKeys(seed);
        bytes memory sig = WotsTestHelper.sign(k, digest);
        assertTrue(verifier.verify(digest, k.pubKey, sig));

        uint256 idx = uint256(flipByteIdx) % sig.length;
        sig[idx] = bytes1(uint8(sig[idx]) ^ 0x80);
        assertFalse(verifier.verify(digest, k.pubKey, sig));
    }
}
