// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title WotsTestHelper
/// @notice Pure-Solidity WOTS+ (Keccak-256, w=16, L=67) keygen and signer for Foundry unit, fuzz, and invariant tests.
library WotsTestHelper {
    uint256 internal constant MAX_STEP = 15;
    uint256 internal constant TOTAL_CHAINS = 67;
    uint256 internal constant SIG_LENGTH = 2144;

    struct WotsKeys {
        bytes32 seed;
        bytes32 domainSeed;
        bytes32 pkRoot;
        bytes pubKey; // 64 bytes: domainSeed || pkRoot
        bytes32 commitment; // keccak256(pubKey)
    }

    function deriveKeys(bytes32 seed) internal pure returns (WotsKeys memory k) {
        k.seed = seed;
        k.domainSeed = keccak256(abi.encodePacked("EIP-8141/WOTS-W16/v1", seed));

        bytes memory pkBuf = new bytes(SIG_LENGTH);
        for (uint256 c = 0; c < TOTAL_CHAINS; ) {
            bytes32 sk = keccak256(abi.encodePacked(seed, uint8(c), k.domainSeed));
            bytes32 tip = _walk(k.domainSeed, c, 0, MAX_STEP, sk);
            assembly {
                mstore(add(add(pkBuf, 32), shl(5, c)), tip)
            }
            unchecked {
                ++c;
            }
        }
        k.pkRoot = keccak256(pkBuf);
        k.pubKey = abi.encodePacked(k.domainSeed, k.pkRoot);
        k.commitment = keccak256(k.pubKey);
    }

    function sign(WotsKeys memory k, bytes32 digest) internal pure returns (bytes memory sig) {
        sig = new bytes(SIG_LENGTH);
        uint256 checksum = 0;

        for (uint256 c = 0; c < 64; ) {
            uint256 nib = (c & 1) == 0
                ? uint256(uint8(digest[c >> 1]) >> 4)
                : uint256(uint8(digest[c >> 1]) & 0x0f);
            checksum += (MAX_STEP - nib);
            bytes32 sk = keccak256(abi.encodePacked(k.seed, uint8(c), k.domainSeed));
            bytes32 node = _walk(k.domainSeed, c, 0, nib, sk);
            assembly {
                mstore(add(add(sig, 32), shl(5, c)), node)
            }
            unchecked {
                ++c;
            }
        }

        uint256[3] memory cs = [(checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f];
        for (uint256 i = 0; i < 3; ) {
            uint256 c = 64 + i;
            bytes32 sk = keccak256(abi.encodePacked(k.seed, uint8(c), k.domainSeed));
            bytes32 node = _walk(k.domainSeed, c, 0, cs[i], sk);
            assembly {
                mstore(add(add(sig, 32), shl(5, c)), node)
            }
            unchecked {
                ++i;
            }
        }
    }

    function _walk(
        bytes32 domainSeed,
        uint256 chainIdx,
        uint256 startStep,
        uint256 endStep,
        bytes32 node
    ) private pure returns (bytes32 current) {
        current = node;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, domainSeed)
            for { let s := startStep } lt(s, endStep) { s := add(s, 1) } {
                mstore8(add(ptr, 32), chainIdx)
                mstore8(add(ptr, 33), s)
                mstore(add(ptr, 34), current)
                current := keccak256(ptr, 66)
            }
        }
    }
}
