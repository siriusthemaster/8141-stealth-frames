// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IEIP8141Frames.sol";

/// @title WinternitzOTSVerifier
/// @author Sirius (@siriusthemaster)
/// @notice Pure-Solidity post-quantum hash-based Winternitz One-Time Signature (WOTS+) verifier.
/// @dev Parameters:
///      - Hash function: Keccak-256 (n = 32 bytes, 256-bit security against preimage / second-preimage).
///      - Winternitz parameter: w = 16 (4-bit nibbles, max step = 15).
///      - Message chains: l1 = 64 (256 bits / 4 bits per nibble).
///      - Checksum chains: l2 = 3 (max checksum = 64 * 15 = 960 < 16^3 = 4096).
///      - Total chains: L = 67.
///      - Signature layout: 67 * 32 = 2,144 bytes (sig_0 || sig_1 || ... || sig_66).
///      - Public key layout: 64 bytes = domainSeed (32 bytes) || pkRoot (32 bytes),
///        where pkRoot = keccak256(pk_0 || pk_1 || ... || pk_66).
///      - Domain-separated chain step:
///        node_{s+1} = keccak256(domainSeed || uint8(chainIndex) || uint8(s) || node_s)
///        for s from step to 14 (stopping at step 15 = public chain tip pk_i).
///      - One-time security: each WOTS+ key MUST be used at most once; PQStealthAccount
///        enforces one-time consumption per key commitment.
contract WinternitzOTSVerifier is IPQVerifier {
    uint256 public constant W = 16;
    uint256 public constant MAX_STEP = 15;
    uint256 public constant L1 = 64;
    uint256 public constant L2 = 3;
    uint256 public constant TOTAL_CHAINS = 67;
    uint256 public constant SIG_LENGTH = 2144; // 67 * 32
    uint256 public constant PUBKEY_LENGTH = 64; // domainSeed (32) || pkRoot (32)

    /// @inheritdoc IPQVerifier
    function schemeId() external pure override returns (uint8) {
        return 1; // Hash-based WOTS+ (Keccak-256, w=16)
    }

    /// @inheritdoc IPQVerifier
    function schemeName() external pure override returns (string memory) {
        return "WOTS-KECCAK256-W16";
    }

    /// @inheritdoc IPQVerifier
    function verify(
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata signature
    ) external pure override returns (bool valid) {
        if (pubKey.length != PUBKEY_LENGTH || signature.length != SIG_LENGTH) {
            return false;
        }

        bytes32 domainSeed;
        bytes32 expectedPkRoot;
        assembly {
            domainSeed := calldataload(pubKey.offset)
            expectedPkRoot := calldataload(add(pubKey.offset, 32))
        }

        bytes32 computedRoot = recoverPkRoot(digest, domainSeed, signature);
        return computedRoot == expectedPkRoot;
    }

    /// @notice Recovers the 32-byte WOTS+ public key root from a digest, domain seed, and signature.
    function recoverPkRoot(
        bytes32 digest,
        bytes32 domainSeed,
        bytes calldata signature
    ) public pure returns (bytes32 pkRoot) {
        require(signature.length == SIG_LENGTH, "WOTS: bad signature length");

        bytes memory pkBuffer = new bytes(SIG_LENGTH);
        uint256 checksum = 0;

        // Process 64 message nibbles (32 bytes -> high nibble, then low nibble)
        for (uint256 c = 0; c < 64; ) {
            uint256 nib = (c & 1) == 0
                ? uint256(uint8(digest[c >> 1]) >> 4)
                : uint256(uint8(digest[c >> 1]) & 0x0f);
            checksum += (MAX_STEP - nib);
            bytes32 word = _loadWord(signature, c);
            bytes32 tip = _walkChain(domainSeed, c, nib, word);
            _storeWord(pkBuffer, c, tip);
            unchecked {
                ++c;
            }
        }

        // Process 3 checksum nibbles (12-bit big-endian)
        _storeWord(pkBuffer, 64, _walkChain(domainSeed, 64, (checksum >> 8) & 0x0f, _loadWord(signature, 64)));
        _storeWord(pkBuffer, 65, _walkChain(domainSeed, 65, (checksum >> 4) & 0x0f, _loadWord(signature, 65)));
        _storeWord(pkBuffer, 66, _walkChain(domainSeed, 66, checksum & 0x0f, _loadWord(signature, 66)));

        return keccak256(pkBuffer);
    }

    /// @dev Advances a chain node from startStep to MAX_STEP (15) using domain-separated Keccak-256.
    function _walkChain(
        bytes32 domainSeed,
        uint256 chainIdx,
        uint256 startStep,
        bytes32 node
    ) internal pure returns (bytes32 current) {
        current = node;
        // Scratch layout in memory: 66 bytes = domainSeed (32) || chainIdx (1) || step (1) || current (32)
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, domainSeed)
            for { let s := startStep } lt(s, 15) { s := add(s, 1) } {
                mstore8(add(ptr, 32), chainIdx)
                mstore8(add(ptr, 33), s)
                mstore(add(ptr, 34), current)
                current := keccak256(ptr, 66)
            }
        }
    }

    function _loadWord(bytes calldata data, uint256 index) internal pure returns (bytes32 word) {
        assembly {
            word := calldataload(add(data.offset, shl(5, index)))
        }
    }

    function _storeWord(bytes memory buf, uint256 index, bytes32 word) internal pure {
        assembly {
            mstore(add(add(buf, 32), shl(5, index)), word)
        }
    }
}
