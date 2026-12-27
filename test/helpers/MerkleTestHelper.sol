// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MerkleTestHelper
/// @notice Builds sorted-pair keccak256 Merkle trees over one-time key commitments for tests.
///         Leaf i = keccak256(abi.encode(i, commitment_i)). The leaf index is the account nonce.
library MerkleTestHelper {
    function leaf(uint256 index, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(index, commitment));
    }

    /// @dev commitments.length must be a power of two.
    function root(bytes32[] memory commitments) internal pure returns (bytes32) {
        bytes32[] memory level = new bytes32[](commitments.length);
        for (uint256 i = 0; i < commitments.length; i++) {
            level[i] = leaf(i, commitments[i]);
        }
        while (level.length > 1) {
            bytes32[] memory next = new bytes32[](level.length / 2);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = keccak256(abi.encodePacked(level[2 * i], level[2 * i + 1]));
            }
            level = next;
        }
        return level[0];
    }

    function proof(bytes32[] memory commitments, uint256 index) internal pure returns (bytes32[] memory out) {
        uint256 depth;
        for (uint256 n = commitments.length; n > 1; n /= 2) depth++;
        out = new bytes32[](depth);
        bytes32[] memory level = new bytes32[](commitments.length);
        for (uint256 i = 0; i < commitments.length; i++) {
            level[i] = leaf(i, commitments[i]);
        }
        uint256 idx = index;
        for (uint256 d = 0; d < depth; d++) {
            out[d] = level[idx ^ 1];
            bytes32[] memory next = new bytes32[](level.length / 2);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = keccak256(abi.encodePacked(level[2 * i], level[2 * i + 1]));
            }
            level = next;
            idx >>= 1;
        }
    }
}
