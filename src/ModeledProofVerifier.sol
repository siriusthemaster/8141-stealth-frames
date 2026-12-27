// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ModeledProofVerifier
/// @author Sirius (@siriusthemaster)
/// @notice PROOF-frame target used by the 4-frame pool-as-gas PoC. It stands in for a protocol verifier
///         or a contract verifier executed in the pure context. It accepts a proof only when the proof
///         equals keccak256(claim). This is a model of proof-frame success and failure, not a real proof system.
contract ModeledProofVerifier {
    function verifyClaim(bytes32 claim, bytes32 proof) external pure returns (bool) {
        require(proof == keccak256(abi.encode(claim)), "INVALID_PROOF");
        return true;
    }
}
