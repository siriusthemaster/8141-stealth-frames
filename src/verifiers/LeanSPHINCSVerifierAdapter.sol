// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IEIP8141Frames.sol";
import {ILeanSphincsVerifier} from "./vendor/leansphincs/ILeanSphincsVerifier.sol";

/// @title LeanSPHINCSVerifierAdapter
/// @author Sirius (@siriusthemaster)
/// @notice IPQVerifier adapter for the real pure-EVM, Keccak-only leanSPHINCS-160 verifier from
///         glaux-eth/leansphincs-verifier v0.1.0 (vendored unmodified under src/verifiers/vendor/leansphincs).
/// @dev Stateless scheme: leanSPHINCS-160 keys are reusable, so PQStealthAccount is deployed with
///      isOneTimeScheme = false when this adapter is used. The verifier signs "CALSHR01" || digest
///      internally; the adapter passes the 32-byte EIP-8141 txSigHash as digest.
///      pubKey: 40 bytes (P || root). signature: 6,772 bytes.
contract LeanSPHINCSVerifierAdapter is IPQVerifier {
    error ZeroAddress();

    uint256 public constant PUBKEY_LENGTH = 40;
    uint256 public constant SIG_LENGTH = 6772;

    ILeanSphincsVerifier public immutable verifier;

    constructor(address verifier_) {
        if (verifier_ == address(0)) revert ZeroAddress();
        verifier = ILeanSphincsVerifier(verifier_);
    }

    /// @inheritdoc IPQVerifier
    function verify(
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata signature
    ) external view override returns (bool valid) {
        if (pubKey.length != PUBKEY_LENGTH || signature.length != SIG_LENGTH) return false;
        // A malformed ABI encoding or an out-of-gas condition reverts; treat any revert as "not verified".
        try verifier.verify(pubKey, digest, signature) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @inheritdoc IPQVerifier
    function schemeId() external pure override returns (uint8) {
        return 5;
    }

    /// @inheritdoc IPQVerifier
    function schemeName() external pure override returns (string memory) {
        return "leanSPHINCS-160";
    }
}
