// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IEIP8141Frames.sol";
import {ISlhDsaVerifier} from "./vendor/slhdsa/ISlhDsaVerifier.sol";

/// @title SLHDSAVerifierAdapter
/// @author Sirius (@siriusthemaster)
/// @notice IPQVerifier adapter for the real pure-EVM FIPS 205 SLH-DSA-SHA2-128s verifier from
///         glaux-eth/slh-dsa-verifier v0.2.0 (vendored unmodified under src/verifiers/vendor/slhdsa).
/// @dev Stateless scheme: SLH-DSA keys are reusable, so PQStealthAccount is deployed with
///      isOneTimeScheme = false when this adapter is used.
///      Pure SLH-DSA message is the 32-byte EIP-8141 txSigHash with an empty context string.
///      pubKey: 32 bytes (PK.seed || PK.root). signature: 7,856 bytes.
contract SLHDSAVerifierAdapter is IPQVerifier {
    error ZeroAddress();

    uint256 public constant PUBKEY_LENGTH = 32;
    uint256 public constant SIG_LENGTH = 7856;

    ISlhDsaVerifier public immutable verifier;

    constructor(address verifier_) {
        if (verifier_ == address(0)) revert ZeroAddress();
        verifier = ISlhDsaVerifier(verifier_);
    }

    /// @inheritdoc IPQVerifier
    function verify(
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata signature
    ) external view override returns (bool valid) {
        if (pubKey.length != PUBKEY_LENGTH || signature.length != SIG_LENGTH) return false;
        // A failed SHA-256 precompile call reverts; treat any revert as "not verified".
        try verifier.verifyPure(pubKey, "", abi.encodePacked(digest), signature) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @inheritdoc IPQVerifier
    function schemeId() external pure override returns (uint8) {
        return 6;
    }

    /// @inheritdoc IPQVerifier
    function schemeName() external pure override returns (string memory) {
        return "SLH-DSA-SHA2-128s";
    }
}
