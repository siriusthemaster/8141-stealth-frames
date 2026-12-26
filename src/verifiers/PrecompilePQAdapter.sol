// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IEIP8141Frames.sol";

/// @title PrecompilePQAdapter
/// @author Sirius (@siriusthemaster)
/// @notice Clean adapter for precompile-backed post-quantum signature schemes
///         (ML-DSA-44 / FIPS 204, Falcon-512, SLH-DSA-SHA2-128s).
/// @dev Enforces exact NIST / EIP-draft public key and signature byte lengths before
///      forwarding to the configured precompile address via staticcall.
///      On test/devnet chains (chainId != 1) when precompile == address(0), a deterministic
///      benchmark-only verification mode may be enabled strictly for calldata & gas modeling.
///      That benchmark mode is explicitly refused on Ethereum mainnet (chainId == 1).
contract PrecompilePQAdapter is IPQVerifier {
    error MainnetBenchmarkModeForbidden();
    error PrecompileNotConfigured();

    uint8 private immutable _schemeId;
    string private _schemeName;
    address public immutable precompile;
    uint256 public immutable expectedPubKeyLen;
    uint256 public immutable expectedSigLen;
    bool public immutable allowNonMainnetBenchmarkStub;

    constructor(
        uint8 schemeId_,
        string memory schemeName_,
        address precompile_,
        uint256 expectedPubKeyLen_,
        uint256 expectedSigLen_,
        bool allowNonMainnetBenchmarkStub_
    ) {
        if (allowNonMainnetBenchmarkStub_ && block.chainid == 1) {
            revert MainnetBenchmarkModeForbidden();
        }
        if (precompile_ == address(0) && !allowNonMainnetBenchmarkStub_) {
            revert PrecompileNotConfigured();
        }
        _schemeId = schemeId_;
        _schemeName = schemeName_;
        precompile = precompile_;
        expectedPubKeyLen = expectedPubKeyLen_;
        expectedSigLen = expectedSigLen_;
        allowNonMainnetBenchmarkStub = allowNonMainnetBenchmarkStub_;
    }

    /// @inheritdoc IPQVerifier
    function schemeId() external view override returns (uint8) {
        return _schemeId;
    }

    /// @inheritdoc IPQVerifier
    function schemeName() external view override returns (string memory) {
        return _schemeName;
    }

    /// @inheritdoc IPQVerifier
    function verify(
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata signature
    ) external view override returns (bool valid) {
        if (pubKey.length != expectedPubKeyLen || signature.length != expectedSigLen) {
            return false;
        }

        if (precompile != address(0)) {
            bytes memory payload = bytes.concat(digest, pubKey, signature);
            (bool ok, bytes memory ret) = precompile.staticcall(payload);
            if (!ok || ret.length != 32) {
                return false;
            }
            return abi.decode(ret, (uint256)) == 1;
        }

        // Benchmark-only path strictly forbidden on mainnet (chainId == 1).
        if (block.chainid == 1 || !allowNonMainnetBenchmarkStub) {
            return false;
        }

        // Deterministic tag check: first 32 bytes of signature must equal
        // keccak256(schemeId || digest || keccak256(pubKey)) so calldata size
        // matches the exact NIST byte length while binding digest and pubKey.
        bytes32 expectedTag = keccak256(abi.encodePacked(_schemeId, digest, keccak256(pubKey)));
        bytes32 actualTag;
        assembly {
            actualTag := calldataload(signature.offset)
        }
        return actualTag == expectedTag;
    }
}
