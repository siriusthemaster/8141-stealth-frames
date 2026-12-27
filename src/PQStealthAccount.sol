// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ApproveScope, FrameMode, IFrameContext, IPQVerifier} from "./interfaces/IEIP8141Frames.sol";

/// @title PQStealthAccount
/// @author Sirius (@siriusthemaster)
/// @notice Stateless-oriented post-quantum stealth account verifier for EIP-8141 Frame Transactions.
/// @dev Unites ERC-8441 PQ-ready stealth receive address derivation binding with EIP-8141
///      VERIFY-frame PQ spend verification and dual-finish fallback (paymaster-sponsored or self-funded).
///      Supports one-time PQ key consumption (essential for WOTS+ / hash-based OTS safety)
///      and EIP-7851-style ECDSA disablement semantics.
contract PQStealthAccount {
    error OnlyFrameExecutor();
    error InvalidPQKeyCommitment();
    error PQKeyAlreadyConsumed();
    error InvalidPQSignature();
    error ECDSADisabled();
    error ExecutionFailed(bytes reason);
    error InvalidBatchLengths();
    error ZeroAddress();
    error ZeroNextKeyCommitment();
    error ClearOnlyInSenderFrame();
    error NoActiveKey();

    event StealthAccountInitialized(
        bytes32 indexed stealthMetaHash,
        uint8 indexed erc8441SchemeId,
        bytes32 indexed pqKeyCommitment,
        address verifier,
        bool ecdsaDisabled
    );

    event PQKeyRotated(bytes32 indexed oldCommitment, bytes32 indexed newCommitment);
    event FrameValidated(bytes32 indexed sigHash, bytes32 indexed pqKeyCommitment, ApproveScope scope);
    event CallExecuted(address indexed target, uint256 value, bytes4 selector);

    /// @notice EIP-7702 delegation designator prefix (standard: 0xef0100, EIP-7851 ECDSA-disabled: 0xef0101).
    bytes3 public constant EIP7702_PREFIX = 0xef0100;
    bytes3 public constant EIP7851_ECDSA_DISABLED_PREFIX = 0xef0101;

    /// @notice Trusted EIP-8141 FrameExecutorHarness (replaced by native EVM ENTRY_POINT in Hegota).
    IFrameContext public immutable frameExecutor;

    /// @notice Post-quantum signature verifier contract (e.g. WinternitzOTSVerifier or PrecompilePQAdapter).
    IPQVerifier public immutable pqVerifier;

    /// @notice ERC-8441 stealth meta-address commitment hash binding receive derivation to this account.
    bytes32 public immutable stealthMetaHash;

    /// @notice ERC-8441 receive scheme identifier (e.g. 3 for hybrid ML-KEM-768 + secp256k1 receive).
    uint8 public immutable erc8441SchemeId;

    /// @notice Active post-quantum public key commitment: keccak256(pqPubKey).
    bytes32 public activePqKeyCommitment;

    /// @notice True when ECDSA spend is disabled (modeling EIP-7851 migration or native PQ deployment).
    bool public ecdsaDisabled;

    /// @notice True if verifier is one-time (e.g. WOTS+), requiring key consumption/rotation per spend.
    bool public immutable isOneTimeScheme;

    /// @notice Tracks consumed PQ public key commitments to prevent OTS key reuse.
    mapping(bytes32 => bool) public consumedKeyCommitments;

    modifier onlyFrameExecutor() {
        if (msg.sender != address(frameExecutor)) revert OnlyFrameExecutor();
        _;
    }

    constructor(
        address frameExecutor_,
        address pqVerifier_,
        bytes32 stealthMetaHash_,
        uint8 erc8441SchemeId_,
        bytes32 initialPqKeyCommitment_,
        bool ecdsaDisabled_,
        bool isOneTimeScheme_
    ) {
        if (frameExecutor_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (initialPqKeyCommitment_ == bytes32(0)) revert InvalidPQKeyCommitment();

        frameExecutor = IFrameContext(frameExecutor_);
        pqVerifier = IPQVerifier(pqVerifier_);
        stealthMetaHash = stealthMetaHash_;
        erc8441SchemeId = erc8441SchemeId_;
        activePqKeyCommitment = initialPqKeyCommitment_;
        ecdsaDisabled = ecdsaDisabled_;
        isOneTimeScheme = isOneTimeScheme_;

        emit StealthAccountInitialized(
            stealthMetaHash_,
            erc8441SchemeId_,
            initialPqKeyCommitment_,
            pqVerifier_,
            ecdsaDisabled_
        );
    }

    receive() external payable {}

    /// @notice EIP-8141 VERIFY frame entrypoint.
    /// @dev Reads canonical txSigHash from IFrameContext (modeling TXPARAMLOAD(0x08)),
    ///      verifies the PQ signature against activePqKeyCommitment, marks the key consumed
    ///      if one-time and rotates activePqKeyCommitment to nextPqKeyCommitment,
    ///      and calls APPROVE(EXECUTION) or APPROVE(BOTH) for dual-finish self-funded fallback.
    ///      For one-time schemes nextPqKeyCommitment MUST be non-zero: VERIFY-frame state survives a
    ///      reverting SENDER frame (per-frame revert isolation), so clearing the active key here would
    ///      permanently strand the remaining balance if the SENDER frame fails. Final key retirement is
    ///      done by clearActiveKey() inside the SENDER frame, which rolls back together with that frame.
    function validateFrame(
        bytes calldata pqPubKey,
        bytes calldata pqSignature,
        bytes32 nextPqKeyCommitment,
        bool selfFund
    ) external onlyFrameExecutor {
        bytes32 commitment = keccak256(pqPubKey);
        if (commitment != activePqKeyCommitment) revert InvalidPQKeyCommitment();
        if (isOneTimeScheme && consumedKeyCommitments[commitment]) revert PQKeyAlreadyConsumed();

        bytes32 sigHash = frameExecutor.txSigHash();
        bool ok = pqVerifier.verify(sigHash, pqPubKey, pqSignature);
        if (!ok) revert InvalidPQSignature();

        if (isOneTimeScheme) {
            if (nextPqKeyCommitment == bytes32(0)) revert ZeroNextKeyCommitment();
            consumedKeyCommitments[commitment] = true;
            if (consumedKeyCommitments[nextPqKeyCommitment]) revert PQKeyAlreadyConsumed();
            activePqKeyCommitment = nextPqKeyCommitment;
            emit PQKeyRotated(commitment, nextPqKeyCommitment);
        }

        ApproveScope scope = selfFund ? ApproveScope.BOTH : ApproveScope.EXECUTION;
        emit FrameValidated(sigHash, commitment, scope);
        frameExecutor.approve(scope);
    }

    /// @notice EIP-8141 SENDER frame execution entrypoint (single call).
    function execute(
        address target,
        uint256 value,
        bytes calldata data
    ) external onlyFrameExecutor returns (bytes memory result) {
        return _executeOne(target, value, data);
    }

    /// @notice EIP-8141 SENDER frame execution entrypoint (atomic batch).
    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external onlyFrameExecutor returns (bytes[] memory results) {
        return _executeMany(targets, values, datas);
    }

    function _executeOne(
        address target,
        uint256 value,
        bytes calldata data
    ) internal returns (bytes memory result) {
        if (target == address(0)) revert ZeroAddress();
        // Security: internal helper reachable only through onlyFrameExecutor-guarded entry points.
        // slither-disable-next-line arbitrary-send-eth
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert ExecutionFailed(ret);
        bytes4 sel = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        emit CallExecuted(target, value, sel);
        return ret;
    }

    function _executeMany(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) internal returns (bytes[] memory results) {
        uint256 len = targets.length;
        if (len != values.length || len != datas.length) revert InvalidBatchLengths();
        results = new bytes[](len);
        for (uint256 i = 0; i < len; ) {
            if (targets[i] == address(0)) revert ZeroAddress();
            // Security: internal helper reachable only through onlyFrameExecutor-guarded entry points.
            // slither-disable-next-line arbitrary-send-eth
            (bool ok, bytes memory ret) = targets[i].call{value: values[i]}(datas[i]);
            if (!ok) revert ExecutionFailed(ret);
            bytes4 sel = datas[i].length >= 4 ? bytes4(datas[i][:4]) : bytes4(0);
            emit CallExecuted(targets[i], values[i], sel);
            results[i] = ret;
            unchecked {
                ++i;
            }
        }
    }

    event ActiveKeyCleared(bytes32 indexed clearedCommitment);

    /// @notice Retires the active post-quantum key after the final sweep.
    /// @dev Callable only by the frame executor while the currently executing frame is a SENDER frame
    ///      targeting this account. Because the clear happens inside the SENDER frame, a revert of that
    ///      frame (failed sweep) also rolls back the clear, and the key rotated in by the VERIFY frame
    ///      stays valid for a retry. Must be called in the same SENDER frame as the sweep (for example
    ///      through executeAndClearActiveKey), never in a later SENDER frame, because a failed earlier
    ///      SENDER frame does not stop later frames from executing.
    function clearActiveKey() external onlyFrameExecutor {
        _requireSenderFrame();
        _clearActiveKey();
    }

    /// @notice SENDER-frame sweep followed by clearActiveKey() in the same frame (atomic).
    function executeAndClearActiveKey(
        address target,
        uint256 value,
        bytes calldata data
    ) external onlyFrameExecutor returns (bytes memory result) {
        _requireSenderFrame();
        result = _executeOne(target, value, data);
        _clearActiveKey();
    }

    /// @notice SENDER-frame atomic batch sweep followed by clearActiveKey() in the same frame.
    function executeBatchAndClearActiveKey(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external onlyFrameExecutor returns (bytes[] memory results) {
        _requireSenderFrame();
        results = _executeMany(targets, values, datas);
        _clearActiveKey();
    }

    function _requireSenderFrame() internal view {
        if (frameExecutor.frameMode(frameExecutor.currentFrameIndex()) != FrameMode.SENDER) {
            revert ClearOnlyInSenderFrame();
        }
        if (frameExecutor.frameTarget(frameExecutor.currentFrameIndex()) != address(this)) {
            revert ClearOnlyInSenderFrame();
        }
    }

    function _clearActiveKey() internal {
        bytes32 current = activePqKeyCommitment;
        if (current == bytes32(0)) revert NoActiveKey();
        consumedKeyCommitments[current] = true;
        activePqKeyCommitment = bytes32(0);
        emit ActiveKeyCleared(current);
    }

    /// @notice Allows the FrameExecutorHarness to collect gas fees when this account self-funds (APPROVE BOTH).
    function payFrameFee(address payable recipient, uint256 amount) external onlyFrameExecutor {
        if (recipient == address(0)) revert ZeroAddress();
        (bool ok, ) = recipient.call{value: amount}("");
        if (!ok) revert ExecutionFailed("");
    }

    /// @notice Helper that checks whether an address is an EOA or an EIP-7702/EIP-7851 delegated EOA.
    /// @dev Preserves EIP-7702 delegated EOAs (23-byte code starting with 0xef0100 or 0xef0101)
    ///      instead of misclassifying them as non-EOA contracts.
    function isEOAOrDelegatedEOA(address account) external view returns (bool isEoa, bool isDelegated) {
        return classifyAccountCode(account.code);
    }

    function classifyAccountCode(bytes memory code) public pure returns (bool isEoa, bool isDelegated) {
        uint256 size = code.length;
        if (size == 0) {
            return (true, false);
        }
        if (size == 23) {
            bytes3 prefix;
            assembly {
                prefix := mload(add(code, 32))
            }
            if (prefix == EIP7702_PREFIX || prefix == EIP7851_ECDSA_DISABLED_PREFIX) {
                return (true, true);
            }
        }
        return (false, false);
    }

    /// @notice Rejects legacy ECDSA calls when ecdsaDisabled is set.
    function assertECDSAAllowed() external view {
        if (ecdsaDisabled) revert ECDSADisabled();
    }
}
