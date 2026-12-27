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
    error AccountRetired();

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

    /// @notice Active post-quantum public key commitment for reusable schemes: keccak256(pqPubKey).
    bytes32 public immutable activePqKeyCommitment;

    /// @notice Merkle root over one-time public key commitments (one-time schemes). Leaf i is used at nonce i.
    bytes32 public immutable pqKeyRoot;

    /// @notice True after clearActiveKey() retired the account inside a successful SENDER frame.
    bool public retired;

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
        pqKeyRoot = initialPqKeyCommitment_;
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

    /// @notice EIP-8141 VERIFY frame entrypoint. Runs under STATICCALL, so it is `view`: it writes no
    ///         storage and emits no logs. It returns the approval scope, which the protocol applies as APPROVE.
    /// @dev Reads canonical txSigHash from IFrameContext (modeling TXPARAMLOAD(0x08)) and verifies the PQ
    ///      signature over keccak256(abi.encode(txSigHash, selfFund)), so selfFund is signed.
    ///      One-time schemes (WOTS+): the account stores a Merkle root over its one-time public keys in
    ///      `pqKeyRoot`. The leaf index is the protocol nonce (`tx.nonce`), so consuming a key needs no
    ///      storage write: the nonce advances exactly when payment is approved. `merkleProof` proves that
    ///      keccak256(pqPubKey) is leaf `tx.nonce`.
    ///      Caveat: the nonce advances only on inclusion. Two different transactions signed at one nonce
    ///      (a fee bump, or a re-sign after a drop) are two WOTS+ signatures under one key. The wallet must
    ///      treat a signed nonce as spent, or the tree must hold K leaves per nonce (index nonce * K + attempt).
    ///      Reusable schemes (leanSPHINCS-160, SLH-DSA): keccak256(pqPubKey) must equal activePqKeyCommitment.
    function validateFrame(
        bytes calldata pqPubKey,
        bytes calldata pqSignature,
        bytes32[] calldata merkleProof,
        bool selfFund
    ) external view onlyFrameExecutor returns (ApproveScope scope) {
        bytes32 commitment = keccak256(pqPubKey);
        if (retired) revert AccountRetired();

        if (isOneTimeScheme) {
            uint256 index = frameExecutor.txNonce();
            if (!_verifyMerkleProof(merkleProof, pqKeyRoot, index, _leaf(index, commitment))) {
                revert InvalidPQKeyCommitment();
            }
        } else {
            if (commitment != activePqKeyCommitment) revert InvalidPQKeyCommitment();
        }

        // EIP-8141 leaves VERIFY frame data out of txSigHash in this harness model, so the signature
        // must also commit to selfFund, which selects who approves payment. The signed digest is
        // keccak256(abi.encode(txSigHash, selfFund)). Flipping selfFund after signing invalidates it.
        bytes32 sigHash = frameExecutor.txSigHash();
        bool ok = pqVerifier.verify(accountSignedDigest(sigHash, selfFund), pqPubKey, pqSignature);
        if (!ok) revert InvalidPQSignature();

        scope = selfFund ? ApproveScope.BOTH : ApproveScope.EXECUTION;
    }

    /// @notice Digest the account's PQ signature must cover: keccak256(abi.encode(sigHash, selfFund)).
    /// @dev Binds the unsigned VERIFY-frame flag `selfFund` to the signature (issue #2).
    function accountSignedDigest(bytes32 sigHash, bool selfFund) public pure returns (bytes32) {
        return keccak256(abi.encode(sigHash, selfFund));
    }

    /// @notice Merkle leaf for a one-time key commitment at `index`.
    function merkleLeaf(uint256 index, bytes32 commitment) external pure returns (bytes32) {
        return _leaf(index, commitment);
    }

    function _leaf(uint256 index, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(index, commitment));
    }

    /// @dev Sorted-pair keccak256 Merkle proof. Index bit i selects the sibling side at level i.
    function _verifyMerkleProof(
        bytes32[] calldata proof,
        bytes32 root,
        uint256 index,
        bytes32 leaf
    ) internal pure returns (bool) {
        if (proof.length > 64) return false;
        if (proof.length < 256 && index >= (uint256(1) << proof.length)) return false;
        bytes32 h = leaf;
        for (uint256 i = 0; i < proof.length; ) {
            bytes32 p = proof[i];
            if ((index >> i) & 1 == 0) {
                h = keccak256(abi.encodePacked(h, p));
            } else {
                h = keccak256(abi.encodePacked(p, h));
            }
            unchecked {
                ++i;
            }
        }
        return h == root;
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
        if (retired) revert NoActiveKey();
        retired = true;
        emit ActiveKeyCleared(isOneTimeScheme ? pqKeyRoot : activePqKeyCommitment);
    }

    /// @notice Pays max_cost to the frame executor when this account approves payment (APPROVE BOTH).
    /// @dev Models the protocol collecting max_cost from the payer. Called by the harness after the VERIFY
    ///      frame, never from inside it.
    function payMaxCost(address payable recipient, uint256 amount) external onlyFrameExecutor {
        _pay(recipient, amount);
    }

    /// @notice Legacy alias of payMaxCost.
    function payFrameFee(address payable recipient, uint256 amount) external onlyFrameExecutor {
        _pay(recipient, amount);
    }

    function _pay(address payable recipient, uint256 amount) internal {
        if (recipient == address(0)) revert ZeroAddress();
        // Only the frame executor can call payMaxCost, and it passes its own address.
        // slither-disable-next-line arbitrary-send-eth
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
