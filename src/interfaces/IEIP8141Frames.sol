// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IEIP8141Frames
/// @author Sirius (@siriusthemaster)
/// @notice Faithful Solidity modeling of EIP-8141 Frame Transaction types,
///         TXPARAMLOAD context queries, APPROVE scope semantics, and PQ verifiers.
/// @dev On current EVM chains prior to native EIP-8141 activation in Hegota,
///      FrameExecutorHarness provides a deterministic EVM execution harness
///      that enforces the same frame ordering, sigHash clearing, APPROVE scope
///      transitions, and per-frame revert isolation rules.

/// @notice EIP-8141 frame execution modes.
///         0 = DEFAULT (regular call, caller is ENTRY_POINT / frame executor)
///         1 = VERIFY  (validation frame; calldata is excluded from sigHash)
///         2 = SENDER  (execution frame; requires prior EXECUTION + PAYMENT approval)
///         3 = PROOF   (proof frame; leading frames only, failure invalidates the transaction)
enum FrameMode {
    DEFAULT,
    VERIFY,
    SENDER,
    PROOF
}

/// @notice EIP-8141 APPROVE opcode scope.
///         Native EIP-8141 uses: 0x00 = execution, 0x01 = payment, 0x02 = both.
///         Here NONE = 0 represents unapproved state, while EXECUTION = 1,
///         PAYMENT = 2, and BOTH = 3 map directly to native scopes 0x00, 0x01, 0x02.
enum ApproveScope {
    NONE,
    EXECUTION,
    PAYMENT,
    BOTH
}

/// @notice A single frame inside an EIP-8141 Type 6 Frame Transaction.
struct Frame {
    FrameMode mode;
    address target;
    uint256 gasLimit;
    bytes data;
}

/// @notice Full EIP-8141 Frame Transaction envelope.
struct FrameTransaction {
    uint256 chainId;
    uint256 nonce;
    address sender;
    uint256 maxPriorityFeePerGas;
    uint256 maxFeePerGas;
    uint256 maxFeePerBlobGas;
    Frame[] frames;
}

/// @notice Per-frame execution receipt (EIP-8141 consensus receipt records per-frame status).
struct FrameReceipt {
    bool success;
    uint256 gasUsed;
    bytes returnData;
}

/// @notice Aggregated harness execution result for a FrameTransaction.
struct TxExecutionResult {
    bool accepted;
    uint256 totalGasUsed;
    uint256 actualFeeCharged;
    address feePayer;
    FrameReceipt[] frameReceipts;
}

/// @notice Models EIP-8141 TXPARAMLOAD and APPROVE opcodes inside the EVM harness.
interface IFrameContext {
    /// @notice Equivalent to TXPARAMLOAD(0x08): canonical frame tx signature hash
    ///         (computed with all VERIFY frame data fields zeroed/emptied).
    function txSigHash() external view returns (bytes32);

    /// @notice Equivalent to TXPARAMLOAD(0x02): transaction sender address.
    function txSender() external view returns (address);

    /// @notice Equivalent to TXPARAMLOAD(0x01): transaction nonce.
    function txNonce() external view returns (uint256);

    /// @notice Equivalent to TXPARAMLOAD(0x06): maximum gas cost (gasLimit * maxFeePerGas).
    function txMaxCost() external view returns (uint256);

    /// @notice Equivalent to TXPARAMLOAD(0x04): maxFeePerGas of active transaction.
    function txMaxFeePerGas() external view returns (uint256);

    /// @notice Equivalent to TXPARAMLOAD(0x10): index of currently executing frame.
    function currentFrameIndex() external view returns (uint256);

    /// @notice Equivalent to TXPARAMLOAD(0x09): total number of frames in active tx.
    function frameCount() external view returns (uint256);

    /// @notice Equivalent to TXPARAMLOAD(0x12, i): mode of frame i.
    function frameMode(uint256 index) external view returns (FrameMode);

    /// @notice Equivalent to TXPARAMLOAD(0x11, i): target of frame i.
    function frameTarget(uint256 index) external view returns (address);

    /// @notice Hash of frame i calldata (or empty hash if VERIFY frame).
    function frameDataHash(uint256 index) external view returns (bytes32);

    /// @notice Legacy modeled APPROVE entry point. Native EIP-8141 APPROVE is an opcode, not a call.
    ///         The harness always reverts this function: VERIFY frames run as STATICCALL and return
    ///         their approval scope as return data, which the harness applies.
    function approve(ApproveScope scope) external;
}

/// @notice Common interface for on-chain and precompile-backed post-quantum verifiers.
interface IPQVerifier {
    /// @notice Verifies a post-quantum signature over a 32-byte digest.
    /// @param digest 32-byte message hash (e.g. EIP-8141 txSigHash).
    /// @param pubKey Scheme-specific public key or key commitment bytes.
    /// @param signature Scheme-specific signature bytes.
    /// @return valid True if and only if the signature is cryptographically valid.
    function verify(
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata signature
    ) external view returns (bool valid);

    /// @notice Numeric scheme identifier.
    function schemeId() external view returns (uint8);

    /// @notice Human-readable scheme name.
    function schemeName() external view returns (string memory);
}

/// @notice Interface implemented by a Frame Paymaster sponsoring stealth frames.
interface IStealthFramePaymaster {
    /// @notice Called during a VERIFY frame (STATICCALL) to validate sponsorship.
    ///         Returns the approval scope (PAYMENT) as return data; the protocol applies APPROVE.
    function validatePaymasterFrame(
        address sponsor,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bytes calldata sponsorAuth
    ) external view returns (ApproveScope scope);
}
