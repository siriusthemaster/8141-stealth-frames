// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {
    ApproveScope,
    Frame,
    FrameMode,
    FrameReceipt,
    FrameTransaction,
    IFrameContext,
    TxExecutionResult
} from "./interfaces/IEIP8141Frames.sol";

/// @title FrameExecutorHarness
/// @author Sirius (@siriusthemaster)
/// @notice Deterministic EVM execution harness simulating EIP-8141 multi-frame transactions.
/// @dev Modeled protocol rules (EIP-8141 draft ab15ef23):
///      - PROOF frames lead the frame list. A failing PROOF frame invalidates the transaction.
///      - VERIFY frames execute as STATICCALL. A VERIFY target cannot write state, emit logs, or call
///        APPROVE (an opcode natively). It returns the approval scope as a 32-byte word, and the harness
///        applies APPROVE itself.
///      - APPROVE(PAYMENT) or APPROVE(BOTH) sets the payer to the approving frame's target, increments the
///        sender nonce, and collects max_cost from the payer. After the last frame the unused part is
///        returned to the payer. There is no postOp hook.
///      - DEFAULT frames execute as ENTRY_POINT. A reverting DEFAULT or SENDER frame does not invalidate
///        the transaction.
///      - The calldata floor is applied as max(standard execution gas, floor), never added on top.
contract FrameExecutorHarness is IFrameContext {
    error InvalidChainId(uint256 expected, uint256 actual);
    error InvalidNonce(uint256 expected, uint256 actual);
    error EmptyFrames();
    error ApproveIsAnOpcode();
    error InvalidApproveScope();
    error OnlySenderCanApproveExecution();
    error OnlyFrameTargetCanApprovePayment();
    error ExecutionAlreadyApproved();
    error PaymentAlreadyApproved();
    error ExecutionNotApproved();
    error PaymentNotApproved();
    error VerifyFrameFailed(uint256 frameIndex, bytes reason);
    error ProofFrameFailed(uint256 frameIndex, bytes reason);
    error ProofFrameNotLeading(uint256 frameIndex);
    error PayerCannotCoverMaxCost(address payer, uint256 balance, uint256 maxCost);
    error ReentrancyBlocked();
    error ZeroAddress();

    event FrameTransactionExecuted(
        bytes32 indexed sigHash,
        address indexed sender,
        uint256 indexed nonce,
        address feePayer,
        uint256 totalGasUsed,
        uint256 actualFeeCharged
    );

    /// @notice Harness intrinsic cost kept from the original model (not the draft's 9,000 + 475 per frame).
    uint256 public constant INTRINSIC_FRAME_TX_GAS = 15_000;

    /// @notice EIP-8141 public mempool limit on the declared execution gas of the validation prefix.
    uint256 public constant MAX_VERIFY_GAS = 100_000;

    /// @notice Draft EIP-8141 floor rate: 64 gas per encoded byte of every frame (EIP-7976).
    uint256 public constant DRAFT_FLOOR_GAS_PER_BYTE = 64;

    address payable public immutable feeRecipient;

    mapping(address => uint256) public nonces;

    bool private _executing;
    bytes32 private _sigHash;
    address private _sender;
    uint256 private _nonce;
    uint256 private _maxFeePerGas;
    uint256 private _maxCost;
    uint256 private _currentFrameIdx;
    uint256 private _frameCount;
    bool private _executionApproved;
    bool private _paymentApproved;
    address private _feePayer;
    uint256 private _collected;

    mapping(uint256 => FrameMode) private _frameModes;
    mapping(uint256 => address) private _frameTargets;
    mapping(uint256 => bytes32) private _frameDataHashes;

    constructor(address payable feeRecipient_) {
        if (feeRecipient_ == address(0)) revert ZeroAddress();
        feeRecipient = feeRecipient_;
    }

    /// @notice Computes canonical EIP-8141 signature hash over a FrameTransaction.
    /// @dev Per EIP-8141, all VERIFY frames have their data replaced with empty bytes
    ///      so validation signatures never commit to themselves. The harness uses keccak256 rather
    ///      than the draft's SHAKE256. For PROOF frames it commits to the data length instead of the
    ///      proof bytes, a simplified model of proof elision.
    function computeSigHash(FrameTransaction memory txn) public pure returns (bytes32) {
        bytes32[] memory frameHashes = new bytes32[](txn.frames.length);
        for (uint256 i = 0; i < txn.frames.length; ) {
            Frame memory f = txn.frames[i];
            bytes32 dataHash;
            if (f.mode == FrameMode.VERIFY) {
                dataHash = keccak256("");
            } else if (f.mode == FrameMode.PROOF) {
                // Modeled proof elision: commit to the proof length, not the proof bytes.
                dataHash = keccak256(abi.encode(f.data.length));
            } else {
                dataHash = keccak256(f.data);
            }
            frameHashes[i] = keccak256(
                abi.encode(uint8(f.mode), f.target, f.gasLimit, dataHash)
            );
            unchecked {
                ++i;
            }
        }
        return keccak256(
            abi.encode(
                bytes1(0x06),
                txn.chainId,
                txn.nonce,
                txn.sender,
                txn.maxPriorityFeePerGas,
                txn.maxFeePerGas,
                txn.maxFeePerBlobGas,
                keccak256(abi.encodePacked(frameHashes))
            )
        );
    }

    /// @notice Counts zero and non-zero bytes across all frame data fields.
    function countCalldataBytes(FrameTransaction memory txn)
        public
        pure
        returns (uint256 zeroBytes, uint256 nonZeroBytes)
    {
        for (uint256 i = 0; i < txn.frames.length; ) {
            bytes memory d = txn.frames[i].data;
            for (uint256 j = 0; j < d.length; ) {
                if (d[j] == 0x00) {
                    unchecked {
                        ++zeroBytes;
                    }
                } else {
                    unchecked {
                        ++nonZeroBytes;
                    }
                }
                unchecked {
                    ++j;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Standard calldata cost of all frame data: 4 gas per zero byte, 16 per non-zero byte.
    function computeStandardCalldataGas(FrameTransaction memory txn) public pure returns (uint256) {
        (uint256 z, uint256 nz) = countCalldataBytes(txn);
        return z * 4 + nz * 16;
    }

    /// @notice EIP-7623 style floor over frame data: 10 gas per zero byte, 40 per non-zero byte.
    function computeCalldataFloorGas(FrameTransaction memory txn) public pure returns (uint256) {
        (uint256 z, uint256 nz) = countCalldataBytes(txn);
        return z * 10 + nz * 40;
    }

    /// @notice Legacy helper: max(standard calldata cost, EIP-7623 floor) of the frame data.
    /// @dev Kept for vector parity. This is a calldata component, not a transaction total.
    function computeCalldataGas(FrameTransaction memory txn) public pure returns (uint256 gasCost) {
        uint256 standard = computeStandardCalldataGas(txn);
        uint256 floorCost = computeCalldataFloorGas(txn);
        return floorCost > standard ? floorCost : standard;
    }

    /// @notice EIP-7623 style transaction gas: intrinsic + max(standard calldata + execution, floor).
    function applyCalldataFloor(FrameTransaction memory txn, uint256 executionGas) public pure returns (uint256) {
        uint256 standardSide = computeStandardCalldataGas(txn) + executionGas;
        uint256 floor = computeCalldataFloorGas(txn);
        return INTRINSIC_FRAME_TX_GAS + (standardSide > floor ? standardSide : floor);
    }

    /// @notice Draft EIP-8141 floor estimate: 9,000 + 64 * (sum of frame data bytes + 24 envelope bytes per frame).
    /// @dev Approximation of 9,000 + 64 * len(rlp(frame)) per frame. The 24 bytes per frame stand for the
    ///      frame list fields outside data (mode, flags, target, limits, value and RLP prefixes). Outer
    ///      transaction fields are not counted. Protocol-verifier proof discounts are not modeled.
    function estimateDraftFloorGas(FrameTransaction memory txn) public pure returns (uint256) {
        (uint256 z, uint256 nz) = countCalldataBytes(txn);
        return 9_000 + DRAFT_FLOOR_GAS_PER_BYTE * (z + nz + 24 * txn.frames.length);
    }

    /// @notice Worst-case cost collected from the payer on payment approval.
    function maxCostOf(FrameTransaction memory txn) public pure returns (uint256) {
        uint256 totalGasLimit = INTRINSIC_FRAME_TX_GAS + computeCalldataGas(txn);
        for (uint256 i = 0; i < txn.frames.length; ) {
            totalGasLimit += txn.frames[i].gasLimit;
            unchecked {
                ++i;
            }
        }
        return totalGasLimit * txn.maxFeePerGas;
    }

    // Reentrancy: executeFrameTx sets _executing before any external call and clears it only at the end,
    // and every revert path clears it as well. A payer or fee recipient that calls back cannot start a
    // second frame transaction. The writes reported after the settlement transfers are transient cleanup.
    /// @notice Executes a FrameTransaction end-to-end.
    /// @param txn The frame transaction.
    /// @param paymasterSponsor Ignored. Kept so existing callers compile. EIP-8141 has no postOp hook,
    ///        so the harness never calls back into the payer for settlement.
    // slither-disable-next-line reentrancy-eth
    function executeFrameTx(
        FrameTransaction calldata txn,
        address paymasterSponsor
    ) external returns (TxExecutionResult memory res) {
        if (_executing) revert ReentrancyBlocked();
        if (txn.chainId != block.chainid) revert InvalidChainId(block.chainid, txn.chainId);
        if (txn.nonce != nonces[txn.sender]) revert InvalidNonce(nonces[txn.sender], txn.nonce);
        if (txn.frames.length == 0) revert EmptyFrames();

        _executing = true;

        bytes32 sigHash = computeSigHash(txn);
        _sigHash = sigHash;
        _sender = txn.sender;
        _nonce = txn.nonce;
        _maxFeePerGas = txn.maxFeePerGas;
        _maxCost = maxCostOf(txn);
        _frameCount = txn.frames.length;
        _executionApproved = false;
        _paymentApproved = false;
        _feePayer = address(0);
        _collected = 0;

        bool seenNonProof = false;
        for (uint256 i = 0; i < txn.frames.length; ) {
            if (txn.frames[i].mode == FrameMode.PROOF) {
                if (seenNonProof) revert ProofFrameNotLeading(i);
            } else {
                seenNonProof = true;
            }
            _frameModes[i] = txn.frames[i].mode;
            _frameTargets[i] = txn.frames[i].target;
            _frameDataHashes[i] = txn.frames[i].mode == FrameMode.VERIFY
                ? keccak256("")
                : keccak256(txn.frames[i].data);
            unchecked {
                ++i;
            }
        }

        FrameReceipt[] memory receipts = new FrameReceipt[](txn.frames.length);
        uint256 executionGas = 0;

        for (uint256 i = 0; i < txn.frames.length; ) {
            _currentFrameIdx = i;
            Frame calldata f = txn.frames[i];

            if (f.mode == FrameMode.SENDER) {
                if (!_executionApproved) revert ExecutionNotApproved();
                if (!_paymentApproved) revert PaymentNotApproved();
            }

            bool ok;
            bytes memory ret;
            uint256 used;
            if (f.mode == FrameMode.VERIFY) {
                uint256 gasBefore = gasleft();
                (ok, ret) = _boundedStaticCall(f.target, f.gasLimit, f.data, 1024);
                uint256 gasAfter = gasleft();
                used = gasBefore > gasAfter ? gasBefore - gasAfter : 0;
                receipts[i] = FrameReceipt({success: ok, gasUsed: used, returnData: ret});
                if (!ok) {
                    _clearTransient(txn.frames.length);
                    revert VerifyFrameFailed(i, ret);
                }
                _applyApproval(ret, f.target);
            } else {
                uint256 gasBefore = gasleft();
                (ok, ret) = _boundedCall(f.target, f.gasLimit, f.data, 1024);
                uint256 gasAfter = gasleft();
                used = gasBefore > gasAfter ? gasBefore - gasAfter : 0;
                if (f.mode == FrameMode.PROOF) {
                    // Draft: a proof frame is charged its full execution limit.
                    used = f.gasLimit;
                    receipts[i] = FrameReceipt({success: ok, gasUsed: used, returnData: ret});
                    if (!ok) {
                        _clearTransient(txn.frames.length);
                        revert ProofFrameFailed(i, ret);
                    }
                } else {
                    receipts[i] = FrameReceipt({success: ok, gasUsed: used, returnData: ret});
                }
            }
            executionGas += used;

            unchecked {
                ++i;
            }
        }

        if (!_executionApproved) {
            _clearTransient(txn.frames.length);
            revert ExecutionNotApproved();
        }
        if (!_paymentApproved) {
            _clearTransient(txn.frames.length);
            revert PaymentNotApproved();
        }

        uint256 totalGas = applyCalldataFloor(txn, executionGas);
        uint256 actualFee = totalGas * txn.maxFeePerGas;
        if (actualFee > _collected) {
            actualFee = _collected;
        }
        uint256 refund = _collected - actualFee;
        address payer = _feePayer;

        if (refund > 0) {
            (bool rok, ) = payable(payer).call{value: refund}("");
            if (!rok) revert PayerCannotCoverMaxCost(payer, refund, _collected);
        }
        if (actualFee > 0) {
            (bool fok, ) = feeRecipient.call{value: actualFee}("");
            if (!fok) revert PayerCannotCoverMaxCost(feeRecipient, actualFee, _collected);
        }

        res = TxExecutionResult({
            accepted: true,
            totalGasUsed: totalGas,
            actualFeeCharged: actualFee,
            feePayer: payer,
            frameReceipts: receipts
        });

        emit FrameTransactionExecuted(sigHash, txn.sender, txn.nonce, payer, totalGas, actualFee);

        _clearTransient(txn.frames.length);
    }

    /// @dev Applies the approval scope returned by a VERIFY frame, modeling the APPROVE opcode.
    function _applyApproval(bytes memory ret, address target) internal {
        if (ret.length != 32) {
            _clearTransient(_frameCount);
            revert InvalidApproveScope();
        }
        uint256 raw = abi.decode(ret, (uint256));
        if (raw == 0 || raw > 3) {
            _clearTransient(_frameCount);
            revert InvalidApproveScope();
        }
        ApproveScope scope = ApproveScope(raw);

        if (scope == ApproveScope.EXECUTION || scope == ApproveScope.BOTH) {
            if (target != _sender) {
                _clearTransient(_frameCount);
                revert OnlySenderCanApproveExecution();
            }
            if (_executionApproved) {
                _clearTransient(_frameCount);
                revert ExecutionAlreadyApproved();
            }
            _executionApproved = true;
        }
        if (scope == ApproveScope.PAYMENT) {
            if (_paymentApproved) {
                _clearTransient(_frameCount);
                revert PaymentAlreadyApproved();
            }
            if (!_executionApproved) {
                _clearTransient(_frameCount);
                revert ExecutionNotApproved();
            }
        }
        if (scope == ApproveScope.PAYMENT || scope == ApproveScope.BOTH) {
            if (scope == ApproveScope.BOTH && _paymentApproved) {
                _clearTransient(_frameCount);
                revert PaymentAlreadyApproved();
            }
            _paymentApproved = true;
            _feePayer = target;
            _collectMaxCost(target);
            nonces[_sender] = _nonce + 1;
        }
    }

    /// @dev Collects max_cost from the payer, as APPROVE(PAYMENT) does natively.
    function _collectMaxCost(address payer) internal {
        uint256 maxCost = _maxCost;
        if (payer.balance < maxCost) {
            _clearTransient(_frameCount);
            revert PayerCannotCoverMaxCost(payer, payer.balance, maxCost);
        }
        // Modeled collection: the payer contract exposes payMaxCost, restricted to this harness, and
        // transfers max_cost here. The call happens after the VERIFY frame returns, never inside it.
        (bool ok, ) = payer.call(abi.encodeWithSignature("payMaxCost(address,uint256)", address(this), maxCost));
        if (!ok) {
            (ok, ) = payer.call(abi.encodeWithSignature("payFrameFee(address,uint256)", address(this), maxCost));
        }
        if (!ok) {
            _clearTransient(_frameCount);
            revert PayerCannotCoverMaxCost(payer, payer.balance, maxCost);
        }
        _collected = maxCost;
    }

    /// @notice Legacy modeled APPROVE entry point. Always reverts: APPROVE is an opcode, and a VERIFY
    ///         frame runs as STATICCALL, so it returns its scope instead of calling the harness.
    function approve(ApproveScope) external pure override {
        revert ApproveIsAnOpcode();
    }

    function txSigHash() external view override returns (bytes32) {
        return _sigHash;
    }

    function txSender() external view override returns (address) {
        return _sender;
    }

    function txNonce() external view override returns (uint256) {
        return _nonce;
    }

    function txMaxCost() external view override returns (uint256) {
        return _maxCost;
    }

    function txMaxFeePerGas() external view override returns (uint256) {
        return _maxFeePerGas;
    }

    function currentFrameIndex() external view override returns (uint256) {
        return _currentFrameIdx;
    }

    function frameCount() external view override returns (uint256) {
        return _frameCount;
    }

    function frameMode(uint256 index) external view override returns (FrameMode) {
        return _frameModes[index];
    }

    function frameTarget(uint256 index) external view override returns (address) {
        return _frameTargets[index];
    }

    function frameDataHash(uint256 index) external view override returns (bytes32) {
        return _frameDataHashes[index];
    }

    receive() external payable {}

    function _boundedCall(
        address target,
        uint256 gasLimit,
        bytes calldata data,
        uint256 maxCopy
    ) internal returns (bool ok, bytes memory ret) {
        bytes memory callData = data;
        assembly {
            ok := call(gasLimit, target, 0, add(callData, 32), mload(callData), 0, 0)
            let toCopy := returndatasize()
            if gt(toCopy, maxCopy) {
                toCopy := maxCopy
            }
            ret := mload(0x40)
            mstore(ret, toCopy)
            returndatacopy(add(ret, 32), 0, toCopy)
            mstore(0x40, add(add(ret, 32), and(add(toCopy, 31), not(31))))
        }
    }

    /// @dev STATICCALL with bounded return-data copy, modeling VERIFY frame execution.
    function _boundedStaticCall(
        address target,
        uint256 gasLimit,
        bytes calldata data,
        uint256 maxCopy
    ) internal view returns (bool ok, bytes memory ret) {
        bytes memory callData = data;
        assembly {
            ok := staticcall(gasLimit, target, add(callData, 32), mload(callData), 0, 0)
            let toCopy := returndatasize()
            if gt(toCopy, maxCopy) {
                toCopy := maxCopy
            }
            ret := mload(0x40)
            mstore(ret, toCopy)
            returndatacopy(add(ret, 32), 0, toCopy)
            mstore(0x40, add(add(ret, 32), and(add(toCopy, 31), not(31))))
        }
    }

    function _clearTransient(uint256 count) internal {
        for (uint256 i = 0; i < count; ) {
            delete _frameModes[i];
            delete _frameTargets[i];
            delete _frameDataHashes[i];
            unchecked {
                ++i;
            }
        }
        _sigHash = bytes32(0);
        _sender = address(0);
        _nonce = 0;
        _maxFeePerGas = 0;
        _maxCost = 0;
        _currentFrameIdx = 0;
        _frameCount = 0;
        _executionApproved = false;
        _paymentApproved = false;
        _feePayer = address(0);
        _collected = 0;
        _executing = false;
    }
}
