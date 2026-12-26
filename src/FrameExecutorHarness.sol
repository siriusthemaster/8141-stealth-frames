// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {
    ApproveScope,
    Frame,
    FrameMode,
    FrameReceipt,
    FrameTransaction,
    IFrameContext,
    IStealthFramePaymaster,
    TxExecutionResult
} from "./interfaces/IEIP8141Frames.sol";
import {PQStealthAccount} from "./PQStealthAccount.sol";

/// @title FrameExecutorHarness
/// @author Sirius (@siriusthemaster)
/// @notice Deterministic EVM execution harness simulating EIP-8141 multi-frame transactions:
///         VERIFY -> PAYMASTER (VERIFY) -> SENDER -> POST_OP.
contract FrameExecutorHarness is IFrameContext {
    error InvalidChainId(uint256 expected, uint256 actual);
    error InvalidNonce(uint256 expected, uint256 actual);
    error EmptyFrames();
    error ApproveOnlyInVerifyFrame();
    error InvalidApproveScope();
    error OnlySenderCanApproveExecution();
    error OnlyFrameTargetCanApprovePayment();
    error ExecutionAlreadyApproved();
    error PaymentAlreadyApproved();
    error ExecutionNotApproved();
    error PaymentNotApproved();
    error VerifyFrameFailed(uint256 frameIndex, bytes reason);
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

    uint256 public constant INTRINSIC_FRAME_TX_GAS = 15_000;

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

    mapping(uint256 => FrameMode) private _frameModes;
    mapping(uint256 => address) private _frameTargets;
    mapping(uint256 => bytes32) private _frameDataHashes;

    constructor(address payable feeRecipient_) {
        if (feeRecipient_ == address(0)) revert ZeroAddress();
        feeRecipient = feeRecipient_;
    }

    /// @notice Computes canonical EIP-8141 signature hash over a FrameTransaction.
    /// @dev Per EIP-8141, all VERIFY frames have their data replaced with empty bytes
    ///      so validation signatures never commit to themselves.
    function computeSigHash(FrameTransaction memory txn) public pure returns (bytes32) {
        bytes32[] memory frameHashes = new bytes32[](txn.frames.length);
        for (uint256 i = 0; i < txn.frames.length; ) {
            Frame memory f = txn.frames[i];
            bytes32 dataHash = f.mode == FrameMode.VERIFY ? keccak256("") : keccak256(f.data);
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

    /// @notice Computes EIP-8141 calldata floor gas (modeling EIP-7623 / EIP-8141 calldata tokens).
    function computeCalldataGas(FrameTransaction memory txn) public pure returns (uint256 gasCost) {
        uint256 zeroBytes = 0;
        uint256 nonZeroBytes = 0;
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
        uint256 standard = zeroBytes * 4 + nonZeroBytes * 16;
        uint256 floorCost = zeroBytes * 10 + nonZeroBytes * 40;
        return floorCost > standard ? floorCost : standard;
    }

    /// @notice Executes a FrameTransaction end-to-end with optional paymaster postOp sponsor address.
    function executeFrameTx(
        FrameTransaction calldata txn,
        address paymasterSponsor
    ) external returns (TxExecutionResult memory res) {
        if (_executing) revert ReentrancyBlocked();
        if (txn.chainId != block.chainid) revert InvalidChainId(block.chainid, txn.chainId);
        if (txn.nonce != nonces[txn.sender]) revert InvalidNonce(nonces[txn.sender], txn.nonce);
        if (txn.frames.length == 0) revert EmptyFrames();

        _executing = true;

        uint256 totalGasLimit = INTRINSIC_FRAME_TX_GAS + computeCalldataGas(txn);
        for (uint256 i = 0; i < txn.frames.length; ) {
            totalGasLimit += txn.frames[i].gasLimit;
            unchecked {
                ++i;
            }
        }

        bytes32 sigHash = computeSigHash(txn);
        _sigHash = sigHash;
        _sender = txn.sender;
        _nonce = txn.nonce;
        _maxFeePerGas = txn.maxFeePerGas;
        _maxCost = totalGasLimit * txn.maxFeePerGas;
        _frameCount = txn.frames.length;
        _executionApproved = false;
        _paymentApproved = false;
        _feePayer = address(0);

        for (uint256 i = 0; i < txn.frames.length; ) {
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
        uint256 cumulativeGas = INTRINSIC_FRAME_TX_GAS + computeCalldataGas(txn);
        bool anySenderFailed = false;

        for (uint256 i = 0; i < txn.frames.length; ) {
            _currentFrameIdx = i;
            Frame calldata f = txn.frames[i];

            if (f.mode == FrameMode.SENDER) {
                if (!_executionApproved) revert ExecutionNotApproved();
                if (!_paymentApproved) revert PaymentNotApproved();
            }

            uint256 gasBefore = gasleft();
            (bool ok, bytes memory ret) = _boundedCall(f.target, f.gasLimit, f.data, 1024);
            uint256 gasAfter = gasleft();
            uint256 used = gasBefore > gasAfter ? gasBefore - gasAfter : 0;
            cumulativeGas += used;

            receipts[i] = FrameReceipt({success: ok, gasUsed: used, returnData: ret});

            if (f.mode == FrameMode.VERIFY && !ok) {
                _clearTransient(txn.frames.length);
                revert VerifyFrameFailed(i, ret);
            }

            if (f.mode == FrameMode.SENDER && !ok) {
                anySenderFailed = true;
            }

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

        nonces[txn.sender] = txn.nonce + 1;

        uint256 actualFee = cumulativeGas * txn.maxFeePerGas;
        if (actualFee > _maxCost) {
            actualFee = _maxCost;
        }

        address feePayerAddr = _feePayer;

        if (feePayerAddr == txn.sender) {
            if (actualFee > 0) {
                PQStealthAccount(payable(txn.sender)).payFrameFee(feeRecipient, actualFee);
            }
        } else {
            IStealthFramePaymaster(feePayerAddr).postOp(
                paymasterSponsor,
                actualFee,
                !anySenderFailed
            );
        }

        res = TxExecutionResult({
            accepted: true,
            totalGasUsed: cumulativeGas,
            actualFeeCharged: actualFee,
            feePayer: feePayerAddr,
            frameReceipts: receipts
        });

        emit FrameTransactionExecuted(
            sigHash,
            txn.sender,
            txn.nonce,
            feePayerAddr,
            cumulativeGas,
            actualFee
        );

        _clearTransient(txn.frames.length);
    }

    /// @inheritdoc IFrameContext
    function approve(ApproveScope scope) external override {
        if (!_executing) revert ApproveOnlyInVerifyFrame();
        if (_frameModes[_currentFrameIdx] != FrameMode.VERIFY) revert ApproveOnlyInVerifyFrame();
        if (scope == ApproveScope.NONE) revert InvalidApproveScope();

        address activeTarget = _frameTargets[_currentFrameIdx];

        if (scope == ApproveScope.EXECUTION) {
            if (msg.sender != _sender || activeTarget != _sender) revert OnlySenderCanApproveExecution();
            if (_executionApproved) revert ExecutionAlreadyApproved();
            _executionApproved = true;
        } else if (scope == ApproveScope.PAYMENT) {
            if (msg.sender != activeTarget) revert OnlyFrameTargetCanApprovePayment();
            if (_paymentApproved) revert PaymentAlreadyApproved();
            _paymentApproved = true;
            _feePayer = msg.sender;
        } else if (scope == ApproveScope.BOTH) {
            if (msg.sender != _sender || activeTarget != _sender) revert OnlySenderCanApproveExecution();
            if (_executionApproved) revert ExecutionAlreadyApproved();
            if (_paymentApproved) revert PaymentAlreadyApproved();
            _executionApproved = true;
            _paymentApproved = true;
            _feePayer = _sender;
        }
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

    /// @dev Executes an external call with bounded return-data copy to mitigate return-bomb DoS.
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
        _executing = false;
    }
}
