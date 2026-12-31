// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ApproveScope, FrameMode, IFrameContext} from "../../src/interfaces/IEIP8141Frames.sol";

/// @title MockFrameCtx
/// @author Sirius (@siriusthemaster)
/// @notice Settable IFrameContext used to drive StealthFramePaymaster directly in fuzz and Halmos checks.
/// @dev Lets a test present arbitrary (sender, nonce, sigHash, maxCost, maxFee) tuples without building a full
///      frame transaction, and forwards postOp so msg.sender is the trusted context address.
contract MockFrameCtx is IFrameContext {
    address public sender;
    uint256 public nonce;
    bytes32 public sigHash;
    uint256 public maxCost;
    uint256 public maxFee;
    uint256 public approveCalls;

    function set(address sender_, uint256 nonce_, bytes32 sigHash_, uint256 maxCost_, uint256 maxFee_) external {
        sender = sender_;
        nonce = nonce_;
        sigHash = sigHash_;
        maxCost = maxCost_;
        maxFee = maxFee_;
    }

    function call(address target, bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call(data);
    }

    function txSigHash() external view returns (bytes32) { return sigHash; }
    function txSender() external view returns (address) { return sender; }
    function txNonce() external view returns (uint256) { return nonce; }
    function txMaxCost() external view returns (uint256) { return maxCost; }
    function txMaxFeePerGas() external view returns (uint256) { return maxFee; }
    function currentFrameIndex() external pure returns (uint256) { return 0; }
    function frameCount() external pure returns (uint256) { return 0; }
    function frameMode(uint256) external pure returns (FrameMode) { return FrameMode.VERIFY; }
    function frameTarget(uint256) external pure returns (address) { return address(0); }
    function frameDataHash(uint256) external pure returns (bytes32) { return bytes32(0); }

    function approve(ApproveScope) external {
        approveCalls++;
    }
}

/// @notice ETH sink that accepts value.
contract AcceptingSink {
    receive() external payable {}
}

/// @notice ETH sink that always rejects value.
contract RejectingSink {
    receive() external payable {
        revert("NO_ETH");
    }
}
