// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title UnmodifiedPrivacyPoolModel
/// @author Sirius (@siriusthemaster)
/// @notice Minimal model of an unmodified Privacy Pool style withdrawal used as the gas source of a
///         4-frame EIP-8141 transaction: PROOF -> DEFAULT withdraw max_fee -> VERIFY -> SENDER.
/// @dev The pool pays ETH to a recipient named in the withdrawal and records the nullifier. It has no
///      knowledge of frame transactions, sponsors, or paymasters. The innocence check is a modeled
///      association-set membership check (Merkle root match), not a Groth16 or STARK verifier.
///      A withdrawal that reverts (bad proof, spent nullifier, wrong amount) leaves the note unspent.
contract UnmodifiedPrivacyPoolModel {
    error InvalidInnocenceProof();
    error NullifierAlreadySpent(bytes32 nullifier);
    error InsufficientPoolBalance();
    error TransferFailed();
    error ZeroAddress();

    event Withdrawn(bytes32 indexed nullifier, address indexed recipient, uint256 amount);

    bytes32 public immutable associationRoot;
    mapping(bytes32 => bool) public nullifiers;

    constructor(bytes32 associationRoot_) payable {
        associationRoot = associationRoot_;
    }

    /// @notice Withdraws `amount` to `recipient` if the note proof is valid and the nullifier is unused.
    /// @param nullifier Nullifier of the note being spent.
    /// @param recipient Address that receives the ETH (the stealth account in the 4-frame layout).
    /// @param amount ETH amount, sized to cover the transaction max_cost.
    /// @param innocenceRoot Association-set root the proof claims membership in.
    function sweepWithInnocenceProof(
        bytes32 nullifier,
        address payable recipient,
        uint256 amount,
        bytes32 innocenceRoot
    ) external {
        if (recipient == address(0)) revert ZeroAddress();
        if (innocenceRoot != associationRoot) revert InvalidInnocenceProof();
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);
        if (address(this).balance < amount) revert InsufficientPoolBalance();

        nullifiers[nullifier] = true;
        emit Withdrawn(nullifier, recipient, amount);

        // The withdrawal recipient is chosen by the withdrawer, as in an unmodified pool withdrawal.
        // slither-disable-next-line arbitrary-send-eth
        (bool ok, ) = recipient.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
