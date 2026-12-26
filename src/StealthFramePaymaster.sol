// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ApproveScope, IFrameContext, IStealthFramePaymaster} from "./interfaces/IEIP8141Frames.sol";

/// @title StealthFramePaymaster
/// @author Sirius (@siriusthemaster)
/// @notice Native EIP-8141 Frame Paymaster sponsoring VERIFY + SENDER frames for zero-ETH stealth addresses.
/// @dev Enforces:
///      1. Strict replay protection keyed by (chainId, sender, nonce) and frameCommitmentHash.
///      2. Per-transaction gas ceiling and maxFeePerGas ceiling.
///      3. Strict sponsor deposit / lock / settle accounting:
///         address(this).balance == totalAvailable + totalLocked at all times outside active fee transfer.
///      4. Clean postOp refund of unused maxCost even if the SENDER frame reverts.
contract StealthFramePaymaster is IStealthFramePaymaster {
    error OnlyFrameExecutor();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientAvailableBalance(uint256 available, uint256 required);
    error SponsorshipExpired(uint256 validUntil, uint256 currentTime);
    error GasCeilingExceeded(uint256 txMaxCost, uint256 allowedMaxCost);
    error MaxFeePerGasExceeded(uint256 txMaxFee, uint256 ceiling);
    error CommitmentAlreadyUsed(bytes32 commitment);
    error ReplayDetected(address sender, uint256 nonce);
    error InvalidSponsorAuth();
    error NoActiveLock();
    error FeeTransferFailed();
    error WithdrawFailed();

    event Deposited(address indexed sponsor, uint256 amount, uint256 newAvailable);
    event Withdrawn(address indexed sponsor, address indexed to, uint256 amount, uint256 newAvailable);
    event SponsorPolicyUpdated(address indexed sponsor, uint256 maxGasPerTx, uint256 maxFeePerGasCeiling);
    event SponsorshipLocked(
        address indexed sponsor,
        address indexed sender,
        uint256 indexed nonce,
        bytes32 frameCommitment,
        uint256 lockedMaxCost
    );
    event SponsorshipSettled(
        address indexed sponsor,
        bytes32 indexed frameCommitment,
        uint256 actualCost,
        uint256 refunded,
        bool senderSucceeded
    );

    struct SponsorPolicy {
        uint256 maxGasPerTx;
        uint256 maxFeePerGasCeiling;
        bool requireAuthHash;
        bytes32 authSecretCommitment;
    }

    struct ActiveLock {
        address sponsor;
        bytes32 frameCommitment;
        uint256 lockedAmount;
    }

    IFrameContext public immutable frameExecutor;
    address payable public immutable feeRecipient;

    uint256 public constant DEFAULT_MAX_GAS_PER_TX = 2_000_000;
    uint256 public constant DEFAULT_MAX_FEE_PER_GAS = 500 gwei;

    mapping(address => uint256) public availableBalance;
    mapping(address => uint256) public lockedBalance;
    mapping(address => SponsorPolicy) public sponsorPolicies;

    mapping(bytes32 => bool) public usedCommitments;
    mapping(address => mapping(uint256 => bool)) public usedSenderNonces;

    uint256 public totalAvailable;
    uint256 public totalLocked;
    uint256 public totalFeesPaid;

    ActiveLock private _activeLock;

    modifier onlyFrameExecutor() {
        if (msg.sender != address(frameExecutor)) revert OnlyFrameExecutor();
        _;
    }

    constructor(address frameExecutor_, address payable feeRecipient_) {
        if (frameExecutor_ == address(0) || feeRecipient_ == address(0)) revert ZeroAddress();
        frameExecutor = IFrameContext(frameExecutor_);
        feeRecipient = feeRecipient_;
    }

    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        availableBalance[msg.sender] += msg.value;
        totalAvailable += msg.value;
        emit Deposited(msg.sender, msg.value, availableBalance[msg.sender]);
    }

    function depositFor(address sponsor) external payable {
        if (sponsor == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroAmount();
        availableBalance[sponsor] += msg.value;
        totalAvailable += msg.value;
        emit Deposited(sponsor, msg.value, availableBalance[sponsor]);
    }

    function withdraw(address payable to, uint256 amount) external {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 avail = availableBalance[msg.sender];
        if (avail < amount) revert InsufficientAvailableBalance(avail, amount);

        availableBalance[msg.sender] = avail - amount;
        totalAvailable -= amount;

        emit Withdrawn(msg.sender, to, amount, availableBalance[msg.sender]);

        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert WithdrawFailed();
    }

    function setSponsorPolicy(
        uint256 maxGasPerTx,
        uint256 maxFeePerGasCeiling,
        bool requireAuthHash,
        bytes32 authSecretCommitment
    ) external {
        sponsorPolicies[msg.sender] = SponsorPolicy({
            maxGasPerTx: maxGasPerTx,
            maxFeePerGasCeiling: maxFeePerGasCeiling,
            requireAuthHash: requireAuthHash,
            authSecretCommitment: authSecretCommitment
        });
        emit SponsorPolicyUpdated(msg.sender, maxGasPerTx, maxFeePerGasCeiling);
    }

    function computeFrameCommitment(
        uint256 chainId_,
        address sender_,
        uint256 nonce_,
        bytes32 sigHash_
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(chainId_, sender_, nonce_, sigHash_));
    }

    /// @inheritdoc IStealthFramePaymaster
    function validatePaymasterFrame(
        address sponsor,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bytes calldata sponsorAuth
    ) external override onlyFrameExecutor {
        if (sponsor == address(0)) revert ZeroAddress();
        if (validUntil != 0 && block.timestamp > validUntil) {
            revert SponsorshipExpired(validUntil, block.timestamp);
        }

        address sender = frameExecutor.txSender();
        uint256 nonce = frameExecutor.txNonce();
        bytes32 sigHash = frameExecutor.txSigHash();
        uint256 txMaxCost = frameExecutor.txMaxCost();
        uint256 txMaxFee = frameExecutor.txMaxFeePerGas();

        if (usedSenderNonces[sender][nonce]) revert ReplayDetected(sender, nonce);
        bytes32 commitment = computeFrameCommitment(block.chainid, sender, nonce, sigHash);
        if (usedCommitments[commitment]) revert CommitmentAlreadyUsed(commitment);

        _checkSponsorPolicy(sponsor, commitment, validUntil, maxSponsorGas, txMaxCost, txMaxFee, sponsorAuth);

        uint256 avail = availableBalance[sponsor];
        if (avail < txMaxCost) {
            revert InsufficientAvailableBalance(avail, txMaxCost);
        }

        availableBalance[sponsor] = avail - txMaxCost;
        lockedBalance[sponsor] += txMaxCost;
        totalAvailable -= txMaxCost;
        totalLocked += txMaxCost;

        usedCommitments[commitment] = true;
        usedSenderNonces[sender][nonce] = true;

        _activeLock = ActiveLock({
            sponsor: sponsor,
            frameCommitment: commitment,
            lockedAmount: txMaxCost
        });

        emit SponsorshipLocked(sponsor, sender, nonce, commitment, txMaxCost);

        frameExecutor.approve(ApproveScope.PAYMENT);
    }

    function _checkSponsorPolicy(
        address sponsor,
        bytes32 commitment,
        uint256 validUntil,
        uint256 maxSponsorGas,
        uint256 txMaxCost,
        uint256 txMaxFee,
        bytes calldata sponsorAuth
    ) internal view {
        SponsorPolicy memory policy = sponsorPolicies[sponsor];
        uint256 gasLimitCap = policy.maxGasPerTx == 0 ? DEFAULT_MAX_GAS_PER_TX : policy.maxGasPerTx;
        uint256 feeCap = policy.maxFeePerGasCeiling == 0 ? DEFAULT_MAX_FEE_PER_GAS : policy.maxFeePerGasCeiling;

        if (maxSponsorGas < gasLimitCap && maxSponsorGas != 0) {
            gasLimitCap = maxSponsorGas;
        }
        if (txMaxFee > feeCap) {
            revert MaxFeePerGasExceeded(txMaxFee, feeCap);
        }
        uint256 allowedMaxCost = gasLimitCap * txMaxFee;
        if (txMaxCost > allowedMaxCost) {
            revert GasCeilingExceeded(txMaxCost, allowedMaxCost);
        }

        if (policy.requireAuthHash) {
            if (sponsorAuth.length != 32) revert InvalidSponsorAuth();
            bytes32 presented = abi.decode(sponsorAuth, (bytes32));
            bytes32 expected = keccak256(
                abi.encode(policy.authSecretCommitment, commitment, validUntil, maxSponsorGas)
            );
            if (presented != expected) revert InvalidSponsorAuth();
        }
    }

    /// @inheritdoc IStealthFramePaymaster
    function postOp(
        address sponsor,
        uint256 actualGasCost,
        bool senderSucceeded
    ) external override onlyFrameExecutor {
        ActiveLock memory lock = _activeLock;
        if (lock.lockedAmount == 0 || lock.sponsor != sponsor) revert NoActiveLock();

        delete _activeLock;

        uint256 charged = actualGasCost > lock.lockedAmount ? lock.lockedAmount : actualGasCost;
        uint256 refunded = lock.lockedAmount - charged;

        lockedBalance[sponsor] -= lock.lockedAmount;
        totalLocked -= lock.lockedAmount;

        if (refunded > 0) {
            availableBalance[sponsor] += refunded;
            totalAvailable += refunded;
        }

        if (charged > 0) {
            totalFeesPaid += charged;
        }

        emit SponsorshipSettled(sponsor, lock.frameCommitment, charged, refunded, senderSucceeded);

        if (charged > 0) {
            (bool ok, ) = feeRecipient.call{value: charged}("");
            if (!ok) revert FeeTransferFailed();
        }
    }
}
