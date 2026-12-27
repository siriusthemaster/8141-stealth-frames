// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ApproveScope, FrameMode, IFrameContext, IStealthFramePaymaster} from "./interfaces/IEIP8141Frames.sol";

/// @title StealthFramePaymaster
/// @author Sirius (@siriusthemaster)
/// @notice EIP-8141 frame paymaster that sponsors stealth frame transactions from sponsor deposits.
/// @dev VERIFY safety (issue #5): validatePaymasterFrame is `view`. It writes no storage, emits no logs,
///      keeps no replay maps and takes no lock. Replay is prevented by the sender nonce, which the protocol
///      increments when payment is approved. The protocol collects max_cost from this contract (the payer)
///      on APPROVE(PAYMENT) and returns the unused part after the last frame.
///
///      Sponsor authorization (issue #3): the sponsor registers an ECDSA signer. Sponsorship is accepted only
///      with that signer's signature over the transaction sigHash, the sponsor, validUntil and maxSponsorGas.
///      A hash of public stored values cannot authorize anything.
///
///      Per-sponsor settlement (issue #4): EIP-8141 has no postOp hook and does not tell the payer the actual
///      cost. Exact per-sponsor settlement is therefore not guaranteed by the protocol. This contract offers
///      an optional trailing DEFAULT frame, noteSponsor(sponsor), plus a permissionless reconcile() that
///      attributes the balance delta to that sponsor after the transaction. If the trailing frame is absent
///      or reverts, the fee stays unattributed (unattributedFees) and is socialized across deposits pro rata
///      at the next reconcile. A design with guaranteed per-sponsor settlement needs protocol support, for
///      example one payer contract per sponsor, which the protocol itself refunds.
contract StealthFramePaymaster is IStealthFramePaymaster {
    error OnlyFrameExecutor();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientAvailableBalance(uint256 available, uint256 required);
    error SponsorshipExpired(uint256 validUntil, uint256 currentTime);
    error GasCeilingExceeded(uint256 txMaxCost, uint256 allowedMaxCost);
    error MaxFeePerGasExceeded(uint256 txMaxFee, uint256 ceiling);
    error InvalidSponsorAuth();
    error SponsorSignerNotSet(address sponsor);
    error WithdrawFailed();
    error NoteOnlyInDefaultFrame();
    error NothingToReconcile();

    event Deposited(address indexed sponsor, uint256 amount, uint256 newAvailable);
    event Withdrawn(address indexed sponsor, address indexed to, uint256 amount, uint256 newAvailable);
    event SponsorPolicyUpdated(address indexed sponsor, uint256 maxGasPerTx, uint256 maxFeePerGasCeiling);
    event SponsorSignerUpdated(address indexed sponsor, address indexed signer);
    event SponsorNoted(address indexed sponsor, uint256 maxCost);
    event SponsorSettled(address indexed sponsor, uint256 actualCost);
    event UnattributedFeeRecorded(uint256 amount);

    struct SponsorPolicy {
        uint256 maxGasPerTx;
        uint256 maxFeePerGasCeiling;
        bool requireAuthHash;
        bytes32 authSecretCommitment;
    }

    bytes32 public constant SPONSOR_AUTH_TYPEHASH =
        keccak256("EIP8141StealthSponsorAuth(uint256 chainId,address paymaster,bytes32 sigHash,address sponsor,uint256 validUntil,uint256 maxSponsorGas)");

    IFrameContext public immutable frameExecutor;
    address payable public immutable feeRecipient;

    uint256 public constant DEFAULT_MAX_GAS_PER_TX = 2_000_000;
    uint256 public constant DEFAULT_MAX_FEE_PER_GAS = 500 gwei;

    mapping(address => uint256) public availableBalance;
    /// @notice Always zero. Kept for readers of the earlier lock-based accounting. No lock is taken.
    mapping(address => uint256) public lockedBalance;
    mapping(address => SponsorPolicy) public sponsorPolicies;
    mapping(address => address) public sponsorSigner;

    uint256 public totalAvailable;
    uint256 public totalLocked;
    uint256 public totalFeesPaid;
    /// @notice Fees paid by this contract that no trailing frame attributed to a sponsor.
    uint256 public unattributedFees;

    /// @notice Balance this contract accounts for, including fees already collected but not yet reconciled.
    uint256 public accountedBalance;

    bool public pendingNote;
    address public pendingSponsor;
    bool public pendingUnattributed;

    modifier onlyFrameExecutor() {
        if (msg.sender != address(frameExecutor)) revert OnlyFrameExecutor();
        _;
    }

    constructor(address frameExecutor_, address payable feeRecipient_) {
        if (frameExecutor_ == address(0) || feeRecipient_ == address(0)) revert ZeroAddress();
        frameExecutor = IFrameContext(frameExecutor_);
        feeRecipient = feeRecipient_;
    }

    receive() external payable {}

    function deposit() external payable {
        _reconcileIfPossible();
        if (msg.value == 0) revert ZeroAmount();
        availableBalance[msg.sender] += msg.value;
        totalAvailable += msg.value;
        accountedBalance += msg.value;
        emit Deposited(msg.sender, msg.value, availableBalance[msg.sender]);
    }

    function depositFor(address sponsor) external payable {
        _reconcileIfPossible();
        if (sponsor == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroAmount();
        availableBalance[sponsor] += msg.value;
        totalAvailable += msg.value;
        accountedBalance += msg.value;
        emit Deposited(sponsor, msg.value, availableBalance[sponsor]);
    }

    function withdraw(address payable to, uint256 amount) external {
        _reconcileIfPossible();
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        uint256 avail = availableBalance[msg.sender];
        if (avail < amount) revert InsufficientAvailableBalance(avail, amount);

        availableBalance[msg.sender] = avail - amount;
        totalAvailable -= amount;
        accountedBalance -= amount;

        emit Withdrawn(msg.sender, to, amount, availableBalance[msg.sender]);

        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert WithdrawFailed();
    }

    /// @notice Sets gas and fee ceilings. The legacy requireAuthHash and authSecretCommitment fields are
    ///         stored but never authorize sponsorship: stored values are public (issue #3).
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

    /// @notice Registers the ECDSA signer whose signature authorizes spending this sponsor's deposit.
    function setSponsorSigner(address signer) external {
        if (signer == address(0)) revert ZeroAddress();
        sponsorSigner[msg.sender] = signer;
        emit SponsorSignerUpdated(msg.sender, signer);
    }

    function computeFrameCommitment(
        uint256 chainId_,
        address sender_,
        uint256 nonce_,
        bytes32 sigHash_
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(chainId_, sender_, nonce_, sigHash_));
    }

    /// @notice Digest the sponsor signer signs to authorize one transaction.
    function sponsorAuthDigest(
        bytes32 sigHash,
        address sponsor,
        uint256 validUntil,
        uint256 maxSponsorGas
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(SPONSOR_AUTH_TYPEHASH, block.chainid, address(this), sigHash, sponsor, validUntil, maxSponsorGas)
        );
    }

    /// @inheritdoc IStealthFramePaymaster
    /// @dev View: safe under STATICCALL. Returns APPROVE scope PAYMENT as return data.
    function validatePaymasterFrame(
        address sponsor,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bytes calldata sponsorAuth
    ) external view override onlyFrameExecutor returns (ApproveScope scope) {
        if (sponsor == address(0)) revert ZeroAddress();
        if (validUntil != 0 && block.timestamp > validUntil) {
            revert SponsorshipExpired(validUntil, block.timestamp);
        }

        _checkCeilings(sponsor, maxSponsorGas);
        _checkSponsorSignature(sponsor, validUntil, maxSponsorGas, sponsorAuth);

        uint256 txMaxCost = frameExecutor.txMaxCost();
        if (availableBalance[sponsor] < txMaxCost) {
            revert InsufficientAvailableBalance(availableBalance[sponsor], txMaxCost);
        }
        if (address(this).balance < txMaxCost) {
            revert InsufficientAvailableBalance(address(this).balance, txMaxCost);
        }

        scope = ApproveScope.PAYMENT;
    }

    function _checkCeilings(address sponsor, uint256 maxSponsorGas) internal view {
        uint256 txMaxCost = frameExecutor.txMaxCost();
        uint256 txMaxFee = frameExecutor.txMaxFeePerGas();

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

    }

    function _checkSponsorSignature(
        address sponsor,
        uint256 validUntil,
        uint256 maxSponsorGas,
        bytes calldata sponsorAuth
    ) internal view {
        address signer = sponsorSigner[sponsor];
        if (signer == address(0)) revert SponsorSignerNotSet(sponsor);
        if (sponsorAuth.length != 65) revert InvalidSponsorAuth();
        bytes32 digest = sponsorAuthDigest(frameExecutor.txSigHash(), sponsor, validUntil, maxSponsorGas);
        if (_recover(digest, sponsorAuth) != signer) revert InvalidSponsorAuth();
    }

    /// @notice Pays max_cost to the frame executor when this paymaster approves payment.
    /// @dev Models the protocol collecting max_cost from the payer. Marks the fee unattributed until a
    ///      trailing noteSponsor frame names the sponsor.
    function payMaxCost(address payable recipient, uint256 amount) external onlyFrameExecutor {
        _reconcileIfPossible();
        accountedBalance = address(this).balance;
        pendingUnattributed = true;
        pendingNote = false;
        (bool ok, ) = recipient.call{value: amount}("");
        if (!ok) revert WithdrawFailed();
    }

    /// @notice Optional trailing DEFAULT frame that names the sponsor paying for this transaction.
    function noteSponsor(address sponsor) external onlyFrameExecutor {
        if (frameExecutor.frameMode(frameExecutor.currentFrameIndex()) != FrameMode.DEFAULT) {
            revert NoteOnlyInDefaultFrame();
        }
        if (sponsor == address(0)) revert ZeroAddress();
        pendingSponsor = sponsor;
        pendingNote = true;
        emit SponsorNoted(sponsor, frameExecutor.txMaxCost());
    }

    /// @notice Permissionless settlement after the transaction: attributes the balance delta to the noted sponsor.
    function reconcile() external {
        if (pendingNote || pendingUnattributed) {
            if (accountedBalance < address(this).balance) revert NothingToReconcile();
        }
        _reconcileIfPossible();
    }

    function _reconcileIfPossible() internal {
        if (!pendingNote && !pendingUnattributed) return;
        uint256 bal = address(this).balance;
        if (accountedBalance <= bal) {
            // max_cost collected but not yet refunded, or nothing spent.
            return;
        }
        uint256 spent = accountedBalance - bal;
        accountedBalance = bal;
        totalFeesPaid += spent;

        if (pendingNote && availableBalance[pendingSponsor] >= spent) {
            availableBalance[pendingSponsor] -= spent;
            totalAvailable -= spent;
            emit SponsorSettled(pendingSponsor, spent);
        } else {
            unattributedFees += spent;
            emit UnattributedFeeRecorded(spent);
        }
        pendingNote = false;
        pendingUnattributed = false;
        pendingSponsor = address(0);
    }

    function _recover(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
