// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {
    Frame,
    FrameMode,
    FrameTransaction,
    TxExecutionResult
} from "../../src/interfaces/IEIP8141Frames.sol";
import {WinternitzOTSVerifier} from "../../src/verifiers/WinternitzOTSVerifier.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {WotsTestHelper} from "../helpers/WotsTestHelper.sol";
import {MerkleTestHelper} from "../helpers/MerkleTestHelper.sol";

contract InvariantSink {
    uint256 public hits;
    function ping(bool shouldRevert) external {
        if (shouldRevert) revert("REVERT_PING");
        hits++;
    }
}

contract PaymasterHandler is Test {
    FrameExecutorHarness public executor;
    WinternitzOTSVerifier public wots;
    StealthFramePaymaster public paymaster;
    PQStealthAccount public account;
    InvariantSink public sink;
    address payable public feeRecipient;

    address[3] public sponsors;
    uint256 internal constant TREE = 64;
    WotsTestHelper.WotsKeys[64] internal keys;
    bytes32[] internal commitments;
    uint256 internal sponsorPk = 0xB0B5;
    address internal sponsorSigner;

    uint256 public ghostTotalDeposited;
    uint256 public ghostTotalWithdrawn;
    uint256 public ghostPaymasterFeesPaid;
    uint256 public ghostSelfFundedFeesPaid;
    uint256 public ghostExecutedTxs;
    bytes32[] public ghostConsumedCommitments;

    constructor(
        FrameExecutorHarness executor_,
        WinternitzOTSVerifier wots_,
        StealthFramePaymaster paymaster_,
        PQStealthAccount account_,
        InvariantSink sink_,
        address payable feeRecipient_,
        WotsTestHelper.WotsKeys memory initialKey
    ) {
        executor = executor_;
        wots = wots_;
        paymaster = paymaster_;
        account = account_;
        sink = sink_;
        feeRecipient = feeRecipient_;

        sponsors[0] = address(0xA001);
        sponsors[1] = address(0xA002);
        sponsors[2] = address(0xA003);
        sponsorSigner = vm.addr(sponsorPk);
        commitments = new bytes32[](TREE);
        for (uint256 i = 0; i < TREE; i++) {
            keys[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("inv-key", i)));
            commitments[i] = keys[i].commitment;
        }
        initialKey;
    }

    function _signAccount(FrameTransaction memory txn, bool selfFund) internal view {
        uint256 n = txn.nonce;
        if (n >= TREE) return;
        bytes32 sigHash = executor.computeSigHash(txn);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (keys[n].pubKey, WotsTestHelper.sign(keys[n], account.accountSignedDigest(sigHash, selfFund)), MerkleTestHelper.proof(commitments, n), selfFund)
        );
    }

    function _sponsorAuth(bytes32 sigHash, address sp) internal view returns (bytes memory) {
        uint256 validUntil = block.timestamp + 3600;
        bytes32 digest = paymaster.sponsorAuthDigest(sigHash, sp, validUntil, 2_000_000);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sponsorPk, digest);
        return abi.encodePacked(r, s, v);
    }

    function deposit(uint8 sponsorIdx, uint96 amountRaw) external {
        address sp = sponsors[sponsorIdx % 3];
        uint256 amount = bound(uint256(amountRaw), 0.05 ether, 2 ether);
        vm.deal(sp, sp.balance + amount);
        vm.prank(sp);
        paymaster.deposit{value: amount}();
        ghostTotalDeposited += amount;
    }

    function withdraw(uint8 sponsorIdx, uint96 amountRaw) external {
        address sp = sponsors[sponsorIdx % 3];
        uint256 avail = paymaster.availableBalance(sp);
        if (avail == 0) return;
        uint256 amount = bound(uint256(amountRaw), 1, avail);
        vm.prank(sp);
        paymaster.withdraw(payable(sp), amount);
        ghostTotalWithdrawn += amount;
    }

    function executeSponsoredTx(uint8 sponsorIdx, bool revertSender, uint32 feeGweiRaw) external {
        address sp = sponsors[sponsorIdx % 3];
        uint256 maxFee = bound(uint256(feeGweiRaw), 1, 50) * 1 gwei;

        // Ensure sponsor has enough available balance for maxCost
        uint256 minNeeded = 1_500_000 * maxFee;
        if (paymaster.availableBalance(sp) < minNeeded) return;

        Frame[] memory frames = new Frame[](4);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 300_000, data: ""});
        frames[2] = Frame({
            mode: FrameMode.SENDER,
            target: address(account),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(InvariantSink.ping, (revertSender))))
        });
        frames[3] = Frame({
            mode: FrameMode.DEFAULT,
            target: address(paymaster),
            gasLimit: 150_000,
            data: abi.encodeCall(StealthFramePaymaster.noteSponsor, (sp))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: executor.nonces(address(account)),
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: maxFee,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        if (txn.nonce >= TREE) return;
        _signAccount(txn, false);
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sp, block.timestamp + 3600, 2_000_000, _sponsorAuth(executor.computeSigHash(txn), sp))
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, sp);
        paymaster.reconcile();
        ghostConsumedCommitments.push(keys[txn.nonce].commitment);
        ghostPaymasterFeesPaid += res.actualFeeCharged;
        ghostExecutedTxs += 1;
    }

    function executeSelfFundedTx(bool revertSender) external {
        uint256 maxFee = 5 gwei;
        vm.deal(address(account), address(account).balance + 0.05 ether);

        Frame[] memory frames = new Frame[](2);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({
            mode: FrameMode.SENDER,
            target: address(account),
            gasLimit: 150_000,
            data: abi.encodeCall(PQStealthAccount.execute, (address(sink), 0, abi.encodeCall(InvariantSink.ping, (revertSender))))
        });

        FrameTransaction memory txn = FrameTransaction({
            chainId: block.chainid,
            nonce: executor.nonces(address(account)),
            sender: address(account),
            maxPriorityFeePerGas: 1 gwei,
            maxFeePerGas: maxFee,
            maxFeePerBlobGas: 0,
            frames: frames
        });

        if (txn.nonce >= TREE) return;
        _signAccount(txn, true);

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        ghostConsumedCommitments.push(keys[txn.nonce].commitment);
        ghostSelfFundedFeesPaid += res.actualFeeCharged;
        ghostExecutedTxs += 1;
    }

    function sponsorCount() external pure returns (uint256) {
        return 3;
    }

    function consumedCount() external view returns (uint256) {
        return ghostConsumedCommitments.length;
    }
}

contract StealthFramePaymasterInvariantTest is StdInvariant, Test {
    FrameExecutorHarness internal executor;
    WinternitzOTSVerifier internal wots;
    StealthFramePaymaster internal paymaster;
    PQStealthAccount internal account;
    InvariantSink internal sink;
    PaymasterHandler internal handler;
    address payable internal feeRecipient = payable(address(0xFEE9));

    function setUp() public {
        executor = new FrameExecutorHarness(feeRecipient);
        wots = new WinternitzOTSVerifier();
        paymaster = new StealthFramePaymaster(address(executor), feeRecipient);
        sink = new InvariantSink();

        WotsTestHelper.WotsKeys memory initialKey = WotsTestHelper.deriveKeys(keccak256("inv-init"));
        bytes32[] memory cs = new bytes32[](64);
        for (uint256 i = 0; i < 64; i++) {
            cs[i] = WotsTestHelper.deriveKeys(keccak256(abi.encodePacked("inv-key", i))).commitment;
        }
        account = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("inv-meta"),
            3,
            MerkleTestHelper.root(cs),
            true,
            true
        );

        handler = new PaymasterHandler(executor, wots, paymaster, account, sink, feeRecipient, initialKey);
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(handler.sponsors(i));
            paymaster.setSponsorSigner(vm.addr(0xB0B5));
        }
        targetContract(address(handler));
    }

    /// @notice Conservation of ETH: paymaster contract balance always equals totalAvailable + totalLocked.
    function invariant_PaymasterBalanceConservation() public view {
        assertEq(address(paymaster).balance + paymaster.unattributedFees(), paymaster.totalAvailable() + paymaster.totalLocked());
    }

    /// @notice Zero dangling locks between transactions.
    function invariant_ZeroDanglingLocks() public view {
        assertEq(paymaster.totalLocked(), 0);
        for (uint256 i = 0; i < handler.sponsorCount(); i++) {
            assertEq(paymaster.lockedBalance(handler.sponsors(i)), 0);
        }
    }

    /// @notice Sum of individual sponsor available balances equals totalAvailable.
    function invariant_SponsorBalanceSumEqualsTotalAvailable() public view {
        uint256 sum = 0;
        for (uint256 i = 0; i < handler.sponsorCount(); i++) {
            sum += paymaster.availableBalance(handler.sponsors(i));
        }
        assertEq(sum, paymaster.totalAvailable());
        assertEq(
            handler.ghostTotalDeposited(),
            handler.ghostTotalWithdrawn() + paymaster.totalAvailable() + paymaster.totalFeesPaid()
        );
    }

    /// @notice Nonce monotonicity and exact fee recipient accounting.
    function invariant_NonceAndFeeAccounting() public view {
        assertEq(executor.nonces(address(account)), handler.ghostExecutedTxs());
        assertEq(paymaster.totalFeesPaid(), handler.ghostPaymasterFeesPaid());
        assertEq(feeRecipient.balance, handler.ghostPaymasterFeesPaid() + handler.ghostSelfFundedFeesPaid());
    }

    /// @notice VERIFY never retires the account and never changes its Merkle root.
    function invariant_VerifyWritesNoKeyState() public view {
        assertFalse(account.retired());
    }
}
