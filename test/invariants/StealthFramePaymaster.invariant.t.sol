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
    uint256 public keyIndex;
    WotsTestHelper.WotsKeys internal currentKey;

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
        currentKey = initialKey;

        sponsors[0] = address(0xA001);
        sponsors[1] = address(0xA002);
        sponsors[2] = address(0xA003);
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

        WotsTestHelper.WotsKeys memory nextKey = WotsTestHelper.deriveKeys(
            keccak256(abi.encodePacked("inv-key", ++keyIndex))
        );

        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame({mode: FrameMode.VERIFY, target: address(account), gasLimit: 800_000, data: ""});
        frames[1] = Frame({mode: FrameMode.VERIFY, target: address(paymaster), gasLimit: 200_000, data: ""});
        frames[2] = Frame({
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

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(currentKey, sigHash);

        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (currentKey.pubKey, sig, nextKey.commitment, false)
        );
        txn.frames[1].data = abi.encodeCall(
            StealthFramePaymaster.validatePaymasterFrame,
            (sp, block.timestamp + 3600, 2_000_000, "")
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, sp);
        ghostConsumedCommitments.push(currentKey.commitment);
        currentKey = nextKey;
        ghostPaymasterFeesPaid += res.actualFeeCharged;
        ghostExecutedTxs += 1;
    }

    function executeSelfFundedTx(bool revertSender) external {
        uint256 maxFee = 5 gwei;
        vm.deal(address(account), address(account).balance + 0.05 ether);

        WotsTestHelper.WotsKeys memory nextKey = WotsTestHelper.deriveKeys(
            keccak256(abi.encodePacked("inv-key", ++keyIndex))
        );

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

        bytes32 sigHash = executor.computeSigHash(txn);
        bytes memory sig = WotsTestHelper.sign(currentKey, sigHash);
        txn.frames[0].data = abi.encodeCall(
            PQStealthAccount.validateFrame,
            (currentKey.pubKey, sig, nextKey.commitment, true)
        );

        TxExecutionResult memory res = executor.executeFrameTx(txn, address(0));
        ghostConsumedCommitments.push(currentKey.commitment);
        currentKey = nextKey;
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
        account = new PQStealthAccount(
            address(executor),
            address(wots),
            keccak256("inv-meta"),
            3,
            initialKey.commitment,
            true,
            true
        );

        handler = new PaymasterHandler(executor, wots, paymaster, account, sink, feeRecipient, initialKey);
        targetContract(address(handler));
    }

    /// @notice Conservation of ETH: paymaster contract balance always equals totalAvailable + totalLocked.
    function invariant_PaymasterBalanceConservation() public view {
        assertEq(address(paymaster).balance, paymaster.totalAvailable() + paymaster.totalLocked());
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

    /// @notice Every previously used WOTS+ key commitment remains permanently consumed.
    function invariant_ConsumedWotsKeysStayConsumed() public view {
        uint256 n = handler.consumedCount();
        for (uint256 i = 0; i < n; i++) {
            assertTrue(account.consumedKeyCommitments(handler.ghostConsumedCommitments(i)));
        }
    }
}
