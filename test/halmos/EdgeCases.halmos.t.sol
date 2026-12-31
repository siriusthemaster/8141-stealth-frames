// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Frame, FrameMode, FrameTransaction} from "../../src/interfaces/IEIP8141Frames.sol";
import {PQStealthAccount} from "../../src/PQStealthAccount.sol";
import {StealthFramePaymaster} from "../../src/StealthFramePaymaster.sol";
import {FrameExecutorHarness} from "../../src/FrameExecutorHarness.sol";
import {MockFrameCtx, AcceptingSink} from "../helpers/MockFrameCtx.sol";

/// @dev Minimal Halmos symbolic cheatcode interface (no external dependency).
interface IVm {
    function deal(address who, uint256 amount) external;
    function prank(address who) external;
    function startPrank(address who) external;
    function stopPrank() external;
    function chainId(uint256 id) external;
    function assume(bool cond) external;
}

interface ISvm {
    function createBytes(uint256 byteSize, string memory name) external returns (bytes memory);
}

/// @title EdgeCasesHalmos
/// @author Sirius (@siriusthemaster)
/// @notice Symbolic checks (Halmos) for the D-121 edge cases. Run: halmos --contract EdgeCasesHalmos
contract EdgeCasesHalmos {
    IVm internal constant vm = IVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ISvm internal constant svm = ISvm(address(uint160(uint256(keccak256("svm cheat code")))));

    PQStealthAccount internal account;
    StealthFramePaymaster internal pm;
    FrameExecutorHarness internal exec;
    MockFrameCtx internal ctx;
    AcceptingSink internal fr;

    function setUp() public {
        exec = new FrameExecutorHarness(payable(address(0xFEE)));
        account = new PQStealthAccount(address(exec), address(0x1234), bytes32(uint256(1)), 3, bytes32(uint256(2)), true, true);
        ctx = new MockFrameCtx();
        fr = new AcceptingSink();
        pm = new StealthFramePaymaster(address(ctx), payable(address(fr)));
    }

    // ---- EIP-7702 designators (0xef0100 + 20 byte address, 23 bytes total)

    function check_7702_len23_iff_prefix() public {
        bytes memory code = svm.createBytes(23, "code");
        (bool eoa, bool del) = account.classifyAccountCode(code);
        bool prefixOk = code[0] == 0xef && code[1] == 0x01 && (code[2] == 0x00 || code[2] == 0x01);
        assert(eoa == prefixOk);
        assert(del == prefixOk);
    }

    function check_7702_len22_never_eoa() public {
        bytes memory code = svm.createBytes(22, "code");
        (bool eoa, bool del) = account.classifyAccountCode(code);
        assert(!eoa && !del);
    }

    function check_7702_len24_never_eoa() public {
        bytes memory code = svm.createBytes(24, "code");
        (bool eoa, bool del) = account.classifyAccountCode(code);
        assert(!eoa && !del);
    }

    function check_7702_empty_is_plain_eoa() public view {
        (bool eoa, bool del) = account.classifyAccountCode("");
        assert(eoa && !del);
    }

    // ---- chain id binding

    function check_commitment_binds_chainid(uint256 a, uint256 b, address s, uint256 n, bytes32 h) public {
        vm.assume(a != b);
        assert(pm.computeFrameCommitment(a, s, n, h) != pm.computeFrameCommitment(b, s, n, h));
    }

    function check_sigHash_binds_chainid(uint256 a, uint256 b, uint256 nonce, address sender) public {
        vm.assume(a != b);
        Frame[] memory f = new Frame[](1);
        f[0] = Frame(FrameMode.SENDER, address(0xAB), 100_000, "");
        FrameTransaction memory t = FrameTransaction(a, nonce, sender, 1, 1, 0, f);
        bytes32 ha = exec.computeSigHash(t);
        t.chainId = b;
        assert(ha != exec.computeSigHash(t));
    }

    function check_sigHash_ignores_verify_data(bytes calldata d1, bytes calldata d2) public {
        Frame[] memory f = new Frame[](1);
        f[0] = Frame(FrameMode.VERIFY, address(0xAB), 100_000, d1);
        FrameTransaction memory t = FrameTransaction(1, 0, address(0xCD), 1, 1, 0, f);
        bytes32 h1 = exec.computeSigHash(t);
        t.frames[0].data = d2;
        assert(h1 == exec.computeSigHash(t));
    }

    // ---- sponsor solvency: validate then postOp conserves ETH and charges min(actual, locked)

    function check_postOp_conserves_eth_zero(uint64 dep, uint64 mc, uint64 actual) public {
        uint256 fee = 1 gwei;
        vm.assume(actual == 0);
        vm.assume(dep > 0 && mc > 0 && mc <= dep);
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * fee);
        address sp = address(0x5151);
        vm.deal(sp, dep);
        vm.startPrank(sp);
        pm.deposit{value: dep}();
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        vm.stopPrank();

        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, fee);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(ok);
        assert(pm.totalLocked() == mc);
        assert(address(pm).balance == pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, actual, true)));
        assert(ok);
        uint256 charged = actual;
        assert(pm.totalLocked() == 0);
        assert(pm.totalFeesPaid() == charged);
        assert(pm.availableBalance(sp) == uint256(dep) - charged);
        assert(address(pm).balance == pm.totalAvailable());
    }

    function check_postOp_conserves_eth_partial(uint64 dep, uint64 mc, uint64 actual) public {
        uint256 fee = 1 gwei;
        vm.assume(actual > 0 && actual < mc);
        vm.assume(dep > 0 && mc > 0 && mc <= dep);
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * fee);
        address sp = address(0x5151);
        vm.deal(sp, dep);
        vm.startPrank(sp);
        pm.deposit{value: dep}();
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        vm.stopPrank();

        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, fee);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(ok);
        assert(pm.totalLocked() == mc);
        assert(address(pm).balance == pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, actual, true)));
        assert(ok);
        uint256 charged = actual;
        assert(pm.totalLocked() == 0);
        assert(pm.totalFeesPaid() == charged);
        assert(pm.availableBalance(sp) == uint256(dep) - charged);
        assert(address(pm).balance == pm.totalAvailable());
    }

    function check_postOp_conserves_eth_exact(uint64 dep, uint64 mc, uint64 actual) public {
        uint256 fee = 1 gwei;
        vm.assume(actual == mc);
        vm.assume(dep > 0 && mc > 0 && mc <= dep);
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * fee);
        address sp = address(0x5151);
        vm.deal(sp, dep);
        vm.startPrank(sp);
        pm.deposit{value: dep}();
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        vm.stopPrank();

        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, fee);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(ok);
        assert(pm.totalLocked() == mc);
        assert(address(pm).balance == pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, actual, true)));
        assert(ok);
        uint256 charged = actual;
        assert(pm.totalLocked() == 0);
        assert(pm.totalFeesPaid() == charged);
        assert(pm.availableBalance(sp) == uint256(dep) - charged);
        assert(address(pm).balance == pm.totalAvailable());
    }

    function check_postOp_conserves_eth_over(uint64 dep, uint64 mc, uint64 actual) public {
        uint256 fee = 1 gwei;
        vm.assume(actual > mc);
        vm.assume(dep > 0 && mc > 0 && mc <= dep);
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * fee);
        address sp = address(0x5151);
        vm.deal(sp, dep);
        vm.startPrank(sp);
        pm.deposit{value: dep}();
        pm.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        vm.stopPrank();

        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, fee);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(ok);
        assert(pm.totalLocked() == mc);
        assert(address(pm).balance == pm.totalAvailable() + pm.totalLocked());

        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, actual, true)));
        assert(ok);
        uint256 charged = mc;
        assert(pm.totalLocked() == 0);
        assert(pm.totalFeesPaid() == charged);
        assert(pm.availableBalance(sp) == uint256(dep) - charged);
        assert(address(pm).balance == pm.totalAvailable());
    }

    function check_validate_rejects_insolvent(uint96 dep, uint96 mc) public {
        vm.assume(mc > dep && mc > 0);
        address sp = address(0x5151);
        vm.deal(sp, dep);
        vm.startPrank(sp);
        if (dep > 0) pm.deposit{value: dep}();
        pm.setSponsorPolicy(type(uint64).max, 1 gwei, false, bytes32(0));
        vm.stopPrank();
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * 1 gwei);
        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, 1 gwei);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(!ok);
        assert(pm.totalLocked() == 0);
    }

    // ---- replay: a (sender, nonce) pair can be locked at most once, whatever the sigHash or chain id

    function check_sender_nonce_locks_once(bytes32 h1, bytes32 h2, uint256 chain2) public {
        address sp = address(0x5151);
        vm.deal(sp, 10 ether);
        vm.prank(sp);
        pm.deposit{value: 10 ether}();
        ctx.set(address(0xAA), 9, h1, 1 gwei, 1 gwei);
        (bool ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(ok);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.postOp, (sp, 1, true)));
        assert(ok);
        vm.chainId(chain2);
        ctx.set(address(0xAA), 9, h2, 1 gwei, 1 gwei);
        (ok,) = ctx.call(address(pm), abi.encodeCall(pm.validatePaymasterFrame, (sp, 0, 0, "")));
        assert(!ok);
    }
}
