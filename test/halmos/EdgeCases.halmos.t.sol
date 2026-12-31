// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ApproveScope, Frame, FrameMode, FrameTransaction} from "../../src/interfaces/IEIP8141Frames.sol";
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
    function sign(uint256 privateKey, bytes32 digest) external view returns (uint8 v, bytes32 r, bytes32 s);
}

interface ISvm {
    function createBytes(uint256 byteSize, string memory name) external returns (bytes memory);
}

/// @dev Context for checking collection, refund and attribution of sponsored fees.
contract EdgeHalmosSettlementCtx {
    FrameMode public mode;
    bytes32 public txSigHash;
    uint256 public txMaxCost;
    uint256 public txMaxFeePerGas;

    function set(FrameMode mode_, bytes32 sigHash_, uint256 maxCost_, uint256 maxFee_) external {
        mode = mode_;
        txSigHash = sigHash_;
        txMaxCost = maxCost_;
        txMaxFeePerGas = maxFee_;
    }

    function call(address target, bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call(data);
    }

    function settle(address pm, address fr, uint256 charged) external {
        uint256 total = address(this).balance;
        if (charged > 0) {
            (bool ok,) = fr.call{value: charged}("");
            require(ok);
        }
        if (total > charged) {
            (bool ok2,) = pm.call{value: total - charged}("");
            require(ok2);
        }
    }

    function txSender() external pure returns (address) { return address(0xAA); }
    function txNonce() external pure returns (uint256) { return 1; }
    function currentFrameIndex() external pure returns (uint256) { return 0; }
    function frameCount() external pure returns (uint256) { return 1; }
    function frameMode(uint256) external view returns (FrameMode) { return mode; }
    function frameTarget(uint256) external pure returns (address) { return address(0); }
    function frameDataHash(uint256) external pure returns (bytes32) { return bytes32(0); }
    function approve(ApproveScope) external pure {}
    receive() external payable {}
}

contract EdgeHalmosSender {
    function verify() external pure returns (ApproveScope) { return ApproveScope.EXECUTION; }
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

    // Public, well known test-only sponsor signing key.
    uint256 internal constant signerPk = 0xA11CE55;
    address internal signer;

    function setUp() public {
        exec = new FrameExecutorHarness(payable(address(0xFEE)));
        account = new PQStealthAccount(address(exec), address(0x1234), bytes32(uint256(1)), 3, bytes32(uint256(2)), true, true);
        ctx = new MockFrameCtx();
        fr = new AcceptingSink();
        pm = new StealthFramePaymaster(address(ctx), payable(address(fr)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, bytes32(uint256(1)));
        signer = ecrecover(bytes32(uint256(1)), v, r, s);
    }

    function _register(StealthFramePaymaster target, address sp) internal {
        vm.prank(sp);
        target.setSponsorSigner(signer);
    }

    function _auth(StealthFramePaymaster target, bytes32 h, address sp) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, target.sponsorAuthDigest(h, sp, 0, 0));
        return abi.encodePacked(r, s, v);
    }

    function _validate(StealthFramePaymaster target, bytes32 h, address sp) internal view returns (bytes memory) {
        return abi.encodeCall(StealthFramePaymaster.validatePaymasterFrame, (sp, 0, 0, _auth(target, h, sp)));
    }

    function _checkConservation(uint64 dep, uint64 mc, uint256 charged) internal {
        uint256 fee = 1 gwei;
        vm.assume(dep > 0 && mc > 0 && mc <= dep);
        vm.assume(uint256(mc) <= uint256(type(uint64).max) * fee);
        address sp = address(0x5151);
        StealthFramePaymaster target;
        EdgeHalmosSettlementCtx sc = new EdgeHalmosSettlementCtx();
        target = new StealthFramePaymaster(address(sc), payable(address(fr)));
        vm.deal(sp, dep);
        vm.startPrank(sp);
        target.deposit{value: dep}();
        target.setSponsorPolicy(type(uint64).max, fee, false, bytes32(0));
        target.setSponsorSigner(signer);
        vm.stopPrank();

        bytes32 h = bytes32(uint256(7));
        sc.set(FrameMode.VERIFY, h, mc, fee);
        (bool ok,) = sc.call(address(target), _validate(target, h, sp));
        assert(ok);
        assert(target.totalLocked() == 0);
        assert(address(target).balance == target.totalAvailable() + target.totalLocked());

        (ok,) = sc.call(address(target), abi.encodeCall(StealthFramePaymaster.payMaxCost, (payable(address(sc)), mc)));
        assert(ok);
        sc.settle(address(target), address(fr), charged);
        if (charged > 0) {
            sc.set(FrameMode.DEFAULT, h, mc, fee);
            (ok,) = sc.call(address(target), abi.encodeCall(StealthFramePaymaster.noteSponsor, (sp)));
            assert(ok);
        }
        target.reconcile();
        assert(target.totalLocked() == 0);
        assert(target.totalFeesPaid() == charged);
        assert(target.availableBalance(sp) == uint256(dep) - charged);
        assert(address(target).balance == target.totalAvailable());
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
        vm.assume(actual == 0);
        _checkConservation(dep, mc, 0);
    }

    function check_postOp_conserves_eth_partial(uint64 dep, uint64 mc, uint64 actual) public {
        vm.assume(actual > 0 && actual < mc);
        _checkConservation(dep, mc, actual);
    }

    function check_postOp_conserves_eth_exact(uint64 dep, uint64 mc, uint64 actual) public {
        vm.assume(actual == mc);
        _checkConservation(dep, mc, actual);
    }

    function check_postOp_conserves_eth_over(uint64 dep, uint64 mc, uint64 actual) public {
        vm.assume(actual > mc);
        _checkConservation(dep, mc, mc);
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
        _register(pm, sp);
        ctx.set(address(0xAA), 1, bytes32(uint256(7)), mc, 1 gwei);
        (bool ok,) = ctx.call(address(pm), _validate(pm, ctx.sigHash(), sp));
        assert(!ok);
        assert(pm.totalLocked() == 0);
    }

    // ---- replay: a (sender, nonce) pair can be locked at most once, whatever the sigHash or chain id

    function check_sender_nonce_locks_once(bytes32 h1, bytes32 h2, uint256 chain2) public {
        address sp = address(0x5151);
        EdgeHalmosSender sender = new EdgeHalmosSender();
        StealthFramePaymaster target = new StealthFramePaymaster(address(exec), payable(address(fr)));
        vm.deal(sp, 10 ether);
        vm.prank(sp);
        target.deposit{value: 10 ether}();
        _register(target, sp);

        Frame[] memory f1 = new Frame[](2);
        f1[0] = Frame(FrameMode.VERIFY, address(sender), 100_000, abi.encodeCall(EdgeHalmosSender.verify, ()));
        Frame[] memory f2 = new Frame[](2);
        f2[0] = Frame(FrameMode.VERIFY, address(sender), 100_000, abi.encodeCall(EdgeHalmosSender.verify, ()));

        // Two transactions with the same sender and nonce; h1 and h2 distinguish their fee settings.
        FrameTransaction memory t1 = FrameTransaction(block.chainid, 0, address(sender), 0, 1 + uint256(h1) % 100, 0, f1);
        FrameTransaction memory t2 = FrameTransaction(block.chainid, 0, address(sender), 0, 1 + uint256(h2) % 100, 0, f2);
        t1.frames[1] = Frame(FrameMode.VERIFY, address(target), 300_000, _validate(target, exec.computeSigHash(t1), sp));
        t2.frames[1] = Frame(FrameMode.VERIFY, address(target), 300_000, _validate(target, exec.computeSigHash(t2), sp));

        (bool ok,) = address(exec).call(abi.encodeCall(exec.executeFrameTx, (t1, sp)));
        assert(ok);
        assert(exec.nonces(address(sender)) == 1);
        vm.chainId(chain2);
        (ok,) = address(exec).call(abi.encodeCall(exec.executeFrameTx, (t2, sp)));
        assert(!ok);
        assert(exec.nonces(address(sender)) == 1);
    }
}
