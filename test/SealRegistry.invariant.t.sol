// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SealTestBase, ISeal, Vm} from "./helpers/SealTestBase.sol";

/// @dev Drives the registry in random order from several callers and keeps its own copy of what should be
///      stored. A failed check is kept in `broken`, since a revert in here would only discard the call.
contract SealHandler is SealTestBase {
    struct Expected {
        bytes32 hash;
        address creator;
        uint64 time;
        string label;
    }

    Expected[] internal _expected;
    mapping(bytes32 hash => uint256) public firstId;
    bytes32[] internal _hashes;
    uint256 internal _time = START;

    string public broken;
    uint256 public duplicates;
    uint256 public refused;

    constructor(ISeal target) {
        registry = target;
    }

    /// @dev Four callers and nine digest pairs, so repeats and shared digests are common.
    function sealWork(uint256 who, uint256 input, uint256 output, uint256 labelSeed) external {
        address creator = _actor(who);
        (bytes32 a, bytes32 b) = (bytes32(input % 3), bytes32(output % 3));
        string memory label = _repeat(labelSeed % 2 == 0 ? "a" : unicode"🦭", (labelSeed >> 1) % 81);
        bytes32 hash = _expectedHash(a, b, creator);

        vm.recordLogs();
        vm.prank(creator);
        (bool ok, bytes memory returned) = address(registry).call(abi.encodeCall(ISeal.seal, (a, b, label)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) return _fail("a valid seal was refused");

        _expected.push(Expected(hash, creator, uint64(_time), label));
        uint256 id = _expected.length;
        if (firstId[hash] == 0) {
            firstId[hash] = id;
            _hashes.push(hash);
        } else {
            ++duplicates;
        }
        if (abi.decode(returned, (uint256)) != id) _fail("returned id");
        if (logs.length != 1 || logs[0].topics.length != 4 || logs[0].topics[1] != bytes32(id)) _fail("event");
    }

    function sealRefusedLabel(uint256 who, uint256 extra) external {
        string memory label = extra % 2 == 0 ? _repeat("b", 81 + extra % 9) : string(bytes.concat(hex"ff"));
        vm.prank(_actor(who));
        (bool ok,) = address(registry).call(abi.encodeCall(ISeal.seal, (bytes32(0), bytes32(0), label)));
        if (ok) _fail("a refused label was sealed");
        ++refused;
    }

    /// @dev Anything but `seal`, with an existing id as its first argument.
    function callAnythingElse(uint256 who, bytes4 selector, uint256 id, bytes calldata rest) external {
        if (selector == ISeal.seal.selector) return;
        vm.prank(_actor(who));
        (bool ok,) = address(registry).call(abi.encodePacked(selector, id % (_expected.length + 2), rest));
        ok; // The invariants decide whether it changed anything.
    }

    function sendEther(uint256 who, uint96 amount) external {
        address sender = _actor(who);
        vm.deal(sender, uint256(amount) + 1);
        vm.prank(sender);
        (bool ok,) =
            address(registry).call{value: uint256(amount) + 1}(abi.encodeCall(ISeal.seal, (INPUT, OUTPUT, "paid")));
        if (ok) _fail("took ether");
    }

    function passTime(uint32 elapsed) external {
        _time += elapsed;
        vm.warp(_time);
    }

    function expectedCount() external view returns (uint256) {
        return _expected.length;
    }

    function expected(uint256 id) external view returns (Expected memory) {
        return _expected[id - 1];
    }

    function hashes() external view returns (bytes32[] memory) {
        return _hashes;
    }

    function _actor(uint256 who) private pure returns (address) {
        return address(uint160(0x1000 + who % 4));
    }

    function _fail(string memory reason) private {
        broken = reason;
    }
}

contract SealRegistryInvariantTest is SealTestBase {
    SealHandler private handler;

    function setUp() public override {
        super.setUp();
        handler = new SealHandler(registry);
    }

    function targetContracts() external view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    function targetSelectors() external view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = SealHandler.sealWork.selector;
        selectors[1] = SealHandler.sealRefusedLabel.selector;
        selectors[2] = SealHandler.callAnythingElse.selector;
        selectors[3] = SealHandler.sendEther.selector;
        selectors[4] = SealHandler.passTime.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    /// @dev After every call: ids run from 1 to the count, every record is as it was first stored, each hash
    ///      finds its first id, and nothing exists past the end.
    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 50
    function invariant_registryIsExactlyTheSealsMadeSoFar() public view {
        _checkHistory();
    }

    /// @dev The same check on a fixed sequence, so it is known to see repeats, refusals and passing time.
    function testHandlerReachesDuplicatesAndRefusals() public {
        handler.sealWork(0, 1, 2, 160);
        handler.passTime(60);
        handler.sealWork(0, 1, 2, 161);
        handler.sealWork(1, 1, 2, 0);
        handler.sealRefusedLabel(0, 0);
        handler.sealRefusedLabel(0, 1);
        handler.callAnythingElse(2, bytes4(keccak256("deleteSeal(uint256)")), 1, "");
        handler.sendEther(3, 5);
        _checkHistory();
        require(registry.sealCount() == 3, "three seals");
        require(handler.duplicates() == 1 && handler.refused() == 2, "coverage");
        require(handler.expected(2).time == START + 60, "time passed");
        require(handler.hashes().length == 2, "two hashes");
    }

    function _checkHistory() private view {
        require(bytes(handler.broken()).length == 0, handler.broken());
        uint256 count = handler.expectedCount();
        require(registry.sealCount() == count, "count");
        for (uint256 id = 1; id <= count; ++id) {
            SealHandler.Expected memory e = handler.expected(id);
            _assertSeal(id, e.hash, e.creator, e.time, e.label);
        }
        bytes32[] memory hashes = handler.hashes();
        for (uint256 i; i < hashes.length; ++i) {
            require(registry.sealIdByHash(hashes[i]) == handler.firstId(hashes[i]), "first id");
        }
        _assertMissing(0);
        _assertMissing(count + 1);
        require(address(registry).balance == 0, "holds ether");
    }
}
