// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SealRegistry} from "../../src/SealRegistry.sol";

/// @dev The interface copied from the brief, not from the implementation. Tests talk to the registry
///      through it, so a changed name, type or return layout fails here as it would on the website.
interface ISeal {
    event Sealed(uint256 indexed id, address indexed creator, bytes32 indexed hash, uint64 sealedAt, string label);

    function seal(bytes32 inputHash, bytes32 outputHash, string calldata label) external returns (uint256 id);
    function sealCount() external view returns (uint256);
    function getSeal(uint256 id)
        external
        view
        returns (bytes32 hash, address creator, uint64 sealedAt, string memory label);
    function sealIdByHash(bytes32 hash) external view returns (uint256);
    function computeHash(bytes32 inputHash, bytes32 outputHash, address creator) external view returns (bytes32);
}

/// @dev Only the cheatcodes used here, so the suite needs no installed library.
interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function warp(uint256 time) external;
    function prank(address sender) external;
    function prank(address sender, address origin) external;
    function deal(address account, uint256 balance) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function record() external;
    function accesses(address target) external returns (bytes32[] memory reads, bytes32[] memory writes);
    function snapshotState() external returns (uint256 id);
    function revertToState(uint256 id) external returns (bool);
}

abstract contract SealTestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    uint64 internal constant START = 1_791_234_567;
    bytes32 internal constant INPUT = keccak256("input");
    bytes32 internal constant OUTPUT = keccak256("output");
    /// @dev keccak256("Sealed(uint256,address,bytes32,uint64,string)"), computed with `cast keccak`.
    bytes32 internal constant SEALED_TOPIC = 0x0992f1d8fe15b006062c9125c7f362239b1d6debdbb9eed537da1685b414347a;

    ISeal internal registry;

    function setUp() public virtual {
        registry = ISeal(address(new SealRegistry()));
        vm.warp(START);
    }

    /// @dev The hash method as the brief writes it, without calling the registry.
    function _expectedHash(bytes32 input, bytes32 output, address creator) internal pure returns (bytes32) {
        return keccak256(abi.encode(bytes32("SEAL_V1"), input, output, creator));
    }

    function _sealAs(address creator, bytes32 input, bytes32 output, string memory label)
        internal
        returns (uint256 id)
    {
        vm.prank(creator);
        return registry.seal(input, output, label);
    }

    /// @dev Compares the exact return bytes, so stray bits or a different layout fail as well.
    function _assertSeal(uint256 id, bytes32 hash, address creator, uint64 time, string memory label) internal view {
        (bool ok, bytes memory returned) = address(registry).staticcall(abi.encodeCall(ISeal.getSeal, (id)));
        require(ok, "getSeal reverted");
        require(keccak256(returned) == keccak256(abi.encode(hash, creator, time, label)), "record differs");
    }

    /// @dev Not found, as the website reads it: a zero creator or a revert.
    function _assertMissing(uint256 id) internal view {
        (bool ok, bytes memory returned) = address(registry).staticcall(abi.encodeCall(ISeal.getSeal, (id)));
        if (!ok) return;
        (, address creator,,) = abi.decode(returned, (bytes32, address, uint64, string));
        require(creator == address(0), "missing record has a creator");
    }

    function _assertSealedLog(
        Vm.Log memory log,
        uint256 id,
        bytes32 hash,
        address creator,
        uint64 time,
        string memory label
    ) internal view {
        require(log.emitter == address(registry), "emitter");
        require(log.topics.length == 4, "indexed fields");
        require(log.topics[0] == SEALED_TOPIC, "event signature");
        require(log.topics[1] == bytes32(id), "event id");
        require(log.topics[2] == bytes32(uint256(uint160(creator))), "event creator");
        require(log.topics[3] == hash, "event hash");
        require(keccak256(log.data) == keccak256(abi.encode(time, label)), "event data");
    }

    /// @dev A label the registry must refuse, leaving no id, lookup entry or event behind.
    function _assertLabelRefused(bytes memory label) internal {
        bytes32 output = keccak256(abi.encode("refused", label));
        uint256 count = registry.sealCount();
        vm.recordLogs();
        (bool ok,) = address(registry).call(abi.encodeCall(ISeal.seal, (INPUT, output, string(label))));
        require(!ok, "label accepted");
        require(vm.getRecordedLogs().length == 0, "refused seal emitted");
        require(registry.sealCount() == count, "refused seal took an id");
        require(registry.sealIdByHash(_expectedHash(INPUT, output, address(this))) == 0, "refused seal is findable");
        _assertMissing(count + 1);
    }

    function _repeat(string memory unit, uint256 times) internal pure returns (string memory text) {
        for (uint256 i; i < times; ++i) {
            text = string.concat(text, unit);
        }
    }
}
