// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SealRegistry} from "../src/SealRegistry.sol";
import {SealTestBase, Vm} from "./helpers/SealTestBase.sol";

/// @dev Parameter names are absent from the bytecode, so no call can check them. Named arguments can: a
///      renamed function or event parameter, or a read that is no longer `view`, stops this file compiling.
contract SealRegistryInterfaceTest is SealTestBase {
    function testNamesAndTypesMatchTheBrief() public {
        SealRegistry target = SealRegistry(address(registry));
        vm.recordLogs();
        uint256 id = target.seal({inputHash: INPUT, outputHash: OUTPUT, label: "named"});
        (bytes32 hash, address creator, uint64 sealedAt, string memory label) = _read(target, id);
        emit SealRegistry.Sealed({id: id, creator: creator, hash: hash, sealedAt: sealedAt, label: label});

        // The registry's event and one built from its own record, field by field, are the same.
        Vm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 2 && logs[0].emitter == address(target), "events");
        require(keccak256(abi.encode(logs[0].topics)) == keccak256(abi.encode(logs[1].topics)), "topics");
        require(keccak256(logs[0].data) == keccak256(logs[1].data), "data");
        _assertSealedLog(logs[0], 1, _expectedHash(INPUT, OUTPUT, address(this)), address(this), START, "named");
    }

    function _read(SealRegistry target, uint256 id) private view returns (bytes32, address, uint64, string memory) {
        (bytes32 hash, address creator, uint64 sealedAt, string memory label) = target.getSeal({id: id});
        require(target.sealCount() == id && target.sealIdByHash(hash) == id, "reads");
        require(target.computeHash({inputHash: INPUT, outputHash: OUTPUT, creator: creator}) == hash, "hash");
        return (hash, creator, sealedAt, label);
    }
}
